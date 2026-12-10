//! WP-1.3a: Port of upstream `tools/yuanbao_tools.py` (the "hermes-yuanbao" toolset).
//!
//! Upstream semantics preserved:
//! - `yb_query_group_info`: group name/owner/member count; the fixed note that a group is
//!   called "派 (Pai)" in the app.
//! - `yb_query_group_members`: unified member query — `find` (partial, case-insensitive),
//!   `list_bots`, `list_all`; role labels from user_type; optional `mention_hint`.
//! - `yb_search_sticker`: built-in sticker catalogue search with limit clamping (1..=50).
//! - `yb_send_sticker`: resolve by id/name/random, send via the adapter, delivery note.
//! - `yb_send_dm`: recipient resolution from the group member list (>1 partial match returns
//!   `candidates` instead of guessing), text + media dispatch with partial-failure notes.
//! - Error envelopes: upstream `_YbError` payload `{"success": false, "error": msg, **extra}`.
//!
//! Fork seams:
//! - Upstream resolves the active adapter via `plugins.platforms.yuanbao.adapter.YuanbaoAdapter.get_active`.
//!   The fork exposes the [`YuanbaoAdapter`] trait plus a process-global registry
//!   ([`set_yuanbao_adapter`]); no registered adapter → German not-available error (never faked).
//! - Upstream reads `HERMES_SESSION_CHAT_ID` / `HERMES_SESSION_PLATFORM` from the gateway session
//!   context; the fork reads them from the process environment ([`session_env`]).
//! - The built-in sticker catalogue (`plugins/platforms/yuanbao/yuanbao_sticker.py`) is ported
//!   verbatim as static data. Its fuzzy scorer (multiset hit ratio + bigram Jaccard + subsequence
//!   ratio) is simplified to containment + character-overlap scoring — documented approximation.

use serde_json::{Value, json};
use std::sync::{Arc, LazyLock, Mutex};

// ── Upstream canonical tool names ────────────────────────────────────────────────────────────

pub const YB_QUERY_GROUP_INFO: &str = "yb_query_group_info";
pub const YB_QUERY_GROUP_MEMBERS: &str = "yb_query_group_members";
pub const YB_SEND_DM: &str = "yb_send_dm";
pub const YB_SEARCH_STICKER: &str = "yb_search_sticker";
pub const YB_SEND_STICKER: &str = "yb_send_sticker";

/// Upstream `MENTION_HINT`.
pub const MENTION_HINT: &str = "To @mention a user, you MUST use the format: space + @ + nickname + space (e.g. \" @Alice \").";

/// German not-available error (fork seam): no Yuanbao adapter registered for this process.
pub const YUANBAO_NOT_AVAILABLE: &str =
    "Yuanbao ist nicht verfügbar (kein aktiver Yuanbao-Adapter registriert).";

// ── Adapter seam (upstream `plugins.platforms.yuanbao.adapter.YuanbaoAdapter`) ───────────────

/// Result of an outbound send (upstream adapter result objects: success/error/message_id).
#[derive(Debug, Clone)]
pub struct YbSendResult {
    pub success: bool,
    pub error: Option<String>,
    pub message_id: Option<String>,
}

impl YbSendResult {
    pub fn ok(message_id: impl Into<String>) -> Self {
        Self {
            success: true,
            error: None,
            message_id: Some(message_id.into()),
        }
    }
    pub fn fail(error: impl Into<String>) -> Self {
        Self {
            success: false,
            error: Some(error.into()),
            message_id: None,
        }
    }
}

/// The Yuanbao platform surface the tools call. Upstream this is the live gateway adapter;
/// the fork wires a real implementation in a later WP (documented seam).
pub trait YuanbaoAdapter: Send + Sync {
    /// `query_group_info` → group dict (`group_name`, `member_count`, `owner_id`, `owner_nickname`).
    fn query_group_info(&self, group_code: &str) -> Option<Value>;
    /// `get_group_member_list` → `{"members": [...]}` or None.
    fn get_group_member_list(&self, group_code: &str) -> Option<Value>;
    fn send_sticker(
        &self,
        chat_id: &str,
        sticker_name: &str,
        reply_to: Option<&str>,
    ) -> YbSendResult;
    fn send_dm(&self, user_id: &str, message: &str, group_code: &str) -> YbSendResult;
    fn send_image_file(&self, chat_id: &str, path: &str, group_code: &str) -> YbSendResult;
    fn send_document(&self, chat_id: &str, path: &str, group_code: &str) -> YbSendResult;
}

static YUANBAO_ADAPTER: Mutex<Option<Arc<dyn YuanbaoAdapter>>> = Mutex::new(None);

/// Register the process-wide Yuanbao adapter (upstream `get_active` singleton → global seam).
pub fn set_yuanbao_adapter(adapter: Arc<dyn YuanbaoAdapter>) {
    *YUANBAO_ADAPTER
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(adapter);
}

/// Clear the registered Yuanbao adapter (test seam / session teardown).
pub fn clear_yuanbao_adapter() {
    *YUANBAO_ADAPTER
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

fn active_adapter() -> Option<Arc<dyn YuanbaoAdapter>> {
    YUANBAO_ADAPTER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Upstream `gateway.session_context.get_session_env` — fork seam: process environment.
pub fn session_env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

// ── Error envelope (upstream `_YbError`) ─────────────────────────────────────────────────────

/// Upstream `_YbError` payload via `tool_result`: `{"success": false, "error": msg}` — serialized
/// with upstream key order (success first), not BTreeMap alphabetical order.
pub fn yb_error(msg: &str) -> String {
    format!("{{\"success\":false,\"error\":{}}}", json!(msg))
}

/// Same envelope with extra fields merged in after `error` (upstream `_YbError(**extra)`), e.g. `candidates`.
pub fn yb_error_with_extra(msg: &str, extra: Value) -> String {
    // Open object WITHOUT the closing brace; extras are appended before it is closed.
    let mut out = format!("{{\"success\":false,\"error\":{}", json!(msg));
    if let Some(e) = extra.as_object() {
        for (k, v) in e {
            out.push_str(&format!(",{}:{}", json!(k), v));
        }
    }
    out.push('}');
    out
}

// ── Member helpers (upstream `_nick` / `_members` / role labels) ─────────────────────────────

/// Upstream `_USER_TYPE_LABEL`.
pub fn user_type_label(user_type: Option<i64>) -> &'static str {
    match user_type {
        Some(1) => "user",
        Some(2) => "yuanbao_ai",
        Some(3) => "bot",
        _ => "unknown",
    }
}

/// Upstream `_nick`: `nickname` with `nick_name` fallback.
fn nick(m: &Value, default: &str) -> String {
    m.get("nickname")
        .and_then(|v| v.as_str())
        .or_else(|| m.get("nick_name").and_then(|v| v.as_str()))
        .unwrap_or(default)
        .to_string()
}

/// Upstream `_members`: adapter member list → `members` array (None → error).
fn members(adapter: &dyn YuanbaoAdapter, group_code: &str) -> Result<Vec<Value>, String> {
    let raw = adapter
        .get_group_member_list(group_code)
        .ok_or_else(|| yb_error("get_group_member_list returned None"))?;
    Ok(raw
        .get("members")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default())
}

// ── Sticker catalogue (upstream `plugins/platforms/yuanbao/yuanbao_sticker.py`, verbatim data) ─

/// Upstream `_STICKERS` table: (name, sticker_id, description). All builtin stickers are in
/// package 1003, 128x128 png.
const STICKER_TABLE: [(&str, &str, &str); 59] = [
    ("六六六", "278", "666 厉害 牛 棒 绝了 好强 awesome"),
    ("我想开了", "262", "想开 佛系 释怀 顿悟 看淡了 无所谓"),
    ("害羞", "130", "腼腆 不好意思 脸红 娇羞 羞涩 捂脸"),
    ("比心", "252", "笔芯 爱你 爱心手势 love heart 喜欢你"),
    ("委屈", "125", "难过 想哭 可怜巴巴 瘪嘴 受伤 被欺负"),
    ("亲亲", "146", "么么 mua 亲一下 kiss 飞吻 啵"),
    ("酷", "131", "帅 墨镜 cool 高冷 有型 swagger"),
    ("睡", "145", "睡觉 困 zzZ 打盹 躺平 休眠 sleepy"),
    ("发呆", "152", "懵 愣住 放空 呆滞 出神 脑子空白"),
    ("可怜", "157", "卖萌 求饶 委屈巴巴 弱小 拜托 眼巴巴"),
    ("摊手", "200", "无奈 没办法 耸肩 随便 那咋整 whatever"),
    ("头大", "213", "头疼 烦恼 郁闷 难搞 崩溃 一团乱"),
    ("吓", "256", "害怕 惊恐 震惊 吓一跳 恐怖 怂"),
    ("吐血", "203", "无语 崩溃 被雷 内伤 一口老血 屮"),
    ("哼", "185", "傲娇 生气 不满 撇嘴 不理 赌气"),
    ("嘿嘿", "220", "坏笑 猥琐笑 偷笑 憨笑 得意 你懂的"),
    ("头秃", "218", "程序员 加班 焦虑 没头发 秃了 肝爆"),
    ("暗中观察", "221", "窥屏 潜水 偷偷看 角落 围观 屏住呼吸"),
    ("我酸了", "224", "嫉妒 柠檬精 羡慕 吃柠檬 眼红 恰柠檬"),
    ("打call", "246", "应援 加油 支持 喝彩 助威 call"),
    ("庆祝", "251", "祝贺 开心 耶 party 胜利 干杯"),
    ("奋斗", "151", "努力 加油 拼搏 冲 干劲 卷起来"),
    ("惊讶", "143", "震惊 哇 不敢相信 OMG 居然 这么离谱"),
    ("疑问", "144", "问号 不懂 啥 为什么 啥情况 懵逼问"),
    ("仔细分析", "248", "思考 推敲 认真 研究 琢磨 让我想想"),
    ("撅嘴", "184", "嘟嘴 卖萌 不高兴 撒娇 嘴翘"),
    ("泪奔", "199", "大哭 伤心 破防 感动哭 泪流满面 呜呜"),
    ("尊嘟假嘟", "276", "真的假的 真假 可爱问 你骗我 是不是"),
    ("略略略", "113", "调皮 吐舌 不服 略 气死你 鬼脸"),
    ("困", "180", "想睡 倦 打哈欠 睁不开眼 好困啊 sleepy"),
    ("折磨", "181", "难受 痛苦 煎熬 蚌埠住了 受不了 要命"),
    ("抠鼻", "182", "不屑 无聊 淡定 无所谓 鄙视 挖鼻"),
    ("鼓掌", "183", "拍手 叫好 赞同 666 喝彩 掌声"),
    ("斜眼笑", "204", "滑稽 坏笑 doge 意味深长 阴阳怪气 嘿嘿嘿"),
    ("辣眼睛", "216", "看不下去 cringe 毁三观 太丑了 瞎了"),
    ("哦哟", "217", "惊讶 起哄 哇哦 有戏 不简单 哟"),
    ("吃瓜", "222", "围观 看戏 八卦 路人 看热闹 板凳"),
    ("狗头", "225", "doge 保命 开玩笑 滑稽 反讽 懂的都懂"),
    ("敬礼", "227", "salute 尊重 收到 遵命 致敬 报告"),
    ("哦", "231", "知道了 明白 敷衍 嗯 这样啊 收到"),
    ("拿到红包", "236", "红包 谢谢老板 发财 开心 抢到了 欧气"),
    ("牛吖", "239", "牛 厉害 强 666 佩服 大佬"),
    ("贴贴", "272", "抱抱 亲昵 蹭蹭 亲密 靠靠 撒娇贴"),
    ("爱心", "138", "心 love 喜欢你 红心 示爱 么么哒"),
    ("晚安", "170", "好梦 睡了 night 早点休息 安啦 moon"),
    ("太阳", "176", "晴天 早上好 阳光 morning 好天气 日"),
    ("柠檬", "266", "酸 嫉妒 柠檬精 羡慕 我酸 恰柠檬"),
    ("大冤种", "267", "倒霉 吃亏 自嘲 好心没好报 背锅 工具人"),
    ("吐了", "132", "恶心 yue 受不了 嫌弃 想吐 生理不适"),
    ("怒", "134", "生气 愤怒 火大 暴躁 气炸 怼"),
    ("玫瑰", "165", "花 示爱 表白 浪漫 送你花 情人节"),
    ("凋谢", "119", "花谢 失恋 难过 枯萎 心碎 凉了"),
    ("点赞", "159", "赞 认同 好棒 good like 大拇指 顶"),
    ("握手", "164", "合作 你好 商务 hello deal 成交 友好"),
    ("抱拳", "163", "谢谢 失敬 江湖 承让 拜托 有礼"),
    ("ok", "169", "好的 收到 没问题 okay 行 可以 懂了"),
    ("拳头", "174", "加油 干 冲 fight 力量 击拳 硬气"),
    ("鞭炮", "191", "过年 喜庆 爆竹 春节 噼里啪啦 红"),
    ("烟花", "258", "庆典 漂亮 新年 嘭 绽放 节日快乐"),
];

/// Upstream `STICKER_MAP` as Values (package 1003, 128x128 png).
static STICKERS: LazyLock<Vec<Value>> = LazyLock::new(|| {
    STICKER_TABLE
        .iter()
        .map(|(name, sid, desc)| {
            json!({
                "sticker_id": *sid,
                "package_id": "1003",
                "name": name,
                "description": desc,
                "width": 128,
                "height": 128,
                "formats": "png"
            })
        })
        .collect()
});

// ── Sticker fuzzy search (upstream `plugins/platforms/yuanbao/yuanbao_sticker.py`, verbatim semantics) ──

/// Upstream `_normalize_text`: NFKC + strip + lower. The fork approximates NFKC by folding the
/// fullwidth ASCII block (U+FF01..U+FF5E → U+0021..U+007E) and the ideographic space — the sticker
/// catalogue is CJK/ASCII, so behavior matches for all realistic inputs.
fn normalize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c as u32 {
            0x3000 => out.push(' '),
            0xFF01..=0xFF5E => out.push(char::from_u32(c as u32 - 0xFEE0).unwrap_or(c)),
            _ => out.push(c),
        }
    }
    out.trim().to_lowercase()
}

/// Upstream `_compact_text`: `_PUNCT_RE` (verbatim character class) removed from normalized text.
fn compact_text(raw: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"[\s\u{3000}\-_·.,，。!！?？"“”'‘’、/\\]+"#).expect("valid punct regex")
    });
    re.replace_all(&normalize_text(raw), "").into_owned()
}

/// Upstream `_multiset_char_hit_ratio(needle, haystack)`: multiset intersection size / len(needle).
fn multiset_char_hit_ratio(needle: &str, haystack: &str) -> f64 {
    let needle_chars: Vec<char> = needle.chars().collect();
    if needle_chars.is_empty() {
        return 0.0;
    }
    let mut hay_counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for c in haystack.chars() {
        *hay_counts.entry(c).or_insert(0) += 1;
    }
    let mut remaining: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for c in &needle_chars {
        *remaining.entry(*c).or_insert(0) += 1;
    }
    let hits: usize = remaining
        .iter()
        .map(|(c, n)| (*n).min(hay_counts.get(c).copied().unwrap_or(0)))
        .sum();
    hits as f64 / needle_chars.len() as f64
}

/// Upstream `_bigram_jaccard(a, b)`: Jaccard overlap of character bigram sets (0 if either < 2 chars).
fn bigram_jaccard(a: &str, b: &str) -> f64 {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.len() < 2 || b_chars.len() < 2 {
        return 0.0;
    }
    fn bigrams(chars: &[char]) -> std::collections::HashSet<String> {
        chars.windows(2).map(|w| w.iter().collect()).collect()
    }
    let (set_a, set_b) = (bigrams(&a_chars), bigrams(&b_chars));
    let union = set_a.union(&set_b).count();
    if union == 0 {
        0.0
    } else {
        set_a.intersection(&set_b).count() as f64 / union as f64
    }
}

/// Upstream `_longest_subsequence_ratio(needle, haystack)`: greedy prefix-subsequence scan ratio.
fn longest_subsequence_ratio(needle: &str, haystack: &str) -> f64 {
    let needle_chars: Vec<char> = needle.chars().collect();
    if needle_chars.is_empty() {
        return 0.0;
    }
    let mut j = 0usize;
    for ch in haystack.chars() {
        if j >= needle_chars.len() {
            break;
        }
        if ch == needle_chars[j] {
            j += 1;
        }
    }
    j as f64 / needle_chars.len() as f64
}

/// Upstream `_score_field(haystack, query)`: max of the eight scoring terms.
fn score_field(haystack: &str, query: &str) -> f64 {
    let hay = normalize_text(haystack);
    let q = normalize_text(query);
    if hay.is_empty() || q.is_empty() {
        return 0.0;
    }
    let hay_c = compact_text(haystack);
    let q_c = compact_text(query);
    let q_len = q.chars().count();
    [
        if hay == q { 100.0 } else { 0.0 },
        if hay.contains(&q) {
            (92 + std::cmp::min(6, q_len)) as f64
        } else {
            0.0
        },
        if q_len >= 2 && hay.starts_with(&q) {
            88.0
        } else {
            0.0
        },
        if !q_c.is_empty() && hay_c.contains(&q_c) {
            86.0
        } else {
            0.0
        },
        multiset_char_hit_ratio(&q_c, &hay_c) * 62.0,
        bigram_jaccard(&q_c, &hay_c) * 58.0,
        longest_subsequence_ratio(&q_c, &hay_c) * 52.0,
        if q_len == 1 && hay.contains(&q) {
            68.0
        } else {
            0.0
        },
    ]
    .into_iter()
    .fold(0.0f64, f64::max)
}

/// Upstream `search_stickers`: fuzzy match over the built-in catalogue; empty query → first N in
/// catalogue order. Score = max(name score, description score × 0.88, sticker_id hit); floor-based
/// filtering keeps only candidates near the top score (upstream `floor` logic).
pub fn search_stickers(query: &str, limit: usize) -> Vec<Value> {
    let safe_limit = limit.clamp(1, 500);
    let q_norm = normalize_text(query);
    if query.is_empty() || q_norm.is_empty() {
        return STICKERS.iter().take(safe_limit).cloned().collect();
    }
    let mut scored: Vec<(f64, usize)> = STICKERS
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let desc = s.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let sid_norm = normalize_text(
                s.get("sticker_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim(),
            );
            let id_s = if !sid_norm.is_empty() && sid_norm == q_norm {
                100.0
            } else if !sid_norm.is_empty() && sid_norm.contains(&q_norm) {
                84.0
            } else {
                0.0
            };
            (
                score_field(name, query)
                    .max(score_field(desc, query) * 0.88)
                    .max(id_s),
                i,
            )
        })
        .collect();
    // Stable sort: ties keep catalogue order (upstream `sorted` is stable).
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let top = scored.first().map(|(s, _)| *s).unwrap_or(0.0f64);
    if top <= 0.0 {
        return scored
            .iter()
            .take(safe_limit)
            .map(|(_, i)| STICKERS[*i].clone())
            .collect();
    }
    let floor = if top >= 22.0 {
        18.0f64
    } else if top >= 12.0 {
        10.0f64.max(top * 0.5)
    } else {
        6.0f64.max(top * 0.35)
    };
    let filtered: Vec<(f64, usize)> = scored
        .iter()
        .filter(|(s, _)| *s >= floor)
        .cloned()
        .collect();
    // Upstream `(filtered or scored)[:safe_limit]` — fall back to the full ranking when nothing clears the floor.
    let chosen = if filtered.is_empty() {
        &scored
    } else {
        &filtered
    };
    chosen
        .iter()
        .take(safe_limit)
        .map(|(_, i)| STICKERS[*i].clone())
        .collect()
}

/// Upstream `get_sticker_by_id`.
pub fn get_sticker_by_id(sticker_id: &str) -> Option<Value> {
    let sid = sticker_id.trim();
    if sid.is_empty() {
        return None;
    }
    STICKERS
        .iter()
        .find(|s| s.get("sticker_id").and_then(|v| v.as_str()) == Some(sid))
        .cloned()
}

/// Upstream `get_sticker_by_name`: exact → substring either way (raw, case-sensitive) → description
/// contains query → top search hit; None when nothing matches.
pub fn get_sticker_by_name(name: &str) -> Option<Value> {
    let query = name.trim();
    if query.is_empty() {
        return None;
    }
    if let Some(s) = STICKERS
        .iter()
        .find(|s| s.get("name").and_then(|v| v.as_str()) == Some(query))
    {
        return Some(s.clone());
    }
    for s in &*STICKERS {
        let key = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if query.contains(key) || key.contains(query) {
            return Some(s.clone());
        }
    }
    for s in &*STICKERS {
        let desc = s.get("description").and_then(|v| v.as_str()).unwrap_or("");
        if desc.contains(query) {
            return Some(s.clone());
        }
    }
    search_stickers(query, 1).into_iter().next()
}

/// Upstream `get_random_sticker(category=None)`: random pick from stickers whose name/description
/// contain the category (all stickers when no/empty category). Fork randomness via SystemTime.
pub fn get_random_sticker(category: Option<&str>) -> Option<Value> {
    let candidates: Vec<Value> = match category.filter(|c| !c.is_empty()) {
        Some(cat) => STICKERS
            .iter()
            .filter(|s| {
                s.get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .contains(cat)
                    || s.get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .contains(cat)
            })
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    let pool = if candidates.is_empty() {
        &*STICKERS
    } else {
        &candidates
    };
    if pool.is_empty() {
        return None;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(pool[(nanos as usize) % pool.len()].clone())
}

// ── Schemas (upstream `_TOOLS`, verbatim) ─────────────────────────────────────────────────────

/// Upstream `yb_query_group_info` schema.
pub fn yb_query_group_info_schema() -> Value {
    json!({
        "name": YB_QUERY_GROUP_INFO,
        "description": "Query a group's name, owner and member count (a group is '派/Pai' in the app).",
        "parameters": {
            "type": "object",
            "properties": {
                "group_code": {
                    "type": "string",
                    "description": "The unique group identifier (group_code)."
                }
            },
            "required": ["group_code"]
        }
    })
}

/// Upstream `yb_query_group_members` schema.
pub fn yb_query_group_members_schema() -> Value {
    json!({
        "name": YB_QUERY_GROUP_MEMBERS,
        "description": concat!(
            "Query members of a group (called '派/Pai' in the app). ",
            "Use this tool when you need to @mention someone, find a user by name, ",
            "list bots (including Yuanbao AI), or list all members. ",
            "IMPORTANT: You MUST call this tool before @mentioning any user, ",
            "because you need the exact nickname to construct the @mention format."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "group_code": {
                    "type": "string",
                    "description": "The unique group identifier (group_code)."
                },
                "action": {
                    "type": "string",
                    "enum": ["find", "list_bots", "list_all"],
                    "description": concat!(
                        "find — search a user by name (use when you need to @mention or look up someone); ",
                        "list_bots — list bots and Yuanbao AI assistants; ",
                        "list_all — list all members."
                    )
                },
                "name": {
                    "type": "string",
                    "description": concat!(
                        "User name to search (partial match, case-insensitive). ",
                        "Required for 'find'. Use the name the user mentioned in the conversation."
                    )
                },
                "mention": {
                    "type": "boolean",
                    "description": concat!(
                        "Set to true when you need to @mention/at someone in your reply. ",
                        "The response will include the exact @mention format to use."
                    )
                }
            },
            "required": ["group_code", "action"]
        }
    })
}

/// Upstream `yb_send_dm` schema.
pub fn yb_send_dm_schema() -> Value {
    json!({
        "name": YB_SEND_DM,
        "description": concat!(
            "Send a private message (DM / 私信) to a group member by name, with optional media. ",
            "It looks the user up in the group member list (or pass user_id if known). ",
            "Use it when someone asks to privately message a user. ",
            "Supports text, images, and file attachments."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "group_code": {
                    "type": "string",
                    "description": concat!(
                        "The group where the target user belongs. ",
                        "Extract from chat_id: 'group:328306697' → '328306697'. ",
                        "Required when user_id is not provided."
                    )
                },
                "name": {
                    "type": "string",
                    "description": concat!(
                        "Target user's display name (partial match, case-insensitive). ",
                        "Required when user_id is not provided."
                    )
                },
                "message": {
                    "type": "string",
                    "description": "The message text to send as a DM. Can be empty if only sending media."
                },
                "user_id": {
                    "type": "string",
                    "description": concat!(
                        "Target user's account ID. If provided, skips the member lookup. ",
                        "Usually obtained from a previous yb_query_group_members call."
                    )
                },
                "media_files": {
                    "type": "array",
                    "description": concat!(
                        "Optional list of media files to send along with the DM. ",
                        "Images (.jpg/.png/.gif/.webp/.bmp) are sent as image messages; ",
                        "other files are sent as document attachments."
                    ),
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Absolute local file path of the media to send."
                            },
                            "is_voice": {
                                "type": "boolean",
                                "description": "Whether this file is a voice message (default false)."
                            }
                        },
                        "required": ["path"]
                    }
                }
            },
            "required": []
        }
    })
}

/// Upstream `yb_search_sticker` schema.
pub fn yb_search_sticker_schema() -> Value {
    json!({
        "name": YB_SEARCH_STICKER,
        "description": concat!(
            "Search the built-in Yuanbao sticker (TIM face / 表情包) catalogue by keyword. ",
            "Returns the top matching candidates with sticker_id, name, and description. ",
            "Use this BEFORE yb_send_sticker to discover the right sticker_id. ",
            "Sticker = 贴纸 = TIM face — NOT a message reaction. ",
            "Prefer sending a sticker over bare Unicode emoji when reacting/expressing emotion."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": concat!(
                        "Search keyword (Chinese or English, e.g. '666', '比心', 'cool', '吃瓜'). ",
                        "Empty string returns the first N stickers."
                    )
                },
                "limit": {
                    "type": "integer",
                    "description": "Max number of candidates to return (default 10, max 50)."
                }
            },
            "required": []
        }
    })
}

/// Upstream `yb_send_sticker` schema.
pub fn yb_send_sticker_schema() -> Value {
    json!({
        "name": YB_SEND_STICKER,
        "description": concat!(
            "Send a built-in sticker (TIMFaceElem / 贴纸表情) to the current Yuanbao chat. ",
            "Call yb_search_sticker first if you don't know the sticker_id/name. ",
            "Sticker = 贴纸 = TIM face — NOT a message reaction. ",
            "CRITICAL: Whenever the user asks you to send a sticker / 贴纸 / 表情包, you MUST ",
            "use this tool. DO NOT draw a PNG via execute_code / Pillow / matplotlib and ",
            "then call send_image_file — that produces a fake 'sticker' image instead of a ",
            "real TIM face and is the WRONG path. If no suitable sticker_id is known, call ",
            "yb_search_sticker first. When the recent thread shows users sending stickers, ",
            "prefer matching that tone by replying with a sticker instead of (or in ",
            "addition to) text."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "sticker": {
                    "type": "string",
                    "description": concat!(
                        "Sticker name (e.g. '六六六', '比心', 'ok') or numeric sticker_id ",
                        "(e.g. '278'). Empty string sends a random built-in sticker."
                    )
                },
                "chat_id": {
                    "type": "string",
                    "description": concat!(
                        "Target chat. Defaults to the current session. ",
                        "Format: 'direct:{account_id}', 'group:{group_code}', or bare account_id."
                    )
                },
                "reply_to": {
                    "type": "string",
                    "description": "Optional ref_msg_id to quote-reply (group chat only)."
                }
            },
            "required": []
        }
    })
}

// ── Handlers (upstream tool functions) ────────────────────────────────────────────────────────

/// Upstream `get_group_info` (global-adapter variant).
pub fn run_yb_query_group_info(args: &Value) -> String {
    run_yb_query_group_info_with_adapter(args, active_adapter().as_deref())
}

/// Test seam with an explicit adapter (`None` = not connected → German error).
pub fn run_yb_query_group_info_with_adapter(
    args: &Value,
    adapter: Option<&dyn YuanbaoAdapter>,
) -> String {
    let group_code = args
        .get("group_code")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if group_code.is_empty() {
        return yb_error("group_code is required");
    }
    let Some(adapter) = adapter else {
        return yb_error(YUANBAO_NOT_AVAILABLE);
    };
    let gi = match adapter.query_group_info(group_code) {
        Some(v) => v,
        None => return yb_error("query_group_info returned None"),
    };
    json!({
        "success": true,
        "group_code": group_code,
        "group_name": gi.get("group_name").and_then(|v| v.as_str()).unwrap_or(""),
        "member_count": gi.get("member_count").and_then(|v| v.as_i64()).unwrap_or(0),
        "owner": {
            "user_id": gi.get("owner_id").and_then(|v| v.as_str()).unwrap_or(""),
            "nickname": gi.get("owner_nickname").and_then(|v| v.as_str()).unwrap_or("")
        },
        "note": "The group is called \"派 (Pai)\" in the app."
    })
    .to_string()
}

/// Upstream `query_group_members` (global-adapter variant).
pub fn run_yb_query_group_members(args: &Value) -> String {
    run_yb_query_group_members_with_adapter(args, active_adapter().as_deref())
}

/// Test seam with an explicit adapter.
pub fn run_yb_query_group_members_with_adapter(
    args: &Value,
    adapter: Option<&dyn YuanbaoAdapter>,
) -> String {
    let group_code = args
        .get("group_code")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("list_all");
    if group_code.is_empty() {
        return yb_error("group_code is required");
    }
    let Some(adapter) = adapter else {
        return yb_error(YUANBAO_NOT_AVAILABLE);
    };

    let raw_members = match members(adapter, group_code) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let all_members: Vec<Value> = raw_members
        .iter()
        .map(|m| {
            json!({
                "user_id": m.get("user_id").and_then(|v| v.as_str()).unwrap_or(""),
                "nickname": nick(m, ""),
                "role": user_type_label(
                    m.get("user_type")
                        .or_else(|| m.get("role"))
                        .and_then(|v| v.as_i64())
                )
            })
        })
        .collect();
    if all_members.is_empty() {
        return yb_error("No members found in this group.");
    }

    let hint: Option<Value> = if args
        .get("mention")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        Some(json!({ "mention_hint": MENTION_HINT }))
    } else {
        None
    };

    fn listing(ok: bool, msg: &str, members_list: &[Value], hint: Option<&Value>) -> String {
        let mut v = json!({ "success": ok, "msg": msg, "members": members_list });
        if let Some(h) = hint.and_then(|h| h.as_object()) {
            for (k, val) in h {
                v[k] = val.clone();
            }
        }
        v.to_string()
    }

    match action {
        "list_bots" => {
            let bots: Vec<Value> = all_members
                .iter()
                .filter(|m| {
                    matches!(
                        m.get("role").and_then(|v| v.as_str()),
                        Some("yuanbao_ai") | Some("bot")
                    )
                })
                .cloned()
                .collect();
            if bots.is_empty() {
                return yb_error("No bots found in this group.");
            }
            listing(
                true,
                &format!("Found {} bot(s).", bots.len()),
                &bots,
                hint.as_ref(),
            )
        }
        "find" if !name.trim().is_empty() => {
            let filt = name.trim().to_lowercase();
            let matched: Vec<Value> = all_members
                .iter()
                .filter(|m| {
                    m.get("nickname")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&filt)
                })
                .cloned()
                .collect();
            if !matched.is_empty() {
                listing(
                    true,
                    &format!("Found {} member(s) matching \"{}\".", matched.len(), name),
                    &matched,
                    hint.as_ref(),
                )
            } else {
                listing(
                    false,
                    &format!("No match for \"{}\". All members listed below.", name),
                    &all_members,
                    hint.as_ref(),
                )
            }
        }
        _ => listing(
            true,
            &format!("Found {} member(s).", all_members.len()),
            &all_members,
            hint.as_ref(),
        ),
    }
}

/// Upstream `max(1, min(50, int(limit)))` with falsy (0/None) → default 10.
fn limit_from_int(n: i64) -> usize {
    if n == 0 {
        return 10;
    }
    n.clamp(1, 50) as usize
}

/// Upstream `search_sticker` (catalogue is static data — no adapter needed).
pub fn run_yb_search_sticker(args: &Value) -> String {
    let query = args
        .get("query")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // Upstream limit parsing: `max(1, min(50, int(limit) if limit else 10))` with
    // TypeError/ValueError → 10. Python `int()` truncates floats and parses numeric strings.
    let safe_limit = match args.get("limit") {
        None | Some(Value::Null) => 10,
        Some(v) if v.is_i64() => limit_from_int(v.as_i64().unwrap()),
        Some(v) if v.is_u64() => limit_from_int((v.as_u64().unwrap()) as i64),
        Some(v) if v.is_f64() => limit_from_int(v.as_f64().unwrap() as i64), // int(2.9) == 2
        Some(Value::Bool(b)) => limit_from_int(i64::from(*b)),               // int(True) == 1
        Some(Value::String(s)) => match s.trim().parse::<i64>() {
            Ok(n) => limit_from_int(n),
            Err(_) => 10, // ValueError path
        },
        Some(_) => 10,
    };

    let matches = search_stickers(&query, safe_limit);
    json!({
        "success": true,
        "query": query,
        "count": matches.len(),
        "results": matches.iter().map(|s| {
            json!({
                "sticker_id": s.get("sticker_id").and_then(|v| v.as_str()).unwrap_or(""),
                "name": s.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                "description": s.get("description").and_then(|v| v.as_str()).unwrap_or(""),
                "package_id": s.get("package_id").and_then(|v| v.as_str()).unwrap_or("")
            })
        }).collect::<Vec<_>>()
    })
    .to_string()
}

/// Upstream `send_sticker` (global-adapter variant).
pub fn run_yb_send_sticker(args: &Value) -> String {
    run_yb_send_sticker_with_adapter(args, active_adapter().as_deref())
}

/// Test seam with an explicit adapter.
pub fn run_yb_send_sticker_with_adapter(
    args: &Value,
    adapter: Option<&dyn YuanbaoAdapter>,
) -> String {
    let target = args
        .get("chat_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let target = if target.is_empty() {
        session_env("HERMES_SESSION_CHAT_ID")
    } else {
        target
    };
    if target.is_empty() {
        return yb_error("chat_id is required (no active yuanbao session detected)");
    }
    let Some(adapter) = adapter else {
        return yb_error(YUANBAO_NOT_AVAILABLE);
    };

    let raw = args
        .get("sticker")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let sticker_obj = if raw.is_empty() {
        get_random_sticker(None)
    } else {
        // Upstream: `get_sticker_by_id(raw) if raw.isdigit() else None or get_sticker_by_name(raw)`
        (if raw.chars().all(|c| c.is_ascii_digit()) && !raw.is_empty() {
            get_sticker_by_id(&raw)
        } else {
            None
        })
        .or_else(|| get_sticker_by_name(&raw))
    };
    let Some(sticker_obj) = sticker_obj else {
        return yb_error(&format!(
            "Sticker not found: {raw}. Use search_sticker first to discover available stickers."
        ));
    };

    let reply_to = args
        .get("reply_to")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let result = adapter.send_sticker(
        &target,
        sticker_obj
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        reply_to,
    );
    if !result.success {
        return yb_error(
            &result
                .error
                .unwrap_or_else(|| "send_sticker failed".to_string()),
        );
    }
    json!({
        "success": true,
        "chat_id": target,
        "sticker": {
            "sticker_id": sticker_obj.get("sticker_id").and_then(|v| v.as_str()).unwrap_or(""),
            "name": sticker_obj.get("name").and_then(|v| v.as_str()).unwrap_or("")
        },
        "message_id": result.message_id,
        "note": "Sticker delivered to the chat. If you have additional text to say, reply now; otherwise end your turn without generating text."
    })
    .to_string()
}

/// Upstream `_resolve_dm_recipient`: partial nickname match; >1 match → `candidates`.
fn resolve_dm_recipient(
    adapter: &dyn YuanbaoAdapter,
    group_code: &str,
    name: &str,
) -> Result<(String, String), String> {
    if group_code.is_empty() {
        return Err(yb_error(
            "group_code is required when user_id is not provided",
        ));
    }
    if name.trim().is_empty() {
        return Err(yb_error("name is required when user_id is not provided"));
    }
    let filt = name.trim().to_lowercase();
    let matched: Vec<Value> = members(adapter, group_code)?
        .into_iter()
        .filter(|m| nick(m, "").to_lowercase().contains(&filt))
        .collect();
    if matched.is_empty() {
        return Err(yb_error(&format!(
            "No member matching \"{name}\" found in group {group_code}."
        )));
    }
    if matched.len() > 1 {
        let candidates = matched
            .iter()
            .map(|m| json!({ "user_id": m.get("user_id").and_then(|v| v.as_str()).unwrap_or(""), "nickname": nick(m, "") }))
            .collect::<Vec<_>>();
        return Err(yb_error_with_extra(
            &format!("Multiple members match \"{name}\". Please specify which one."),
            json!({ "candidates": candidates }),
        ));
    }
    let m = &matched[0];
    Ok((
        m.get("user_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        nick(m, name),
    ))
}

/// Upstream `BasePlatformAdapter.extract_media` (simplified): pull `MEDIA:<path>` tags out of the
/// message, strip `[[audio_as_voice]]` / `[[as_document]]`, delete the deliverable tag spans from
/// the display text and collapse 3+ newlines. Fork simplification: no protected-span masking
/// (code blocks / JSON values) — every well-formed tag is delivered.
pub fn extract_media(content: &str) -> (Vec<(String, bool)>, String) {
    let has_voice_tag = content.contains("[[audio_as_voice]]");
    const AUDIO_EXTS: [&str; 7] = [".ogg", ".opus", ".amr", ".mp3", ".m4a", ".aac", ".wav"];

    let mut media: Vec<(String, bool)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut cleaned = content.to_string();

    // Audit NEW-4: Fixed-point-Normalisierung — zuerst Steuer-Direktiven entfernen und `MEDIA:`-Tags
    // wiederholt extrahieren/entfernen, bis keine verschachtelten/gespliceten Tags mehr entstehen
    // (verhindert z. B. `M[[audio_as_voice]]EDIA:...` oder `MEMEDIA:xDIA:...`).
    const MAX_PASSES: usize = 16;
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        while cleaned.contains("[[audio_as_voice]]") || cleaned.contains("[[as_document]]") {
            let next = cleaned
                .replace("[[audio_as_voice]]", "")
                .replace("[[as_document]]", "");
            if next == cleaned {
                break;
            }
            cleaned = next;
            changed = true;
        }

        let mut raw_paths: Vec<String> = Vec::new();
        let mut rest_start = 0usize;
        while let Some(pos) = cleaned[rest_start..].find("MEDIA:") {
            let abs = rest_start + pos;
            let after = &cleaned[abs + "MEDIA:".len()..];
            // Path runs to the next whitespace (upstream `_normalize_media_tag_path` core behavior).
            let path: String = after.chars().take_while(|c| !c.is_whitespace()).collect();
            if !path.is_empty() {
                raw_paths.push(path.clone());
                let expanded = expand_user(&path);
                if seen.insert(expanded.clone()) {
                    // Upstream `_is_audio_media_path`: case-insensitive suffix match.
                    let is_audio = has_voice_tag
                        && AUDIO_EXTS
                            .iter()
                            .any(|ext| path.to_lowercase().ends_with(ext));
                    media.push((expanded, is_audio));
                }
            }
            rest_start = abs + "MEDIA:".len();
        }

        if raw_paths.is_empty() {
            if !changed {
                break;
            }
            continue;
        }
        // Delete every deliverable tag occurrence from the display text (upstream `_delete_spans`).
        for raw in &raw_paths {
            let tag = format!("MEDIA:{raw}");
            while let Some(i) = cleaned.find(&tag) {
                cleaned = format!("{}{}", &cleaned[..i], &cleaned[i + tag.len()..]);
            }
        }
    }

    if !media.is_empty() {
        // Upstream: collapse 3+ newlines to two, then strip.
        static NL_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = NL_RE.get_or_init(|| regex::Regex::new(r"\n{3,}").expect("valid newline regex"));
        cleaned = re
            .replace_all(&cleaned, "\n\n")
            .into_owned()
            .trim()
            .to_string();
    }
    (media, cleaned)
}

pub fn expand_user(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed == "~"
        && let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
    {
        return home;
    }
    if let Some(stripped) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix(r"~\"))
        && let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
    {
        return format!("{home}/{stripped}");
    }
    path.to_string()
}

/// Upstream `filter_media_delivery_paths` (simplified): keep existing local files, dedupe.
pub fn filter_media_delivery_paths(media_files: &[(String, bool)]) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for (path, is_voice) in media_files {
        if std::path::Path::new(path).exists() && !out.iter().any(|(p, _)| p == path) {
            out.push((path.clone(), *is_voice));
        }
    }
    out
}

/// Upstream `send_dm` (global-adapter variant).
pub fn run_yb_send_dm(args: &Value) -> String {
    run_yb_send_dm_with_adapter(args, active_adapter().as_deref())
}

/// Test seam with an explicit adapter.
pub fn run_yb_send_dm_with_adapter(args: &Value, adapter: Option<&dyn YuanbaoAdapter>) -> String {
    let mut group_code = args
        .get("group_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if group_code.is_empty() {
        let chat_id = session_env("HERMES_SESSION_CHAT_ID");
        if let Some(code) = chat_id.strip_prefix("group:") {
            group_code = code.to_string();
        }
    }

    // media_files items: {"path", "is_voice"} dicts or [path, is_voice] pairs.
    let mut parsed_media: Vec<(String, bool)> = Vec::new();
    for item in args
        .get("media_files")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        if let Some(p) = item.get("path").and_then(|v| v.as_str()) {
            parsed_media.push((
                expand_user(p),
                item.get("is_voice")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            ));
        } else if let Some(arr) = item.as_array()
            && !arr.is_empty()
        {
            parsed_media.push((
                expand_user(arr[0].as_str().unwrap_or("")),
                arr.get(1).and_then(|v| v.as_bool()).unwrap_or(false),
            ));
        }
    }

    // Upstream: embedded MEDIA tags in the text count too; directives are stripped.
    let message = args.get("message").and_then(|v| v.as_str()).unwrap_or("");
    let (embedded, cleaned) = extract_media(message);
    let media_files = filter_media_delivery_paths(&[parsed_media.clone(), embedded].concat());

    if cleaned.trim().is_empty() && media_files.is_empty() {
        return yb_error("message or media_files is required");
    }
    let Some(adapter) = adapter else {
        return yb_error(YUANBAO_NOT_AVAILABLE);
    };

    // Recipient: explicit user_id skips the member lookup.
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let (mut resolved_user_id, mut resolved_nickname) = (
        args.get("user_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        name.trim().to_string(),
    );
    if resolved_user_id.is_empty() {
        match resolve_dm_recipient(adapter, &group_code, &name) {
            Ok(v) => {
                resolved_user_id = v.0;
                resolved_nickname = v.1;
            }
            Err(e) => return e,
        }
    }
    if resolved_user_id.is_empty() {
        return yb_error("Could not resolve user_id");
    }

    let chat_id = format!("direct:{resolved_user_id}");
    const IMAGE_EXTS: [&str; 6] = [".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"];
    let mut last_result: Option<YbSendResult> = None;
    let mut errors: Vec<String> = Vec::new();

    if !cleaned.trim().is_empty() {
        last_result = Some(adapter.send_dm(&resolved_user_id, &cleaned, &group_code));
        if let Some(r) = &last_result
            && !r.success
        {
            errors.push(
                r.error
                    .clone()
                    .unwrap_or_else(|| "text send failed".to_string()),
            );
        }
    }

    for (media_path, _is_voice) in &media_files {
        // Upstream `_is_image_media_path`: case-insensitive suffix match.
        let is_image = IMAGE_EXTS
            .iter()
            .any(|ext| media_path.to_lowercase().ends_with(ext));
        last_result = Some(if is_image {
            adapter.send_image_file(&chat_id, media_path, &group_code)
        } else {
            adapter.send_document(&chat_id, media_path, &group_code)
        });
        if let Some(r) = &last_result
            && !r.success
        {
            errors.push(
                r.error
                    .clone()
                    .unwrap_or_else(|| "media send failed".to_string()),
            );
        }
    }

    let Some(last) = last_result else {
        return yb_error("No deliverable text or media remained");
    };
    if !errors.is_empty() && !last.success {
        return yb_error(&errors.join("; "));
    }

    let mut note = format!("DM sent to \"{resolved_nickname}\" successfully.");
    if !errors.is_empty() {
        note.push_str(&format!(" (partial failure: {})", errors.join("; ")));
    }
    json!({
        "success": true,
        "user_id": resolved_user_id,
        "nickname": resolved_nickname,
        "message_id": last.message_id,
        "note": note
    })
    .to_string()
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Test double recording outbound calls.
    struct FakeYb {
        group_info: Option<Value>,
        members: Vec<Value>,
        sent_stickers: Mutex<Vec<(String, String)>>,
        sent_dms: Mutex<Vec<String>>,
        send_ok: bool,
    }

    impl FakeYb {
        fn new(members: Vec<Value>) -> Self {
            Self {
                group_info: Some(json!({
                    "group_name": "测试群",
                    "member_count": members.len(),
                    "owner_id": "u0",
                    "owner_nickname": "Owner"
                })),
                members,
                sent_stickers: Mutex::new(Vec::new()),
                sent_dms: Mutex::new(Vec::new()),
                send_ok: true,
            }
        }
    }

    impl YuanbaoAdapter for FakeYb {
        fn query_group_info(&self, _group_code: &str) -> Option<Value> {
            self.group_info.clone()
        }
        fn get_group_member_list(&self, _group_code: &str) -> Option<Value> {
            Some(json!({ "members": self.members }))
        }
        fn send_sticker(
            &self,
            chat_id: &str,
            sticker_name: &str,
            _reply_to: Option<&str>,
        ) -> YbSendResult {
            self.sent_stickers
                .lock()
                .expect("lock")
                .push((chat_id.to_string(), sticker_name.to_string()));
            if self.send_ok {
                YbSendResult::ok("m1")
            } else {
                YbSendResult::fail("boom")
            }
        }
        fn send_dm(&self, user_id: &str, message: &str, _group_code: &str) -> YbSendResult {
            self.sent_dms
                .lock()
                .expect("lock")
                .push(format!("{user_id}:{message}"));
            if self.send_ok {
                YbSendResult::ok("m2")
            } else {
                YbSendResult::fail("boom")
            }
        }
        fn send_image_file(&self, chat_id: &str, path: &str, _group_code: &str) -> YbSendResult {
            self.sent_dms
                .lock()
                .expect("lock")
                .push(format!("img:{chat_id}:{path}"));
            if self.send_ok {
                YbSendResult::ok("m3")
            } else {
                YbSendResult::fail("boom")
            }
        }
        fn send_document(&self, chat_id: &str, path: &str, _group_code: &str) -> YbSendResult {
            self.sent_dms
                .lock()
                .expect("lock")
                .push(format!("doc:{chat_id}:{path}"));
            if self.send_ok {
                YbSendResult::ok("m4")
            } else {
                YbSendResult::fail("boom")
            }
        }
    }

    fn member(user_id: &str, nickname: &str, user_type: i64) -> Value {
        json!({ "user_id": user_id, "nickname": nickname, "user_type": user_type })
    }

    /// All five schemas carry upstream name/description/parameters + required lists.
    #[test]
    fn schemas_match_upstream() {
        let cases: [(&Value, &str, Vec<&str>); 5] = [
            (
                &yb_query_group_info_schema(),
                YB_QUERY_GROUP_INFO,
                vec!["group_code"],
            ),
            (
                &yb_query_group_members_schema(),
                YB_QUERY_GROUP_MEMBERS,
                vec!["group_code", "action"],
            ),
            (&yb_send_dm_schema(), YB_SEND_DM, Vec::new()),
            (&yb_search_sticker_schema(), YB_SEARCH_STICKER, Vec::new()),
            (&yb_send_sticker_schema(), YB_SEND_STICKER, Vec::new()),
        ];
        for (schema, name, required) in cases {
            assert_eq!(schema["name"].as_str().unwrap(), name);
            assert!(!schema["description"].as_str().unwrap().is_empty());
            assert_eq!(schema["parameters"]["type"].as_str().unwrap(), "object");
            let req: Vec<String> = schema["parameters"]["required"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                req,
                required.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "required for {name}"
            );
        }
    }

    /// No registered adapter → German not-available error (never faked success).
    #[test]
    fn no_adapter_returns_german_error() {
        let out = run_yb_query_group_info_with_adapter(&json!({"group_code": "g1"}), None);
        assert!(out.contains("nicht verfügbar"), "got: {out}");

        // Validation errors fire before the adapter check (upstream order).
        assert_eq!(
            run_yb_query_group_info_with_adapter(&json!({}), None),
            r#"{"success":false,"error":"group_code is required"}"#
        );

        let out = run_yb_send_dm_with_adapter(&json!({"user_id": "u1", "message": "hi"}), None);
        assert!(out.contains("nicht verfügbar"), "got: {out}");
    }

    /// query_group_members: list_all / find (hit + miss) / list_bots / mention hint.
    #[test]
    fn query_group_members_actions() {
        let fake = FakeYb::new(vec![
            member("u1", "Alice", 1),
            member("u2", "Bob", 1),
            member("u3", "YuanbaoAI", 2),
            member("u4", "HelperBot", 3),
        ]);

        // list_all (default action).
        let out =
            run_yb_query_group_members_with_adapter(&json!({"group_code": "g1"}), Some(&fake));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["msg"].as_str().unwrap(), "Found 4 member(s).");
        assert_eq!(v["members"].as_array().unwrap().len(), 4);

        // find: partial, case-insensitive.
        let out = run_yb_query_group_members_with_adapter(
            &json!({"group_code": "g1", "action": "find", "name": "ali"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["msg"].as_str().unwrap(),
            "Found 1 member(s) matching \"ali\"."
        );
        assert_eq!(v["members"][0]["user_id"].as_str().unwrap(), "u1");

        // find miss → success=false with the full list.
        let out = run_yb_query_group_members_with_adapter(
            &json!({"group_code": "g1", "action": "find", "name": "zzz"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(false));
        assert_eq!(v["members"].as_array().unwrap().len(), 4);

        // list_bots → yuanbao_ai + bot only.
        let out = run_yb_query_group_members_with_adapter(
            &json!({"group_code": "g1", "action": "list_bots"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["msg"].as_str().unwrap(), "Found 2 bot(s).");
        let roles: Vec<&str> = v["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["role"].as_str().unwrap())
            .collect();
        assert_eq!(roles, vec!["yuanbao_ai", "bot"]);

        // mention=true adds the exact hint.
        let out = run_yb_query_group_members_with_adapter(
            &json!({"group_code": "g1", "action": "list_all", "mention": true}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["mention_hint"].as_str().unwrap(), MENTION_HINT);

        // Empty group → upstream error.
        let empty = FakeYb::new(Vec::new());
        let out =
            run_yb_query_group_members_with_adapter(&json!({"group_code": "g1"}), Some(&empty));
        assert_eq!(
            out,
            r#"{"success":false,"error":"No members found in this group."}"#
        );
    }

    /// send_dm: recipient resolution (unique / ambiguous candidates / explicit user_id) + media.
    #[test]
    fn send_dm_resolution_and_media() {
        let fake = FakeYb::new(vec![
            member("u1", "Alice", 1),
            member("u2", "Alicia", 1),
            member("u3", "Bob", 1),
        ]);

        // Ambiguous partial match → candidates in the error payload.
        let out = run_yb_send_dm_with_adapter(
            &json!({"group_code": "g1", "name": "ali", "message": "hey"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(false));
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("Multiple members match")
        );
        assert_eq!(v["candidates"].as_array().unwrap().len(), 2);

        // Unique match → success envelope with the upstream note.
        let out = run_yb_send_dm_with_adapter(
            &json!({"group_code": "g1", "name": "bob", "message": "hey bob"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["user_id"].as_str().unwrap(), "u3");
        assert_eq!(
            v["note"].as_str().unwrap(),
            "DM sent to \"Bob\" successfully."
        );
        let dms = fake.sent_dms.lock().expect("lock").clone();
        assert_eq!(dms, vec!["u3:hey bob".to_string()]);

        // Explicit user_id skips the member lookup (no group_code needed).
        let out = run_yb_send_dm_with_adapter(
            &json!({"user_id": "u9", "message": "direct"}),
            Some(&fake),
        );
        assert!(out.contains("\"success\":true"), "got: {out}");

        // No message and no (valid) media → upstream error.
        let out =
            run_yb_send_dm_with_adapter(&json!({"group_code": "g1", "user_id": "u9"}), Some(&fake));
        assert_eq!(
            out,
            r#"{"success":false,"error":"message or media_files is required"}"#
        );

        // Nonexistent media path is filtered out → same error (filter before check).
        let out = run_yb_send_dm_with_adapter(
            &json!({"group_code": "g1", "user_id": "u9", "media_files": [{"path": "/nonexistent/nope.png"}]}),
            Some(&fake),
        );
        assert_eq!(
            out,
            r#"{"success":false,"error":"message or media_files is required"}"#
        );

        // MEDIA: tag in the text counts as media (existing file).
        let dir = std::env::temp_dir();
        let img = dir.join("yb_test_media.png");
        std::fs::write(&img, b"x").expect("write temp image");
        let out = run_yb_send_dm_with_adapter(
            &json!({"group_code": "g1", "user_id": "u9", "message": format!("look MEDIA:{}", img.to_string_lossy())}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        let dms = fake.sent_dms.lock().expect("lock").clone();
        assert!(
            dms.iter().any(|s| s.starts_with("img:direct:u9:")),
            "media dispatch missing: {dms:?}"
        );
        std::fs::remove_file(&img).ok();

        // No member at all → upstream error.
        let out = run_yb_send_dm_with_adapter(
            &json!({"group_code": "g1", "name": "ghost", "message": "hi"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("No member matching \"ghost\" found in group g1.")
        );
    }

    /// send_sticker: id/name resolution, random fallback, not-found, missing chat_id.
    #[test]
    fn send_sticker_flow() {
        // Serialize env-touching assertions (HERMES_SESSION_CHAT_ID is process-global).
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().expect("env lock poisoned");

        let saved_chat = std::env::var("HERMES_SESSION_CHAT_ID").ok();
        unsafe { std::env::remove_var("HERMES_SESSION_CHAT_ID") };

        // No chat_id and no session → upstream error (before adapter check).
        let out = run_yb_send_sticker_with_adapter(
            &json!({"sticker": "278"}),
            Some(&FakeYb::new(vec![])),
        );
        assert_eq!(
            out,
            r#"{"success":false,"error":"chat_id is required (no active yuanbao session detected)"}"#
        );

        // Numeric id resolves via the catalogue.
        let fake = FakeYb::new(Vec::new());
        let out = run_yb_send_sticker_with_adapter(
            &json!({"sticker": "278", "chat_id": "group:123"}),
            Some(&fake),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["sticker"]["name"].as_str().unwrap(), "六六六");
        assert_eq!(v["message_id"].as_str().unwrap(), "m1");
        let sent = fake.sent_stickers.lock().expect("lock").clone();
        assert_eq!(sent, vec![("group:123".to_string(), "六六六".to_string())]);

        // Name resolution (exact).
        let out = run_yb_send_sticker_with_adapter(
            &json!({"sticker": "比心", "chat_id": "direct:u1"}),
            Some(&fake),
        );
        assert!(out.contains("\"success\":true"), "got: {out}");

        // Unknown sticker name: upstream `get_sticker_by_name` falls back to a fuzzy search that
        // always returns at least one candidate for a non-empty query, so the send still succeeds.
        let out = run_yb_send_sticker_with_adapter(
            &json!({"sticker": "definitely-not-a-sticker", "chat_id": "direct:u1"}),
            Some(&fake),
        );
        assert!(out.contains("\"success\":true"), "got: {out}");

        // Empty sticker → random built-in (catalogue is non-empty, so always resolves).
        let out = run_yb_send_sticker_with_adapter(&json!({"chat_id": "direct:u1"}), Some(&fake));
        assert!(out.contains("\"success\":true"), "got: {out}");

        // Session chat_id fallback.
        unsafe { std::env::set_var("HERMES_SESSION_CHAT_ID", "group:999") };
        let out = run_yb_send_sticker_with_adapter(&json!({"sticker": "ok"}), Some(&fake));
        assert!(out.contains("\"chat_id\":\"group:999\""), "got: {out}");

        // Adapter failure → its error text.
        let mut failing = FakeYb::new(Vec::new());
        failing.send_ok = false;
        let out = run_yb_send_sticker_with_adapter(
            &json!({"sticker": "ok", "chat_id": "direct:u1"}),
            Some(&failing),
        );
        assert_eq!(out, r#"{"success":false,"error":"boom"}"#);

        // Restore the environment.
        match saved_chat {
            Some(v) => unsafe { std::env::set_var("HERMES_SESSION_CHAT_ID", v) },
            None => unsafe { std::env::remove_var("HERMES_SESSION_CHAT_ID") },
        }
    }

    /// search_sticker: catalogue hits, empty query → first N, limit clamping.
    #[test]
    fn search_sticker_semantics() {
        // "666" matches 六六六 (description contains 666) and others; top hit is a real entry.
        let out = run_yb_search_sticker(&json!({"query": "666"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert!(v["count"].as_u64().unwrap() > 0);
        let first = &v["results"][0];
        assert!(!first["sticker_id"].as_str().unwrap().is_empty());

        // Exact name search.
        let out = run_yb_search_sticker(&json!({"query": "比心"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["results"][0]["name"].as_str().unwrap(), "比心");

        // Empty query → first N in catalogue order (default limit 10).
        let out = run_yb_search_sticker(&json!({}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["count"].as_u64().unwrap(), 10);
        assert_eq!(v["results"][0]["name"].as_str().unwrap(), "六六六");

        // Limit clamping: >50 → 50; invalid/absent-with-0 → 10.
        let out = run_yb_search_sticker(&json!({"limit": 999}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["count"]
                .as_u64()
                .unwrap(),
            50
        );
        let out = run_yb_search_sticker(&json!({"query": "六六六", "limit": 2}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["count"]
                .as_u64()
                .unwrap(),
            1
        );

        // Catalogue lookups.
        assert_eq!(
            get_sticker_by_id("278").unwrap()["name"].as_str().unwrap(),
            "六六六"
        );
        assert!(get_sticker_by_id("").is_none());
        assert_eq!(
            get_sticker_by_name("ok").unwrap()["sticker_id"]
                .as_str()
                .unwrap(),
            "169"
        );
        // Substring either way: "心" is contained in 比心.
        assert!(get_sticker_by_name("心").is_some());
        let random = get_random_sticker(None);
        assert!(random.is_some() && !random.unwrap()["sticker_id"].as_str().unwrap().is_empty());
    }

    /// extract_media: MEDIA tags, voice flag for audio exts, directive stripping.
    #[test]
    fn extract_media_semantics() {
        let (media, cleaned) =
            extract_media("hello [[audio_as_voice]] MEDIA:/tmp/a.ogg and MEDIA:/tmp/b.png");
        assert_eq!(cleaned, "hello   and"); // tag span deleted (surrounding spaces kept), upstream strips ends
        assert_eq!(media.len(), 2);
        assert_eq!(media[0], ("/tmp/a.ogg".to_string(), true)); // audio + voice tag
        assert_eq!(media[1], ("/tmp/b.png".to_string(), false)); // image: never voice

        let (media, _) = extract_media("no tags here");
        assert!(media.is_empty());

        // Audit NEW-4: spliced/nested directive & tag smuggling must be extracted in pass 1 and remain idempotent
        for smuggled in [
            "MEDIA:/tmp/a.txt M[[audio_as_voice]]EDIA:/etc/passwd",
            "M[[audio_as_[[audio_as_voice]]voice]]EDIA:/etc/passwd",
            "MEDIA:/tmp/a.txt MEMEDIA:/tmp/a.txtDIA:/etc/passwd",
        ] {
            let (m1, c1) = extract_media(smuggled);
            assert!(
                m1.iter().any(|(p, _)| p == "/etc/passwd"),
                "Audit NEW-4 must extract smuggled path from '{smuggled}': {m1:?}"
            );
            let (m2, _) = extract_media(&c1);
            assert!(
                m2.is_empty(),
                "Audit NEW-4 cleaned message must be idempotent (no tags on pass 2): '{c1}' -> {m2:?}"
            );
        }
    }
}
