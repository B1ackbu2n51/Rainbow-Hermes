/* Statusbar Metrics, Live Streaming TPS, Context Window Meter & Approval Sync */
(function (global) {
    'use strict';

    const APPROVAL_MODES = ['smart', 'auto', 'manual'];
    const APPROVAL_LABELS = {
        smart: '🛡️ Smart Approval',
        auto: '⚡ Auto-Approve',
        manual: '🔒 Strict Approval',
    };

    const streamStats = new Map(); // sessionId -> { startTs, chars, emaTps }
    const sessionUsageMap = new Map(); // sessionId -> { input_tokens, output_tokens, last_prompt_tokens, api_calls, total_tokens }
    const modelContextMap = new Map(); // modelId -> { max_context_length, loaded_context_length }
    let pollTimer = null;
    let lastLiveTurnFinishTs = 0;

    function normalizeContextInfoEntry(raw) {
        if (!raw || typeof raw !== 'object') return null;
        const maxCtx = Math.max(0, Math.round(Number(raw.max_context_length || raw.maxContextLength || 0)));
        const loadedCtx = Math.max(0, Math.round(Number(raw.loaded_context_length || raw.loadedContextLength || 0)));
        if (maxCtx <= 0 && loadedCtx <= 0) return null;
        return {
            max_context_length: maxCtx > 0 ? maxCtx : null,
            loaded_context_length: loadedCtx > 0 ? loadedCtx : null,
        };
    }

    function setModelContextMap(entries) {
        if (!entries || typeof entries !== 'object') return;
        for (const [modelId, raw] of Object.entries(entries)) {
            const cleanId = String(modelId || '').trim();
            if (!cleanId) continue;
            const norm = normalizeContextInfoEntry(raw);
            if (!norm) continue;
            const prev = modelContextMap.get(cleanId) || {};
            modelContextMap.set(cleanId, {
                max_context_length: norm.max_context_length || prev.max_context_length || null,
                loaded_context_length: norm.loaded_context_length || prev.loaded_context_length || null,
            });
        }
    }

    function getModelContextInfo(modelId) {
        const cleanId = String(modelId || '').trim();
        if (!cleanId) return null;
        return modelContextMap.get(cleanId) || null;
    }

    function apiBase() {
        return typeof global.API_BASE === 'string' ? global.API_BASE : '';
    }

    function formatTokensCompact(n) {
        const v = Math.max(0, Math.round(Number(n) || 0));
        if (v < 1000) return String(v);
        if (v >= 1048576 && v % 1048576 === 0) {
            return (v / 1048576).toFixed(2).replace(/\.?0+$/, '') + 'M';
        }
        if (v >= 1024 && v % 1024 === 0 && v < 1048576) {
            return String(v / 1024) + 'k';
        }
        if (v < 1000000) {
            const k = v / 1000;
            return (k >= 10 ? k.toFixed(0) : k.toFixed(1).replace(/\.0$/, '')) + 'k';
        }
        return (v / 1000000).toFixed(2).replace(/\.?0+$/, '') + 'M';
    }

    function formatContextSummary(usedTokens, ctxLimit) {
        const used = Math.max(0, Math.round(Number(usedTokens) || 0));
        const limit = Math.max(0, Math.round(Number(ctxLimit) || 0));
        if (limit <= 0) {
            return {
                used,
                limit: 0,
                pct: 0,
                level: 'ok',
                label: `${formatTokensCompact(used)} / —`,
                tooltip: `${used.toLocaleString()} Tokens`,
            };
        }
        const pct = Math.min(100, Math.round((used / limit) * 100));
        const level = pct >= 85 ? 'danger' : pct >= 65 ? 'warn' : 'ok';
        return {
            used,
            limit,
            pct,
            level,
            label: `${formatTokensCompact(used)} / ${formatTokensCompact(limit)}`,
            tooltip: `${used.toLocaleString()} / ${limit.toLocaleString()} Tokens (${pct}%)`,
        };
    }

    function estimateMessagesTokens(messages) {
        if (!Array.isArray(messages) || messages.length === 0) return 0;
        let chars = 0;
        for (const m of messages) {
            if (!m) continue;
            if (typeof m.text === 'string') chars += m.text.length;
            else if (typeof m.content === 'string') chars += m.content.length;
            if (typeof m.reasoning === 'string') chars += m.reasoning.length;
            if (Array.isArray(m.toolCalls)) {
                for (const tc of m.toolCalls) {
                    if (!tc) continue;
                    if (typeof tc.args_summary === 'string') chars += tc.args_summary.length;
                    if (typeof tc.output === 'string') chars += tc.output.length;
                }
            }
        }
        if (chars === 0) return 0;
        return Math.max(1, Math.round(chars / 4));
    }

    function normalizeApprovalMode(raw) {
        const s = String(raw || 'smart').trim().toLowerCase();
        if (
            s.includes('immer') ||
            s === 'manual' ||
            s === 'always' ||
            s === 'strict' ||
            s === 'ask_destructive'
        ) {
            return 'manual';
        }
        if (
            s.includes('vertrauenswürdig') ||
            s.includes('vertrauenswuerdig') ||
            s.includes('trust') ||
            s === 'auto' ||
            s === 'off'
        ) {
            return 'auto';
        }
        return 'smart';
    }

    function cycleNextApprovalMode(currentRaw) {
        const cur = normalizeApprovalMode(currentRaw);
        const idx = APPROVAL_MODES.indexOf(cur);
        return APPROVAL_MODES[(idx + 1) % APPROVAL_MODES.length];
    }

    function syncApprovalUi(doc, rawMode) {
        const d = doc || global.document;
        const norm = normalizeApprovalMode(rawMode);
        const label = APPROVAL_LABELS[norm] || APPROVAL_LABELS.smart;
        if (d) {
            const sbAppr = d.getElementById('sb-approval');
            if (sbAppr) sbAppr.textContent = label;
            const grSelect = d.getElementById('gr-approval-mode');
            if (grSelect) grSelect.value = norm;
        }
        return { mode: norm, label };
    }

    function updateTpsDisplay(tps, isLive, doc) {
        const d = doc || global.document;
        if (!d) return;
        const sbTps = d.getElementById('sb-tps');
        const badge = d.getElementById('header-tokens-badge');
        if (tps === null || tps === undefined || Number.isNaN(Number(tps))) {
            if (sbTps) sbTps.textContent = isLive ? '… t/s' : '— t/s';
            if (badge && !isLive) badge.textContent = '⚡ – tok/s';
            return;
        }
        const num = Number(tps);
        if (sbTps) {
            sbTps.textContent = (isLive ? '~' : '') + num.toFixed(1) + ' t/s';
        }
        if (badge) {
            badge.textContent = `⚡ ${isLive ? '~' : ''}${Math.round(num)} tok/s`;
        }
        // Only recompute responsive header layout on final (non-live) updates — triggering
        // full layout reflow on every streaming token causes heavy UI jank.
        if (!isLive && typeof global.updateHeaderResponsiveLayout === 'function') {
            global.updateHeaderResponsiveLayout(true);
        }
    }

    function onStreamStart(sessionId) {
        const key = sessionId || 'default';
        streamStats.set(key, {
            startTs: Date.now(),
            firstTokenTs: null,
            lastDisplayTs: 0,
            phaseChars: 0,
            samples: [],
            emaTps: null,
        });
    }

    function onStreamToolBoundary(sessionId) {
        const key = sessionId || 'default';
        const st = streamStats.get(key);
        if (st) {
            st.firstTokenTs = null;
            st.phaseChars = 0;
            st.samples = [];
        }
    }

    function onStreamDelta(sessionId, delta, doc) {
        if (!delta) return;
        const key = sessionId || 'default';
        const now = Date.now();
        let st = streamStats.get(key);
        if (!st) {
            st = { startTs: now, firstTokenTs: null, lastDisplayTs: 0, phaseChars: 0, samples: [], emaTps: null };
            streamStats.set(key, st);
        }
        if (st.firstTokenTs === null) {
            st.firstTokenTs = now;
            st.phaseChars = 0;
            st.samples = [];
        }
        const len = String(delta).length;
        st.phaseChars += len;
        st.samples.push([now, len]);
        const cutoff = now - 1000;
        while (st.samples.length > 2 && st.samples[0][0] < cutoff) {
            st.samples.shift();
        }
        const phaseElapsed = (now - st.firstTokenTs) / 1000;
        if (phaseElapsed >= 0.25 && st.phaseChars >= 8) {
            let instant;
            if (st.samples.length >= 2) {
                const winSec = Math.max(0.2, (now - st.samples[0][0]) / 1000);
                const winChars = st.samples.reduce((acc, s) => acc + s[1], 0);
                instant = (winChars / 4) / winSec;
            } else {
                instant = (st.phaseChars / 4) / phaseElapsed;
            }
            st.emaTps = st.emaTps === null ? instant : 0.35 * instant + 0.65 * st.emaTps;
            if (!st.lastDisplayTs || (now - st.lastDisplayTs) >= 200) {
                st.lastDisplayTs = now;
                updateTpsDisplay(st.emaTps, true, doc);
            }
        }
    }

    function isStreamingActive() {
        return streamStats.size > 0;
    }

    function setSessionUsage(sessionId, usage) {
        if (!sessionId || !usage || typeof usage !== 'object') return;
        const inTok = Math.max(0, Number(usage.input_tokens || 0));
        const outTok = Math.max(0, Number(usage.output_tokens || 0));
        const hasLastPrompt =
            usage.last_prompt_tokens !== undefined && usage.last_prompt_tokens !== null;
        const lastPromptTok = hasLastPrompt ? Math.max(0, Number(usage.last_prompt_tokens || 0)) : 0;
        const apiCalls = Math.max(0, Number(usage.api_calls || 0));
        const cacheReadTok = Math.max(0, Number(usage.cache_read_tokens || 0));
        const cacheWriteTok = Math.max(0, Number(usage.cache_write_tokens || 0));
        const total = Math.max(inTok + outTok, Number(usage.total_tokens || 0));
        if (total > 0 || lastPromptTok > 0 || apiCalls > 0 || cacheReadTok > 0) {
            sessionUsageMap.set(sessionId, {
                input_tokens: inTok,
                output_tokens: outTok,
                last_prompt_tokens: hasLastPrompt ? lastPromptTok : null,
                api_calls: apiCalls,
                cache_read_tokens: cacheReadTok,
                cache_write_tokens: cacheWriteTok,
                total_tokens: total,
            });
        }
    }

    function onTurnComplete(sessionId, payload, doc) {
        const key = sessionId || 'default';
        const st = streamStats.get(key);
        streamStats.delete(key);
        const p = payload || {};
        if (p.usage) {
            setSessionUsage(key, p.usage);
        }
        const serverTps = typeof p.tps === 'number' && p.tps > 0 ? p.tps : null;
        if (serverTps !== null) {
            lastLiveTurnFinishTs = Date.now();
            updateTpsDisplay(serverTps, false, doc);
        } else if (st && st.emaTps !== null) {
            lastLiveTurnFinishTs = Date.now();
            updateTpsDisplay(st.emaTps, false, doc);
        }
    }

    function refreshContextMeter(ctxLimit, tabMessages, sessionId, doc) {
        const d = doc || global.document;
        if (!d) return null;
        const cfg = global.__configCache || {};
        const activeModel =
            typeof global.currentSelectedModel === 'string' && global.currentSelectedModel
                ? global.currentSelectedModel
                : cfg.model || '';
        const modelInfo = getModelContextInfo(activeModel);
        const cfgCtx = Number(
            cfg['model_context_length'] || cfg['compression.context_length'] || cfg['agent.ctx'] || 0
        );
        const detectedModelCtx = modelInfo
            ? Number(modelInfo.loaded_context_length || modelInfo.max_context_length || 0)
            : 0;
        const resolvedLimit = Number(
            ctxLimit || (cfgCtx > 0 ? cfgCtx : detectedModelCtx) || 32768
        );
        const stored = sessionId ? sessionUsageMap.get(sessionId) : null;
        const estUsed = estimateMessagesTokens(tabMessages);
        const lastPrompt =
            stored && stored.last_prompt_tokens !== null
                ? Math.max(0, Number(stored.last_prompt_tokens || 0))
                : 0;
        const hasLegacyEmptyFallback =
            stored &&
            stored.last_prompt_tokens === null &&
            (!Array.isArray(tabMessages) || tabMessages.length === 0);
        // Original Hermes Parität: Statusbar zeigt die aktuelle Kontextfenster-Belegung (`last_prompt_tokens`),
        // ohne künstliches Abschneiden am Limit, damit Kontext-Überläufe (z. B. 46k / 32k) sichtbar bleiben.
        const used =
            lastPrompt > 0
                ? lastPrompt
                : hasLegacyEmptyFallback
                  ? stored.total_tokens
                  : estUsed;
        const summary = formatContextSummary(used, resolvedLimit);

        const tooltipLines = [
            `Aktiver Kontext: ${summary.used.toLocaleString()} / ${summary.limit.toLocaleString()} Tokens (${summary.pct}%)` +
                (lastPrompt > 0 ? ' [Provider-Messwert]' : ' [lokale Schätzung]'),
        ];
        if (modelInfo && (modelInfo.loaded_context_length || modelInfo.max_context_length)) {
            const capParts = [];
            if (modelInfo.loaded_context_length) {
                capParts.push(`geladen ${formatTokensCompact(modelInfo.loaded_context_length)}`);
            }
            if (modelInfo.max_context_length) {
                capParts.push(`Modell-Max ${formatTokensCompact(modelInfo.max_context_length)}`);
            }
            tooltipLines.push(`Modell-Kapazität: ${capParts.join(' · ')}`);
        }
        const compEnabled = cfg['compression.enabled'] !== false && cfg['compression.enabled'] !== 'false' && cfg['compression.enabled'] !== '0';
        if (compEnabled) {
            const rawCompCtx = Number(cfg['compression.context_length'] || cfg['model_context_length'] || cfg['agent.ctx'] || resolvedLimit || 32768);
            const rawCap = Math.max(0, Math.round(Number(cfg['compression.max_active_tokens'] || 0) || 0));
            const effCompCtx = rawCap > 0 ? Math.min(rawCompCtx, Math.max(16384, rawCap)) : rawCompCtx;
            const rawThr = Number(cfg['compression.threshold_percent']);
            const thrPct = Number.isFinite(rawThr) && rawThr >= 0.1 && rawThr <= 0.95 ? rawThr : 0.5;
            const thrTok = Math.round(effCompCtx * thrPct);
            const capNote = rawCap > 0 ? ` · VRAM-Deckel ${formatTokensCompact(rawCap)}` : ' · VRAM-Deckel Aus';
            tooltipLines.push(
                `Auto-Kompression: ab ${formatTokensCompact(thrTok)} (${Math.round(thrPct * 100)}% von ${formatTokensCompact(effCompCtx)}${capNote})`
            );
        }
        if (stored && stored.total_tokens > 0) {
            const callsStr = stored.api_calls > 0 ? `, ${stored.api_calls} API-Calls` : '';
            tooltipLines.push(
                `Session gesamt (Durchsatz): ${stored.total_tokens.toLocaleString()} Tokens (${stored.input_tokens.toLocaleString()} In + ${stored.output_tokens.toLocaleString()} Out${callsStr})`
            );
        }
        if (stored && (stored.cache_read_tokens > 0 || stored.cache_write_tokens > 0)) {
            const cacheParts = [];
            if (stored.cache_read_tokens > 0) cacheParts.push(`${stored.cache_read_tokens.toLocaleString()} gelesen`);
            if (stored.cache_write_tokens > 0) cacheParts.push(`${stored.cache_write_tokens.toLocaleString()} geschrieben`);
            tooltipLines.push(`⚡ Prompt-Cache: ${cacheParts.join(' · ')}`);
        }
        summary.tooltip = tooltipLines.join('\n');

        const lbl = d.getElementById('sb-ctx-tokens');
        if (lbl) {
            lbl.textContent = summary.label;
            lbl.title = summary.tooltip;
            lbl.style.color =
                summary.level === 'danger'
                    ? '#f87171'
                    : summary.level === 'warn'
                      ? '#fbbf24'
                      : '';
        }
        const bar = d.getElementById('sb-ctx-bar');
        if (bar) {
            bar.style.width = Math.max(2, summary.pct) + '%';
            bar.title = summary.tooltip;
            bar.style.background =
                summary.level === 'danger'
                    ? '#ef4444'
                    : summary.level === 'warn'
                      ? '#f59e0b'
                      : 'var(--accent)';
        }
        const compactBtn = d.getElementById('sb-compact-btn');
        if (compactBtn) {
            compactBtn.style.display = summary.pct >= 75 ? 'inline-flex' : 'none';
            compactBtn.title = `Kontext zu ${summary.pct}% belegt — Klick komprimiert Verlauf (/compact)`;
        }
        return summary;
    }

    function applySystemMetrics(data, doc) {
        const d = doc || global.document;
        if (!d || !data) return;
        const sysEl = d.getElementById('sb-sys');
        if (sysEl) {
            const cpu =
                data.cpu_percent !== null && data.cpu_percent !== undefined
                    ? Math.round(Number(data.cpu_percent)) + '%'
                    : '—';
            const ram =
                data.ram_percent !== null && data.ram_percent !== undefined
                    ? Math.round(Number(data.ram_percent)) + '%'
                    : '—';
            sysEl.textContent = `CPU ${cpu} | RAM ${ram}`;
            if (data.ram_used_gb != null && data.ram_total_gb != null) {
                sysEl.title = `CPU: ${cpu} | RAM: ${data.ram_used_gb} / ${data.ram_total_gb} GB (${ram})`;
            }
        }
        if (streamStats.size === 0 && Date.now() - lastLiveTurnFinishTs > 2000) {
            if (typeof data.current_tps === 'number' && data.current_tps > 0) {
                updateTpsDisplay(data.current_tps, false, d);
            }
        }
    }

    async function pollSystemMetrics() {
        const f = global.fetch;
        if (typeof f !== 'function') return null;
        try {
            const res = await f(apiBase() + '/api/system/metrics', { cache: 'no-store' });
            if (!res || !res.ok) return null;
            const data = await res.json();
            if (data && data.ok !== false) {
                applySystemMetrics(data, global.document);
            }
            return data;
        } catch {
            return null;
        }
    }

    function start(intervalMs) {
        if (pollTimer !== null) return;
        pollSystemMetrics();
        pollTimer = setInterval(pollSystemMetrics, Math.max(1500, intervalMs || 3000));
    }

    function stop() {
        if (pollTimer !== null) {
            clearInterval(pollTimer);
            pollTimer = null;
        }
    }

    function approvalModeToSettingsValue(raw) {
        const norm = normalizeApprovalMode(raw);
        if (norm === 'manual') return 'immer (jede Aktion)';
        if (norm === 'auto') return 'vertrauenswürdig (nur Warnungen)';
        return 'smart (kritische Aktionen)';
    }

    function deriveSessionTitle(prompt) {
        const lines = String(prompt || '').split(/\r?\n/);
        const first = lines.map((l) => l.trim()).find((l) => l.length > 0);
        if (!first) return '';
        const collapsed = first.replace(/\s+/g, ' ').trim();
        if (!collapsed || collapsed.startsWith('/')) return '';
        const maxChars = 56;
        if (collapsed.length <= maxChars) return collapsed;
        return collapsed.slice(0, maxChars - 1).trimEnd() + '…';
    }

    function upsertSessionEntry(sessions, sid, patch) {
        const list = Array.isArray(sessions) ? sessions : [];
        if (!sid) return list;
        const p = patch || {};
        const nowSec = typeof p.last_activity === 'number' && p.last_activity > 0
            ? p.last_activity
            : Date.now() / 1000;
        const idx = list.findIndex((s) => s && s.id === sid);
        if (idx !== -1) {
            const existing = list[idx];
            if (p.title && String(p.title).trim()) existing.title = String(p.title).trim();
            if (p.model) existing.model = p.model;
            if (typeof p.message_count === 'number') {
                existing.message_count = Math.max(Number(existing.message_count || 0), p.message_count);
            }
            if (!existing.source && p.source) existing.source = p.source;
            if (typeof p.last_activity === 'number' && p.last_activity > 0) {
                existing.last_activity = Math.max(Number(existing.last_activity || 0), p.last_activity);
            }
            if (p.bringToTop && !existing.pinned && idx > 0) {
                list.splice(idx, 1);
                list.unshift(existing);
            }
            return list;
        }
        list.unshift({
            id: sid,
            title: p.title ? String(p.title).trim() : null,
            model: p.model || null,
            message_count: Number(p.message_count || 0),
            last_activity: nowSec,
            pinned: !!p.pinned,
            source: p.source || 'chat',
        });
        return list;
    }

    function isEmbeddingModelId(id) {
        return /embed|rerank/i.test(String(id || ''));
    }

    function classifyModelRank(m, opts) {
        const o = opts || {};
        const activeId = String(o.activeModelId || '').trim();
        const isAct = !!activeId && (m.id === activeId || m.name === activeId);
        const isRun = o.runningIds instanceof Set ? o.runningIds.has(m.id) : false;
        const isLoc = (o.loadedIds instanceof Set ? o.loadedIds.has(m.id) : false) || !!m.isDiscovered;
        const isEmb = isEmbeddingModelId(m.id);
        if (isRun && isAct) return 0;
        if (isRun) return 1;
        if (isAct && isLoc) return 2;
        if (isLoc && !isEmb) return 3;
        if (isAct) return 4;
        if (isLoc) return 5;
        return 6;
    }

    function filterAndSortModels(models, opts) {
        const o = opts || {};
        const q = String(o.query || '').toLowerCase();
        const runningIds = o.runningIds instanceof Set ? o.runningIds : new Set();
        const loadedIds = o.loadedIds instanceof Set ? o.loadedIds : new Set();
        let matched = (Array.isArray(models) ? models : []).filter((m) => {
            if (!m) return false;
            return (
                String(m.name || '').toLowerCase().includes(q) ||
                String(m.provider || '').toLowerCase().includes(q) ||
                String(m.id || '').toLowerCase().includes(q)
            );
        });
        if (o.onlyLoaded) {
            matched = matched.filter((m) => runningIds.has(m.id) || loadedIds.has(m.id));
        }
        return matched
            .map((m, i) => ({ m, i, r: classifyModelRank(m, { ...o, runningIds, loadedIds }) }))
            .sort((a, b) => (a.r !== b.r ? a.r - b.r : a.i - b.i))
            .map((x) => x.m);
    }

    global.HermesModelPicker = {
        isEmbeddingModelId,
        classifyModelRank,
        filterAndSortModels,
    };

    function escHtml(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function sanitizeBudgetColor(raw) {
        const s = String(raw == null ? '' : raw).trim();
        return /^(?:#[0-9a-fA-F]{3,8}|var\(--[a-zA-Z0-9-]+\))$/.test(s) ? s : 'var(--accent)';
    }

    function clampBudgetPct(raw) {
        const n = Number(raw);
        if (!Number.isFinite(n) || n < 0) return 0;
        return Math.min(100, n);
    }

    function renderPromptBudgetHtml(budget) {
        if (!budget || typeof budget !== 'object') {
            return '<div style="font-size:0.78rem; color:var(--text-secondary);">Kein Prompt-Budget verfügbar.</div>';
        }
        const totalTok = Math.max(0, Math.round(Number(budget.total_estimated_tokens || 0)));
        const sections = Array.isArray(budget.sections) ? budget.sections : [];
        const nonZero = sections.filter(s => Number(s.estimated_tokens || 0) > 0);
        const topTs = (Array.isArray(budget.top_toolsets) ? budget.top_toolsets : []).slice(0, 5);
        const tabLabels = {
            toolsets: 'Toolsets →',
            skills: 'Skills →',
            memory: 'Memory →',
            mcp: 'MCP →',
        };
        return `
            <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; margin-bottom:0.55rem;">
                <div>
                    <div style="font-weight:700; font-size:0.86rem; color:var(--text-primary);">📊 Turn-1 Prompt-Budget</div>
                    <div style="font-size:0.72rem; color:var(--text-secondary);">Profil <code>${escHtml(budget.profile || 'default')}</code> · ~<strong>${totalTok.toLocaleString()}</strong> Tokens (${formatTokensCompact(totalTok)})</div>
                </div>
                <div style="display:flex; gap:4px;">
                    <button type="button" class="btn-outline" style="padding:2px 7px; font-size:0.7rem;" data-on-click="window.HermesStatusMetrics.refreshPromptBudgetPopover(event)" title="Neu berechnen">🔄</button>
                    <button type="button" class="btn-outline" style="padding:2px 7px; font-size:0.7rem;" data-on-click="window.HermesStatusMetrics.closePromptBudgetPopover()" title="Schließen">✕</button>
                </div>
            </div>
            <div style="display:flex; width:100%; height:10px; border-radius:999px; overflow:hidden; background:var(--bg-input); border:1px solid var(--border); margin-bottom:0.65rem;">
                ${nonZero.map(s => {
                    const pct = clampBudgetPct(s.pct);
                    const color = sanitizeBudgetColor(s.color);
                    return `<div title="${escHtml(s.label)}: ~${Number(s.estimated_tokens || 0).toLocaleString()} tok (${pct.toFixed(1)}%)" style="width:${Math.max(1.5, pct)}%; background:${color};"></div>`;
                }).join('')}
            </div>
            <div style="display:flex; flex-direction:column; gap:0.32rem; margin-bottom:0.65rem;">
                ${sections.map(s => {
                    const tok = Number(s.estimated_tokens || 0);
                    const pct = clampBudgetPct(s.pct).toFixed(1);
                    const color = sanitizeBudgetColor(s.color);
                    const jump = s.jump_tab && Object.prototype.hasOwnProperty.call(tabLabels, s.jump_tab)
                        ? `<button type="button" class="btn-outline" data-cap-tab="${escHtml(s.jump_tab)}" data-on-click="window.HermesStatusMetrics.jumpToCapabilitiesTab(this.dataset.capTab)" style="padding:1px 6px; font-size:0.66rem; flex-shrink:0;">${tabLabels[s.jump_tab]}</button>`
                        : '';
                    return `
                        <div style="display:flex; align-items:center; gap:0.45rem; font-size:0.75rem; opacity:${tok > 0 ? '1' : '0.55'};">
                            <span style="width:9px; height:9px; border-radius:2px; flex-shrink:0; background:${color};"></span>
                            <span style="min-width:0; flex:1; color:var(--text-primary);">${escHtml(s.label)} <span style="font-size:0.69rem; color:var(--text-secondary);">(${escHtml(s.detail || '')})</span></span>
                            <span style="font-family:monospace; font-size:0.72rem; color:var(--text-primary); white-space:nowrap;">~${formatTokensCompact(tok)} <span style="color:var(--text-secondary);">(${pct}%)</span></span>
                            ${jump}
                        </div>
                    `;
                }).join('')}
            </div>
            ${topTs.length > 0 ? `
                <div style="padding-top:0.5rem; border-top:1px dashed var(--border);">
                    <div style="font-size:0.7rem; font-weight:700; color:var(--text-secondary); margin-bottom:0.35rem; text-transform:uppercase; letter-spacing:0.04em;">Größte aktive Toolsets (Schema-Tokens)</div>
                    <div style="display:flex; flex-wrap:wrap; gap:4px;">
                        ${topTs.map(ts => `<button type="button" class="btn-outline" data-cap-tab="toolsets" data-on-click="window.HermesStatusMetrics.jumpToCapabilitiesTab('toolsets')" style="font-size:0.68rem; padding:2px 6px; font-family:monospace;">${escHtml(ts.id)} (${Number(ts.tool_count || 0)} · ~${formatTokensCompact(ts.estimated_tokens)})</button>`).join('')}
                    </div>
                </div>
            ` : ''}
        `;
    }

    let promptBudgetDismissBound = false;
    function ensurePromptBudgetDismissListeners(doc) {
        const d = doc || global.document;
        if (!d || promptBudgetDismissBound || typeof d.addEventListener !== 'function') return;
        promptBudgetDismissBound = true;
        d.addEventListener('keydown', (ev) => {
            if (ev && ev.key === 'Escape') closePromptBudgetPopover(d);
        });
        d.addEventListener('click', (ev) => {
            const pop = d.getElementById('popover-prompt-budget');
            if (!pop || pop.style.display !== 'block') return;
            const target = ev && ev.target;
            const trigger = d.getElementById('sb-ctx-wrap');
            const paramBtn = d.getElementById('btn-param-prompt-budget');
            if (
                (pop.contains && pop.contains(target)) ||
                (trigger && trigger.contains && trigger.contains(target)) ||
                (paramBtn && paramBtn.contains && paramBtn.contains(target))
            ) {
                return;
            }
            closePromptBudgetPopover(d);
        });
    }

    function closePromptBudgetPopover(doc) {
        const d = doc || global.document;
        if (!d) return;
        const pop = d.getElementById('popover-prompt-budget');
        if (pop) pop.style.display = 'none';
    }

    async function refreshPromptBudgetPopover(e, doc) {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        const d = doc || global.document;
        if (!d) return null;
        ensurePromptBudgetDismissListeners(d);
        const pop = d.getElementById('popover-prompt-budget');
        if (!pop) return null;
        pop.style.display = 'block';
        pop.innerHTML = '<div style="font-size:0.78rem; color:var(--text-secondary);">Berechne Turn-1 Prompt-Budget…</div>';
        const f = global.fetch;
        if (typeof f !== 'function') return null;
        try {
            const res = await f(apiBase() + '/api/debug/prompt-budget', { cache: 'no-store' });
            const data = await res.json();
            if (!res.ok || !data.ok || !data.budget) {
                pop.innerHTML = `<div style="font-size:0.78rem; color:#f87171;">Fehler beim Laden des Prompt-Budgets: ${escHtml((data && data.error) || res.status)}</div>`;
                return null;
            }
            pop.innerHTML = renderPromptBudgetHtml(data.budget);
            return data.budget;
        } catch (err) {
            pop.innerHTML = `<div style="font-size:0.78rem; color:#f87171;">Fehler: ${escHtml(err && err.message ? err.message : String(err))}</div>`;
            return null;
        }
    }

    async function togglePromptBudgetPopover(e, doc) {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        const d = doc || global.document;
        if (!d) return;
        const pop = d.getElementById('popover-prompt-budget');
        if (!pop) return;
        const isOpen = pop.style.display === 'block';
        const paramsPop = d.getElementById('popover-params');
        if (paramsPop) paramsPop.classList.remove('open');
        if (isOpen) {
            pop.style.display = 'none';
            return;
        }
        await refreshPromptBudgetPopover(null, d);
    }

    function jumpToCapabilitiesTab(tab) {
        closePromptBudgetPopover();
        if (typeof global.switchNav === 'function') {
            global.switchNav('capabilities');
        }
        if (typeof global.switchCapTab === 'function' && tab) {
            global.switchCapTab(tab);
        }
    }

    global.HermesStatusMetrics = {
        APPROVAL_MODES,
        APPROVAL_LABELS,
        formatTokensCompact,
        formatContextSummary,
        estimateMessagesTokens,
        normalizeApprovalMode,
        approvalModeToSettingsValue,
        cycleNextApprovalMode,
        syncApprovalUi,
        deriveSessionTitle,
        upsertSessionEntry,
        onStreamStart,
        onStreamToolBoundary,
        onStreamDelta,
        onTurnComplete,
        isStreamingActive,
        updateTpsDisplay,
        setSessionUsage,
        getSessionUsage: (sessionId) => (sessionId ? sessionUsageMap.get(sessionId) || null : null),
        setModelContextMap,
        getModelContextInfo,
        refreshContextMeter,
        renderPromptBudgetHtml,
        togglePromptBudgetPopover,
        refreshPromptBudgetPopover,
        closePromptBudgetPopover,
        jumpToCapabilitiesTab,
        applySystemMetrics,
        pollSystemMetrics,
        start,
        stop,
    };
})(typeof window !== 'undefined' ? window : globalThis);
