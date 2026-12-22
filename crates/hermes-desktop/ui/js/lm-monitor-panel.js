// ── LM Studio Monitor (v2.1.0 Vollintegration) ─────────────────────────────
(function (global) {
    'use strict';

    const PRESETS = {
        kurz: 'Antworte in genau einem Satz: Was ist ein Vektorindex?',
        mittel: 'Erklaere in etwa 150 Woertern, wie Retrieval Augmented Generation funktioniert.',
        lang: 'Schreibe einen zusammenhaengenden Aufsatz von mindestens 600 Woertern ueber die Entwicklung lokaler Sprachmodelle, ihre Vorteile gegenueber Cloud-Diensten und die praktischen Grenzen bei begrenztem VRAM.',
        code: 'Schreibe eine Python-Funktion, die eine JSONL-Datei streamend einliest, jede Zeile validiert und fehlerhafte Zeilen mit Zeilennummer protokolliert. Mit Docstring und Typannotationen.',
    };

    const FOCUS_GUARD_IDS = [
        'lmm-custom-prompt',
        'lmm-maxtok',
        'lmm-temp',
        'lmm-reasoning',
        'lmm-backend',
        'lmm-modell',
        'lmm-preset',
        'lmm-loop',
    ];

    const st = {
        timer: null,
        window: '24h',
        monitor: null,
        history: null,
        backends: [],
        lastBackendsAt: 0,
        benchResults: {}, // url -> { tps, ttft, gen_tokens, dauer, model, note }
        benchAllRunning: false,
        benchRowRunning: false,
        // Live interactive measurement state
        running: false,
        abortCtrl: null,
        loopSec: 0,
        loopTimer: null,
        selectedBackendUrl: '',
        selectedModel: '',
        maxTokens: 512,
        temperature: 0.7,
        reasoningEffort: '',
        preset: 'mittel',
        customPrompt: '',
        liveTokens: [],   // [{ t, tok }]
        liveSeries: [],   // [{ elapsed, inst, avg }]
        liveOutput: '',
        liveReasoning: '',
        liveThinkChunks: 0,
        liveInRawThink: false,
        liveThinkCarry: '',
        liveTtft: null,
        liveTps: null,
        livePeakTps: 0,
        liveGen: 0,
        livePrompt: null,
        liveCached: null,
        liveDraft: null,
        liveEndReason: '',
        ownRuns: [],
        firstLoad: true,
    };

    function apiBase() {
        return typeof global.API_BASE === 'string' ? global.API_BASE : '';
    }
    function esc(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/`/g, '&#96;');
    }
    function notice(msg) {
        if (typeof global.showButterbarNotice === 'function') global.showButterbarNotice(msg);
    }
    function z1(n) { return n != null && Number.isFinite(Number(n)) ? Number(n).toFixed(1) : '–'; }
    function z2(n) { return n != null && Number.isFinite(Number(n)) ? Number(n).toFixed(2) : '–'; }
    function clampPct(v) {
        const n = Number(v);
        if (!Number.isFinite(n)) return 0;
        return Math.max(0, Math.min(100, Math.round(n * 10) / 10));
    }
    function fmtZahl(n) {
        const v = Number(n);
        if (n == null || !Number.isFinite(v)) return '–';
        const a = Math.abs(v);
        if (a >= 1e6) return (v / 1e6).toFixed(2) + ' Mio';
        if (a >= 10000) return Math.round(v).toLocaleString('de-DE');
        return String(Math.round(v));
    }
    function fmtBytes(b) {
        const n = Number(b);
        if (!Number.isFinite(n) || n <= 0) return '–';
        if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
        return (n / 1048576).toFixed(0) + ' MB';
    }
    function fmtDurationSum(secs) {
        const s = Number(secs);
        if (secs == null || !Number.isFinite(s)) return '–';
        if (s < 90) return z1(s) + ' s';
        if (s < 5400) return Math.floor(s / 60) + ' min ' + Math.round(s % 60) + ' s';
        return z1(s / 3600) + ' h';
    }
    function fmtLatenzMs(ms) {
        const v = Number(ms);
        if (ms == null || !Number.isFinite(v)) return '–';
        if (v < 10000) return Math.round(v) + ' ms';
        return z1(v / 1000) + ' s';
    }
    function fmtCtxTok(n) {
        const v = Number(n || 0);
        if (!Number.isFinite(v) || v <= 0) return '';
        if (v >= 1048576) {
            const m = v / 1048576;
            return (Math.abs(m - Math.round(m)) < 0.05 ? Math.round(m) : m.toFixed(1)) + 'M';
        }
        return Math.round(v / 1024) + 'k';
    }
    function shortModel(name) {
        const s = String(name || '?');
        const parts = s.split('/');
        return parts[parts.length - 1] || s;
    }
    function computeLastAusEngines(engines) {
        let maxVal = 0;
        for (const [k, v] of Object.entries(engines || {})) {
            const nv = Number(v);
            if (/compute|cuda/i.test(k) && Number.isFinite(nv) && nv > maxVal) maxVal = nv;
        }
        return maxVal;
    }
    function fmtCacheCell(cached, prompt, est, speedup) {
        const p = Number(prompt || 0);
        if (cached != null && Number.isFinite(Number(cached))) {
            const c = Number(cached);
            const t = Math.round(c).toLocaleString('de-DE');
            const pct = p > 0 ? ` (${Math.round((c / p) * 100)}%)` : '';
            const tip = (speedup != null && Number(speedup) >= 1.45) ? ` title="KV-Speedup ${esc(z1(speedup))}×"` : '';
            return `<span${tip}>${esc(t + pct)}</span>`;
        }
        if (est != null && Number.isFinite(Number(est))) {
            const e = Number(est);
            if (e <= 0) return '<span class="lmm-muted">0 (0%)</span>';
            const t = '~' + Math.round(e).toLocaleString('de-DE');
            const pct = p > 0 ? ` (${Math.round((e / p) * 100)}%)` : '';
            const tip = 'Aus TTFT geschätzt' + (speedup != null && Number(speedup) >= 1.35 ? ` · KV-Speedup ${z1(speedup)}×` : '');
            return `<span title="${esc(tip)}">${esc(t + pct)}</span>`;
        }
        return '–';
    }
    function fmtInputNeuCell(prompt, cached, est) {
        if (prompt == null || !Number.isFinite(Number(prompt))) return '–';
        const p = Number(prompt);
        if (cached != null && Number.isFinite(Number(cached))) {
            return esc(Math.max(0, Math.round(p - Number(cached))).toLocaleString('de-DE'));
        }
        if (est != null && Number.isFinite(Number(est))) {
            return esc('~' + Math.max(0, Math.round(p - Number(est))).toLocaleString('de-DE'));
        }
        return '–';
    }

    function isLightTheme() {
        try {
            const doc = global.document;
            if (!doc) return false;
            if (doc.body && doc.body.classList && doc.body.classList.contains('theme-light')) return true;
            if (doc.documentElement && doc.documentElement.getAttribute && doc.documentElement.getAttribute('data-theme-mode') === 'light') return true;
        } catch (_) {}
        return false;
    }
    function getChartPalette() {
        const light = isLightTheme();
        return {
            grid: light ? 'rgba(15, 23, 42, 0.12)' : 'rgba(148, 163, 184, 0.18)',
            text: light ? '#475569' : '#8b949e',
            refLine: light ? 'rgba(180, 83, 9, 0.65)' : 'rgba(210, 153, 34, 0.65)',
            refText: light ? '#b45309' : '#d29922',
            accent: light ? '#0284c7' : '#4aa3ff',
            green: light ? '#15803d' : '#3fb950',
            purple: light ? '#7c3aed' : '#a371f7',
            amber: light ? '#b45309' : '#d29922',
            red: light ? '#dc2626' : '#f85149',
        };
    }

    // ── Chunk-boundary-safe <think> / reasoning splitter ────────────────────
    const OPEN_THINK = '<think>';
    const CLOSE_THINK = '</think>';

    function partialTagSuffixLen(str, tag) {
        const maxCheck = Math.min(str.length, tag.length - 1);
        for (let len = maxCheck; len >= 1; len--) {
            if (str.endsWith(tag.slice(0, len))) return len;
        }
        return 0;
    }

    function appendLiveStreamChunk(reasoningDelta, contentDelta) {
        const rTxt = typeof reasoningDelta === 'string' ? reasoningDelta : '';
        const cTxt = typeof contentDelta === 'string' ? contentDelta : '';
        if (rTxt) {
            st.liveReasoning += rTxt;
            if (!cTxt) st.liveThinkChunks += 1;
        }
        if (cTxt) {
            let rest = st.liveThinkCarry + cTxt;
            st.liveThinkCarry = '';
            while (rest.length > 0) {
                if (!st.liveInRawThink) {
                    const idx = rest.indexOf(OPEN_THINK);
                    if (idx >= 0) {
                        if (idx > 0) st.liveOutput += rest.slice(0, idx);
                        rest = rest.slice(idx + OPEN_THINK.length);
                        st.liveInRawThink = true;
                    } else {
                        const keep = partialTagSuffixLen(rest, OPEN_THINK);
                        if (keep > 0) {
                            st.liveOutput += rest.slice(0, rest.length - keep);
                            st.liveThinkCarry = rest.slice(rest.length - keep);
                        } else {
                            st.liveOutput += rest;
                        }
                        rest = '';
                    }
                } else {
                    const idx = rest.indexOf(CLOSE_THINK);
                    if (idx >= 0) {
                        if (idx > 0) st.liveReasoning += rest.slice(0, idx);
                        rest = rest.slice(idx + CLOSE_THINK.length);
                        st.liveInRawThink = false;
                    } else {
                        const keep = partialTagSuffixLen(rest, CLOSE_THINK);
                        if (keep > 0) {
                            st.liveReasoning += rest.slice(0, rest.length - keep);
                            st.liveThinkCarry = rest.slice(rest.length - keep);
                        } else {
                            st.liveReasoning += rest;
                        }
                        if (!rTxt) st.liveThinkChunks += 1;
                        rest = '';
                    }
                }
            }
        }
    }

    function flushLiveThinkCarry() {
        if (!st.liveThinkCarry) return;
        if (st.liveInRawThink) st.liveReasoning += st.liveThinkCarry;
        else st.liveOutput += st.liveThinkCarry;
        st.liveThinkCarry = '';
    }

    function renderLiveOutputBox(el) {
        if (!el) return;
        const doc = global.document;
        if (!doc || typeof doc.createElement !== 'function') {
            el.textContent = st.liveOutput || st.liveReasoning || 'Klicke „Messung starten“, um Live-Tokens und Geschwindigkeit hier zu sehen.';
            return;
        }
        el.textContent = '';
        const hasThink = st.liveReasoning.length > 0;
        const hasAns = st.liveOutput.length > 0;
        if (!hasThink && !hasAns) {
            const empty = doc.createElement('span');
            empty.className = 'lmm-muted';
            empty.textContent = st.running
                ? 'Warte auf ersten Token…'
                : 'Klicke „Messung starten“, um Live-Tokens, Reasoning (<think>) und Geschwindigkeit hier zu sehen.';
            el.appendChild(empty);
            return;
        }
        if (hasThink) {
            const thinkSpan = doc.createElement('span');
            thinkSpan.className = 'lmm-think';
            thinkSpan.textContent = st.liveReasoning;
            el.appendChild(thinkSpan);
        }
        if (hasThink && hasAns) {
            const sep = doc.createElement('div');
            sep.className = 'lmm-think-sep';
            sep.textContent = 'Antwort';
            el.appendChild(sep);
        }
        if (hasAns) {
            const ansSpan = doc.createElement('span');
            ansSpan.className = 'lmm-answer';
            ansSpan.textContent = st.liveOutput;
            el.appendChild(ansSpan);
        }
        if (typeof el.scrollHeight === 'number' && typeof el.clientHeight === 'number') {
            if (el.scrollHeight - (el.scrollTop || 0) < el.clientHeight + 60) {
                el.scrollTop = el.scrollHeight;
            }
        }
    }

    function startCenterPolling() {
        if (st.timer) return;
        pollLmMonitor(true);
        st.timer = setInterval(() => pollLmMonitor(false), 2000);
    }
    function stopCenterPolling() {
        if (st.timer) {
            clearInterval(st.timer);
            st.timer = null;
        }
    }
    function setLmMonitorWindow(w) {
        st.window = w || '24h';
        pollLmMonitor(true);
    }

    async function pollLmMonitor(forceAll) {
        try {
            const [snapRes, histRes] = await Promise.all([
                fetch(`${apiBase()}/api/lm-monitor`, { cache: 'no-store' }),
                fetch(`${apiBase()}/api/lm-monitor/history?window=${encodeURIComponent(st.window)}`, { cache: 'no-store' }),
            ]);
            const snapData = await snapRes.json();
            const histData = await histRes.json();
            st.monitor = snapData.monitor || {};
            st.history = histData || {};

            const now = Date.now();
            if (forceAll || !st.backends.length || now - st.lastBackendsAt > 10000) {
                try {
                    const bRes = await fetch(`${apiBase()}/api/lm-monitor/backends`, { cache: 'no-store' });
                    const bData = await bRes.json();
                    st.backends = Array.isArray(bData.backends) ? bData.backends : [];
                    st.lastBackendsAt = now;
                    if (!st.selectedBackendUrl) {
                        const firstOnline = st.backends.find(b => b.online) || st.backends[0];
                        if (firstOnline) st.selectedBackendUrl = firstOnline.url;
                    }
                    if (!st.selectedModel) {
                        const b = st.backends.find(x => x.url === st.selectedBackendUrl) || st.backends[0];
                        if (b && b.active_model) st.selectedModel = b.active_model;
                        else if (st.monitor.running_models && st.monitor.running_models[0]) st.selectedModel = st.monitor.running_models[0];
                    }
                } catch (_) {}
            }

            // Keep header badge & status bar in sync only when no chat stream is live
            const tps = st.monitor.current_tps;
            if (global.HermesStatusMetrics) {
                if (!global.HermesStatusMetrics.isStreamingActive || !global.HermesStatusMetrics.isStreamingActive()) {
                    if (typeof tps === 'number' && tps > 0 && typeof global.HermesStatusMetrics.updateTpsDisplay === 'function') {
                        global.HermesStatusMetrics.updateTpsDisplay(tps, false, global.document);
                    }
                }
            } else {
                const badge = document.getElementById('header-tokens-badge');
                if (badge) badge.textContent = tps != null ? `⚡ ${Math.round(tps)} tok/s` : '⚡ – tok/s';
            }

            if (
                global.__ccActiveTab === 'monitor' &&
                (global.__lmStandaloneWindow || document.getElementById('view-command-center')?.classList.contains('active'))
            ) {
                if (st.running && document.getElementById('lmm-ausgabe')) {
                    updateLiveWidgetsOnly();
                } else {
                    renderLmMonitorCommandCenter();
                }
            }
        } catch (_) {}
    }

    function readControlInputs() {
        const bEl = document.getElementById('lmm-backend');
        const mEl = document.getElementById('lmm-modell');
        const mtEl = document.getElementById('lmm-maxtok');
        const tpEl = document.getElementById('lmm-temp');
        const rEl = document.getElementById('lmm-reasoning');
        const prEl = document.getElementById('lmm-preset');
        const cpEl = document.getElementById('lmm-custom-prompt');
        if (bEl) st.selectedBackendUrl = bEl.value;
        if (mEl) st.selectedModel = mEl.value;
        if (mtEl) st.maxTokens = Math.max(8, Math.min(65536, Number(mtEl.value) || 512));
        if (tpEl) {
            const parsedTemp = Number(tpEl.value);
            st.temperature = Number.isFinite(parsedTemp) ? Math.max(0, Math.min(2, parsedTemp)) : 0.7;
        }
        if (rEl) st.reasoningEffort = String(rEl.value || '').trim();
        if (prEl) st.preset = prEl.value || 'mittel';
        if (cpEl) st.customPrompt = cpEl.value || '';
    }

    function syncControlInputs() {
        readControlInputs();
    }

    function onControlChange(kind) {
        const prevBackend = st.selectedBackendUrl;
        readControlInputs();
        if (kind === 'backend' && st.selectedBackendUrl !== prevBackend) {
            const b = st.backends.find(x => x.url === st.selectedBackendUrl);
            if (b && b.active_model) st.selectedModel = b.active_model;
            else if (b && Array.isArray(b.models) && b.models[0]) st.selectedModel = b.models[0];
        }
        renderLmMonitorCommandCenter(true);
    }

    function setLoopInterval(val) {
        st.loopSec = Number(val) || 0;
        if (st.loopTimer) {
            clearInterval(st.loopTimer);
            st.loopTimer = null;
        }
        if (st.loopSec > 0) {
            st.loopTimer = setInterval(() => {
                if (!st.running) startLiveMeasurement();
            }, st.loopSec * 1000);
        }
    }

    async function startLiveMeasurement() {
        if (st.running) return;
        readControlInputs();
        const url = st.selectedBackendUrl || (st.monitor && st.monitor.base_url) || 'http://127.0.0.1:1234';
        const prompt = st.preset === 'eigen'
            ? (st.customPrompt.trim() || PRESETS.mittel)
            : (PRESETS[st.preset] || PRESETS.mittel);

        st.running = true;
        st.abortCtrl = new AbortController();
        st.liveTokens = [];
        st.liveSeries = [];
        st.liveOutput = '';
        st.liveReasoning = '';
        st.liveThinkChunks = 0;
        st.liveInRawThink = false;
        st.liveThinkCarry = '';
        st.liveTtft = null;
        st.liveTps = null;
        st.livePeakTps = 0;
        st.liveGen = 0;
        st.livePrompt = null;
        st.liveCached = null;
        st.liveDraft = null;
        st.liveEndReason = '';
        renderLmMonitorCommandCenter(true);

        let firstTokMs = 0;
        try {
            const reqPayload = {
                url,
                model: st.selectedModel || null,
                max_tokens: st.maxTokens,
                temperature: st.temperature,
                prompt,
            };
            if (st.reasoningEffort) {
                reqPayload.reasoning_effort = st.reasoningEffort;
            }
            const res = await fetch(`${apiBase()}/api/lm-monitor/bench/stream`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(reqPayload),
                signal: st.abortCtrl.signal,
            });
            if (!res.ok || !res.body) {
                throw new Error(`HTTP ${res.status}`);
            }
            const reader = res.body.getReader();
            const dec = new TextDecoder();
            let buf = '';
            let curEvent = 'message';
            let lastDraw = 0;

            while (true) {
                const { value, done } = await reader.read();
                if (done) break;
                buf += dec.decode(value, { stream: true });
                let nl;
                while ((nl = buf.indexOf('\n')) >= 0) {
                    const line = buf.slice(0, nl).trimEnd();
                    buf = buf.slice(nl + 1);
                    if (!line) {
                        curEvent = 'message';
                        continue;
                    }
                    if (line.startsWith('event:')) {
                        curEvent = line.slice(6).trim();
                        continue;
                    }
                    if (!line.startsWith('data:')) continue;
                    const raw = line.slice(5).trim();
                    let payload;
                    try { payload = JSON.parse(raw); } catch (_) { continue; }

                    if (curEvent === 'delta') {
                        const now = performance.now();
                        if (!firstTokMs) firstTokMs = now;
                        st.liveTokens.push({ t: now, tok: 1 });
                        const cutoff = now - 500;
                        while (st.liveTokens.length > 1 && st.liveTokens[0].t < cutoff) {
                            st.liveTokens.shift();
                        }
                        const winSec = Math.max(0.15, (now - st.liveTokens[0].t) / 1000);
                        const inst = st.liveTokens.length >= 2 ? st.liveTokens.length / winSec : (payload.live_tps || 0);
                        const avg = payload.live_tps || 0;
                        st.liveTtft = payload.ttft ?? st.liveTtft;
                        st.liveTps = inst > 0 ? inst : avg;
                        if (st.liveTps > st.livePeakTps) st.livePeakTps = st.liveTps;
                        st.liveGen = payload.tokens || st.liveGen + 1;
                        if (typeof payload.reasoning_tokens === 'number' && payload.reasoning_tokens > st.liveThinkChunks) {
                            st.liveThinkChunks = payload.reasoning_tokens;
                        }
                        appendLiveStreamChunk(payload.reasoning_delta || '', payload.delta || '');
                        if (avg > 0 || inst > 0) {
                            st.liveSeries.push({ elapsed: (now - firstTokMs) / 1000, inst, avg });
                        }
                        if (now - lastDraw > 80) {
                            lastDraw = now;
                            updateLiveWidgetsOnly();
                        }
                    } else if (curEvent === 'done') {
                        flushLiveThinkCarry();
                        st.liveTps = payload.tps ?? st.liveTps;
                        st.livePeakTps = Math.max(st.livePeakTps, Number(payload.peak_tps || 0), Number(payload.tps || 0));
                        st.liveTtft = payload.ttft ?? st.liveTtft;
                        st.liveGen = payload.gen_tokens ?? st.liveGen;
                        st.livePrompt = payload.prompt_tokens ?? st.livePrompt;
                        st.liveCached = payload.cached_tokens ?? st.liveCached;
                        st.liveDraft = payload.draft ?? st.liveDraft;
                        st.liveEndReason = payload.ende || 'stop';
                        if (payload.reasoning_output && !st.liveReasoning) st.liveReasoning = payload.reasoning_output;
                        if (payload.output && !st.liveOutput && !st.liveReasoning) {
                            appendLiveStreamChunk('', payload.output);
                            flushLiveThinkCarry();
                        }
                        st.ownRuns.push({
                            t: Date.now(),
                            modell: payload.model,
                            tps: payload.tps,
                            peak_tps: st.livePeakTps || payload.peak_tps || payload.tps,
                            ttft: payload.ttft,
                            prompt: payload.prompt_tokens,
                            cached_tokens: payload.cached_tokens ?? null,
                            cached_estimated: payload.cached_estimated ?? null,
                            kv_speedup: payload.kv_speedup ?? null,
                            gen: payload.gen_tokens,
                            reasoning_tokens: payload.reasoning_tokens ?? (st.liveThinkChunks > 0 ? st.liveThinkChunks : null),
                            dauer: payload.dauer,
                            draft: payload.draft,
                            ende: payload.ende || 'stop',
                            source: 'monitor',
                        });
                        updateLiveWidgetsOnly();
                        notice(`✔ Messung: ${z1(payload.tps)} tok/s · TTFT ${z2(payload.ttft)} s`);
                    } else if (curEvent === 'error') {
                        notice(`⚠ Messung-Fehler: ${payload.error || 'unbekannt'}`);
                    }
                }
            }
            flushLiveThinkCarry();
        } catch (e) {
            if (e.name !== 'AbortError') {
                notice(`⚠ Messung fehlgeschlagen: ${e.message}`);
            } else {
                notice('⏹ Live-Messung gestoppt.');
            }
        } finally {
            st.running = false;
            st.abortCtrl = null;
            await pollLmMonitor(true);
            renderLmMonitorCommandCenter(true);
        }
    }

    function stopLiveMeasurement() {
        if (st.abortCtrl) {
            st.abortCtrl.abort();
        }
    }

    function updateLiveWidgetsOnly() {
        const tpsEl = document.getElementById('lmm-k-tps');
        const tpsSub = document.getElementById('lmm-k-tps-sub');
        const tokEl = document.getElementById('lmm-k-tok');
        const tokSub = document.getElementById('lmm-k-tok-sub');
        const tokBar = document.getElementById('lmm-k-tok-bar');
        const ttftEl = document.getElementById('lmm-k-ttft');
        const outEl = document.getElementById('lmm-ausgabe');
        if (tpsEl) tpsEl.textContent = z1(st.liveTps);
        if (tpsSub) tpsSub.textContent = st.livePeakTps > 0 ? `Spitze ${z1(st.livePeakTps)} tok/s` : 'live Messung';
        if (tokEl) tokEl.textContent = String(st.liveGen || 0);
        if (tokSub) {
            tokSub.textContent = st.liveThinkChunks > 0
                ? `von max. ${st.maxTokens} · ca. ${st.liveThinkChunks} Thinking`
                : `von max. ${st.maxTokens}`;
        }
        if (tokBar) tokBar.style.width = `${clampPct(((st.liveGen || 0) / Math.max(1, st.maxTokens)) * 100)}%`;
        if (ttftEl) ttftEl.textContent = z2(st.liveTtft);
        if (outEl) renderLiveOutputBox(outEl);
        drawLiveChart();
    }

    async function runLmBackendBenchmark(url, model) {
        if (st.benchRowRunning || st.running) return;
        st.benchRowRunning = true;
        notice(`🚀 Starte 128-Token Benchmark gegen ${url}…`);
        renderLmMonitorCommandCenter(true);
        try {
            const res = await fetch(`${apiBase()}/api/lm-monitor/bench`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url, model: model || null, max_tokens: 128 }),
            });
            const data = await res.json();
            if (res.ok && data.ok) {
                st.benchResults[url] = { ...data, note: 'OK' };
                notice(`✔ Benchmark: ${data.tps ?? '–'} tok/s · TTFT ${data.ttft ?? '–'} s (${data.model})`);
                await pollLmMonitor(true);
            } else {
                st.benchResults[url] = { note: data.error || `HTTP ${res.status}` };
                notice(`⚠ Benchmark fehlgeschlagen: ${data.error || ('HTTP ' + res.status)}`);
            }
        } catch (e) {
            st.benchResults[url] = { note: e.message };
            notice(`⚠ Benchmark-Fehler: ${e.message}`);
        } finally {
            st.benchRowRunning = false;
            renderLmMonitorCommandCenter(true);
        }
    }

    async function benchAllBackends() {
        if (st.benchAllRunning) return;
        const online = st.backends.filter(b => b.online);
        if (!online.length) {
            notice('⚠ Keine lokalen Backends online.');
            return;
        }
        st.benchAllRunning = true;
        renderLmMonitorCommandCenter(true);
        try {
            for (const b of online) {
                notice(`🚀 Benchmark ${b.title || b.name} (${b.active_model || 'Standard'})…`);
                try {
                    const res = await fetch(`${apiBase()}/api/lm-monitor/bench`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ url: b.url, model: b.active_model || null, max_tokens: 128 }),
                    });
                    const data = await res.json();
                    st.benchResults[b.url] = res.ok && data.ok ? { ...data, note: 'OK' } : { note: data.error || 'Fehler' };
                } catch (e) {
                    st.benchResults[b.url] = { note: e.message };
                }
            }
            notice(`✔ Alle ${online.length} Online-Backends benchmarked.`);
            await pollLmMonitor(true);
        } finally {
            st.benchAllRunning = false;
            renderLmMonitorCommandCenter(true);
        }
    }

    async function clearLmMonitorHistory() {
        try {
            await fetch(`${apiBase()}/api/lm-monitor/clear`, { method: 'POST' });
            st.ownRuns = [];
            st.liveOutput = '';
            st.liveReasoning = '';
            st.liveSeries = [];
            notice('🗑️ LM-Monitor-Verlauf geleert.');
            await pollLmMonitor(true);
        } catch (_) {}
    }

    function buildCsvContent(entries) {
        const header = 'timestamp_ms,model,source,prompt_tokens,cached_tokens,cached_estimated,input_neu_tokens,gen_tokens,reasoning_tokens,reasoning_effort,tps,prefill_tps,ttft_s,kv_speedup,duration_s,draft_pct,stop_reason,prompt\n';
        const rows = (entries || []).map(e => {
            const p = e.prompt ?? null;
            const c = e.cached_tokens ?? null;
            const ce = e.cached_estimated ?? null;
            const inputNeu = (p != null && c != null)
                ? Math.max(0, p - c)
                : (p != null && ce != null ? Math.max(0, p - ce) : '');
            return [
                e.t || '',
                `"${String(e.modell || '').replace(/"/g, '""')}"`,
                e.source || '',
                p ?? '',
                c ?? '',
                ce ?? '',
                inputNeu,
                e.gen ?? '',
                e.reasoning_tokens ?? '',
                `"${String(e.reasoning_effort || '').replace(/"/g, '""')}"`,
                e.tps ?? '',
                e.prefill_tps ?? '',
                e.ttft ?? '',
                e.kv_speedup ?? '',
                e.dauer ?? '',
                e.draft ?? '',
                `"${String(e.ende || '').replace(/"/g, '""')}"`,
                `"${String(e.prompt_preview || '').replace(/"/g, '""')}"`,
            ].join(',');
        }).join('\n');
        return header + rows;
    }

    function exportLmMonitorCsv() {
        const entries = (st.history && st.history.entries) || [];
        if (!entries.length) { notice('⚠ Keine Einträge zum Exportieren.'); return; }
        const csv = buildCsvContent(entries);
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `lm_monitor_${st.window}.csv`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1500);
    }

    // ── Canvas Charts (HiDPI DPR + Theme-Aware) ──────────────────────────────
    function prepCanvas(id, heightPx) {
        const c = document.getElementById(id);
        if (!c || typeof c.getContext !== 'function') return null;
        const dpr = Math.max(1, Math.min(3, Number(global.devicePixelRatio) || 1));
        const cssW = Math.max(260, Math.floor(c.clientWidth || 640));
        const cssH = Math.max(80, Math.floor(heightPx || c.clientHeight || 160));
        const targetW = Math.round(cssW * dpr);
        const targetH = Math.round(cssH * dpr);
        if (c.width !== targetW) c.width = targetW;
        if (c.height !== targetH) c.height = targetH;
        const ctx = c.getContext('2d');
        if (!ctx) return null;
        if (typeof ctx.setTransform === 'function') ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, cssW, cssH);
        return { ctx, w: cssW, h: cssH, pal: getChartPalette() };
    }
    function emptyChart(ctx, w, h, text, pal) {
        ctx.fillStyle = (pal && pal.text) || '#64748b';
        ctx.font = '12px sans-serif';
        ctx.textAlign = 'left';
        ctx.fillText(text || 'Warte auf Daten…', 14, h / 2);
    }

    function drawBucketsCombo(canvasId, items, barKey, lineKey, barColor, lineColor) {
        const g = prepCanvas(canvasId, 165);
        if (!g) return;
        const { ctx, w, h, pal } = g;
        if (!items || !items.length) return emptyChart(ctx, w, h, 'Noch keine Buckets im Zeitraum', pal);
        const maxBar = Math.max(...items.map(x => Number(x[barKey] || 0)), 1);
        const maxLine = Math.max(...items.map(x => Number(x[lineKey] || 0)), 1);
        const padL = 46, padR = 42, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);

        ctx.strokeStyle = pal.grid;
        ctx.fillStyle = pal.text;
        ctx.font = '10px monospace';
        ctx.textAlign = 'left';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(fmtZahl(f * maxBar), 4, y + 3);
            ctx.fillText((f * maxLine).toFixed(maxLine < 10 ? 1 : 0), w - padR + 4, y + 3);
        });

        const bw = Math.max(3, Math.floor(pw / items.length) - 2);
        ctx.fillStyle = barColor;
        items.forEach((p, i) => {
            const v = Number(p[barKey] || 0);
            if (v <= 0) return;
            const x = padL + (i / Math.max(items.length, 1)) * pw;
            const bh = Math.max(2, (v / maxBar) * ph * 0.9);
            ctx.fillRect(x, padT + ph - bh, bw, bh);
        });

        ctx.beginPath();
        let started = false;
        items.forEach((p, i) => {
            const v = Number(p[lineKey] || 0);
            if (v <= 0) return;
            const x = padL + ((i + 0.5) / Math.max(items.length, 1)) * pw;
            const y = padT + (1 - v / maxLine) * ph;
            if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
        });
        ctx.strokeStyle = lineColor;
        ctx.lineWidth = 2;
        ctx.stroke();
    }

    function drawSingleLineChart(canvasId, pts, valueKey, color, withMovingAvg, refValue) {
        const g = prepCanvas(canvasId, 160);
        if (!g) return;
        const { ctx, w, h, pal } = g;
        const clean = (pts || []).filter(p => Number(p[valueKey]) > 0);
        if (!clean.length) return emptyChart(ctx, w, h, 'Keine Werte im Fenster', pal);
        const vals = clean.map(p => Number(p[valueKey]));
        const refNum = Number(refValue);
        const hasRef = refValue != null && Number.isFinite(refNum) && refNum > 0;
        const maxV = Math.max(...vals, hasRef ? refNum : 0, 1) * 1.1;
        const padL = 44, padR = 12, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);

        ctx.strokeStyle = pal.grid;
        ctx.fillStyle = pal.text;
        ctx.font = '10px monospace';
        ctx.textAlign = 'left';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText((f * maxV).toFixed(maxV < 10 ? 1 : 0), 4, y + 3);
        });

        // Gestrichelte Kalt-Prefill-Referenzlinie (v2.1.0)
        if (hasRef && refNum <= maxV) {
            const ry = padT + (1 - refNum / maxV) * ph;
            ctx.save();
            if (typeof ctx.setLineDash === 'function') ctx.setLineDash([4, 4]);
            ctx.strokeStyle = pal.refLine;
            ctx.lineWidth = 1.2;
            ctx.beginPath();
            ctx.moveTo(padL, ry);
            ctx.lineTo(w - padR, ry);
            ctx.stroke();
            if (typeof ctx.setLineDash === 'function') ctx.setLineDash([]);
            ctx.fillStyle = pal.refText;
            ctx.font = '10px monospace';
            ctx.textAlign = 'right';
            ctx.fillText('Kalt ~' + fmtZahl(refNum), w - padR - 2, Math.max(padT + 10, ry - 4));
            ctx.restore();
        }

        ctx.beginPath();
        vals.forEach((v, i) => {
            const x = padL + (i / Math.max(vals.length - 1, 1)) * pw;
            const y = padT + (1 - v / maxV) * ph;
            if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.strokeStyle = color;
        ctx.lineWidth = 1.6;
        ctx.stroke();

        if (withMovingAvg && vals.length >= 3) {
            ctx.beginPath();
            vals.forEach((_, i) => {
                const slice = vals.slice(Math.max(0, i - 4), i + 1);
                const ma = slice.reduce((a, b) => a + b, 0) / slice.length;
                const x = padL + (i / Math.max(vals.length - 1, 1)) * pw;
                const y = padT + (1 - ma / maxV) * ph;
                if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
            });
            ctx.strokeStyle = pal.accent;
            ctx.lineWidth = 2.2;
            ctx.stroke();
        }
    }

    function drawLiveChart() {
        const g = prepCanvas('lmm-c-live', 200);
        if (!g) return;
        const { ctx, w, h, pal } = g;
        if (st.liveSeries.length > 0) {
            const pts = st.liveSeries;
            const maxV = Math.max(...pts.map(p => Math.max(p.inst || 0, p.avg || 0)), 10);
            const padL = 38, padR = 12, padT = 10, padB = 18;
            const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
            ctx.strokeStyle = pal.grid;
            ctx.fillStyle = pal.text;
            ctx.font = '10px monospace';
            ctx.textAlign = 'left';
            [0, 0.5, 1].forEach(f => {
                const y = padT + (1 - f) * ph;
                ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
                ctx.fillText(String(Math.round(f * maxV)), 4, y + 3);
            });
            const drawLine = (k, col) => {
                ctx.beginPath();
                pts.forEach((p, i) => {
                    const x = padL + (i / Math.max(pts.length - 1, 1)) * pw;
                    const y = padT + (1 - Math.min(maxV, p[k] || 0) / maxV) * ph;
                    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
                });
                ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.stroke();
            };
            drawLine('inst', pal.accent);
            drawLine('avg', pal.purple);
            return;
        }
        const entries = (st.history && st.history.entries) || [];
        const pts = entries.slice(-40).filter(p => (p.tps || 0) > 0);
        if (!pts.length) return emptyChart(ctx, w, h, 'Bereit — klicke „Messung starten“ oder sende eine Chat-Nachricht', pal);
        drawSingleLineChart('lmm-c-live', pts, 'tps', pal.accent, true, null);
    }

    function drawSysChart(sysHist) {
        const g = prepCanvas('lmm-c-sys', 175);
        if (!g) return;
        const { ctx, w, h, pal } = g;
        if (!sysHist || !sysHist.length) return emptyChart(ctx, w, h, 'Sammle GPU/VRAM/CPU/RAM-Verlauf…', pal);
        const padL = 36, padR = 12, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
        ctx.strokeStyle = pal.grid;
        ctx.fillStyle = pal.text;
        ctx.font = '10px monospace';
        ctx.textAlign = 'left';
        [0, 50, 100].forEach(pct => {
            const y = padT + (1 - pct / 100) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(pct + '%', 4, y + 3);
        });
        const series = [
            ['gpu', pal.red],
            ['vram', pal.amber],
            ['cpu', pal.accent],
            ['ram', pal.text],
        ];
        series.forEach(([key, col]) => {
            ctx.beginPath();
            let started = false;
            sysHist.forEach((p, i) => {
                const v = p[key];
                if (v == null || !Number.isFinite(Number(v))) { started = false; return; }
                const x = padL + (i / Math.max(sysHist.length - 1, 1)) * pw;
                const y = padT + (1 - Math.max(0, Math.min(100, Number(v))) / 100) * ph;
                if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
            });
            if (started) {
                ctx.strokeStyle = col; ctx.lineWidth = 1.8; ctx.stroke();
            }
        });
    }

    function drawPromptScatterChart(pts) {
        const g = prepCanvas('lmm-c-streu', 185);
        if (!g) return;
        const { ctx, w, h, pal } = g;
        const valid = (pts || []).filter(p => (p.prompt_tokens || 0) > 0 && ((p.tps || 0) > 0 || (p.ttft || 0) > 0));
        if (valid.length < 2) return emptyChart(ctx, w, h, 'Braucht mindestens zwei Anfragen mit Prompt-Länge', pal);

        const prompts = valid.map(p => Number(p.prompt_tokens));
        const minP = Math.max(10, Math.min(...prompts) * 0.8);
        const maxP = Math.max(minP * 2, Math.max(...prompts) * 1.3);
        const lo = Math.log10(minP);
        const hi = Math.log10(maxP);
        const maxTps = Math.max(10, Math.ceil(Math.max(...valid.map(p => Number(p.tps || 0)), 1) * 1.15));
        const maxTtft = Math.max(0.5, Math.max(...valid.map(p => Number(p.ttft || 0)), 0.1) * 1.15);
        const padL = 38, padR = 40, padT = 10, padB = 22;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);

        const xLog = v => padL + ((Math.log10(Math.max(10, v)) - lo) / Math.max(0.1, hi - lo)) * pw;
        const yTps = v => padT + (1 - v / maxTps) * ph;
        const yTtft = v => padT + (1 - v / maxTtft) * ph;

        ctx.strokeStyle = pal.grid;
        ctx.font = '10px monospace';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillStyle = pal.text; ctx.textAlign = 'left';
            ctx.fillText(String(Math.round(f * maxTps)), 4, y + 3);
            ctx.fillStyle = pal.amber; ctx.textAlign = 'left';
            const tv = f * maxTtft;
            ctx.fillText((tv >= 100 ? Math.round(tv) : tv.toFixed(1)) + 's', w - padR + 4, y + 3);
        });

        // TTFT-Trendlinie (sortiert nach Prompt-Länge)
        const byPrompt = valid.filter(p => (p.ttft || 0) > 0).slice().sort((a, b) => a.prompt_tokens - b.prompt_tokens);
        if (byPrompt.length >= 2) {
            ctx.beginPath();
            byPrompt.forEach((p, i) => {
                const px = xLog(p.prompt_tokens), py = yTtft(p.ttft);
                if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
            });
            ctx.strokeStyle = pal.amber;
            ctx.lineWidth = 1.4;
            ctx.stroke();
        }
        byPrompt.forEach(p => {
            ctx.fillStyle = pal.amber;
            ctx.beginPath(); ctx.arc(xLog(p.prompt_tokens), yTtft(p.ttft), 2.5, 0, Math.PI * 2); ctx.fill();
        });

        valid.forEach(p => {
            if ((p.tps || 0) <= 0) return;
            ctx.fillStyle = (p.source === 'monitor' || p.source === 'bench') ? pal.green : pal.purple;
            ctx.beginPath(); ctx.arc(xLog(p.prompt_tokens), yTps(p.tps), 3.8, 0, Math.PI * 2); ctx.fill();
        });

        // Logarithmische X-Achsen-Ticks (100, 1k, 10k, 100k)
        ctx.fillStyle = pal.text;
        ctx.font = '10px monospace';
        ctx.textAlign = 'center';
        for (let exp = Math.ceil(lo); exp <= Math.floor(hi); exp++) {
            const val = Math.pow(10, exp);
            const lbl = val >= 1000 ? (val / 1000) + 'k' : String(val);
            ctx.fillText(lbl, xLog(val), h - 6);
        }
        ctx.textAlign = 'right';
        ctx.fillText('Prompt (log)', w - padR, h - 6);
    }

    function drawRunsHistoryChart(entries) {
        const g = prepCanvas('lmm-c-verlauf', 185);
        if (!g) return;
        const { ctx, w, h, pal } = g;
        const pts = (entries || []).slice(-80);
        if (!pts.length) return emptyChart(ctx, w, h, 'Noch keine Läufe erfasst', pal);
        const maxTps = Math.max(...pts.map(p => p.tps || 0), 1);
        const maxTtft = Math.max(...pts.map(p => p.ttft || 0), 0.1);
        const padL = 38, padR = 38, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
        ctx.strokeStyle = pal.grid;
        ctx.fillStyle = pal.text;
        ctx.font = '10px monospace';
        ctx.textAlign = 'left';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(String(Math.round(f * maxTps)), 4, y + 3);
            ctx.fillText((f * maxTtft).toFixed(1) + 's', w - padR + 3, y + 3);
        });
        const bw = Math.max(3, Math.floor(pw / pts.length) - 1);
        pts.forEach((p, i) => {
            const x = padL + (i / Math.max(pts.length, 1)) * pw;
            const v = p.tps || 0;
            if (v > 0) {
                const bh = Math.max(2, (v / maxTps) * ph);
                ctx.fillStyle = (p.source === 'monitor' || p.source === 'bench') ? 'rgba(63,185,80,0.75)' : 'rgba(163,113,247,0.72)';
                ctx.fillRect(x, padT + ph - bh, bw, bh);
            }
        });
        ctx.beginPath();
        let started = false;
        pts.forEach((p, i) => {
            if (p.ttft == null) { started = false; return; }
            const x = padL + ((i + 0.5) / Math.max(pts.length, 1)) * pw;
            const y = padT + (1 - p.ttft / maxTtft) * ph;
            if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
        });
        if (started) { ctx.strokeStyle = pal.amber; ctx.lineWidth = 1.6; ctx.stroke(); }
    }

    function renderLmMonitorCommandCenter(forceRender) {
        const pane = document.getElementById('cc-content-pane');
        if (!pane) return;
        if (!st.monitor) {
            pane.innerHTML = '<div style="color:var(--text-secondary); padding:2rem; text-align:center;">Lade Live-Daten von LM Monitor…</div>';
            pollLmMonitor(true);
            return;
        }
        // Fokussierte Toolbar-Inputs/-Selects beim 2s-Polling niemals überschreiben
        if (!forceRender && document.activeElement && FOCUS_GUARD_IDS.includes(document.activeElement.id)) {
            return;
        }
        // Vor dem Re-Render ggf. geänderte, bereits geblurrte Toolbar-Werte aus dem DOM sichern
        if (document.getElementById('lmm-maxtok') || document.getElementById('lmm-temp') || document.getElementById('lmm-custom-prompt')) {
            readControlInputs();
        }

        const m = st.monitor || {};
        const gpu = m.gpu || {};
        const sys = m.system || {};
        const hist = st.history || {};
        const stats = hist.stats || {};
        const entries = Array.isArray(hist.entries) ? hist.entries : [];
        const chartPts = Array.isArray(hist.chart_points) ? hist.chart_points : [];
        const buckets = Array.isArray(hist.buckets) ? hist.buckets : [];
        const perModel = Array.isArray(hist.per_model) ? hist.per_model : [];
        const modelsDetail = Array.isArray(m.models_detail) ? m.models_detail : [];
        const prefills = Array.isArray(m.prefills) ? m.prefills : [];
        const activeReqs = Array.isArray(m.active_requests) ? m.active_requests : [];
        const backends = st.backends || [];
        const lastEntry = entries.length ? entries[entries.length - 1] : {};
        const hasLastRun = Boolean(m.last_run && typeof m.last_run === 'object');
        const lastRun = hasLastRun ? m.last_run : lastEntry;
        const stops = stats.stop_counts || { eos: 0, tools: 0, limit: 0, other: 0 };
        const stopTotal = Math.max(1, (stops.eos || 0) + (stops.tools || 0) + (stops.limit || 0) + (stops.other || 0));

        // Live GPU & Aktivitätsstatus (v2.1.0)
        const srvOnline = m.server_online === true;
        const gpuPctNum = gpu.verfuegbar ? Number(gpu.gpu_prozent || 0) : null;
        const vramUsedGb = gpu.verfuegbar && gpu.vram_gesamt ? (gpu.vram_bytes / 1073741824) : null;
        const vramTotGb = gpu.verfuegbar && gpu.vram_gesamt ? (gpu.vram_gesamt / 1073741824) : null;
        const vramPct = vramTotGb ? clampPct((vramUsedGb / vramTotGb) * 100) : 0;
        const computePct = computeLastAusEngines(gpu.engines);
        const isInferProc = /llama|lms|koboldcpp|ollama|sglang|vllm/i.test(gpu.top_prozess || '');
        const gpuActive = Boolean(gpu.verfuegbar) && isInferProc && (computePct >= 15 || Number(gpu.top_prozent || 0) >= 20);
        const activePrefill = prefills.find(p => Number(p.prozent) < 100) || prefills[0] || null;
        const hasLivePrefill = Boolean(activePrefill && Number(activePrefill.prozent) < 100);
        const isBusy = st.running || gpuActive || Boolean(activePrefill) || activeReqs.length > 0;

        let activityText = 'Aktivität unbekannt';
        if (st.running) {
            activityText = 'Live-Messung läuft…';
        } else if (activePrefill) {
            activityText = `Prefill ${z1(activePrefill.prozent)}% (${shortModel(activePrefill.modell)})` +
                (computePct >= 5 ? ` · ${z1(computePct)}% Compute` : '');
        } else if (gpuActive) {
            const loadVal = computePct >= 15 ? computePct : (gpu.top_prozent || gpu.gpu_prozent);
            const loadLbl = computePct >= 15 ? '% Compute' : '% GPU';
            activityText = `LM Studio rechnet (${z1(loadVal)}${loadLbl})`;
        } else if (activeReqs.length > 0) {
            activityText = `LM Studio aktiv (${activeReqs.length} laufend)`;
        } else if (gpu.verfuegbar || srvOnline) {
            activityText = 'LM Studio im Leerlauf';
        }
        const activityTip = `GPU Top-Prozess: ${gpu.top_prozess || '?'} (${z1(gpu.top_prozent || 0)}%), Compute: ${z1(computePct)}%`;

        const engineParts = Object.entries(gpu.engines || {})
            .filter(([, v]) => Number(v) >= 0.5)
            .sort((a, b) => Number(b[1]) - Number(a[1]))
            .map(([k, v]) => `${k} ${z1(v)}%`)
            .join(', ');
        const gpuSubText = gpu.verfuegbar
            ? ((gpu.top_prozess ? `${gpu.top_prozess} ${z1(gpu.top_prozent)}% / ` : '') + (engineParts || 'Leerlauf'))
            : (gpu.grund || 'keine GPU-Daten');

        const prefillBannerHtml = hasLivePrefill
            ? `<div class="lmm-prefill-bar" id="lmm-prefill-bar">
                <div class="lmm-prefill-head">
                    <span class="lmm-dot is-running"></span>
                    <strong>Live-Prefill: ${esc(shortModel(activePrefill.modell))}</strong>
                    <span class="lmm-prefill-pct">${z1(activePrefill.prozent)}%</span>
                    <span class="lmm-muted">${activePrefill.alter_s != null ? `(${z1(activePrefill.alter_s)} s)` : ''}</span>
                </div>
                <div class="lmm-progress-track"><div class="lmm-progress-fill is-accent" style="width:${clampPct(activePrefill.prozent)}%"></div></div>
            </div>`
            : '';

        const winBtn = (id, lbl) =>
            `<button type="button" class="cc-time-btn ${st.window === id ? 'active' : ''}" data-win-id="${esc(id)}" data-on-click="LmMonitorPanel.setWindow(this.dataset.winId)">${lbl}</button>`;

        const backendOpts = (backends.length ? backends : [{ name: 'lmstudio', title: 'LM Studio', url: m.base_url || 'http://127.0.0.1:1234', online: srvOnline }])
            .map(b => `<option value="${esc(b.url)}" ${b.url === st.selectedBackendUrl ? 'selected' : ''}>${b.online ? '● ' : '○ '}${esc(b.title || b.name)}</option>`)
            .join('');

        const activeBackend = backends.find(b => b.url === st.selectedBackendUrl) || backends[0];
        const loadedSet = new Set(Array.isArray(m.running_models) ? m.running_models : []);
        const modelPool = (activeBackend && Array.isArray(activeBackend.models) && activeBackend.models.length)
            ? activeBackend.models
            : (Array.isArray(m.available_models) && m.available_models.length ? m.available_models : (m.running_models || []));
        const modelOpts = modelPool.length
            ? modelPool.map(id => `<option value="${esc(id)}" ${id === st.selectedModel ? 'selected' : ''}>${loadedSet.has(id) ? '[geladen] ' : ''}${esc(shortModel(id))}</option>`).join('')
            : '<option value="">Kein Modell erkannt</option>';

        // Live KPI values (strictly scoped to current run — no cross-run fallback mixing, no string-prompt NaN!)
        const extractNumericPrompt = (obj) => {
            if (!obj || typeof obj !== 'object') return null;
            if (obj.prompt_tokens != null && Number.isFinite(Number(obj.prompt_tokens))) {
                return Number(obj.prompt_tokens);
            }
            if (typeof obj.prompt === 'number' && Number.isFinite(obj.prompt)) {
                return obj.prompt;
            }
            return null;
        };
        const liveDisplayTps = st.running ? st.liveTps : m.current_tps;
        const liveDisplayGen = st.running ? st.liveGen : (lastRun.gen ?? lastRun.gen_tokens ?? null);
        const liveDisplayReasoning = st.running ? (st.liveThinkChunks > 0 ? st.liveThinkChunks : null) : (lastRun.reasoning_tokens ?? null);
        const liveDisplayTtft = st.running ? st.liveTtft : (lastRun.ttft ?? null);
        const liveDisplayPrompt = st.running ? st.livePrompt : extractNumericPrompt(lastRun);
        const liveDisplayCached = st.running ? st.liveCached : (lastRun.cached_tokens ?? null);
        const liveDisplayCachedEst = st.running ? null : (lastRun.cached_estimated ?? null);
        const liveDisplaySpeedup = st.running ? null : (lastRun.kv_speedup ?? null);
        const liveDisplayTotalTok = lastRun.total_tokens ?? null;
        const liveDisplayDraft = st.running ? st.liveDraft : (lastRun.draft ?? null);
        const liveDisplayPrefillTps = lastRun.prefill_tps ?? (
            liveDisplayPrompt != null && liveDisplayPrompt > 0 && lastRun.ttft != null && Number(lastRun.ttft) > 0.005
                ? (liveDisplayPrompt / Number(lastRun.ttft))
                : null
        );

        let liveGenSub = `von max. ${st.maxTokens}`;
        if (st.running) {
            liveGenSub = st.liveThinkChunks > 0
                ? `von max. ${st.maxTokens} · ca. ${st.liveThinkChunks} Thinking`
                : `von max. ${st.maxTokens}`;
        } else if (liveDisplayReasoning != null && Number(liveDisplayReasoning) > 0 && Number(liveDisplayGen) > 0) {
            liveGenSub = `davon ${fmtZahl(liveDisplayReasoning)} Thinking (${Math.round((Number(liveDisplayReasoning) / Number(liveDisplayGen)) * 100)}%)`;
        } else if (liveDisplayGen != null) {
            liveGenSub = 'reiner Output';
        }

        let livePromptSub = lastRun.dauer != null ? `Dauer: ${z2(lastRun.dauer)} s` : '';
        if (liveDisplayCached != null && Number(liveDisplayPrompt) > 0) {
            const spTxt = (liveDisplaySpeedup != null && Number(liveDisplaySpeedup) >= 1.45) ? ` · ${z1(liveDisplaySpeedup)}×` : '';
            const cInfo = `${fmtZahl(liveDisplayCached)} gecacht (${Math.round((Number(liveDisplayCached) / Number(liveDisplayPrompt)) * 100)}%${spTxt})`;
            livePromptSub = liveDisplayTotalTok ? `${cInfo} · gesamt ${fmtZahl(liveDisplayTotalTok)}` : cInfo;
        } else if (liveDisplayCachedEst != null && Number(liveDisplayPrompt) > 0) {
            const spTxt = (liveDisplaySpeedup != null && Number(liveDisplaySpeedup) >= 1.45) ? ` · ${z1(liveDisplaySpeedup)}×` : '';
            const cInfo = `~${fmtZahl(liveDisplayCachedEst)} gecacht (~${Math.round((Number(liveDisplayCachedEst) / Number(liveDisplayPrompt)) * 100)}%${spTxt})`;
            livePromptSub = liveDisplayTotalTok ? `${cInfo} · gesamt ${fmtZahl(liveDisplayTotalTok)}` : cInfo;
        } else if (liveDisplayTotalTok) {
            livePromptSub = `gesamt ${fmtZahl(liveDisplayTotalTok)} Tokens`;
        }

        let liveInputNeuVal = '–';
        let liveInputNeuSub = 'keine Cache-Daten';
        if (liveDisplayPrompt != null && liveDisplayCached != null) {
            const neu = Math.max(0, Math.round(Number(liveDisplayPrompt) - Number(liveDisplayCached)));
            liveInputNeuVal = neu.toLocaleString('de-DE');
            liveInputNeuSub = Number(liveDisplayPrompt) > 0
                ? `ohne Cache (${Math.round((neu / Number(liveDisplayPrompt)) * 100)}% vom Prompt)`
                : 'ohne Cache';
        } else if (liveDisplayPrompt != null && liveDisplayCachedEst != null) {
            const neu = Math.max(0, Math.round(Number(liveDisplayPrompt) - Number(liveDisplayCachedEst)));
            liveInputNeuVal = '~' + neu.toLocaleString('de-DE');
            const spTxt = (liveDisplaySpeedup != null && Number(liveDisplaySpeedup) >= 1.45) ? ` · ${z1(liveDisplaySpeedup)}×` : '';
            liveInputNeuSub = Number(liveDisplayPrompt) > 0
                ? `aus TTFT (~${Math.round((neu / Number(liveDisplayPrompt)) * 100)}%${spTxt})`
                : 'aus TTFT geschätzt';
        }

        // Timeframe cache / thinking / KV-speedup cards (v2.1.0)
        const onlyExactCache = (stats.cached_count || 0) > 0 && !(stats.cache_estimated_count > 0);
        const hasEffCache = (stats.cache_eff_count || 0) > 0;
        let winInputNeuVal = '–', winInputNeuPct = '', winInputNeuSub = 'noch keine Cache-Daten im Fenster', winInputNeuBar = 0;
        let winCacheVal = '–', winCachePct = '', winCacheSub = 'noch keine Cache-Daten im Fenster', winCacheBar = 0;
        let winPromptSub = `Ratio ${z1(stats.prompt_gen_ratio)}:1` + (stats.max_context_tokens ? ` · max ${fmtZahl(stats.max_context_tokens)}` : '');
        if (onlyExactCache) {
            winInputNeuVal = fmtZahl(stats.prompt_new_measured);
            winInputNeuPct = stats.input_new_rate_pct != null ? ` (${z1(stats.input_new_rate_pct)}%)` : '';
            const avgNew = fmtZahl((stats.prompt_new_measured || 0) / Math.max(1, stats.cached_count));
            winInputNeuSub = stats.cached_count === stats.requests
                ? `Ø ${avgNew}/Anfrage · ohne Cache`
                : `Ø ${avgNew}/Lauf (${fmtZahl(stats.cached_count)} mit Cache)`;
            winInputNeuBar = clampPct(stats.input_new_rate_pct || 0);
            winCacheVal = fmtZahl(stats.cached_tokens_sum);
            winCachePct = stats.cache_rate_pct != null ? ` (${z1(stats.cache_rate_pct)}%)` : '';
            winCacheSub = `${fmtZahl(stats.cached_count)} Läufe mit Cache-Daten`;
            winCacheBar = clampPct(stats.cache_rate_pct || 0);
            winPromptSub = `${fmtZahl(stats.prompt_new_measured)} neu + ${fmtZahl(stats.cached_tokens_sum)} gecacht`;
        } else if (hasEffCache) {
            winInputNeuVal = '~' + fmtZahl(stats.prompt_new_eff);
            winInputNeuPct = stats.input_new_eff_rate_pct != null ? ` (~${z1(stats.input_new_eff_rate_pct)}%)` : '';
            const avgNew = fmtZahl((stats.prompt_new_eff || 0) / Math.max(1, stats.cache_eff_count));
            winInputNeuSub = `Ø ~${avgNew}/Anfrage · aus TTFT (~)`;
            winInputNeuBar = clampPct(stats.input_new_eff_rate_pct || 0);
            winCacheVal = '~' + fmtZahl(stats.cache_eff_sum);
            winCachePct = stats.cache_eff_rate_pct != null ? ` (~${z1(stats.cache_eff_rate_pct)}%)` : '';
            winCacheSub = (stats.cached_count || 0) > 0
                ? `${fmtZahl(stats.cached_count)} exakt + ${fmtZahl(stats.cache_estimated_count)} aus TTFT (~)`
                : `aus TTFT geschätzt · ${fmtZahl(stats.kv_hit_count || 0)} Treffer`;
            winCacheBar = clampPct(stats.cache_eff_rate_pct || 0);
            winPromptSub = `~${fmtZahl(stats.prompt_new_eff)} neu + ~${fmtZahl(stats.cache_eff_sum)} gecacht`;
        }

        let kvSpeedupVal = '–', kvSpeedupColor = 'var(--text-secondary)', kvBadgeHtml = '', kvSub = 'noch keine Prefill-Daten im Fenster', kvBar = 0, kvTitle = '';
        if ((stats.kv_hit_count || 0) > 0 && stats.kv_speedup != null) {
            kvSpeedupVal = `${z1(stats.kv_speedup)}×`;
            kvSpeedupColor = 'var(--lmm-green)';
            kvBadgeHtml = `<span class="lmm-kv-badge" id="lmm-f-kv-badge">${onlyExactCache ? 'Hit ' : 'Hit ~'}${Math.round(stats.kv_hit_rate_pct || 0)}%</span>`;
            kvSub = `${fmtLatenzMs(stats.kv_cold_avg_ms)} → ${fmtLatenzMs(stats.kv_warm_avg_ms)} · ${fmtZahl(stats.kv_hit_count)}/${fmtZahl(stats.requests)} Treffer`;
            kvBar = clampPct(stats.kv_hit_rate_pct || 0);
            const tips = [];
            if (stats.kv_speedup_max != null) tips.push(`Spitze: ${z1(stats.kv_speedup_max)}×`);
            if ((stats.kv_time_saved_s || 0) >= 1) tips.push(`${fmtDurationSum(stats.kv_time_saved_s)} Prefill gespart`);
            if (stats.cold_prefill_base_tps != null) tips.push(`Kalt-Basis: ~${fmtZahl(stats.cold_prefill_base_tps)} tok/s`);
            kvTitle = tips.join(' · ');
        } else if ((stats.requests || 0) > 0 && stats.cold_prefill_base_tps != null) {
            kvSpeedupVal = '1.0×';
            kvSub = `0 Cache-Treffer · Kalt ~${fmtZahl(stats.cold_prefill_base_tps)} tok/s`;
            kvTitle = `Kalibrierte Kalt-Prefill-Rate: ~${fmtZahl(stats.cold_prefill_base_tps)} tok/s`;
        }

        const winGenSub = (stats.reasoning_tokens_sum || 0) > 0 && stats.requests
            ? `Ø ${z1((stats.total_gen_tokens || 0) / stats.requests)}/Anf. · ${fmtZahl(stats.answer_tokens_sum)} Antw + ${fmtZahl(stats.reasoning_tokens_sum)} Think`
            : (stats.requests ? `Ø ${z1((stats.total_gen_tokens || 0) / stats.requests)} pro Anfrage · reiner Output` : 'reiner Output');
        const winGenBar = (stats.active_tokens_sum || 0) > 0
            ? clampPct(((stats.total_gen_tokens || 0) / stats.active_tokens_sum) * 100)
            : 0;

        // Tables
        const backendRows = backends.map(b => {
            const res = st.benchResults[b.url] || {};
            const stBadge = b.online
                ? `<span class="lmm-green" style="font-weight:700;">● Online (${esc(b.latency_ms)} ms)</span>`
                : '<span class="lmm-muted">○ Offline</span>';
            const benchBtn = b.online
                ? `<button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.7rem;" ${(st.benchRowRunning || st.benchAllRunning) ? 'disabled' : ''} data-bench-url="${esc(b.url)}" data-bench-model="${esc(b.active_model || '')}" data-on-click="runLmBackendBenchmark(this.dataset.benchUrl, this.dataset.benchModel)">${(st.benchRowRunning || st.benchAllRunning) ? '⏳…' : '🚀 Bench 128 Tok'}</button>`
                : '';
            return `<tr>
                <td style="padding:0.35rem 0.5rem; font-weight:600;">${esc(b.title || b.name)} <span class="lmm-muted" style="font-size:0.68rem;">${esc(b.url)}</span></td>
                <td style="padding:0.35rem 0.5rem;">${stBadge}</td>
                <td style="padding:0.35rem 0.5rem; font-family:monospace; font-size:0.71rem; max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(res.model || b.active_model || '–')}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right; color:var(--accent); font-weight:700;">${res.tps != null ? z1(res.tps) : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${res.ttft != null ? z2(res.ttft) : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${res.gen_tokens ?? '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${res.dauer != null ? z2(res.dauer) : '–'}</td>
                <td style="padding:0.35rem 0.5rem; font-size:0.7rem;" class="lmm-muted">${esc(res.note || '')}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${benchBtn}</td>
            </tr>`;
        }).join('');

        const modelDetailRows = modelsDetail.map(md => {
            const loaded = md.state === 'loaded';
            const ktxGeladen = md.loaded_context_length;
            const ktxMax = md.max_context_length;
            const ctxStr = (ktxGeladen && ktxMax && ktxGeladen < ktxMax)
                ? `${fmtCtxTok(ktxGeladen)} / ${fmtCtxTok(ktxMax)}`
                : (fmtCtxTok(ktxGeladen || ktxMax) || '–');
            const archText = (md.arch || '–') + (md.params ? ` · ${md.params}` : '') + (md.quant ? ` / ${md.quant}` : '');
            const feats = Array.isArray(md.features) ? md.features : [];
            const featHtml = feats.length
                ? feats.map(f => `<span class="lmm-meta-chip">${esc(f)}</span>`).join('')
                : `<span class="lmm-muted">${esc(md.type || '–')}</span>`;
            return `<tr>
                <td style="padding:0.3rem 0.45rem; font-family:monospace; font-size:0.71rem; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(md.id)}">${esc(shortModel(md.id))}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.71rem;">${esc(archText)}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.71rem; text-align:right;">${esc(ctxStr)}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.71rem; text-align:right;">${esc(fmtBytes(md.size_bytes))}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.7rem;">${featHtml}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.7rem; font-weight:${loaded ? '700' : '400'};" class="${loaded ? 'lmm-green' : 'lmm-muted'}">${loaded ? '● geladen' : esc(md.state || 'bereit')}</td>
            </tr>`;
        }).join('');

        const perModelRows = perModel.slice(0, 12).map(pm => `
            <tr>
                <td style="padding:0.35rem 0.5rem; font-family:monospace; font-size:0.71rem; max-width:250px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(pm.model)}">${esc(pm.model)}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${pm.requests}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right; color:var(--accent); font-weight:600;">${pm.avg_tps != null ? z1(pm.avg_tps) + ' tok/s' : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;" class="lmm-purple">${pm.avg_prefill_tps != null ? z1(pm.avg_prefill_tps) + ' tok/s' : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${pm.avg_ttft != null ? z2(pm.avg_ttft) + ' s' : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;" class="lmm-green">${pm.cache_hit_pct != null ? z1(pm.cache_hit_pct) + '%' : '–'}${pm.kv_speedup != null ? ` (${z1(pm.kv_speedup)}×)` : ''}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${(pm.prompt_tokens || 0).toLocaleString('de-DE')} / ${(pm.gen_tokens || 0).toLocaleString('de-DE')}${pm.reasoning_tokens > 0 ? ` <span class="lmm-think-tag">(${fmtZahl(pm.reasoning_tokens)}T)</span>` : ''}</td>
            </tr>`).join('');

        const activeReqRows = activeReqs.map(a => {
            const dt = a.t ? new Date(a.t).toLocaleTimeString('de-DE') : '–';
            const statusText = a.prefill_prozent != null
                ? (Number(a.prefill_prozent) < 100 ? `Prefill ${z1(a.prefill_prozent)}%` : 'generiert…')
                : 'läuft…';
            return `<tr class="lmm-row-running">
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;">#${esc(a.nr)}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.7rem;" class="lmm-muted">${esc(dt)}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.7rem;" class="lmm-muted">${esc(a.quelle || 'lms-log')}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.71rem; max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(a.modell || '')}">${esc(shortModel(a.modell || '?'))}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.7rem; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" class="lmm-muted" title="${esc(a.prompt || '')}">${esc(a.prompt || '–')}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">–</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem; font-weight:700; color:var(--accent);">${esc(statusText)}</td>
            </tr>`;
        }).join('');

        const reqRows = activeReqRows + entries.slice(-40).reverse().map((r, i) => {
            const dt = r.t ? new Date(r.t).toLocaleTimeString('de-DE') : '–';
            const thinkTag = (r.reasoning_tokens != null && Number(r.reasoning_tokens) > 0)
                ? ` <span class="lmm-think-tag" title="${esc('davon ' + r.reasoning_tokens + ' Thinking-Tokens')}">(${esc(fmtZahl(r.reasoning_tokens))}T)</span>`
                : '';
            return `<tr>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;" class="lmm-muted">${entries.length - i}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.7rem;" class="lmm-muted">${esc(dt)}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.7rem;" class="lmm-muted">${esc(r.source || 'lms')}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.71rem; max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(r.modell || '')}">${esc(shortModel(r.modell || '?'))}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.7rem; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" class="lmm-muted" title="${esc(r.prompt_preview || '')}">${esc(r.prompt_preview || '–')}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.prompt ?? '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;" class="lmm-green">${fmtCacheCell(r.cached_tokens, r.prompt, r.cached_estimated, r.kv_speedup)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right; color:var(--accent);">${fmtInputNeuCell(r.prompt, r.cached_tokens, r.cached_estimated)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.gen ?? '–'}${thinkTag}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right; font-weight:700; color:var(--accent);">${r.tps != null ? z1(r.tps) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.ttft != null ? z2(r.ttft) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.dauer != null ? z2(r.dauer) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;" class="lmm-muted">${esc(r.ende || '–')}</td>
            </tr>`;
        }).join('');

        const ownList = (st.ownRuns.length ? st.ownRuns : entries.filter(e => e.source === 'monitor' || e.source === 'bench')).slice(-30).reverse();
        const ownTpsList = ownList.map(r => Number(r.tps)).filter(v => Number.isFinite(v) && v > 0);
        const ownSubText = ownTpsList.length
            ? `Ø ${z1(ownTpsList.reduce((a, b) => a + b, 0) / ownTpsList.length)} / best ${z1(Math.max(...ownTpsList))} / min ${z1(Math.min(...ownTpsList))}`
            : 'eigene Messungen';

        const protoRows = ownList.map((r, i) => {
            const dt = r.t ? new Date(r.t).toLocaleTimeString('de-DE') : '–';
            const thinkTag = (r.reasoning_tokens != null && Number(r.reasoning_tokens) > 0)
                ? ` <span class="lmm-think-tag">(${esc(fmtZahl(r.reasoning_tokens))}T)</span>`
                : '';
            return `<tr>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;" class="lmm-muted">${ownList.length - i}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.7rem;" class="lmm-muted">${esc(dt)}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.71rem;" title="${esc(r.modell || '')}">${esc(shortModel(r.modell || '?'))}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right; font-weight:700;" class="lmm-green">${z1(r.tps)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.peak_tps != null ? z1(r.peak_tps) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${z2(r.ttft)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.prompt ?? '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;" class="lmm-green">${fmtCacheCell(r.cached_tokens, r.prompt, r.cached_estimated, r.kv_speedup)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right; color:var(--accent);">${fmtInputNeuCell(r.prompt, r.cached_tokens, r.cached_estimated)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.gen ?? '–'}${thinkTag}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${z2(r.dauer)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.draft != null ? z1(r.draft) + '%' : '–'}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;">${esc(r.ende || '–')}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;" class="lmm-muted">${esc(r.source || 'monitor')}</td>
            </tr>`;
        }).join('');

        const totalReqSub = activeReqs.length > 0
            ? `${activeReqs.length} laufen gerade`
            : (hasLivePrefill
                ? `Prefill ${z1(activePrefill.prozent)}% (${shortModel(activePrefill.modell).slice(0, 18)})`
                : 'Verkehrsbuch gesamt');

        pane.innerHTML = `
            <div class="cc-header-row" style="flex-wrap:wrap; gap:0.5rem;">
                <div class="cc-breadcrumb" style="display:flex; align-items:center; flex-wrap:wrap; gap:0.55rem;">
                    <span>Command Center &gt; <strong>⚡ LM Studio Monitor</strong></span>
                    <span class="lmm-status-pill">
                        <span class="lmm-dot ${srvOnline ? 'is-ok' : 'is-err'}"></span>
                        <span>${srvOnline ? 'Server aktiv' : 'Server offline'}</span>
                    </span>
                    <span class="lmm-status-pill" id="lmm-activity-pill" title="${esc(activityTip)}">
                        <span class="lmm-dot ${isBusy ? 'is-running' : (srvOnline ? 'is-ok' : 'is-idle')}"></span>
                        <span id="lmm-activity-text">${esc(activityText)}</span>
                    </span>
                    <span class="lmm-muted" style="font-size:0.72rem;">(lms-log: ${esc(m.lms_status || 'aktiv')})</span>
                </div>
                <div style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">
                    <button type="button" class="btn-outline" style="padding:3px 9px; font-size:0.72rem;" data-on-click="exportLmMonitorCsv()">📥 CSV</button>
                    <button type="button" class="btn-outline" style="padding:3px 9px; font-size:0.72rem;" data-on-click="clearLmMonitorHistory()">🗑️ Verlauf leeren</button>
                    ${global.__lmStandaloneWindow ? '' : '<button type="button" class="btn-outline" style="padding:3px 9px; font-size:0.72rem;" data-on-click="HermesNative?.openAuxWindow(\'lm-monitor\')" title="LM Studio Monitor als separates Fenster öffnen">🪟 Eigenes Fenster</button>'}
                </div>
            </div>

            ${prefillBannerHtml}

            <!-- Steuerleiste (v2.1.0 Parität inkl. Reasoning Effort & 65536 max_tokens) -->
            <div class="cc-chart-card" style="margin-bottom:0.85rem; padding:0.75rem 0.9rem;">
                <div style="display:flex; flex-wrap:wrap; gap:0.65rem; align-items:flex-end;">
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Inferenz</label>
                        <select id="lmm-backend" class="input-select" style="font-size:0.76rem; padding:4px 8px; min-width:165px;" data-on-change="LmMonitorPanel.onControlChange('backend')">${backendOpts}</select>
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px; flex:1; min-width:190px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Modell</label>
                        <select id="lmm-modell" class="input-select" style="font-size:0.76rem; padding:4px 8px;" data-on-change="LmMonitorPanel.onControlChange('model')">${modelOpts}</select>
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">max_tokens</label>
                        <input id="lmm-maxtok" type="number" class="input-text" style="width:82px; font-size:0.76rem; padding:4px 7px;" value="${st.maxTokens}" min="8" max="65536" data-on-input="LmMonitorPanel.syncInputs()" data-on-change="LmMonitorPanel.syncInputs()">
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Temp</label>
                        <input id="lmm-temp" type="number" class="input-text" style="width:62px; font-size:0.76rem; padding:4px 7px;" value="${st.temperature}" step="0.1" min="0" max="2" data-on-input="LmMonitorPanel.syncInputs()" data-on-change="LmMonitorPanel.syncInputs()">
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Reasoning</label>
                        <select id="lmm-reasoning" class="input-select" style="font-size:0.76rem; padding:4px 8px; max-width:140px;" data-on-change="LmMonitorPanel.onControlChange('reasoning')">
                            <option value="" ${st.reasoningEffort === '' ? 'selected' : ''}>Standard</option>
                            <option value="off" ${st.reasoningEffort === 'off' ? 'selected' : ''}>aus (off)</option>
                            <option value="low" ${st.reasoningEffort === 'low' ? 'selected' : ''}>niedrig (low)</option>
                            <option value="medium" ${st.reasoningEffort === 'medium' ? 'selected' : ''}>mittel (medium)</option>
                            <option value="high" ${st.reasoningEffort === 'high' ? 'selected' : ''}>hoch (high)</option>
                            <option value="xhigh" ${st.reasoningEffort === 'xhigh' ? 'selected' : ''}>sehr hoch (xhigh)</option>
                        </select>
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Prompt</label>
                        <select id="lmm-preset" class="input-select" style="font-size:0.76rem; padding:4px 8px;" data-on-change="LmMonitorPanel.onControlChange('preset')">
                            <option value="kurz" ${st.preset === 'kurz' ? 'selected' : ''}>kurz – ein Satz</option>
                            <option value="mittel" ${st.preset === 'mittel' ? 'selected' : ''}>mittel – Erklärung</option>
                            <option value="lang" ${st.preset === 'lang' ? 'selected' : ''}>lang – Aufsatz</option>
                            <option value="code" ${st.preset === 'code' ? 'selected' : ''}>Code – Funktion</option>
                            <option value="eigen" ${st.preset === 'eigen' ? 'selected' : ''}>eigener Prompt…</option>
                        </select>
                    </div>
                    <button type="button" class="btn-send" style="padding:5px 12px; font-size:0.78rem; font-weight:700;" ${st.running ? 'disabled' : ''} data-on-click="LmMonitorPanel.startLive()">${st.running ? '⏳ Misst…' : '▶ Messung starten'}</button>
                    <button type="button" class="btn-outline" style="padding:5px 10px; font-size:0.78rem; ${st.running ? 'border-color:#ef4444; color:#f87171;' : ''}" ${st.running ? '' : 'disabled'} data-on-click="LmMonitorPanel.stopLive()">⏹ Stop</button>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Dauerlauf</label>
                        <select id="lmm-loop" class="input-select" style="font-size:0.76rem; padding:4px 8px;" data-on-change="LmMonitorPanel.setLoop(this.value)">
                            <option value="0" ${st.loopSec === 0 ? 'selected' : ''}>aus</option>
                            <option value="10" ${st.loopSec === 10 ? 'selected' : ''}>alle 10 s</option>
                            <option value="30" ${st.loopSec === 30 ? 'selected' : ''}>alle 30 s</option>
                            <option value="60" ${st.loopSec === 60 ? 'selected' : ''}>alle 60 s</option>
                            <option value="300" ${st.loopSec === 300 ? 'selected' : ''}>alle 5 min</option>
                        </select>
                    </div>
                </div>
                ${st.preset === 'eigen' ? `<input id="lmm-custom-prompt" class="input-text" style="width:100%; margin-top:0.5rem; font-size:0.76rem;" placeholder="Eigenen Prompt eingeben…" value="${esc(st.customPrompt)}" data-on-input="LmMonitorPanel.syncInputs()" data-on-change="LmMonitorPanel.syncInputs()">` : ''}
            </div>

            <!-- 12 Live-KPI-Kacheln (v2.1.0) -->
            <div class="cc-stat-cards lmm-kpi-grid" style="margin-bottom:0.85rem;">
                <div class="cc-stat-card">
                    <span class="cc-stat-label">⚡ Geschwindigkeit</span>
                    <span class="cc-stat-value"><span id="lmm-k-tps">${z1(liveDisplayTps)}</span> <small style="font-size:0.72rem;">tok/s</small></span>
                    <span id="lmm-k-tps-sub" class="lmm-kpi-sub">${st.running ? (st.livePeakTps > 0 ? `Spitze ${z1(st.livePeakTps)} tok/s` : 'live Messung') : 'letzter Wert'}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">📈 Mittel letzter Lauf</span>
                    <span class="cc-stat-value">${z1(lastRun.tps)} <small style="font-size:0.72rem;">tok/s</small></span>
                    <span class="lmm-kpi-sub" title="${esc(lastRun.model || lastRun.modell || '')}">${esc(shortModel(lastRun.model || lastRun.modell || '–'))}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🔢 Nur Generiert (Output)</span>
                    <span class="cc-stat-value" id="lmm-k-tok">${liveDisplayGen ?? '–'}</span>
                    <span id="lmm-k-tok-sub" class="lmm-kpi-sub">${esc(liveGenSub)}</span>
                    <div class="lmm-progress-track"><div id="lmm-k-tok-bar" class="lmm-progress-fill is-accent" style="width:${st.running ? clampPct(((liveDisplayGen || 0) / Math.max(1, st.maxTokens)) * 100) : 0}%"></div></div>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">⏱️ Time to First Token</span>
                    <span class="cc-stat-value"><span id="lmm-k-ttft">${z2(liveDisplayTtft)}</span> <small style="font-size:0.72rem;">s</small></span>
                    <span class="lmm-kpi-sub">Prefill: ${z1(liveDisplayPrefillTps)} tok/s${lastRun.ende ? ` · ${esc(lastRun.ende)}` : ''}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">📥 Prompt gesamt</span>
                    <span class="cc-stat-value">${liveDisplayPrompt != null ? Number(liveDisplayPrompt).toLocaleString('de-DE') : '–'}</span>
                    <span class="lmm-kpi-sub">${esc(livePromptSub)}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">✨ Reine Input-Tokens</span>
                    <span class="cc-stat-value" style="color:var(--accent);" id="lmm-k-input-neu">${esc(liveInputNeuVal)}</span>
                    <span class="lmm-kpi-sub" id="lmm-k-input-neu-sub">${esc(liveInputNeuSub)}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🎯 Draft-Trefferquote</span>
                    <span class="cc-stat-value">${liveDisplayDraft != null ? z1(liveDisplayDraft) : '–'} <small style="font-size:0.72rem;">%</small></span>
                    <span class="lmm-kpi-sub">${liveDisplayDraft != null ? 'Speculative Decoding' : 'kein Draft-Modell aktiv'}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🎮 GPU-Last</span>
                    <span class="cc-stat-value">${gpuPctNum != null ? z1(gpuPctNum) + ' %' : '–'}</span>
                    <span class="lmm-kpi-sub" title="${esc(gpuSubText)}">${esc(gpuSubText)}</span>
                    <div class="lmm-progress-track"><div class="lmm-progress-fill is-red" style="width:${gpuPctNum != null ? clampPct(gpuPctNum) : 0}%"></div></div>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">💾 VRAM belegt</span>
                    <span class="cc-stat-value" style="font-size:1.2rem;">${vramUsedGb != null ? vramUsedGb.toFixed(1) + ' / ' + vramTotGb.toFixed(0) + ' GB' : '–'}</span>
                    <span class="lmm-kpi-sub">${vramTotGb ? `${Math.round(vramPct)}% belegt` : ''}</span>
                    <div class="lmm-progress-track"><div class="lmm-progress-fill is-amber" style="width:${vramPct}%"></div></div>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🖥️ CPU / RAM</span>
                    <span class="cc-stat-value" style="font-size:1.15rem;">${sys.cpu_percent != null ? Math.round(sys.cpu_percent) + '% | ' + Math.round(sys.ram_percent || 0) + '%' : '–'}</span>
                    <span class="lmm-kpi-sub">${sys.ram_used_gb != null ? sys.ram_used_gb.toFixed(1) + ' / ' + sys.ram_total_gb.toFixed(0) + ' GB' : ''}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🧪 Läufe gesamt</span>
                    <span class="cc-stat-value">${ownList.length}</span>
                    <span class="lmm-kpi-sub">${esc(ownSubText)}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">📡 Anfragen gesamt</span>
                    <span class="cc-stat-value">${(stats.total_all || stats.requests || 0).toLocaleString('de-DE')}</span>
                    <span class="lmm-kpi-sub">${esc(totalReqSub)}</span>
                </div>
            </div>

            <!-- Gesamt & Ø über Zeitraum (v2.1.0 inkl. Thinking, Reine Input-Tokens, Prompt-Cache & KV-Cache Speedup) -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header" style="flex-wrap:wrap; gap:0.5rem;">
                    <span class="cc-chart-title">📊 GESAMT &amp; Ø ÜBER ZEITRAUM (${(stats.requests || 0).toLocaleString('de-DE')} Anfragen)</span>
                    <div class="cc-time-pills">
                        ${winBtn('5m', '5m')}
                        ${winBtn('1h', '1h')}
                        ${winBtn('24h', '24h')}
                        ${winBtn('vorletzter', 'Vorletzter T')}
                        ${winBtn('3d', '3 T')}
                        ${winBtn('5d', '5 T')}
                        ${winBtn('7d', '7 T')}
                        ${winBtn('30d', '30 T')}
                        ${winBtn('all', 'Alle')}
                    </div>
                </div>
                <div class="cc-stat-cards lmm-kpi-grid" style="margin-bottom:0.75rem;">
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">Ø Tempo (gewichtet)</span>
                        <span class="cc-stat-value" style="font-size:1.25rem;">${z1(stats.avg_tps_weighted)} <small>t/s</small></span>
                        <span class="lmm-kpi-sub">${stats.tpot_ms ? `${z1(stats.tpot_ms)} ms/Tok · ` : ''}P50 ${z1(stats.p50_tps)}</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">Ø pro Lauf (einfach)</span>
                        <span class="cc-stat-value" style="font-size:1.25rem;">${z1(stats.avg_tps)} <small>t/s</small></span>
                        <span class="lmm-kpi-sub">min ${z1(stats.min_tps)} · max ${z1(stats.max_tps)}</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">Ø Prefill (gew. / einf.)</span>
                        <span class="cc-stat-value" style="font-size:1.2rem;">${z1(stats.avg_prefill_weighted)} <small>t/s</small></span>
                        <span class="lmm-kpi-sub">einfach ${z1(stats.avg_prefill_tps)} t/s</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">Ø TTFT / P95 Latenz</span>
                        <span class="cc-stat-value" style="font-size:1.2rem;">${z2(stats.avg_ttft)} <small>s</small></span>
                        <span class="lmm-kpi-sub">P50 ${z2(stats.p50_ttft)} s · P95 ${z2(stats.p95_ttft)} s / ${z1(stats.p95_tps)} t/s</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">Ø Dauer / Rechenzeit</span>
                        <span class="cc-stat-value" style="font-size:1.2rem;">${z2(stats.avg_dauer)} <small>s</small></span>
                        <span class="lmm-kpi-sub">Gesamt ${esc(fmtDurationSum(stats.total_compute_secs))}</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">✨ Reine Input-Tokens</span>
                        <span class="cc-stat-value" style="font-size:1.2rem; color:var(--accent);">${esc(winInputNeuVal)}<small style="font-size:0.7rem; color:var(--text-secondary);">${esc(winInputNeuPct)}</small></span>
                        <span class="lmm-kpi-sub">${esc(winInputNeuSub)}</span>
                        <div class="lmm-progress-track"><div class="lmm-progress-fill is-accent" style="width:${winInputNeuBar}%"></div></div>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">🔢 Nur Generiert (Output)</span>
                        <span class="cc-stat-value lmm-purple" style="font-size:1.2rem;">${esc(fmtZahl(stats.total_gen_tokens))}</span>
                        <span class="lmm-kpi-sub">${esc(winGenSub)}</span>
                        <div class="lmm-progress-track"><div class="lmm-progress-fill is-purple" style="width:${winGenBar}%"></div></div>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">🧠 Thinking-Tokens</span>
                        <span class="cc-stat-value lmm-purple" style="font-size:1.2rem;">${stats.reasoning_count ? esc(fmtZahl(stats.reasoning_tokens_sum)) : '–'}<small style="font-size:0.7rem; color:var(--text-secondary);">${stats.reasoning_rate_pct != null ? ` (${z1(stats.reasoning_rate_pct)}%)` : ''}</small></span>
                        <span class="lmm-kpi-sub">${stats.reasoning_count ? `${fmtZahl(stats.reasoning_count)} Läufe mit Reasoning` : 'noch keine Thinking-Daten'}</span>
                        <div class="lmm-progress-track"><div class="lmm-progress-fill is-purple" style="width:${clampPct(stats.reasoning_rate_pct || 0)}%"></div></div>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">♻️ Prompt-Cache</span>
                        <span class="cc-stat-value" style="font-size:1.2rem;">${esc(winCacheVal)}<small style="font-size:0.7rem; color:var(--text-secondary);">${esc(winCachePct)}</small></span>
                        <span class="lmm-kpi-sub">${esc(winCacheSub)}</span>
                        <div class="lmm-progress-track"><div class="lmm-progress-fill is-green" style="width:${winCacheBar}%"></div></div>
                    </div>
                    <div class="cc-stat-card" id="lmm-kachel-kv-speedup" title="${esc(kvTitle)}">
                        <span class="cc-stat-label">🚀 KV-Cache Speedup</span>
                        <span class="cc-stat-value" style="font-size:1.2rem; display:flex; align-items:baseline; gap:6px; flex-wrap:wrap;">
                            <span id="lmm-f-kv-speedup" style="color:${kvSpeedupColor};">${esc(kvSpeedupVal)}</span>
                            ${kvBadgeHtml}
                        </span>
                        <span class="lmm-kpi-sub" id="lmm-f-kv-neben">${esc(kvSub)}</span>
                        <div class="lmm-progress-track"><div class="lmm-progress-fill is-green" style="width:${kvBar}%"></div></div>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">📥 Prompt gesamt · Ratio</span>
                        <span class="cc-stat-value" style="font-size:1.15rem;">${esc(fmtZahl(stats.total_prompt_tokens))}</span>
                        <span class="lmm-kpi-sub">${esc(winPromptSub)}</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">🎯 Draft · Cloud-Ersparnis</span>
                        <span class="cc-stat-value" style="font-size:1.15rem;">${stats.avg_draft != null ? z1(stats.avg_draft) + '%' : '–'}</span>
                        <span class="lmm-kpi-sub">~${(stats.saved_eur || 0).toFixed(2)} € gespart${stats.draft_count ? ` · ${fmtZahl(stats.draft_count)} Draft` : ' (GPT-4o Äq.)'}</span>
                    </div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">🏁 Stop-Gründe (EOS·Tools·Lim)</span>
                        <span class="cc-stat-value" style="font-size:1.15rem;"><span class="lmm-green">${stops.eos}</span> / <span style="color:var(--accent);">${stops.tools}</span> / <span class="lmm-red">${stops.limit}</span></span>
                        <div class="lmm-progress-track" style="display:flex;">
                            <span style="width:${clampPct((stops.eos / stopTotal) * 100)}%; background:var(--lmm-green);"></span>
                            <span style="width:${clampPct((stops.tools / stopTotal) * 100)}%; background:var(--accent);"></span>
                            <span style="width:${clampPct((stops.limit / stopTotal) * 100)}%; background:var(--lmm-red);"></span>
                            <span style="width:${clampPct((stops.other / stopTotal) * 100)}%; background:#64748b;"></span>
                        </div>
                    </div>
                </div>
                <canvas id="lmm-c-fenster" height="165" style="width:100%; height:165px; display:block;"></canvas>
                <div style="font-size:0.68rem; color:var(--text-secondary); margin:3px 0 10px;">🟩 Tokens generiert je Bucket (links) · 🟦 Ø Decode tok/s je Bucket (rechts)</div>
                <canvas id="lmm-c-prefill" height="165" style="width:100%; height:165px; display:block;"></canvas>
                <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟪 Prefill-Rate tok/s je Bucket (links) · 🟨 TTFT-Summe je Bucket in s (rechts)</div>
            </div>

            <!-- Langzeit-Verlauf je Anfrage (3 Charts inkl. Kalt-Prefill-Basislinie) -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">📈 LANGZEIT-VERLAUF JE ANFRAGE</span></div>
                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(260px, 1fr)); gap:0.85rem;">
                    <div><canvas id="lmm-c-lz-tps" height="160" style="width:100%; height:160px; display:block;"></canvas><div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟩 Decode tok/s · 🟦 Gleitender Ø (5)</div></div>
                    <div><canvas id="lmm-c-lz-prefill" height="160" style="width:100%; height:160px; display:block;"></canvas><div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟪 Prefill tok/s je Anfrage${stats.cold_prefill_base_tps ? ` · 🟨 Kalt-Basis ~${fmtZahl(stats.cold_prefill_base_tps)} tok/s` : ''}</div></div>
                    <div><canvas id="lmm-c-lz-ttft" height="160" style="width:100%; height:160px; display:block;"></canvas><div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟨 TTFT (s) je Anfrage</div></div>
                </div>
            </div>

            <!-- Live Generierungsgeschwindigkeit + Modell-Ausgabe (mit <think>-Trennung) -->
            <div class="lmm-live-split" style="margin-bottom:0.9rem;">
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">⚡ GENERIERUNGSGESCHWINDIGKEIT (${st.running ? 'LIVE' : 'AKTUELLER VERLAUF'})</span></div>
                    <canvas id="lmm-c-live" height="200" style="width:100%; height:200px; display:block;"></canvas>
                    <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟦 Momentan (0,5 s Fenster) · 🟪 Durchschnitt seit erstem Token</div>
                </div>
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">📝 AUSGABE DES MODELLS</span></div>
                    <div id="lmm-ausgabe" class="lmm-output"></div>
                </div>
            </div>

            <!-- Systemlast über die Zeit -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">🖥️ SYSTEMLAST ÜBER DIE ZEIT</span><span style="font-size:0.7rem; color:var(--text-secondary);">${esc(gpu.geraet || '')}</span></div>
                <canvas id="lmm-c-sys" height="175" style="width:100%; height:175px; display:block;"></canvas>
                <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟥 GPU-Last % · 🟨 VRAM % · 🟦 CPU % · ⬜ RAM %</div>
            </div>

            <!-- Tempo nach Prompt-Länge (log X) + Verlauf über alle Läufe + Modelle -->
            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(290px, 1fr)); gap:0.85rem; margin-bottom:0.9rem;">
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">🎯 TEMPO NACH PROMPT-LÄNGE (LOG)</span></div>
                    <canvas id="lmm-c-streu" height="185" style="width:100%; height:185px; display:block;"></canvas>
                    <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟩 Test-tok/s · 🟪 Mitgelesen · 🟨 TTFT (s)</div>
                </div>
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">📊 VERLAUF ÜBER ALLE LÄUFE</span></div>
                    <canvas id="lmm-c-verlauf" height="185" style="width:100%; height:185px; display:block;"></canvas>
                    <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟩 Eigener Lauf · 🟪 Client-Anfrage · 🟨 TTFT (s)</div>
                </div>
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">🧠 MODELLE AUF BACKEND (${modelsDetail.length})</span></div>
                    <div style="overflow:auto; max-height:220px;">
                        <table style="width:100%; border-collapse:collapse; font-size:0.72rem;">
                            <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                                <th style="padding:0.3rem 0.45rem;">Modell</th><th style="padding:0.3rem 0.45rem;">Arch / Quant</th><th style="padding:0.3rem 0.45rem; text-align:right;">Kontext</th><th style="padding:0.3rem 0.45rem; text-align:right;">Größe</th><th style="padding:0.3rem 0.45rem;">Einstellungen</th><th style="padding:0.3rem 0.45rem;">Status</th>
                            </tr></thead>
                            <tbody>${modelDetailRows || '<tr><td colspan="6" style="padding:0.5rem; color:var(--text-secondary);">Keine Modelle gemeldet.</td></tr>'}</tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Backends Benchmark -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header">
                    <span class="cc-chart-title">🔌 BENCHMARK – BACKENDS GEGENEINANDER</span>
                    <button type="button" class="btn-outline" style="padding:3px 10px; font-size:0.72rem;" ${st.benchAllRunning ? 'disabled' : ''} data-on-click="LmMonitorPanel.benchAll()">${st.benchAllRunning ? '⏳ Läuft…' : '🚀 Bench alle Online-Backends (128 Tok)'}</button>
                </div>
                <div style="overflow-x:auto;">
                    <table style="width:100%; border-collapse:collapse; font-size:0.74rem;">
                        <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                            <th style="padding:0.35rem 0.5rem;">Backend</th><th style="padding:0.35rem 0.5rem;">Status</th><th style="padding:0.35rem 0.5rem;">Modell</th><th style="padding:0.35rem 0.5rem; text-align:right;">tok/s</th><th style="padding:0.35rem 0.5rem; text-align:right;">TTFT s</th><th style="padding:0.35rem 0.5rem; text-align:right;">Tokens</th><th style="padding:0.35rem 0.5rem; text-align:right;">Dauer s</th><th style="padding:0.35rem 0.5rem;">Hinweis</th><th style="padding:0.35rem 0.5rem; text-align:right;">Aktion</th>
                        </tr></thead>
                        <tbody>${backendRows || '<tr><td colspan="9" style="padding:0.5rem; color:var(--text-secondary);">Prüfe Backends…</td></tr>'}</tbody>
                    </table>
                </div>
            </div>

            <!-- Modelle im Zeitfenster -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">📊 MODELLE IM ZEITFENSTER</span></div>
                <div style="overflow-x:auto;">
                    <table style="width:100%; border-collapse:collapse; font-size:0.74rem;">
                        <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                            <th style="padding:0.35rem 0.5rem;">Modell</th><th style="padding:0.35rem 0.5rem; text-align:right;">Anfragen</th><th style="padding:0.35rem 0.5rem; text-align:right;">Ø Tempo</th><th style="padding:0.35rem 0.5rem; text-align:right;">Ø Prefill</th><th style="padding:0.35rem 0.5rem; text-align:right;">Ø TTFT</th><th style="padding:0.35rem 0.5rem; text-align:right;">Cache / Speedup</th><th style="padding:0.35rem 0.5rem; text-align:right;">Prompt / Gen</th>
                        </tr></thead>
                        <tbody>${perModelRows || '<tr><td colspan="7" style="padding:0.5rem; color:var(--text-secondary);">Noch keine Daten im gewählten Fenster.</td></tr>'}</tbody>
                    </table>
                </div>
            </div>

            <!-- Verkehrsbuch (13 Spalten inkl. Live-Prefill, Cache, Input neu & Thinking-Tag) -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">📡 VERKEHRSBUCH (ALLE CLIENTS, LIVE MITGELESEN)</span></div>
                <div style="overflow:auto; max-height:310px;">
                    <table style="width:100%; border-collapse:collapse; font-size:0.72rem;">
                        <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                            <th style="padding:0.32rem 0.45rem;">#</th><th style="padding:0.32rem 0.45rem;">Zeit</th><th style="padding:0.32rem 0.45rem;">Quelle</th><th style="padding:0.32rem 0.45rem;">Modell</th><th style="padding:0.32rem 0.45rem;">Prompt</th><th style="padding:0.32rem 0.45rem; text-align:right;">Prompt-Tok</th><th style="padding:0.32rem 0.45rem; text-align:right;">Cache</th><th style="padding:0.32rem 0.45rem; text-align:right;">Input neu</th><th style="padding:0.32rem 0.45rem; text-align:right;">Gen. (Out)</th><th style="padding:0.32rem 0.45rem; text-align:right;">tok/s</th><th style="padding:0.32rem 0.45rem; text-align:right;">TTFT s</th><th style="padding:0.32rem 0.45rem; text-align:right;">Dauer s</th><th style="padding:0.32rem 0.45rem;">Status</th>
                        </tr></thead>
                        <tbody>${reqRows || '<tr><td colspan="13" style="padding:0.5rem; color:var(--text-secondary);">Noch keine Anfragen erfasst.</td></tr>'}</tbody>
                    </table>
                </div>
            </div>

            <!-- Messprotokoll (14 Spalten inkl. Spitze, Cache, Input neu & Thinking-Tag) -->
            <div class="cc-chart-card">
                <div class="cc-chart-header"><span class="cc-chart-title">🧪 MESSPROTOKOLL – EIGENE TESTLÄUFE</span></div>
                <div style="overflow:auto; max-height:250px;">
                    <table style="width:100%; border-collapse:collapse; font-size:0.72rem;">
                        <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                            <th style="padding:0.32rem 0.45rem;">#</th><th style="padding:0.32rem 0.45rem;">Zeit</th><th style="padding:0.32rem 0.45rem;">Modell</th><th style="padding:0.32rem 0.45rem; text-align:right;">tok/s</th><th style="padding:0.32rem 0.45rem; text-align:right;">Spitze</th><th style="padding:0.32rem 0.45rem; text-align:right;">TTFT s</th><th style="padding:0.32rem 0.45rem; text-align:right;">Prompt</th><th style="padding:0.32rem 0.45rem; text-align:right;">Cache</th><th style="padding:0.32rem 0.45rem; text-align:right;">Input neu</th><th style="padding:0.32rem 0.45rem; text-align:right;">Gen. (Out)</th><th style="padding:0.32rem 0.45rem; text-align:right;">Dauer s</th><th style="padding:0.32rem 0.45rem; text-align:right;">Draft %</th><th style="padding:0.32rem 0.45rem;">Ende</th><th style="padding:0.32rem 0.45rem;">Herkunft</th>
                        </tr></thead>
                        <tbody>${protoRows || '<tr><td colspan="14" style="padding:0.5rem; color:var(--text-secondary);">Noch keine eigenen Testläufe — klicke „Messung starten“.</td></tr>'}</tbody>
                    </table>
                </div>
            </div>
        `;

        // Live-Ausgabe sicher per textContent / DOM-Nodes rendern (keine unescaped HTML-Injection!)
        renderLiveOutputBox(document.getElementById('lmm-ausgabe'));

        const pal = getChartPalette();
        drawBucketsCombo('lmm-c-fenster', buckets, 'gen', 'avg_tps', 'rgba(63,185,80,0.55)', pal.accent);
        drawBucketsCombo('lmm-c-prefill', buckets, 'prefill_tps', 'ttft_sum', 'rgba(163,113,247,0.55)', pal.amber);
        drawSingleLineChart('lmm-c-lz-tps', chartPts, 'tps', pal.green, true, null);
        drawSingleLineChart('lmm-c-lz-prefill', chartPts, 'prefill_tps', pal.purple, false, stats.cold_prefill_base_tps);
        drawSingleLineChart('lmm-c-lz-ttft', chartPts, 'ttft', pal.amber, false, null);
        drawLiveChart();
        drawSysChart(m.sys_history || []);
        drawPromptScatterChart(chartPts);
        drawRunsHistoryChart(entries);
    }

    global.LmMonitorPanel = {
        startCenterPolling,
        stopCenterPolling,
        setWindow: setLmMonitorWindow,
        pollLmMonitor,
        onControlChange,
        syncInputs: syncControlInputs,
        setLoop: setLoopInterval,
        startLive: startLiveMeasurement,
        stopLive: stopLiveMeasurement,
        benchAll: benchAllBackends,
        runBackendBench: runLmBackendBenchmark,
        clearHistory: clearLmMonitorHistory,
        exportCsv: exportLmMonitorCsv,
        render: renderLmMonitorCommandCenter,
        // Test- & Introspection-Helpers (strictly pure / side-effect scoped)
        _state: st,
        _appendLiveStreamChunk: appendLiveStreamChunk,
        _flushLiveThinkCarry: flushLiveThinkCarry,
        _renderLiveOutputBox: renderLiveOutputBox,
        _buildCsvContent: buildCsvContent,
        _fmtCtxTok: fmtCtxTok,
    };

    // Global aliases used by existing navigation & CSP-safe data-on-* handlers
    global.startCenterPolling = startCenterPolling;
    global.stopCenterPolling = stopCenterPolling;
    global.setLmMonitorWindow = setLmMonitorWindow;
    global.pollLmMonitor = pollLmMonitor;
    global.runLmBackendBenchmark = runLmBackendBenchmark;
    global.clearLmMonitorHistory = clearLmMonitorHistory;
    global.exportLmMonitorCsv = exportLmMonitorCsv;
    global.renderLmMonitorCommandCenter = renderLmMonitorCommandCenter;
})(typeof window !== 'undefined' ? window : globalThis);
