// ── LM Studio Monitor (Vollintegration von C:\AI\lm_monitor) ───────────────
(function (global) {
    'use strict';

    const PRESETS = {
        kurz: 'Antworte in genau einem Satz: Was ist ein Vektorindex?',
        mittel: 'Erklaere in etwa 150 Woertern, wie Retrieval Augmented Generation funktioniert.',
        lang: 'Schreibe einen zusammenhaengenden Aufsatz von mindestens 600 Woertern ueber die Entwicklung lokaler Sprachmodelle, ihre Vorteile gegenueber Cloud-Diensten und die praktischen Grenzen bei begrenztem VRAM.',
        code: 'Schreibe eine Python-Funktion, die eine JSONL-Datei streamend einliest, jede Zeile validiert und fehlerhafte Zeilen mit Zeilennummer protokolliert. Mit Docstring und Typannotationen.',
    };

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
        maxTokens: 256,
        temperature: 0.7,
        preset: 'mittel',
        customPrompt: '',
        liveTokens: [],   // [{ t, tok }]
        liveSeries: [],   // [{ elapsed, inst, avg }]
        liveOutput: '',
        liveTtft: null,
        liveTps: null,
        liveGen: 0,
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
    function fmtBytes(b) {
        const n = Number(b);
        if (!Number.isFinite(n) || n <= 0) return '–';
        if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
        return (n / 1048576).toFixed(0) + ' MB';
    }
    function fmtDurationSum(secs) {
        const s = Math.round(Number(secs || 0));
        if (s < 60) return s + ' s';
        const m = Math.floor(s / 60);
        if (m < 60) return m + ' min ' + (s % 60) + ' s';
        const h = Math.floor(m / 60);
        return h + ' h ' + (m % 60) + ' m';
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
                renderLmMonitorCommandCenter();
            }
        } catch (_) {}
    }

    function readControlInputs() {
        const bEl = document.getElementById('lmm-backend');
        const mEl = document.getElementById('lmm-modell');
        const mtEl = document.getElementById('lmm-maxtok');
        const tpEl = document.getElementById('lmm-temp');
        const prEl = document.getElementById('lmm-preset');
        const cpEl = document.getElementById('lmm-custom-prompt');
        if (bEl) st.selectedBackendUrl = bEl.value;
        if (mEl) st.selectedModel = mEl.value;
        if (mtEl) st.maxTokens = Math.max(8, Math.min(8192, Number(mtEl.value) || 256));
        if (tpEl) st.temperature = Math.max(0, Math.min(2, Number(tpEl.value) || 0.7));
        if (prEl) st.preset = prEl.value || 'mittel';
        if (cpEl) st.customPrompt = cpEl.value || '';
    }

    function onControlChange(kind) {
        const prevBackend = st.selectedBackendUrl;
        readControlInputs();
        if (kind === 'backend' && st.selectedBackendUrl !== prevBackend) {
            const b = st.backends.find(x => x.url === st.selectedBackendUrl);
            if (b && b.active_model) st.selectedModel = b.active_model;
            else if (b && Array.isArray(b.models) && b.models[0]) st.selectedModel = b.models[0];
        }
        renderLmMonitorCommandCenter();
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
        st.liveTtft = null;
        st.liveTps = null;
        st.liveGen = 0;
        renderLmMonitorCommandCenter();

        let firstTokMs = 0;
        try {
            const res = await fetch(`${apiBase()}/api/lm-monitor/bench/stream`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    url,
                    model: st.selectedModel || null,
                    max_tokens: st.maxTokens,
                    temperature: st.temperature,
                    prompt,
                }),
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
                        st.liveGen = payload.tokens || st.liveGen + 1;
                        if (payload.delta) st.liveOutput += payload.delta;
                        if (avg > 0 || inst > 0) {
                            st.liveSeries.push({ elapsed: (now - firstTokMs) / 1000, inst, avg });
                        }
                        if (now - lastDraw > 80) {
                            lastDraw = now;
                            updateLiveWidgetsOnly();
                        }
                    } else if (curEvent === 'done') {
                        st.liveTps = payload.tps ?? st.liveTps;
                        st.liveTtft = payload.ttft ?? st.liveTtft;
                        st.liveGen = payload.gen_tokens ?? st.liveGen;
                        if (payload.output && !st.liveOutput) st.liveOutput = payload.output;
                        st.ownRuns.push({
                            t: Date.now(),
                            modell: payload.model,
                            tps: payload.tps,
                            ttft: payload.ttft,
                            prompt: payload.prompt_tokens,
                            gen: payload.gen_tokens,
                            dauer: payload.dauer,
                            draft: payload.draft,
                            ende: payload.ende || 'stop',
                            source: 'monitor',
                        });
                        notice(`✔ Messung: ${z1(payload.tps)} tok/s · TTFT ${z2(payload.ttft)} s`);
                    } else if (curEvent === 'error') {
                        notice(`⚠ Messung-Fehler: ${payload.error || 'unbekannt'}`);
                    }
                }
            }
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
        }
    }

    function stopLiveMeasurement() {
        if (st.abortCtrl) {
            st.abortCtrl.abort();
        }
    }

    function updateLiveWidgetsOnly() {
        const tpsEl = document.getElementById('lmm-k-tps');
        const tokEl = document.getElementById('lmm-k-tok');
        const ttftEl = document.getElementById('lmm-k-ttft');
        const outEl = document.getElementById('lmm-ausgabe');
        if (tpsEl) tpsEl.textContent = z1(st.liveTps);
        if (tokEl) tokEl.textContent = String(st.liveGen || 0);
        if (ttftEl) ttftEl.textContent = z2(st.liveTtft);
        if (outEl) {
            outEl.textContent = st.liveOutput;
            outEl.scrollTop = outEl.scrollHeight;
        }
        drawLiveChart();
    }

    async function runLmBackendBenchmark(url, model) {
        if (st.benchRowRunning || st.running) return;
        st.benchRowRunning = true;
        notice(`🚀 Starte 128-Token Benchmark gegen ${url}…`);
        renderLmMonitorCommandCenter();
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
            renderLmMonitorCommandCenter();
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
        renderLmMonitorCommandCenter();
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
            renderLmMonitorCommandCenter();
        }
    }

    async function clearLmMonitorHistory() {
        try {
            await fetch(`${apiBase()}/api/lm-monitor/clear`, { method: 'POST' });
            st.ownRuns = [];
            notice('🗑️ LM-Monitor-Verlauf geleert.');
            await pollLmMonitor(true);
        } catch (_) {}
    }

    function exportLmMonitorCsv() {
        const entries = (st.history && st.history.entries) || [];
        if (!entries.length) { notice('⚠ Keine Einträge zum Exportieren.'); return; }
        const header = 'timestamp_ms,model,source,prompt_tokens,gen_tokens,tps,prefill_tps,ttft_s,duration_s,draft_pct,stop_reason,prompt\n';
        const rows = entries.map(e => [
            e.t || '',
            `"${String(e.modell || '').replace(/"/g, '""')}"`,
            e.source || '',
            e.prompt ?? '',
            e.gen ?? '',
            e.tps ?? '',
            e.prefill_tps ?? '',
            e.ttft ?? '',
            e.dauer ?? '',
            e.draft ?? '',
            `"${String(e.ende || '').replace(/"/g, '""')}"`,
            `"${String(e.prompt_preview || '').replace(/"/g, '""')}"`,
        ].join(',')).join('\n');
        const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `lm_monitor_${st.window}.csv`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1500);
    }

    // ── Canvas Charts ────────────────────────────────────────────────────────
    function prepCanvas(id, heightPx) {
        const c = document.getElementById(id);
        if (!c) return null;
        const w = Math.max(260, Math.floor(c.clientWidth || 640));
        if (c.width !== w) c.width = w;
        if (heightPx && c.height !== heightPx) c.height = heightPx;
        const ctx = c.getContext('2d');
        ctx.clearRect(0, 0, c.width, c.height);
        return { ctx, w: c.width, h: c.height };
    }
    function emptyChart(ctx, w, h, text) {
        ctx.fillStyle = '#64748b';
        ctx.font = '12px sans-serif';
        ctx.fillText(text || 'Warte auf Daten…', 14, h / 2);
    }

    function drawBucketsCombo(canvasId, items, barKey, lineKey, barColor, lineColor) {
        const g = prepCanvas(canvasId, 165);
        if (!g) return;
        const { ctx, w, h } = g;
        if (!items || !items.length) return emptyChart(ctx, w, h, 'Noch keine Buckets im Zeitraum');
        const maxBar = Math.max(...items.map(x => Number(x[barKey] || 0)), 1);
        const maxLine = Math.max(...items.map(x => Number(x[lineKey] || 0)), 1);
        const padL = 42, padR = 40, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);

        ctx.strokeStyle = 'rgba(148,163,184,0.18)';
        ctx.fillStyle = '#64748b';
        ctx.font = '10px monospace';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(Math.round(f * maxBar), 4, y + 3);
            ctx.fillText(Math.round(f * maxLine), w - padR + 4, y + 3);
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

    function drawSingleLineChart(canvasId, pts, valueKey, color, withMovingAvg) {
        const g = prepCanvas(canvasId, 160);
        if (!g) return;
        const { ctx, w, h } = g;
        const clean = (pts || []).filter(p => Number(p[valueKey]) > 0);
        if (!clean.length) return emptyChart(ctx, w, h, 'Keine Werte im Fenster');
        const vals = clean.map(p => Number(p[valueKey]));
        const maxV = Math.max(...vals, 1);
        const padL = 40, padR = 12, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);

        ctx.strokeStyle = 'rgba(148,163,184,0.18)';
        ctx.fillStyle = '#64748b';
        ctx.font = '10px monospace';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText((f * maxV).toFixed(maxV < 10 ? 1 : 0), 4, y + 3);
        });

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
            ctx.strokeStyle = '#38bdf8';
            ctx.lineWidth = 2.2;
            ctx.stroke();
        }
    }

    function drawLiveChart() {
        const g = prepCanvas('lmm-c-live', 200);
        if (!g) return;
        const { ctx, w, h } = g;
        if (st.liveSeries.length > 0) {
            const pts = st.liveSeries;
            const maxV = Math.max(...pts.map(p => Math.max(p.inst || 0, p.avg || 0)), 10);
            const padL = 38, padR = 12, padT = 10, padB = 18;
            const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
            ctx.strokeStyle = 'rgba(148,163,184,0.18)';
            ctx.fillStyle = '#64748b';
            ctx.font = '10px monospace';
            [0, 0.5, 1].forEach(f => {
                const y = padT + (1 - f) * ph;
                ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
                ctx.fillText(Math.round(f * maxV), 4, y + 3);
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
            drawLine('inst', '#4aa3ff');
            drawLine('avg', '#a371f7');
            return;
        }
        // Fallback: latest requests sparkline when idle
        const entries = (st.history && st.history.entries) || [];
        const pts = entries.slice(-40).filter(p => (p.tps || 0) > 0);
        if (!pts.length) return emptyChart(ctx, w, h, 'Bereit — klicke „Messung starten“ oder sende eine Chat-Nachricht');
        drawSingleLineChart('lmm-c-live', pts, 'tps', '#4aa3ff', true);
    }

    function drawSysChart(sysHist) {
        const g = prepCanvas('lmm-c-sys', 175);
        if (!g) return;
        const { ctx, w, h } = g;
        if (!sysHist || !sysHist.length) return emptyChart(ctx, w, h, 'Sammle GPU/VRAM/CPU/RAM-Verlauf…');
        const padL = 36, padR = 12, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
        ctx.strokeStyle = 'rgba(148,163,184,0.18)';
        ctx.fillStyle = '#64748b';
        ctx.font = '10px monospace';
        [0, 50, 100].forEach(pct => {
            const y = padT + (1 - pct / 100) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(pct + '%', 4, y + 3);
        });
        const series = [
            ['gpu', '#f85149'],
            ['vram', '#d29922'],
            ['cpu', '#4aa3ff'],
            ['ram', '#94a3b8'],
        ];
        series.forEach(([key, col]) => {
            ctx.beginPath();
            let started = false;
            sysHist.forEach((p, i) => {
                const v = p[key];
                if (v == null || !Number.isFinite(Number(v))) return;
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
        const { ctx, w, h } = g;
        const valid = (pts || []).filter(p => (p.prompt_tokens || 0) > 0 && ((p.tps || 0) > 0 || (p.ttft || 0) > 0));
        if (!valid.length) return emptyChart(ctx, w, h, 'Noch keine Prompt-Daten im Fenster');
        const maxP = Math.max(...valid.map(p => p.prompt_tokens || 0), 1);
        const maxTps = Math.max(...valid.map(p => p.tps || 0), 1);
        const maxTtft = Math.max(...valid.map(p => p.ttft || 0), 0.1);
        const padL = 38, padR = 38, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
        ctx.strokeStyle = 'rgba(148,163,184,0.18)';
        ctx.fillStyle = '#64748b';
        ctx.font = '10px monospace';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(Math.round(f * maxTps), 4, y + 3);
            ctx.fillText((f * maxTtft).toFixed(1) + 's', w - padR + 3, y + 3);
        });
        valid.forEach(p => {
            const x = padL + ((p.prompt_tokens || 0) / maxP) * pw;
            if ((p.tps || 0) > 0) {
                const y = padT + (1 - p.tps / maxTps) * ph;
                ctx.fillStyle = p.source === 'monitor' || p.source === 'bench' ? '#3fb950' : '#a371f7';
                ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2); ctx.fill();
            }
            if ((p.ttft || 0) > 0) {
                const y2 = padT + (1 - p.ttft / maxTtft) * ph;
                ctx.fillStyle = 'rgba(210,153,34,0.85)';
                ctx.fillRect(x - 1.5, y2 - 1.5, 3, 3);
            }
        });
    }

    function drawRunsHistoryChart(entries) {
        const g = prepCanvas('lmm-c-verlauf', 185);
        if (!g) return;
        const { ctx, w, h } = g;
        const pts = (entries || []).slice(-80);
        if (!pts.length) return emptyChart(ctx, w, h, 'Noch keine Läufe erfasst');
        const maxTps = Math.max(...pts.map(p => p.tps || 0), 1);
        const maxTtft = Math.max(...pts.map(p => p.ttft || 0), 0.1);
        const padL = 38, padR = 38, padT = 10, padB = 18;
        const pw = Math.max(20, w - padL - padR), ph = Math.max(20, h - padT - padB);
        ctx.strokeStyle = 'rgba(148,163,184,0.18)';
        ctx.fillStyle = '#64748b';
        ctx.font = '10px monospace';
        [0, 0.5, 1].forEach(f => {
            const y = padT + (1 - f) * ph;
            ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
            ctx.fillText(Math.round(f * maxTps), 4, y + 3);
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
            if (p.ttft == null) return;
            const x = padL + ((i + 0.5) / Math.max(pts.length, 1)) * pw;
            const y = padT + (1 - p.ttft / maxTtft) * ph;
            if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
        });
        if (started) { ctx.strokeStyle = '#d29922'; ctx.lineWidth = 1.6; ctx.stroke(); }
    }

    function renderLmMonitorCommandCenter() {
        const pane = document.getElementById('cc-content-pane');
        if (!pane) return;
        if (!st.monitor) {
            pane.innerHTML = `<div style="color:var(--text-secondary); padding:2rem; text-align:center;">Lade Live-Daten von LM Monitor…</div>`;
            pollLmMonitor(true);
            return;
        }
        // Don't clobber active custom prompt typing
        if (document.activeElement && ['lmm-custom-prompt', 'lmm-maxtok', 'lmm-temp'].includes(document.activeElement.id)) {
            return;
        }

        const m = st.monitor || {};
        const gpu = m.gpu || {};
        const sys = m.system || {};
        const hist = st.history || {};
        const stats = hist.stats || {};
        const entries = hist.entries || [];
        const chartPts = hist.chart_points || [];
        const buckets = hist.buckets || [];
        const perModel = hist.per_model || [];
        const modelsDetail = Array.isArray(m.models_detail) ? m.models_detail : [];
        const backends = st.backends || [];
        const lastRun = m.last_run || entries[entries.length - 1] || {};
        const stops = stats.stop_counts || { eos: 0, tools: 0, limit: 0, other: 0 };
        const stopTotal = Math.max(1, (stops.eos || 0) + (stops.tools || 0) + (stops.limit || 0) + (stops.other || 0));

        const gpuPctNum = gpu.verfuegbar ? Number(gpu.gpu_prozent || 0) : null;
        const vramUsedGb = gpu.verfuegbar && gpu.vram_gesamt ? (gpu.vram_bytes / 1073741824) : null;
        const vramTotGb = gpu.verfuegbar && gpu.vram_gesamt ? (gpu.vram_gesamt / 1073741824) : null;
        const vramPct = vramTotGb ? Math.min(100, (vramUsedGb / vramTotGb) * 100) : 0;

        const winBtn = (id, lbl) =>
            `<button type="button" class="cc-time-btn ${st.window === id ? 'active' : ''}" data-win-id="${esc(id)}" data-on-click="LmMonitorPanel.setWindow(this.dataset.winId)">${lbl}</button>`;

        const backendOpts = (backends.length ? backends : [{ name: 'lmstudio', title: 'LM Studio', url: m.base_url || 'http://127.0.0.1:1234', online: !!m.server_online }])
            .map(b => `<option value="${esc(b.url)}" ${b.url === st.selectedBackendUrl ? 'selected' : ''}>${b.online ? '● ' : '○ '}${esc(b.title || b.name)}</option>`)
            .join('');

        const activeBackend = backends.find(b => b.url === st.selectedBackendUrl) || backends[0];
        const modelPool = (activeBackend && Array.isArray(activeBackend.models) && activeBackend.models.length)
            ? activeBackend.models
            : (Array.isArray(m.available_models) && m.available_models.length ? m.available_models : (m.running_models || []));
        const modelOpts = modelPool.length
            ? modelPool.map(id => `<option value="${esc(id)}" ${id === st.selectedModel ? 'selected' : ''}>${esc(id)}</option>`).join('')
            : `<option value="">Kein Modell erkannt</option>`;

        const backendRows = backends.map(b => {
            const res = st.benchResults[b.url] || {};
            const stBadge = b.online
                ? `<span style="color:#10b981; font-weight:700;">● Online (${b.latency_ms} ms)</span>`
                : `<span style="color:var(--text-secondary);">○ Offline</span>`;
            const benchBtn = b.online
                ? `<button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.7rem;" ${(st.benchRowRunning || st.benchAllRunning) ? 'disabled' : ''} data-bench-url="${esc(b.url)}" data-bench-model="${esc(b.active_model || '')}" data-on-click="runLmBackendBenchmark(this.dataset.benchUrl, this.dataset.benchModel)">${(st.benchRowRunning || st.benchAllRunning) ? '⏳…' : '🚀 Bench 128 Tok'}</button>`
                : '';
            return `<tr>
                <td style="padding:0.35rem 0.5rem; font-weight:600;">${esc(b.title || b.name)} <span style="font-size:0.68rem; color:var(--text-secondary);">${esc(b.url)}</span></td>
                <td style="padding:0.35rem 0.5rem;">${stBadge}</td>
                <td style="padding:0.35rem 0.5rem; font-family:monospace; font-size:0.71rem; max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(res.model || b.active_model || '–')}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right; color:var(--accent); font-weight:700;">${res.tps != null ? z1(res.tps) : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${res.ttft != null ? z2(res.ttft) : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${res.gen_tokens ?? '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${res.dauer != null ? z2(res.dauer) : '–'}</td>
                <td style="padding:0.35rem 0.5rem; font-size:0.7rem; color:var(--text-secondary);">${esc(res.note || '')}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${benchBtn}</td>
            </tr>`;
        }).join('');

        const fmtCtxTok = (n) => {
            const v = Number(n || 0);
            if (!v) return '';
            return v >= 1048576 ? `${(v / 1048576).toFixed(2).replace(/\.?0+$/, '')}M` : `${Math.round(v / 1024)}k`;
        };
        const modelDetailRows = modelsDetail.map(md => {
            const loaded = md.state === 'loaded';
            const ctxStr = md.loaded_context_length
                ? `${fmtCtxTok(md.loaded_context_length)}${md.max_context_length ? ' / ' + fmtCtxTok(md.max_context_length) : ''}`
                : (md.max_context_length ? fmtCtxTok(md.max_context_length) : '–');
            return `<tr>
                <td style="padding:0.3rem 0.45rem; font-family:monospace; font-size:0.71rem; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(md.id)}">${esc(md.id)}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.71rem;">${esc(md.arch || '–')}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.71rem; text-align:right;">${ctxStr}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.71rem; text-align:right;">${fmtBytes(md.size_bytes)}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.7rem;">${esc(md.quant || md.type || '–')}</td>
                <td style="padding:0.3rem 0.45rem; font-size:0.7rem; color:${loaded ? '#10b981' : 'var(--text-secondary)'}; font-weight:${loaded ? '700' : '400'};">${loaded ? '● geladen' : esc(md.state || 'bereit')}</td>
            </tr>`;
        }).join('');

        const perModelRows = perModel.slice(0, 12).map(pm => `
            <tr>
                <td style="padding:0.35rem 0.5rem; font-family:monospace; font-size:0.71rem; max-width:250px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(pm.model)}">${esc(pm.model)}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${pm.requests}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right; color:var(--accent); font-weight:600;">${pm.avg_tps != null ? z1(pm.avg_tps) + ' tok/s' : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right; color:#a371f7;">${pm.avg_prefill_tps != null ? z1(pm.avg_prefill_tps) + ' tok/s' : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${pm.avg_ttft != null ? z2(pm.avg_ttft) + ' s' : '–'}</td>
                <td style="padding:0.35rem 0.5rem; text-align:right;">${(pm.prompt_tokens || 0).toLocaleString('de-DE')} / ${(pm.gen_tokens || 0).toLocaleString('de-DE')}</td>
            </tr>`).join('');

        const reqRows = entries.slice(-30).reverse().map((r, i) => {
            const dt = r.t ? new Date(r.t).toLocaleTimeString('de-DE') : '–';
            return `<tr>
                <td style="padding:0.32rem 0.45rem; color:var(--text-secondary); font-size:0.68rem;">${entries.length - i}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.7rem; color:var(--text-secondary);">${dt}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.7rem; color:var(--text-secondary);">${esc(r.source || 'lms')}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.71rem; max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(r.modell || '')}">${esc(r.modell || '?')}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.7rem; color:var(--text-secondary); max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(r.prompt_preview || '')}">${esc(r.prompt_preview || '–')}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.prompt ?? '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.gen ?? '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right; font-weight:700; color:var(--accent);">${r.tps != null ? z1(r.tps) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.ttft != null ? z2(r.ttft) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.dauer != null ? z2(r.dauer) : '–'}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem; color:var(--text-secondary);">${esc(r.ende || '–')}</td>
            </tr>`;
        }).join('');

        const ownList = (st.ownRuns.length ? st.ownRuns : entries.filter(e => e.source === 'monitor' || e.source === 'bench')).slice(-20).reverse();
        const protoRows = ownList.map((r, i) => {
            const dt = r.t ? new Date(r.t).toLocaleTimeString('de-DE') : '–';
            return `<tr>
                <td style="padding:0.32rem 0.45rem; color:var(--text-secondary); font-size:0.68rem;">${ownList.length - i}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.7rem; color:var(--text-secondary);">${dt}</td>
                <td style="padding:0.32rem 0.45rem; font-family:monospace; font-size:0.71rem;">${esc(r.modell || '?')}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right; font-weight:700; color:var(--accent);">${z1(r.tps)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${z2(r.ttft)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.prompt ?? '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.gen ?? '–'}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${z2(r.dauer)}</td>
                <td style="padding:0.32rem 0.45rem; text-align:right;">${r.draft != null ? z1(r.draft) + '%' : '–'}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem;">${esc(r.ende || '–')}</td>
                <td style="padding:0.32rem 0.45rem; font-size:0.68rem; color:var(--text-secondary);">${esc(r.source || 'monitor')}</td>
            </tr>`;
        }).join('');

        const srvOnline = m.server_online === true;
        const liveDisplayTps = st.running ? st.liveTps : m.current_tps;
        const liveDisplayGen = st.running ? st.liveGen : (lastRun.gen ?? lastRun.gen_tokens);
        const liveDisplayTtft = st.running ? st.liveTtft : lastRun.ttft;
        const liveDisplayPrompt = lastRun.prompt ?? lastRun.prompt_tokens;
        const liveDisplayDraft = lastRun.draft;

        pane.innerHTML = `
            <div class="cc-header-row" style="flex-wrap:wrap; gap:0.5rem;">
                <div class="cc-breadcrumb">
                    Command Center &gt; <strong>⚡ LM Studio Monitor</strong>
                    <span style="font-size:0.72rem; margin-left:0.5rem; color:${srvOnline ? '#10b981' : '#f87171'};">
                        ● ${srvOnline ? 'Server aktiv' : 'Server offline'}
                    </span>
                    <span style="font-size:0.72rem; color:var(--text-secondary); margin-left:0.4rem;">
                        (lms-log: ${esc(m.lms_status || 'aktiv')})
                    </span>
                </div>
                <div style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">
                    <button type="button" class="btn-outline" style="padding:3px 9px; font-size:0.72rem;" data-on-click="exportLmMonitorCsv()">📥 CSV</button>
                    <button type="button" class="btn-outline" style="padding:3px 9px; font-size:0.72rem;" data-on-click="clearLmMonitorHistory()">🗑️ Verlauf leeren</button>
                    ${global.__lmStandaloneWindow ? '' : '<button type="button" class="btn-outline" style="padding:3px 9px; font-size:0.72rem;" data-on-click="HermesNative.openAuxWindow(\'lm-monitor\')" title="LM Studio Monitor als separates Fenster öffnen">🪟 Eigenes Fenster</button>'}
                </div>
            </div>

            <!-- Steuerleiste wie C:\AI\lm_monitor -->
            <div class="cc-chart-card" style="margin-bottom:0.85rem; padding:0.75rem 0.9rem;">
                <div style="display:flex; flex-wrap:wrap; gap:0.65rem; align-items:flex-end;">
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Inferenz</label>
                        <select id="lmm-backend" class="input-select" style="font-size:0.76rem; padding:4px 8px; min-width:165px;" data-on-change="LmMonitorPanel.onControlChange('backend')">${backendOpts}</select>
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px; flex:1; min-width:200px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Modell</label>
                        <select id="lmm-modell" class="input-select" style="font-size:0.76rem; padding:4px 8px;" data-on-change="LmMonitorPanel.onControlChange('model')">${modelOpts}</select>
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">max_tokens</label>
                        <input id="lmm-maxtok" type="number" class="input-text" style="width:76px; font-size:0.76rem; padding:4px 7px;" value="${st.maxTokens}" min="8" max="8192">
                    </div>
                    <div style="display:flex; flex-direction:column; gap:3px;">
                        <label style="font-size:0.65rem; text-transform:uppercase; color:var(--text-secondary);">Temp</label>
                        <input id="lmm-temp" type="number" class="input-text" style="width:62px; font-size:0.76rem; padding:4px 7px;" value="${st.temperature}" step="0.1" min="0" max="2">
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
                ${st.preset === 'eigen' ? `<input id="lmm-custom-prompt" class="input-text" style="width:100%; margin-top:0.5rem; font-size:0.76rem;" placeholder="Eigenen Prompt eingeben…" value="${esc(st.customPrompt)}">` : ''}
            </div>

            <!-- 11 Live-KPI-Kacheln -->
            <div class="cc-stat-cards" style="grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); margin-bottom:0.85rem;">
                <div class="cc-stat-card">
                    <span class="cc-stat-label">⚡ Geschwindigkeit</span>
                    <span class="cc-stat-value"><span id="lmm-k-tps">${z1(liveDisplayTps)}</span> <small style="font-size:0.72rem;">tok/s</small></span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">${st.running ? 'live Messung' : 'letzter Wert'}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">📈 Mittel letzter Lauf</span>
                    <span class="cc-stat-value">${z1(lastRun.tps)} <small style="font-size:0.72rem;">tok/s</small></span>
                    <span style="font-size:0.68rem; color:var(--text-secondary); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${esc(lastRun.model || lastRun.modell || '–')}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🔢 Tokens generiert</span>
                    <span class="cc-stat-value" id="lmm-k-tok">${liveDisplayGen ?? '–'}</span>
                    <div style="background:rgba(128,128,128,0.2); border-radius:4px; height:4px; margin-top:0.35rem; overflow:hidden;"><div style="width:${Math.min(100, ((liveDisplayGen || 0) / Math.max(1, st.maxTokens)) * 100)}%; height:100%; background:var(--accent);"></div></div>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">⏱️ Time to First Token</span>
                    <span class="cc-stat-value"><span id="lmm-k-ttft">${z2(liveDisplayTtft)}</span> <small style="font-size:0.72rem;">s</small></span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">Prefill: ${z1(lastRun.prefill_tps)} tok/s</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">📥 Prompt-Tokens</span>
                    <span class="cc-stat-value">${liveDisplayPrompt ?? '–'}</span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">Dauer: ${z2(lastRun.dauer)} s</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🎯 Draft-Trefferquote</span>
                    <span class="cc-stat-value">${liveDisplayDraft != null ? z1(liveDisplayDraft) : '–'} <small style="font-size:0.72rem;">%</small></span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">Speculative Decoding</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🎮 GPU-Last</span>
                    <span class="cc-stat-value">${gpuPctNum != null ? Math.round(gpuPctNum) + ' %' : '–'}</span>
                    <div style="background:rgba(128,128,128,0.2); border-radius:4px; height:5px; margin-top:0.35rem; overflow:hidden;"><div style="width:${gpuPctNum != null ? Math.min(100, gpuPctNum) : 0}%; height:100%; background:#f85149; transition:width 0.4s;"></div></div>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">💾 VRAM belegt</span>
                    <span class="cc-stat-value" style="font-size:1.2rem;">${vramUsedGb != null ? vramUsedGb.toFixed(1) + ' / ' + vramTotGb.toFixed(0) + ' GB' : '–'}</span>
                    <div style="background:rgba(128,128,128,0.2); border-radius:4px; height:5px; margin-top:0.35rem; overflow:hidden;"><div style="width:${vramPct}%; height:100%; background:#d29922; transition:width 0.4s;"></div></div>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🖥️ CPU / RAM</span>
                    <span class="cc-stat-value" style="font-size:1.15rem;">${sys.cpu_percent != null ? Math.round(sys.cpu_percent) + '% | ' + Math.round(sys.ram_percent || 0) + '%' : '–'}</span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">${sys.ram_used_gb != null ? sys.ram_used_gb.toFixed(1) + ' / ' + sys.ram_total_gb.toFixed(0) + ' GB' : ''}</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">🧪 Läufe gesamt</span>
                    <span class="cc-stat-value">${ownList.length}</span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">eigene Messungen</span>
                </div>
                <div class="cc-stat-card">
                    <span class="cc-stat-label">📡 Anfragen gesamt</span>
                    <span class="cc-stat-value">${(stats.total_all || stats.requests || 0).toLocaleString('de-DE')}</span>
                    <span style="font-size:0.68rem; color:var(--text-secondary);">Verkehrsbuch gesamt</span>
                </div>
            </div>

            <!-- Gesamt & Ø über Zeitraum -->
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
                <div class="cc-stat-cards" style="grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); margin-bottom:0.75rem;">
                    <div class="cc-stat-card"><span class="cc-stat-label">Ø Tempo (gewichtet)</span><span class="cc-stat-value" style="font-size:1.25rem;">${z1(stats.avg_tps_weighted)} <small>t/s</small></span><span style="font-size:0.68rem; color:var(--text-secondary);">P50 ${z1(stats.p50_tps)}</span></div>
                    <div class="cc-stat-card"><span class="cc-stat-label">Ø pro Lauf (einfach)</span><span class="cc-stat-value" style="font-size:1.25rem;">${z1(stats.avg_tps)} <small>t/s</small></span><span style="font-size:0.68rem; color:var(--text-secondary);">min ${z1(stats.min_tps)} · max ${z1(stats.max_tps)}</span></div>
                    <div class="cc-stat-card"><span class="cc-stat-label">Ø Prefill (gew. / einf.)</span><span class="cc-stat-value" style="font-size:1.2rem;">${z1(stats.avg_prefill_weighted)} <small>t/s</small></span><span style="font-size:0.68rem; color:var(--text-secondary);">einfach ${z1(stats.avg_prefill_tps)} t/s</span></div>
                    <div class="cc-stat-card"><span class="cc-stat-label">Ø TTFT / P95 Latenz</span><span class="cc-stat-value" style="font-size:1.2rem;">${z2(stats.avg_ttft)} <small>s</small></span><span style="font-size:0.68rem; color:var(--text-secondary);">P95 ${z2(stats.p95_ttft)} s / ${z1(stats.p95_tps)} t/s</span></div>
                    <div class="cc-stat-card"><span class="cc-stat-label">Ø Dauer / Rechenzeit</span><span class="cc-stat-value" style="font-size:1.2rem;">${z2(stats.avg_dauer)} <small>s</small></span><span style="font-size:0.68rem; color:var(--text-secondary);">Gesamt ${fmtDurationSum(stats.total_compute_secs)}</span></div>
                    <div class="cc-stat-card"><span class="cc-stat-label">Tokens In / Out</span><span class="cc-stat-value" style="font-size:1.15rem;">${((stats.total_gen_tokens || 0) / 1000).toFixed(1)}k</span><span style="font-size:0.68rem; color:var(--text-secondary);">Prompt ${((stats.total_prompt_tokens || 0) / 1000).toFixed(1)}k · Ratio ${z1(stats.prompt_gen_ratio)}:1</span></div>
                    <div class="cc-stat-card"><span class="cc-stat-label">Draft-Quote · Cloud-Ersparnis</span><span class="cc-stat-value" style="font-size:1.15rem;">${stats.avg_draft != null ? z1(stats.avg_draft) + '%' : '–'}</span><span style="font-size:0.68rem; color:var(--text-secondary);">~${(stats.saved_eur || 0).toFixed(2)} € gespart (GPT-4o Äq.)</span></div>
                    <div class="cc-stat-card">
                        <span class="cc-stat-label">Stop-Gründe (EOS·Tools·Lim)</span>
                        <span class="cc-stat-value" style="font-size:1.15rem;"><span style="color:#3fb950;">${stops.eos}</span> / <span style="color:#4aa3ff;">${stops.tools}</span> / <span style="color:#f85149;">${stops.limit}</span></span>
                        <div style="display:flex; height:4px; border-radius:3px; overflow:hidden; margin-top:6px; background:rgba(128,128,128,0.2);">
                            <span style="width:${(stops.eos / stopTotal) * 100}%; background:#3fb950;"></span>
                            <span style="width:${(stops.tools / stopTotal) * 100}%; background:#4aa3ff;"></span>
                            <span style="width:${(stops.limit / stopTotal) * 100}%; background:#f85149;"></span>
                            <span style="width:${(stops.other / stopTotal) * 100}%; background:#64748b;"></span>
                        </div>
                    </div>
                </div>
                <canvas id="lmm-c-fenster" height="165" style="width:100%; height:165px; display:block;"></canvas>
                <div style="font-size:0.68rem; color:var(--text-secondary); margin:3px 0 10px;">🟩 Tokens generiert je Bucket (links) · 🟦 Ø Decode tok/s je Bucket (rechts)</div>
                <canvas id="lmm-c-prefill" height="165" style="width:100%; height:165px; display:block;"></canvas>
                <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟪 Prefill-Rate tok/s je Bucket (links) · 🟨 TTFT-Summe je Bucket in s (rechts)</div>
            </div>

            <!-- Langzeit-Verlauf je Anfrage (3 Charts) -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">📈 LANGZEIT-VERLAUF JE ANFRAGE</span></div>
                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(260px, 1fr)); gap:0.85rem;">
                    <div><canvas id="lmm-c-lz-tps" height="160" style="width:100%; height:160px; display:block;"></canvas><div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟩 Decode tok/s · 🟦 Gleitender Ø (5)</div></div>
                    <div><canvas id="lmm-c-lz-prefill" height="160" style="width:100%; height:160px; display:block;"></canvas><div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟪 Prefill tok/s je Anfrage</div></div>
                    <div><canvas id="lmm-c-lz-ttft" height="160" style="width:100%; height:160px; display:block;"></canvas><div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟨 TTFT (s) je Anfrage</div></div>
                </div>
            </div>

            <!-- Live Generierungsgeschwindigkeit + Modell-Ausgabe -->
            <div style="display:grid; grid-template-columns:minmax(300px, 2fr) minmax(240px, 1fr); gap:0.85rem; margin-bottom:0.9rem;">
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">⚡ GENERIERUNGSGESCHWINDIGKEIT (${st.running ? 'LIVE' : 'AKTUELLER VERLAUF'})</span></div>
                    <canvas id="lmm-c-live" height="200" style="width:100%; height:200px; display:block;"></canvas>
                    <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟦 Momentan (0,5 s Fenster) · 🟪 Durchschnitt seit erstem Token</div>
                </div>
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">📝 AUSGABE DES MODELLS</span></div>
                    <pre id="lmm-ausgabe" style="margin:0; height:200px; overflow:auto; font-size:0.72rem; line-height:1.45; white-space:pre-wrap; background:var(--bg-input); padding:0.6rem; border-radius:6px; border:1px solid var(--border); color:var(--text-secondary);">${esc(st.liveOutput || 'Klicke „Messung starten“, um Live-Tokens und Geschwindigkeit hier zu sehen.')}</pre>
                </div>
            </div>

            <!-- Systemlast über die Zeit -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">🖥️ SYSTEMLAST ÜBER DIE ZEIT</span><span style="font-size:0.7rem; color:var(--text-secondary);">${esc(gpu.geraet || '')}</span></div>
                <canvas id="lmm-c-sys" height="175" style="width:100%; height:175px; display:block;"></canvas>
                <div style="font-size:0.68rem; color:var(--text-secondary); margin-top:3px;">🟥 GPU-Last % · 🟨 VRAM % · 🟦 CPU % · ⬜ RAM %</div>
            </div>

            <!-- Tempo nach Prompt-Länge + Verlauf über alle Läufe + Modelle -->
            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(290px, 1fr)); gap:0.85rem; margin-bottom:0.9rem;">
                <div class="cc-chart-card">
                    <div class="cc-chart-header"><span class="cc-chart-title">🎯 TEMPO NACH PROMPT-LÄNGE</span></div>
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
                    <div style="overflow:auto; max-height:205px;">
                        <table style="width:100%; border-collapse:collapse; font-size:0.72rem;">
                            <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                                <th style="padding:0.3rem 0.45rem;">Modell</th><th style="padding:0.3rem 0.45rem;">Arch</th><th style="padding:0.3rem 0.45rem; text-align:right;">Kontext</th><th style="padding:0.3rem 0.45rem; text-align:right;">Größe</th><th style="padding:0.3rem 0.45rem;">Quant</th><th style="padding:0.3rem 0.45rem;">Status</th>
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
                            <th style="padding:0.35rem 0.5rem;">Modell</th><th style="padding:0.35rem 0.5rem; text-align:right;">Anfragen</th><th style="padding:0.35rem 0.5rem; text-align:right;">Ø Tempo</th><th style="padding:0.35rem 0.5rem; text-align:right;">Ø Prefill</th><th style="padding:0.35rem 0.5rem; text-align:right;">Ø TTFT</th><th style="padding:0.35rem 0.5rem; text-align:right;">Prompt / Gen</th>
                        </tr></thead>
                        <tbody>${perModelRows || '<tr><td colspan="6" style="padding:0.5rem; color:var(--text-secondary);">Noch keine Daten im gewählten Fenster.</td></tr>'}</tbody>
                    </table>
                </div>
            </div>

            <!-- Verkehrsbuch -->
            <div class="cc-chart-card" style="margin-bottom:0.9rem;">
                <div class="cc-chart-header"><span class="cc-chart-title">📡 VERKEHRSBUCH (ALLE CLIENTS, LIVE MITGELESEN)</span></div>
                <div style="overflow:auto; max-height:290px;">
                    <table style="width:100%; border-collapse:collapse; font-size:0.72rem;">
                        <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                            <th style="padding:0.32rem 0.45rem;">#</th><th style="padding:0.32rem 0.45rem;">Zeit</th><th style="padding:0.32rem 0.45rem;">Quelle</th><th style="padding:0.32rem 0.45rem;">Modell</th><th style="padding:0.32rem 0.45rem;">Prompt</th><th style="padding:0.32rem 0.45rem; text-align:right;">In</th><th style="padding:0.32rem 0.45rem; text-align:right;">Out</th><th style="padding:0.32rem 0.45rem; text-align:right;">tok/s</th><th style="padding:0.32rem 0.45rem; text-align:right;">TTFT</th><th style="padding:0.32rem 0.45rem; text-align:right;">Dauer</th><th style="padding:0.32rem 0.45rem;">Ende</th>
                        </tr></thead>
                        <tbody>${reqRows || '<tr><td colspan="11" style="padding:0.5rem; color:var(--text-secondary);">Noch keine Anfragen erfasst.</td></tr>'}</tbody>
                    </table>
                </div>
            </div>

            <!-- Messprotokoll -->
            <div class="cc-chart-card">
                <div class="cc-chart-header"><span class="cc-chart-title">🧪 MESSPROTOKOLL – EIGENE TESTLÄUFE</span></div>
                <div style="overflow:auto; max-height:240px;">
                    <table style="width:100%; border-collapse:collapse; font-size:0.72rem;">
                        <thead><tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); text-align:left;">
                            <th style="padding:0.32rem 0.45rem;">#</th><th style="padding:0.32rem 0.45rem;">Zeit</th><th style="padding:0.32rem 0.45rem;">Modell</th><th style="padding:0.32rem 0.45rem; text-align:right;">tok/s</th><th style="padding:0.32rem 0.45rem; text-align:right;">TTFT</th><th style="padding:0.32rem 0.45rem; text-align:right;">Prompt</th><th style="padding:0.32rem 0.45rem; text-align:right;">Gen</th><th style="padding:0.32rem 0.45rem; text-align:right;">Dauer</th><th style="padding:0.32rem 0.45rem; text-align:right;">Draft %</th><th style="padding:0.32rem 0.45rem;">Ende</th><th style="padding:0.32rem 0.45rem;">Herkunft</th>
                        </tr></thead>
                        <tbody>${protoRows || '<tr><td colspan="11" style="padding:0.5rem; color:var(--text-secondary);">Noch keine eigenen Testläufe — klicke „Messung starten“.</td></tr>'}</tbody>
                    </table>
                </div>
            </div>
        `;

        drawBucketsCombo('lmm-c-fenster', buckets, 'gen', 'avg_tps', 'rgba(63,185,80,0.55)', '#4aa3ff');
        drawBucketsCombo('lmm-c-prefill', buckets, 'prefill_tps', 'ttft_sum', 'rgba(163,113,247,0.55)', '#d29922');
        drawSingleLineChart('lmm-c-lz-tps', chartPts, 'tps', '#3fb950', true);
        drawSingleLineChart('lmm-c-lz-prefill', chartPts, 'prefill_tps', '#a371f7', false);
        drawSingleLineChart('lmm-c-lz-ttft', chartPts, 'ttft', '#d29922', false);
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
        setLoop: setLoopInterval,
        startLive: startLiveMeasurement,
        stopLive: stopLiveMeasurement,
        benchAll: benchAllBackends,
        runBackendBench: runLmBackendBenchmark,
        clearHistory: clearLmMonitorHistory,
        exportCsv: exportLmMonitorCsv,
        render: renderLmMonitorCommandCenter,
    };

    // Global aliases used by existing navigation & inline handlers in index.html
    global.startCenterPolling = startCenterPolling;
    global.stopCenterPolling = stopCenterPolling;
    global.setLmMonitorWindow = setLmMonitorWindow;
    global.pollLmMonitor = pollLmMonitor;
    global.runLmBackendBenchmark = runLmBackendBenchmark;
    global.clearLmMonitorHistory = clearLmMonitorHistory;
    global.exportLmMonitorCsv = exportLmMonitorCsv;
    global.renderLmMonitorCommandCenter = renderLmMonitorCommandCenter;
})(typeof window !== 'undefined' ? window : globalThis);
