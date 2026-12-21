/* Phase 7: Modular Chat Stream Controller & Session Message Normalizer
   Clean SSE parsing (CRLF + multi-line data: + EOF flush), tab-isolated throttled DOM
   updates, AbortController lifecycle, live reasoning / interim / tool progress parity,
   and assistant+tool DB consolidation so .tool-cards persist across turn_complete & reload. */
(function (global) {
    'use strict';

    const activeStreams = new Map(); // sessionId -> AbortController
    let streamRenderTimer = null;
    let pendingRenderTask = null;

    function clearRenderTimer() {
        if (streamRenderTimer !== null) {
            clearTimeout(streamRenderTimer);
            streamRenderTimer = null;
        }
        pendingRenderTask = null;
    }

    function scheduleRender(renderFn) {
        pendingRenderTask = renderFn;
        if (streamRenderTimer !== null) return;
        streamRenderTimer = setTimeout(() => {
            const fn = pendingRenderTask;
            streamRenderTimer = null;
            pendingRenderTask = null;
            if (typeof fn === 'function') fn();
        }, 80);
    }

    function parseSseFrame(frameText) {
        if (!frameText) return null;
        let evName = '';
        const dataLines = [];
        const normalized = String(frameText).replace(/\r\n/g, '\n');
        for (const rawLine of normalized.split('\n')) {
            const line = rawLine.replace(/\r$/, '');
            if (!line || line.startsWith(':')) continue;
            if (line.startsWith('event:')) {
                evName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
                let val = line.slice(5);
                if (val.startsWith(' ')) val = val.slice(1);
                dataLines.push(val);
            }
        }
        if (dataLines.length === 0) return null;
        const dataStr = dataLines.join('\n');
        if (dataStr.trim() === '[DONE]') return null;
        let data;
        try {
            data = JSON.parse(dataStr);
        } catch {
            return null;
        }
        const resolvedEvent = evName || (data && data.type) || '';
        if (!resolvedEvent) return null;
        return { evName: resolvedEvent, data };
    }

    async function consumeSseReader(reader, onFrameText, signal) {
        const decoder = new TextDecoder();
        let buf = '';
        while (true) {
            if (signal && signal.aborted) {
                const abortErr = new Error('Stream aborted');
                abortErr.name = 'AbortError';
                throw abortErr;
            }
            const chunk = await reader.read();
            if (chunk.done) break;
            buf += decoder.decode(chunk.value, { stream: true });
            buf = buf.replace(/\r\n/g, '\n');
            let idx;
            while ((idx = buf.indexOf('\n\n')) !== -1) {
                const frameText = buf.slice(0, idx);
                buf = buf.slice(idx + 2);
                if (frameText.trim()) onFrameText(frameText);
            }
        }
        buf += decoder.decode();
        buf = buf.replace(/\r\n/g, '\n').replace(/\r$/, '');
        if (buf.trim()) {
            const parts = buf.split('\n\n');
            for (const part of parts) {
                if (part.trim()) onFrameText(part);
            }
        }
    }

    function ensureTimeline(msg) {
        if (!Array.isArray(msg.timeline)) {
            msg.timeline = [];
        }
        return msg.timeline;
    }

    function appendTimelineReasoning(msg, delta, separator) {
        if (!delta) return;
        const tl = ensureTimeline(msg);
        const last = tl[tl.length - 1];
        const sep = separator !== undefined ? separator : '\n\n';
        if (last && last.type === 'reasoning') {
            last.text = separator ? last.text + sep + delta : last.text + delta;
            msg.reasoning = msg.reasoning
                ? (separator ? msg.reasoning + sep + delta : msg.reasoning + delta)
                : delta;
        } else {
            tl.push({ type: 'reasoning', text: delta });
            msg.reasoning = msg.reasoning ? msg.reasoning + sep + delta : delta;
        }
    }

    function appendTimelineInterim(msg, text) {
        const clean = String(text || '').trim();
        if (!clean) return;
        const tl = ensureTimeline(msg);
        const last = tl[tl.length - 1];
        if (last && last.type === 'interim' && last.text === clean) return;
        tl.push({ type: 'interim', text: clean });
    }

    function appendTimelineToolCard(msg, card) {
        if (!card) return;
        const tl = ensureTimeline(msg);
        const last = tl[tl.length - 1];
        if (last && last.type === 'tools' && Array.isArray(last.toolCalls)) {
            last.toolCalls.push(card);
        } else {
            tl.push({ type: 'tools', toolCalls: [card] });
        }
    }

    function appendLoadedSkill(msg, name, path, source) {
        const clean = String(name || '').trim();
        if (!clean) return;
        if (!Array.isArray(msg.loadedSkills)) {
            msg.loadedSkills = [];
        }
        if (msg.loadedSkills.some((s) => s && String(s.name || '').toLowerCase() === clean.toLowerCase())) {
            return;
        }
        msg.loadedSkills.push({
            name: clean,
            path: path ? String(path) : null,
            source: source ? String(source) : 'skill_view',
        });
    }

    function extractSkillFromToolCall(name, rawArgs) {
        const toolName = String(name || '');
        if (toolName !== 'skill_view' && toolName !== 'fs_read') return null;
        let parsed = null;
        if (rawArgs && typeof rawArgs === 'object') {
            parsed = rawArgs;
        } else if (typeof rawArgs === 'string' && rawArgs.trim().startsWith('{')) {
            try {
                parsed = JSON.parse(rawArgs);
            } catch (_) {
                parsed = null;
            }
        }
        if (toolName === 'skill_view') {
            const sName = parsed ? (parsed.name || parsed.skill || '') : '';
            const clean = String(sName || '').trim();
            return clean ? { name: clean, path: null, source: 'skill_view' } : null;
        }
        const fPath = parsed ? String(parsed.path || '') : '';
        const norm = fPath.replace(/\\/g, '/');
        const m = norm.match(/([^/]+)\/SKILL\.md$/i);
        if (m && m[1]) {
            return { name: m[1], path: fPath, source: 'fs_read' };
        }
        return null;
    }

    function sealInterimSegment(placeholder, explicitText) {
        if (!Array.isArray(placeholder._interimParts)) {
            placeholder._interimParts = [];
        }
        const candidate = String(
            explicitText !== undefined && explicitText !== null
                ? explicitText
                : (placeholder._currentStepText || '')
        ).trim();
        if (candidate && placeholder._interimParts[placeholder._interimParts.length - 1] !== candidate) {
            placeholder._interimParts.push(candidate);
            appendTimelineInterim(placeholder, candidate);
        }
        placeholder._currentStepText = '';
        placeholder.interimParts = placeholder._interimParts.slice();
        placeholder.finalText = '';
        placeholder.text = placeholder._interimParts.join('\n\n');
    }

    function rebuildStreamingText(placeholder) {
        const prefix = Array.isArray(placeholder._interimParts) ? placeholder._interimParts : [];
        const step = placeholder._currentStepText || '';
        placeholder.interimParts = prefix.slice();
        placeholder.finalText = step;
        if (prefix.length === 0) {
            placeholder.text = step;
        } else if (step) {
            placeholder.text = prefix.join('\n\n') + '\n\n' + step;
        } else {
            placeholder.text = prefix.join('\n\n');
        }
    }

    function findToolCard(placeholder, callId, toolName) {
        const cards = placeholder.toolCalls || [];
        if (callId) {
            const byId = cards.find((t) => t.call_id && t.call_id === callId);
            if (byId) return byId;
        }
        if (toolName) {
            const pendingByName = cards.find(
                (t) => t.name === toolName && (t.output === null || t.output === undefined)
            );
            if (pendingByName) return pendingByName;
        }
        return cards.length ? cards[cards.length - 1] : null;
    }

    function applyStreamFrame(frameText, placeholder, sessionId, ctx) {
        const parsed = parseSseFrame(frameText);
        if (!parsed) return null;
        const { evName, data } = parsed;
        if (sessionId && data.session_id && data.session_id !== sessionId) return null;

        const c = ctx || {};
        const render = () => {
            if (typeof c.onUpdate === 'function') c.onUpdate();
        };
        const schedule = () => scheduleRender(render);
        const setMood = (mood, text) => {
            if (typeof c.onPetMood === 'function') c.onPetMood(mood, text);
        };

        switch (evName) {
            case 'turn_started':
            case 'message.start':
                placeholder.providerWait = null;
                if (global.HermesStatusMetrics) {
                    global.HermesStatusMetrics.onStreamStart(sessionId);
                }
                break;

            case 'assistant_delta':
            case 'message.delta': {
                const delta =
                    typeof data.delta === 'string'
                        ? data.delta
                        : typeof data.text === 'string'
                          ? data.text
                          : '';
                if (delta) {
                    placeholder.providerWait = null;
                    placeholder._currentStepText = (placeholder._currentStepText || '') + delta;
                    rebuildStreamingText(placeholder);
                    if (global.HermesStatusMetrics) {
                        global.HermesStatusMetrics.onStreamDelta(sessionId, delta, global.document);
                    }
                    if (!placeholder._petStreamingNotified) {
                        placeholder._petStreamingNotified = true;
                        placeholder._petThinkingNotified = false;
                        placeholder._petWorkingLast = null;
                        setMood('streaming', 'Schreibt Antwort… ✨');
                    }
                    schedule();
                }
                break;
            }

            case 'reasoning_delta':
            case 'reasoning.delta': {
                const delta =
                    typeof data.delta === 'string'
                        ? data.delta
                        : typeof data.text === 'string'
                          ? data.text
                          : '';
                if (delta) {
                    appendTimelineReasoning(placeholder, delta);
                    if (global.HermesStatusMetrics) {
                        global.HermesStatusMetrics.onStreamDelta(sessionId, delta, global.document);
                    }
                    if (!placeholder._petThinkingNotified) {
                        placeholder._petThinkingNotified = true;
                        placeholder._petStreamingNotified = false;
                        setMood('thinking', 'Denke nach… 💭');
                    }
                    schedule();
                }
                break;
            }

            case 'reasoning.available':
                if (typeof data.text === 'string' && data.text && !placeholder.reasoning) {
                    appendTimelineReasoning(placeholder, data.text);
                    schedule();
                }
                break;

            case 'thinking.delta':
            case 'thinking_wait':
            case 'provider_wait':
                placeholder.providerWait = data.message || data.text || 'Warte auf Modell…';
                if (!placeholder._petThinkingNotified) {
                    placeholder._petThinkingNotified = true;
                    placeholder._petStreamingNotified = false;
                    setMood('thinking', placeholder.providerWait);
                }
                schedule();
                break;

            case 'message_interim':
            case 'message.interim':
                sealInterimSegment(placeholder, data.text);
                schedule();
                break;

            case 'tool_call':
            case 'tool.start':
            case 'tool.generating': {
                placeholder.providerWait = null;
                placeholder._petThinkingNotified = false;
                placeholder._petStreamingNotified = false;
                if (global.HermesStatusMetrics && typeof global.HermesStatusMetrics.onStreamToolBoundary === 'function') {
                    global.HermesStatusMetrics.onStreamToolBoundary(sessionId);
                }
                if (placeholder._currentStepText && placeholder._currentStepText.trim()) {
                    sealInterimSegment(placeholder);
                }
                if (!Array.isArray(placeholder.toolCalls)) placeholder.toolCalls = [];
                const callId = data.call_id || data.tool_id || null;
                const existing = callId
                    ? placeholder.toolCalls.find((t) => t.call_id && t.call_id === callId)
                    : null;
                const argsSummary =
                    data.args_summary || data.args_text || data.preview || '';
                if (existing) {
                    if (data.name) existing.name = data.name;
                    if (argsSummary) existing.args_summary = argsSummary;
                    if (evName !== 'tool.generating') existing.progress = null;
                } else {
                    const card = {
                        name: data.name || 'tool',
                        args_summary: argsSummary,
                        call_id: callId,
                        output: null,
                        progress:
                            evName === 'tool.generating'
                                ? { percent: null, status: 'Parameter werden generiert…' }
                                : null,
                    };
                    placeholder.toolCalls.push(card);
                    appendTimelineToolCard(placeholder, card);
                }
                if (evName !== 'tool.generating'
                    && global.HermesAgentLiveTerm
                    && typeof global.HermesAgentLiveTerm.appendStart === 'function'
                    && (data.name === 'terminal_exec' || data.name === 'execute_code')) {
                    global.HermesAgentLiveTerm.appendStart({
                        sessionId,
                        callId,
                        name: data.name,
                        argsSummary,
                    });
                }
                if (!placeholder._petWorkingLast || placeholder._petWorkingLast !== (data.name || 'tool')) {
                    placeholder._petWorkingLast = data.name || 'tool';
                    setMood('working', 'Führe ' + (data.name || 'Tool') + ' aus… ⚙️');
                }
                schedule();
                break;
            }

            case 'tool_progress':
            case 'tool.progress': {
                const tc = findToolCard(
                    placeholder,
                    data.call_id || data.tool_id || null,
                    data.name || null
                );
                if (tc) {
                    tc.progress = {
                        percent: typeof data.progress === 'number' ? data.progress : null,
                        status: data.status || data.message || 'Läuft…',
                    };
                    schedule();
                }
                break;
            }

            case 'tool_result':
            case 'tool.complete': {
                if (global.HermesStatusMetrics && typeof global.HermesStatusMetrics.onStreamToolBoundary === 'function') {
                    global.HermesStatusMetrics.onStreamToolBoundary(sessionId);
                }
                const tc = findToolCard(
                    placeholder,
                    data.call_id || data.tool_id || null,
                    data.name || null
                );
                if (tc) {
                    tc.output =
                        data.output_summary !== undefined
                            ? data.output_summary
                            : data.summary !== undefined
                              ? data.summary
                              : data.result_text || '';
                    tc.progress = null;
                    if (global.HermesAgentLiveTerm
                        && typeof global.HermesAgentLiveTerm.appendResult === 'function'
                        && (tc.name === 'terminal_exec' || tc.name === 'execute_code')) {
                        global.HermesAgentLiveTerm.appendResult({
                            sessionId,
                            callId: tc.call_id || data.call_id || data.tool_id || null,
                            name: tc.name,
                            output: tc.output,
                        });
                    }
                    schedule();
                }
                break;
            }

            case 'session_usage':
                if (global.HermesStatusMetrics) {
                    global.HermesStatusMetrics.setSessionUsage(sessionId, data);
                    global.HermesStatusMetrics.refreshContextMeter(null, null, sessionId, global.document);
                }
                break;

            case 'context_compressed': {
                const cnt = data.summarized_messages || 0;
                const saved = data.saved_tokens || 0;
                const fmtTok = (n) => {
                    const num = Number(n);
                    if (!Number.isFinite(num) || num <= 0) return '';
                    return num >= 1000 ? `${Math.round(num / 1000)}k` : String(Math.round(num));
                };
                const reasonParts = [];
                if (data.overflow_recovery || data.trigger === 'overflow_recovery') {
                    reasonParts.push('Notfall-Überlauf');
                    const sCtx = fmtTok(data.server_n_ctx);
                    if (sCtx) reasonParts.push(`Server-Limit ${sCtx}`);
                } else {
                    if (data.in_turn || data.trigger === 'in_turn') reasonParts.push('In-Turn');
                    const thr = fmtTok(data.threshold_tokens);
                    if (thr) reasonParts.push(`Schwelle ${thr}`);
                    const cap = fmtTok(data.max_active_cap_tokens);
                    if (cap) reasonParts.push(`VRAM-Deckel ${cap}`);
                }
                const reasonSuffix = reasonParts.length ? ` · ${reasonParts.join(' · ')}` : '';
                const badgeText = `🗜️ Kontext komprimiert (${cnt} Nachrichten${saved ? ', ~' + saved + ' Tokens gespart' : ''}${reasonSuffix})`;
                sealInterimSegment(placeholder, badgeText);
                if (typeof global.showButterbarNotice === 'function') {
                    global.showButterbarNotice(badgeText);
                }
                schedule();
                break;
            }

            case 'micro_compacted': {
                const cnt = data.summarized_messages || 0;
                const saved = data.saved_tokens || 0;
                const badgeText = `🪶 Micro-Compaction (${cnt} Nachrichten${saved ? ', ~' + saved + ' Tokens gespart' : ''})`;
                sealInterimSegment(placeholder, badgeText);
                schedule();
                break;
            }

            case 'compression_failed': {
                const fmtTok = (n) => {
                    const num = Number(n);
                    if (!Number.isFinite(num) || num <= 0) return '';
                    return num >= 1048576
                        ? `${(num / 1048576).toFixed(2).replace(/\.?0+$/, '')}M`
                        : (num >= 1000 ? `${Math.round(num / 1000)}k` : String(Math.round(num)));
                };
                const meta = [];
                const thr = fmtTok(data.threshold_tokens);
                const effCtx = fmtTok(data.effective_context_tokens);
                if (thr) meta.push(`Schwelle ${thr}${effCtx ? ' / ' + effCtx : ''}`);
                const cap = fmtTok(data.max_active_cap_tokens);
                if (cap) meta.push(`VRAM-Deckel ${cap}`);
                const obs = fmtTok(data.observed_tokens);
                const est = fmtTok(data.estimated_tokens);
                if (obs) meta.push(`Kontext ${obs}`);
                else if (est) meta.push(`geschätzt ~${est}`);
                const metaPrefix = meta.length ? `[${meta.join(' · ')}] ` : '';
                sealInterimSegment(
                    placeholder,
                    `⚠️ Auto-Kompression fehlgeschlagen ${metaPrefix}(${data.reason || 'Fallback aktiv'})`
                );
                schedule();
                break;
            }

            case 'model_fallback': {
                const target = `${data.active_provider || ''}${data.active_model ? '/' + data.active_model : ''}`.trim() || 'Fallback-Modell';
                const notice = `⚡ Modell-Fallback aktiv: ${target}`;
                sealInterimSegment(placeholder, notice);
                if (typeof global.showButterbarNotice === 'function') {
                    global.showButterbarNotice(notice);
                }
                if (typeof c.onRealtimeEvent === 'function') {
                    c.onRealtimeEvent(Object.assign({}, data, { type: evName }));
                }
                schedule();
                break;
            }

            case 'stagnation_detected': {
                const notice = '⛔ Stagnations-Schutz ausgelöst — fasse Ergebnisse zusammen…';
                sealInterimSegment(placeholder, notice);
                if (typeof global.showButterbarNotice === 'function') {
                    global.showButterbarNotice(notice);
                }
                if (typeof c.onRealtimeEvent === 'function') {
                    c.onRealtimeEvent(Object.assign({}, data, { type: evName }));
                }
                schedule();
                break;
            }

            case 'context_mentions_resolved': {
                if (Array.isArray(data.mentions) && data.mentions.length > 0) {
                    sealInterimSegment(placeholder, '📎 Kontext angehängt: ' + data.mentions.join(', '));
                    schedule();
                }
                break;
            }

            case 'skill_loaded': {
                appendLoadedSkill(placeholder, data.name, data.path, data.source);
                schedule();
                break;
            }

            case 'vision_fallback': {
                const cnt = Number(data.stripped_images || 1);
                const mName = data.model ? ` (${data.model})` : '';
                const notice = `🖼️ Modell${mName} unterstützt keine Bild-Eingabe — ${cnt} Bild-Anhang/Anhänge für diesen Schritt übersprungen`;
                sealInterimSegment(placeholder, notice);
                if (typeof global.showButterbarNotice === 'function') {
                    global.showButterbarNotice(notice);
                }
                if (typeof c.onRealtimeEvent === 'function') {
                    c.onRealtimeEvent(Object.assign({}, data, { type: evName }));
                }
                schedule();
                break;
            }

            case 'clarify_pending':
            case 'clarify.requested':
            case 'approval_pending':
            case 'approval.requested':
            case 'moa_started':
            case 'moa_completed':
            case 'moa_skipped':
            case 'moa.progress':
            case 'moa.reference':
                if (typeof c.onRealtimeEvent === 'function') {
                    c.onRealtimeEvent(Object.assign({}, data, { type: evName }));
                }
                break;

            case 'turn_complete':
            case 'message.complete': {
                clearRenderTimer();
                placeholder.streaming = false;
                placeholder.providerWait = null;
                placeholder.timestamp = data.timestamp || placeholder.timestamp || new Date().toISOString();
                const completedRowId = Number(data.assistant_message_id || data.message_id || 0);
                if (Number.isFinite(completedRowId) && completedRowId > 0) {
                    placeholder.rowId = completedRowId;
                }
                const pt = Number(data.prompt_tokens || 0);
                const ct = Number(data.completion_tokens || 0);
                const tt = Number(data.total_tokens || (pt + ct));
                const tps = Number(data.tps || 0);
                const dur = Number(data.duration_secs || 0);
                const modelName = typeof data.model === 'string' && data.model.trim()
                    ? data.model.trim()
                    : (placeholder.model || null);
                const lastPt = Number(data.last_prompt_tokens || 0);
                const apiCalls = Number(data.api_calls || 0);
                if (pt > 0 || ct > 0 || tt > 0 || tps > 0 || modelName) {
                    placeholder.turnUsage = {
                        prompt_tokens: pt,
                        completion_tokens: ct,
                        total_tokens: tt,
                        last_prompt_tokens: lastPt,
                        api_calls: apiCalls,
                        tps,
                        duration_secs: dur,
                        model: modelName,
                    };
                }
                const finalResp =
                    data.response !== undefined && data.response !== null
                        ? data.response
                        : data.text;
                if (typeof finalResp === 'string' && finalResp.length > 0) {
                    const interim = Array.isArray(placeholder._interimParts)
                        ? placeholder._interimParts
                        : [];
                    placeholder.interimParts = interim.slice();
                    placeholder.finalText = finalResp;
                    if (interim.length > 0 && interim[interim.length - 1] !== finalResp.trim()) {
                        placeholder.text = interim.concat([finalResp]).join('\n\n');
                    } else {
                        placeholder.text = finalResp;
                    }
                }
                if (data.reasoning) {
                    placeholder.reasoning = data.reasoning;
                    if (!ensureTimeline(placeholder).some((s) => s && s.type === 'reasoning')) {
                        ensureTimeline(placeholder).push({ type: 'reasoning', text: data.reasoning });
                    }
                }
                if (global.HermesStatusMetrics) {
                    global.HermesStatusMetrics.onTurnComplete(sessionId, data, global.document);
                }
                if (typeof c.onFinalize === 'function') c.onFinalize(data);
                if (typeof c.setTurnRunning === 'function') c.setTurnRunning(false, { aborted: !!data.aborted });
                break;
            }

            case 'error':
            case 'turn_error':
                clearRenderTimer();
                placeholder.streaming = false;
                placeholder.providerWait = null;
                if (!placeholder.text) {
                    placeholder.text =
                        '⚠️ Fehler: ' + (data.error || data.message || 'unbekannter Fehler');
                }
                if (typeof c.setTurnRunning === 'function') c.setTurnRunning(false);
                setMood('error', 'Fehler im Stream!');
                if (typeof c.onError === 'function') c.onError(data);
                break;
        }

        if (typeof c.onEvent === 'function') c.onEvent(evName, data);
        return { evName, data };
    }

    function normalizeSessionMessages(rawMessages) {
        if (!Array.isArray(rawMessages)) return [];
        const out = [];
        let activeTurn = null;
        let toolByCallId = new Map();

        const flushTurn = () => {
            if (activeTurn) {
                if (!activeTurn.finalText && activeTurn.text && (!activeTurn.interimParts || activeTurn.interimParts.length === 0)) {
                    activeTurn.finalText = activeTurn.text;
                }
                delete activeTurn._textParts;
                delete activeTurn._finalParts;
                delete activeTurn._sawTools;
                activeTurn = null;
                toolByCallId = new Map();
            }
        };

        const ensureTurn = (rowId, timestamp) => {
            if (!activeTurn) {
                activeTurn = {
                    role: 'assistant',
                    text: '',
                    interimParts: [],
                    finalText: '',
                    _textParts: [],
                    _finalParts: [],
                    _sawTools: false,
                    reasoning: null,
                    toolCalls: [],
                    timeline: [],
                    rowId: rowId || null,
                    timestamp: timestamp || null,
                };
                out.push(activeTurn);
            } else {
                if (rowId) activeTurn.rowId = rowId;
                if (timestamp) activeTurn.timestamp = timestamp;
            }
            return activeTurn;
        };

        for (const m of rawMessages) {
            if (!m || !m.role) continue;
            if (m.role === 'user') {
                flushTurn();
                out.push({
                    role: 'user',
                    text: m.content || '',
                    attachments: Array.isArray(m.attachments) ? m.attachments : [],
                    reasoning: null,
                    rowId: m.row_id || null,
                    timestamp: m.timestamp || null,
                });
            } else if (m.role === 'assistant') {
                const turn = ensureTurn(m.row_id, m.timestamp);
                const text = typeof m.content === 'string' ? m.content : '';
                const hasRowTools = Array.isArray(m.tool_calls) && m.tool_calls.length > 0;
                if (hasRowTools) turn._sawTools = true;
                if (m.reasoning) {
                    appendTimelineReasoning(turn, m.reasoning, '\n\n');
                }
                if (text.trim()) {
                    if (turn._textParts[turn._textParts.length - 1] !== text) {
                        turn._textParts.push(text);
                    }
                    turn.text = turn._textParts.join('\n\n');
                    if (hasRowTools) {
                        if (turn.interimParts[turn.interimParts.length - 1] !== text.trim()) {
                            turn.interimParts.push(text.trim());
                            appendTimelineInterim(turn, text.trim());
                        }
                    } else {
                        if (turn._finalParts[turn._finalParts.length - 1] !== text) {
                            turn._finalParts.push(text);
                        }
                        turn.finalText = turn._finalParts.join('\n\n');
                    }
                }
                if (Array.isArray(m.tool_calls) && m.tool_calls.length > 0) {
                    const stepCards = [];
                    for (const tc of m.tool_calls) {
                        if (!tc) continue;
                        const fn = tc.function || {};
                        const callId = tc.id || null;
                        const name = fn.name || tc.name || 'tool';
                        const rawArgs =
                            fn.arguments !== undefined ? fn.arguments : tc.arguments || '';
                        const argsStr =
                            typeof rawArgs === 'string' ? rawArgs : JSON.stringify(rawArgs);
                        const card = {
                            name,
                            args_summary: argsStr.slice(0, 2000),
                            call_id: callId,
                            output: null,
                            progress: null,
                        };
                        turn.toolCalls.push(card);
                        stepCards.push(card);
                        if (callId) toolByCallId.set(callId, card);
                        const detectedSkill = extractSkillFromToolCall(name, rawArgs);
                        if (detectedSkill) {
                            appendLoadedSkill(turn, detectedSkill.name, detectedSkill.path, detectedSkill.source);
                        }
                    }
                    if (stepCards.length > 0) {
                        ensureTimeline(turn).push({ type: 'tools', toolCalls: stepCards });
                    }
                }
                const pt = Number(m.prompt_tokens || 0);
                const ct = Number(m.completion_tokens || 0);
                const tt = Number(m.total_tokens || (pt + ct));
                const tpsVal = Number(m.tps || 0);
                const modelVal = typeof m.model === 'string' && m.model.trim() ? m.model.trim() : null;
                if (pt > 0 || ct > 0 || tt > 0 || tpsVal > 0 || modelVal) {
                    turn.turnUsage = {
                        prompt_tokens: pt,
                        completion_tokens: ct,
                        total_tokens: tt,
                        last_prompt_tokens: Number(m.last_prompt_tokens || 0),
                        api_calls: Number(m.api_calls || 0),
                        tps: tpsVal,
                        duration_secs: Number(m.duration_secs || 0),
                        model: modelVal || (turn.turnUsage && turn.turnUsage.model) || null,
                    };
                }
            } else if (m.role === 'system') {
                const rawSys = typeof m.content === 'string' ? m.content.trim() : '';
                const markers = [
                    '[CONTEXT-COMPACTION]',
                    '[CONTEXT-CHECKPOINT / FAZIT]',
                    '[MICRO-COMPACTION]',
                ];
                const hitMarker = markers.find((mk) => rawSys.startsWith(mk));
                if (hitMarker) {
                    flushTurn();
                    const cleanBody = rawSys.slice(hitMarker.length).trim();
                    out.push({
                        role: 'compaction',
                        marker: hitMarker,
                        text: cleanBody,
                        rowId: m.row_id || null,
                        timestamp: m.timestamp || null,
                    });
                }
            } else if (m.role === 'tool') {
                const turn = ensureTurn(null, m.timestamp);
                const callId = m.tool_call_id || null;
                const toolName = m.tool_name || m.name || 'tool';
                let target = callId && toolByCallId.get(callId);
                if (!target) {
                    target = turn.toolCalls.find(
                        (t) =>
                            t.name === toolName &&
                            (t.output === null || t.output === undefined)
                    );
                }
                if (!target) {
                    target = {
                        name: toolName,
                        args_summary: '',
                        call_id: callId,
                        output: null,
                        progress: null,
                    };
                    turn.toolCalls.push(target);
                    appendTimelineToolCard(turn, target);
                    if (callId) toolByCallId.set(callId, target);
                }
                target.output = m.content || '';
            }
        }
        flushTurn();
        return out;
    }

    function mergePreservedTurnMeta(nextMsgs, prevMsgs, cachedMetaByKey, sessionId) {
        if (!Array.isArray(nextMsgs)) return [];
        const prevByRowId = new Map();
        const prevAssistants = [];
        if (Array.isArray(prevMsgs)) {
            for (const pm of prevMsgs) {
                if (!pm) continue;
                if (pm.rowId) prevByRowId.set(String(pm.rowId), pm);
                if (pm.role === 'assistant') prevAssistants.push(pm);
            }
        }
        const cache = cachedMetaByKey && typeof cachedMetaByKey === 'object' ? cachedMetaByKey : null;
        let assistantIdx = 0;
        for (const m of nextMsgs) {
            if (!m) continue;
            if (m.role !== 'assistant') {
                const byRow = m.rowId ? prevByRowId.get(String(m.rowId)) : null;
                if (!m.timestamp && byRow && byRow.timestamp) m.timestamp = byRow.timestamp;
                continue;
            }
            const byRow = m.rowId ? prevByRowId.get(String(m.rowId)) : null;
            const byIdx = prevAssistants[assistantIdx] || null;
            const rowCacheKey = m.rowId ? `row:${m.rowId}` : null;
            const idxCacheKey = sessionId ? `turn:${sessionId}:${assistantIdx}` : null;
            const cached = cache ? ((rowCacheKey && cache[rowCacheKey]) || (idxCacheKey && cache[idxCacheKey]) || null) : null;
            const prevMeta = (byRow && byRow.turnUsage)
                || (byIdx && byIdx.turnUsage && (assistantIdx === nextMsgs.filter((x) => x && x.role === 'assistant').length - 1 || !m.rowId || byIdx.rowId === m.rowId || String(byIdx.text || '').slice(0, 64) === String(m.text || '').slice(0, 64)) ? byIdx.turnUsage : null)
                || (cached && cached.turnUsage)
                || null;
            if (!m.turnUsage) {
                if (prevMeta) m.turnUsage = prevMeta;
            } else if (prevMeta) {
                if (!m.turnUsage.last_prompt_tokens && prevMeta.last_prompt_tokens) {
                    m.turnUsage.last_prompt_tokens = prevMeta.last_prompt_tokens;
                }
                if (!m.turnUsage.api_calls && prevMeta.api_calls) {
                    m.turnUsage.api_calls = prevMeta.api_calls;
                }
            }
            if (!m.timestamp) {
                if (byRow && byRow.timestamp) m.timestamp = byRow.timestamp;
                else if (byIdx && byIdx.timestamp) m.timestamp = byIdx.timestamp;
                else if (cached && cached.timestamp) m.timestamp = cached.timestamp;
            }
            assistantIdx++;
        }
        return nextMsgs;
    }

    function computeReloadFingerprint(msgs) {
        if (!Array.isArray(msgs)) return '0:';
        const last = msgs.length ? msgs[msgs.length - 1] : null;
        if (!last) return '0:';
        const tcList = Array.isArray(last.toolCalls) ? last.toolCalls : [];
        const doneCount = tcList.filter((t) => t.output !== null && t.output !== undefined).length;
        const attCount = msgs.reduce(
            (sum, item) => sum + (Array.isArray(item && item.attachments) ? item.attachments.length : 0),
            0
        );
        return [
            msgs.length,
            last.rowId || '',
            (last.text || '').length,
            (last.reasoning || '').length,
            Array.isArray(last.timeline) ? last.timeline.length : 0,
            tcList.length,
            doneCount,
            attCount,
        ].join(':');
    }

    function registerStream(sessionId, controller) {
        abortStream(sessionId);
        if (sessionId && controller) {
            activeStreams.set(sessionId, controller);
        }
    }

    function unregisterStream(sessionId, controller) {
        if (!sessionId) return;
        const cur = activeStreams.get(sessionId);
        if (!controller || cur === controller) {
            activeStreams.delete(sessionId);
        }
    }

    function abortStream(sessionId) {
        if (!sessionId) return false;
        const cur = activeStreams.get(sessionId);
        if (!cur) return false;
        activeStreams.delete(sessionId);
        clearRenderTimer();
        try {
            cur.abort();
        } catch {
            // ignore
        }
        return true;
    }

    function normalizeAttachmentForComposer(att) {
        if (!att || typeof att !== 'object') return null;
        const dataUrl = String(att.dataUrl || att.data_url || att.url || '').trim();
        const textContentRaw =
            att.textContent !== undefined ? att.textContent : att.text_content;
        const localPathRaw =
            att.localPath !== undefined ? att.localPath : att.local_path;
        const mimeRaw = att.mime || att.mime_type || '';
        const out = {
            name: att.name || 'Anhang',
            mime: mimeRaw,
            dataUrl,
        };
        if (textContentRaw !== undefined && textContentRaw !== null) {
            out.textContent = String(textContentRaw);
        }
        if (localPathRaw) {
            out.localPath = String(localPathRaw);
        }
        if (typeof att.size === 'number' && Number.isFinite(att.size)) {
            out.size = att.size;
        }
        if (att.kind) {
            out.kind = att.kind;
        }
        return out;
    }

    function resolveMessageActionPayload(messages, opts) {
        const list = Array.isArray(messages) ? messages : [];
        const o = opts || {};
        const rowIdVal =
            o.rowId !== undefined && o.rowId !== null && o.rowId !== '' ? o.rowId : null;
        const idxNum = Number(o.msgIndex);
        let resolvedIdx = -1;
        if (rowIdVal !== null) {
            const targetKey = String(rowIdVal);
            resolvedIdx = list.findIndex(
                (m) => m && m.rowId !== undefined && m.rowId !== null && String(m.rowId) === targetKey
            );
        }
        if (resolvedIdx < 0 && Number.isInteger(idxNum) && idxNum >= 0 && idxNum < list.length) {
            resolvedIdx = idxNum;
        }
        const m = resolvedIdx >= 0 ? list[resolvedIdx] : null;
        if (!m) {
            return {
                found: false,
                role: null,
                rowId: rowIdVal,
                index: -1,
                text: String(o.fallbackText || ''),
                attachments: [],
            };
        }
        const rawText =
            m.role === 'assistant' && typeof m.finalText === 'string' && m.finalText.trim()
                ? m.finalText
                : (m.text || '');
        const reasoningText = typeof m.reasoning === 'string' ? m.reasoning : '';
        const hasInlineThink = (typeof messageHasThinkingChain === 'function')
            ? messageHasThinkingChain({ role: m.role, text: rawText, reasoning: '' })
            : /<\/?(?:think|thought|reasoning)>/i.test(String(rawText || ''));
        const hasReasoning = Boolean(reasoningText.trim() || hasInlineThink);
        const attachments = Array.isArray(m.attachments)
            ? m.attachments.map(normalizeAttachmentForComposer).filter(Boolean)
            : [];
        return {
            found: true,
            role: m.role || null,
            rowId: m.rowId !== undefined && m.rowId !== null ? m.rowId : rowIdVal,
            index: resolvedIdx,
            text: String(rawText),
            reasoning: reasoningText,
            hasReasoning,
            attachments,
        };
    }

    function isStreamActive(sessionId) {
        return activeStreams.has(sessionId);
    }

    function resolveClarifyQid(question, index) {
        if (question && typeof question.qid === 'string' && question.qid.trim()) {
            return question.qid.trim();
        }
        if (question && typeof question.id === 'string' && question.id.trim()) {
            return question.id.trim();
        }
        const safeIdx = Number.isInteger(index) && index >= 0 ? index : 0;
        return `q${safeIdx}`;
    }

    function toggleClarifyDraftChoice(currentDraft, choiceText, multiSelect) {
        const draft = currentDraft && typeof currentDraft === 'object' ? currentDraft : {};
        const selected = Array.isArray(draft.selected)
            ? draft.selected.map((s) => String(s))
            : [];
        const customText = typeof draft.customText === 'string' ? draft.customText : '';
        const val = String(choiceText === undefined || choiceText === null ? '' : choiceText);
        let nextSelected;
        if (multiSelect) {
            if (selected.includes(val)) {
                nextSelected = selected.filter((item) => item !== val);
            } else {
                selected.push(val);
                nextSelected = selected;
            }
        } else if (selected.length === 1 && selected[0] === val) {
            nextSelected = [];
        } else {
            nextSelected = [val];
        }
        return {
            selected: nextSelected,
            customText,
        };
    }

    function buildClarifyAnswersPayload(questions, draftMap) {
        const list = Array.isArray(questions) ? questions : [];
        const drafts = draftMap && typeof draftMap === 'object' ? draftMap : {};
        const answers = {};
        let answeredCount = 0;

        for (let i = 0; i < list.length; i += 1) {
            const q = list[i] || {};
            const qid = resolveClarifyQid(q, i);
            const entry = drafts[qid] && typeof drafts[qid] === 'object' ? drafts[qid] : {};
            const selected = Array.isArray(entry.selected)
                ? entry.selected.map((s) => String(s)).filter(Boolean)
                : [];
            const custom = typeof entry.customText === 'string' ? entry.customText.trim() : '';
            const isMulti = Boolean(q.multi_select);

            if (isMulti) {
                const combined = selected.slice();
                if (custom && !combined.includes(custom)) {
                    combined.push(custom);
                }
                if (combined.length > 0) {
                    answers[qid] = combined;
                    answeredCount += 1;
                }
            } else if (selected.length > 0 && custom) {
                const cleanSel = selected[0].replace(/\s*\((?:Recommended|Empfohlen)\)\s*$/i, '').trim();
                answers[qid] = `${cleanSel} — ${custom}`;
                answeredCount += 1;
            } else if (selected.length > 0) {
                answers[qid] = selected[0];
                answeredCount += 1;
            } else if (custom) {
                answers[qid] = custom;
                answeredCount += 1;
            }
        }

        return {
            answers,
            answeredCount,
            totalCount: list.length,
        };
    }

    global.HermesChatStream = {
        parseSseFrame,
        consumeSseReader,
        applyStreamFrame,
        scheduleRender,
        clearRenderTimer,
        normalizeSessionMessages,
        mergePreservedTurnMeta,
        computeReloadFingerprint,
        normalizeAttachmentForComposer,
        resolveMessageActionPayload,
        resolveClarifyQid,
        toggleClarifyDraftChoice,
        buildClarifyAnswersPayload,
        registerStream,
        unregisterStream,
        abortStream,
        isStreamActive,
    };
})(typeof globalThis !== 'undefined' ? globalThis : window);
