// Composer-lokales Subagent-Panel (inspiriert von apps/desktop/src/app/chat/composer/status-stack/subagent-*.tsx)
(function (global) {
    'use strict';

    const bySession = new Map(); // sessionId -> Map<delegationId, item>
    const todosBySession = new Map(); // sessionId -> { todos: Array, summary: Object, revision: Number }
    const dismissedTodoSessions = new Set(); // sessionIds where completed todo bar was dismissed
    let collapsedTodoSection = false;
    const drafts = new Map(); // delegationId -> steer draft text
    const tails = new Map(); // delegationId -> { available, text, status, loading }
    const dismissedCompleted = new Set(); // delegationIds explicitly dismissed from composer bar
    let activeSessionId = null;
    let selectedId = null;
    let collapsedSection = false;
    let tailTimer = null;
    let tickTimer = null;
    let feedbackMap = new Map(); // delegationId -> { msg, error }

    function esc(s) {
        return String(s ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/`/g, '&#96;');
    }

    function getApiBase() {
        if (typeof global.API_BASE === 'string') return global.API_BASE;
        if (typeof API_BASE === 'string') return API_BASE;
        return '';
    }

    function getSessionMap(sid) {
        if (!sid) return null;
        if (!bySession.has(sid)) bySession.set(sid, new Map());
        return bySession.get(sid);
    }

    function formatElapsed(startedAtSec, finishedAtSec) {
        if (!startedAtSec || !Number.isFinite(Number(startedAtSec))) return '';
        const end = finishedAtSec && Number.isFinite(Number(finishedAtSec))
            ? Number(finishedAtSec)
            : (Date.now() / 1000);
        const secs = Math.max(0, Math.floor(end - Number(startedAtSec)));
        if (secs < 60) return `${secs}s`;
        const m = Math.floor(secs / 60);
        const r = secs % 60;
        return `${m}m ${r < 10 ? '0' : ''}${r}s`;
    }

    function stopTimers() {
        if (tailTimer) {
            clearInterval(tailTimer);
            tailTimer = null;
        }
        if (tickTimer) {
            clearInterval(tickTimer);
            tickTimer = null;
        }
    }

    function getAllDelegations() {
        const out = [];
        for (const map of bySession.values()) {
            if (!map) continue;
            for (const it of map.values()) {
                if (it) out.push(it);
            }
        }
        return out;
    }

    function hasPendingApprovalForChild(childSid) {
        if (!childSid) return false;
        const pending = global.__pendingApprovalSessionIds;
        if (!pending) return false;
        const key = String(childSid);
        if (typeof pending.has === 'function') return pending.has(key);
        if (Array.isArray(pending)) return pending.includes(key);
        return false;
    }

    function hasPendingClarifyForChild(childSid) {
        if (!childSid) return false;
        const pending = global.__pendingClarifySessionIds;
        if (!pending) return false;
        const key = String(childSid);
        if (typeof pending.has === 'function') return pending.has(key);
        if (Array.isArray(pending)) return pending.includes(key);
        return false;
    }

    function getVisibleItems(sid) {
        const map = bySession.get(sid);
        if (!map) return [];
        const items = Array.from(map.values()).filter((it) => {
            if (!it) return false;
            if (it.status === 'running' || it.status === 'queued') return true;
            return !dismissedCompleted.has(it.id);
        });
        // Laufende zuerst, danach zuletzt aktualisierte (max 6 kompakte Zeilen)
        items.sort((a, b) => {
            const aLive = a.status === 'running' || a.status === 'queued' ? 1 : 0;
            const bLive = b.status === 'running' || b.status === 'queued' ? 1 : 0;
            if (aLive !== bLive) return bLive - aLive;
            return Number(b.created_at || 0) - Number(a.created_at || 0);
        });
        return items.slice(0, 6);
    }

    function updateLiveTimersOnly() {
        const doc = global.document;
        if (!doc) return;
        const bar = doc.getElementById('hermes-subagent-bar');
        if (!bar || typeof bar.querySelectorAll !== 'function') return;
        const sid = activeSessionId || global.__activeSessionId;
        const map = sid ? bySession.get(sid) : null;
        if (!map) return;
        bar.querySelectorAll('.h-subagent-timer[data-sub-timer-id]').forEach((el) => {
            const id = el.dataset.subTimerId;
            const it = id ? map.get(id) : null;
            if (it) {
                el.textContent = formatElapsed(it.created_at, it.finished_at);
            }
        });
    }

    function ensureTimersForCurrentState() {
        const items = activeSessionId ? getVisibleItems(activeSessionId) : [];
        const hasLive = items.some((it) => it.status === 'running' || it.status === 'queued');
        if (!hasLive && !selectedId) {
            stopTimers();
            return;
        }
        if (hasLive && !tickTimer && typeof setInterval === 'function') {
            tickTimer = setInterval(() => {
                updateLiveTimersOnly();
            }, 1000);
        } else if (!hasLive && tickTimer) {
            clearInterval(tickTimer);
            tickTimer = null;
        }

        if (selectedId && !tailTimer && typeof setInterval === 'function') {
            tailTimer = setInterval(() => {
                if (selectedId) fetchTail(selectedId);
            }, 2000);
        } else if (!selectedId && tailTimer) {
            clearInterval(tailTimer);
            tailTimer = null;
        }
    }

    async function fetchTail(id) {
        if (!id || typeof fetch !== 'function') return;
        try {
            const res = await fetch(`${getApiBase()}/api/delegations/${encodeURIComponent(id)}/tail`);
            if (!res || !res.ok) return;
            const data = await res.json();
            if (!data || !data.ok) return;
            const txt = typeof data.text === 'string' ? data.text.slice(-16384) : '';
            tails.set(id, {
                available: !!data.available && txt.trim().length > 0,
                text: txt,
                status: data.status || 'unknown',
            });
            if (selectedId === id) render();
        } catch {
            // Ignoriere transiente Poll-Fehler
        }
    }

    async function steer(id, rawText, interruptFlag) {
        const text = String(rawText !== undefined ? rawText : (drafts.get(id) || '')).trim();
        if (!id || !text || typeof fetch !== 'function') return false;
        const interrupt = !!interruptFlag;
        try {
            const res = await fetch(`${getApiBase()}/api/delegations/${encodeURIComponent(id)}/steer`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text, interrupt })
            });
            const data = res ? await res.json().catch(() => null) : null;
            if (!res || !res.ok || !data || !data.ok) {
                feedbackMap.set(id, { msg: (data && data.error) || 'Steering fehlgeschlagen', error: true });
                render();
                return false;
            }
            drafts.set(id, '');
            feedbackMap.set(id, { msg: interrupt ? 'Interrupt-Steer an Subagent gesendet ⚡' : 'Steering an Subagent gesendet ✓', error: false });
            render();
            fetchTail(id);
            return true;
        } catch (e) {
            feedbackMap.set(id, { msg: e.message || 'Netzwerkfehler', error: true });
            render();
            return false;
        }
    }

    async function interrupt(id) {
        if (!id || typeof fetch !== 'function') return false;
        try {
            const res = await fetch(`${getApiBase()}/api/delegations/${encodeURIComponent(id)}/interrupt`, {
                method: 'POST'
            });
            const data = res ? await res.json().catch(() => null) : null;
            if (!res || !res.ok || !data || !data.ok) {
                feedbackMap.set(id, { msg: (data && data.error) || 'Stop fehlgeschlagen', error: true });
                render();
                return false;
            }
            const map = activeSessionId ? bySession.get(activeSessionId) : null;
            if (map && map.has(id)) {
                const cur = map.get(id);
                map.set(id, { ...cur, status: 'stopped', finished_at: Date.now() / 1000 });
            }
            feedbackMap.set(id, { msg: 'Stop angefordert ⏹', error: false });
            render();
            return true;
        } catch (e) {
            feedbackMap.set(id, { msg: e.message || 'Netzwerkfehler', error: true });
            render();
            return false;
        }
    }

    async function refresh(sessionId) {
        const sid = sessionId || activeSessionId || global.__activeSessionId;
        if (!sid || typeof fetch !== 'function') return [];
        activeSessionId = sid;
        try {
            const res = await fetch(`${getApiBase()}/api/delegations?session_id=${encodeURIComponent(sid)}`);
            if (!res || !res.ok) return [];
            const data = await res.json();
            const list = Array.isArray(data && data.delegations) ? data.delegations : [];
            const map = getSessionMap(sid);
            list.forEach((it) => {
                if (!it || !it.id) return;
                const prev = map.get(it.id) || {};
                map.set(it.id, { ...prev, ...it });
            });
            render();
            if (selectedId) fetchTail(selectedId);
            return list;
        } catch {
            return [];
        }
    }

    function onEvent(data) {
        if (!data || !data.type) return;
        const sid = data.session_id || activeSessionId;
        const delId = data.delegation_id || data.id;
        if (!sid || !delId) return;
        const map = getSessionMap(sid);
        const nowSec = Date.now() / 1000;
        if (data.type === 'delegation_started') {
            dismissedCompleted.delete(delId);
            const prev = map.get(delId) || {};
            map.set(delId, {
                ...prev,
                id: delId,
                parent_session_id: sid,
                child_session_id: data.child_session_id || data.child_session || prev.child_session_id || '',
                goal: data.goal_preview || prev.goal || 'Subagent-Aufgabe',
                status: 'running',
                created_at: prev.created_at || nowSec,
            });
            if (!activeSessionId) activeSessionId = sid;
            if (sid === activeSessionId) render();
        } else if (data.type === 'delegation_completed') {
            dismissedCompleted.delete(delId);
            const prev = map.get(delId) || {};
            map.set(delId, {
                ...prev,
                id: delId,
                parent_session_id: sid,
                child_session_id: data.child_session_id || data.child_session || prev.child_session_id || '',
                goal: prev.goal || data.goal_preview || 'Subagent-Aufgabe',
                status: data.status || 'completed',
                result_summary: data.result_summary !== undefined ? data.result_summary : prev.result_summary,
                error: data.error !== undefined ? data.error : prev.error,
                created_at: prev.created_at || nowSec,
                finished_at: nowSec,
            });
            if (sid === activeSessionId) {
                render();
                if (selectedId === delId) fetchTail(delId);
            }
        }
    }

    function setActiveSession(sessionId) {
        const nextSid = sessionId || null;
        const changed = nextSid !== activeSessionId;
        activeSessionId = nextSid;
        if (selectedId) {
            const map = activeSessionId ? bySession.get(activeSessionId) : null;
            if (!map || !map.has(selectedId)) selectedId = null;
        }
        render();
        renderTodoBar();
        if (activeSessionId) refresh(activeSessionId);
        if (changed) {
            if (typeof global.refreshPendingRequests === 'function') {
                global.refreshPendingRequests();
            }
            if (typeof global.renderSessionTree === 'function' && activeSessionId) {
                global.renderSessionTree();
            }
        }
    }

    function select(id) {
        if (!id) {
            selectedId = null;
        } else {
            selectedId = selectedId === id ? null : id;
            if (selectedId) fetchTail(selectedId);
        }
        render();
    }

    function inspectFromChat(sessionId, delegationId) {
        if (sessionId) activeSessionId = sessionId;
        if (delegationId) {
            dismissedCompleted.delete(delegationId);
            selectedId = delegationId;
            collapsedSection = false;
            refresh(activeSessionId).then(() => {
                fetchTail(delegationId);
                render();
            });
        }
    }

    function statusGlyphHtml(status) {
        if (status === 'running' || status === 'queued') {
            return '<span class="h-subagent-dot is-running" title="Läuft"></span>';
        }
        if (status === 'completed' || status === 'success') {
            return '<span class="h-subagent-dot is-done" title="Abgeschlossen">✓</span>';
        }
        if (status === 'stopped') {
            return '<span class="h-subagent-dot is-stopped" title="Gestoppt">⏹</span>';
        }
        return '<span class="h-subagent-dot is-failed" title="Fehlgeschlagen">✕</span>';
    }

    function render() {
        const doc = global.document;
        if (!doc) return;
        const bar = doc.getElementById('hermes-subagent-bar');
        if (!bar) return;

        const sid = activeSessionId || global.__activeSessionId;
        const items = sid ? getVisibleItems(sid) : [];
        if (!items.length) {
            bar.style.display = 'none';
            bar.innerHTML = '';
            ensureTimersForCurrentState();
            if (typeof global.syncComposerLayout === 'function') global.syncComposerLayout();
            return;
        }

        const liveCount = items.filter((it) => it.status === 'running' || it.status === 'queued').length;
        bar.style.display = 'flex';

        const rowsHtml = collapsedSection ? '' : items.map((it) => {
            const isSelected = selectedId === it.id;
            const isLive = it.status === 'running' || it.status === 'queued';
            const shortId = String(it.id || '').slice(0, 8);
            const elapsed = formatElapsed(it.created_at, it.finished_at);
            const hasPendingApproval = isLive && hasPendingApprovalForChild(it.child_session_id);
            const hasPendingClarify = isLive && !hasPendingApproval && hasPendingClarifyForChild(it.child_session_id);
            const approvalPill = hasPendingApproval
                ? '<span class="h-subagent-approval-pill" title="Subagent wartet auf deine Freigabe im Hauptchat">🛡️ Freigabe offen</span>'
                : (hasPendingClarify
                    ? '<span class="h-subagent-approval-pill" title="Subagent wartet auf deine Antwort im Hauptchat">❓ Rückfrage offen</span>'
                    : '');
            const subtitle = isLive
                ? `Child ${it.child_session_id || shortId} · ${hasPendingApproval ? 'wartet auf Freigabe…' : (hasPendingClarify ? 'wartet auf Antwort…' : 'läuft…')}`
                : String(it.error || it.result_summary || it.status || '').replace(/\s+/g, ' ').slice(0, 110);

            const dismissBtn = !isLive
                ? `<button type="button" class="h-queue-btn" data-sub-action="dismiss" data-sub-id="${esc(it.id)}" title="Aus Leiste ausblenden">✕</button>`
                : '';

            let detailHtml = '';
            if (isSelected) {
                const tailInfo = tails.get(it.id);
                const draftVal = drafts.get(it.id) || '';
                const fb = feedbackMap.get(it.id);
                const controlsHtml = isLive ? `
                    <div class="h-subagent-controls">
                        <input type="text" class="h-queue-edit-input h-subagent-steer-input" data-sub-id="${esc(it.id)}" value="${esc(draftVal)}" placeholder="Hinweis / Steer an Subagent senden…" />
                        <button type="button" class="h-subagent-btn-primary" data-sub-action="steer" data-sub-id="${esc(it.id)}" title="Sanfte Kurskorrektur einspeisen">🧭 Steer</button>
                        <button type="button" class="h-subagent-btn-warn" data-sub-action="steer-interrupt" data-sub-id="${esc(it.id)}" title="Laufendes Streaming sofort unterbrechen und umlenken">⚡ Interrupt</button>
                        <button type="button" class="h-subagent-btn-danger" data-sub-action="interrupt" data-sub-id="${esc(it.id)}">⏹ Stop</button>
                    </div>
                    ${fb ? `<div class="h-subagent-feedback ${fb.error ? 'is-error' : ''}">${esc(fb.msg)}</div>` : ''}
                ` : '';
                const openChildBtn = it.child_session_id
                    ? `<button type="button" class="h-queue-btn" data-sub-action="open-child" data-sub-child="${esc(it.child_session_id)}" title="Subagent-Session öffnen">↗ Session öffnen</button>`
                    : '';
                const tailText = tailInfo && tailInfo.available
                    ? tailInfo.text
                    : (it.result_summary || it.error || 'Warte auf Aktivität des Subagenten…');
                detailHtml = `
                    <div class="h-subagent-detail" data-slot="composer-subagent-detail">
                        ${controlsHtml}
                        <div class="h-subagent-transcript" data-slot="subagent-transcript">
                            <div class="h-subagent-transcript-hdr">
                                <span>Live-Transkript (#${esc(shortId)})</span>
                                <span>${openChildBtn}</span>
                            </div>
                            <pre class="h-subagent-transcript-pre">${esc(tailText)}</pre>
                        </div>
                    </div>
                `;
            }

            return `
                <div class="h-subagent-row-wrap ${isSelected ? 'is-selected' : ''} ${(hasPendingApproval || hasPendingClarify) ? 'has-pending-approval' : ''}">
                    <div class="h-subagent-row" data-sub-action="toggle-select" data-sub-id="${esc(it.id)}">
                        ${statusGlyphHtml(it.status)}
                        <span class="h-subagent-goal">${esc(it.goal || 'Subagent')}</span>
                        <span class="h-subagent-meta">${esc(subtitle)}</span>
                        ${approvalPill}
                        ${elapsed ? `<span class="h-subagent-timer" data-sub-timer-id="${esc(it.id)}">${esc(elapsed)}</span>` : ''}
                        <button type="button" class="h-queue-btn" data-sub-action="toggle-select" data-sub-id="${esc(it.id)}" title="Details &amp; Transkript">${isSelected ? '▴' : '▾'}</button>
                        ${dismissBtn}
                    </div>
                    ${detailHtml}
                </div>
            `;
        }).join('');

        const clearDoneBtn = items.some((it) => it.status !== 'running' && it.status !== 'queued')
            ? '<button type="button" class="h-queue-btn" data-sub-action="clear-done" title="Abgeschlossene ausblenden">Erledigte ✕</button>'
            : '';

        bar.innerHTML = `
            <div class="h-subagent-header">
                <button type="button" class="h-subagent-header-toggle" data-sub-action="toggle-collapse">
                    <span>🤖 SUBAGENTS (${liveCount > 0 ? `${liveCount} aktiv` : items.length})</span>
                    <span>${collapsedSection ? '▾' : '▴'}</span>
                </button>
                <span class="h-queue-header-actions">${clearDoneBtn}</span>
            </div>
            ${collapsedSection ? '' : `<div class="h-subagent-list">${rowsHtml}</div>`}
        `;

        if (typeof global.syncComposerLayout === 'function') global.syncComposerLayout();

        if (typeof bar.querySelectorAll === 'function') {
            bar.querySelectorAll('[data-sub-action]').forEach((el) => {
                el.addEventListener('click', (e) => {
                    e.stopPropagation();
                    const act = el.dataset.subAction;
                    const id = el.dataset.subId;
                    if (act === 'toggle-collapse') {
                        collapsedSection = !collapsedSection;
                        render();
                    } else if (act === 'toggle-select') {
                        select(id);
                    } else if (act === 'dismiss' && id) {
                        dismissedCompleted.add(id);
                        if (selectedId === id) selectedId = null;
                        render();
                    } else if (act === 'clear-done') {
                        items.forEach((it) => {
                            if (it.status !== 'running' && it.status !== 'queued') {
                                dismissedCompleted.add(it.id);
                            }
                        });
                        render();
                    } else if (act === 'steer' && id) {
                        const inp = bar.querySelector(`.h-subagent-steer-input[data-sub-id="${id}"]`);
                        steer(id, inp ? inp.value : '', false);
                    } else if (act === 'steer-interrupt' && id) {
                        const inp = bar.querySelector(`.h-subagent-steer-input[data-sub-id="${id}"]`);
                        steer(id, inp ? inp.value : '', true);
                    } else if (act === 'interrupt' && id) {
                        interrupt(id);
                    } else if (act === 'open-child') {
                        const csid = el.dataset.subChild;
                        if (csid && typeof global.openAgentSession === 'function') {
                            global.openAgentSession(csid);
                        }
                    }
                });
            });
            bar.querySelectorAll('.h-subagent-steer-input').forEach((inp) => {
                const id = inp.dataset.subId;
                inp.addEventListener('input', () => drafts.set(id, inp.value));
                inp.addEventListener('keydown', (e) => {
                    e.stopPropagation();
                    if (e.key === 'Enter' && !e.shiftKey) {
                        e.preventDefault();
                        steer(id, inp.value);
                    }
                });
            });
        }

        ensureTimersForCurrentState();
    }

    function parseJsonSafe(raw) {
        if (!raw) return null;
        if (typeof raw === 'object') return raw;
        const s = String(raw).trim();
        if (!s.startsWith('{') && !s.startsWith('[')) return null;
        try {
            return JSON.parse(s);
        } catch {
            return null;
        }
    }

    function extractTodoListPayload(tc) {
        if (!tc) return null;
        const outObj = parseJsonSafe(tc.output);
        if (outObj && Array.isArray(outObj.todos)) {
            return {
                todos: outObj.todos,
                summary: outObj.summary || null,
                revision: outObj.revision || null,
                done: true,
            };
        }
        const argObj = parseJsonSafe(tc.args_summary || tc.input);
        if (argObj && Array.isArray(argObj.todos)) {
            return {
                todos: argObj.todos,
                summary: null,
                revision: null,
                done: tc.output !== null && tc.output !== undefined,
            };
        }
        return null;
    }

    function normalizeTodoItems(rawTodos) {
        if (!Array.isArray(rawTodos)) return [];
        return rawTodos
            .filter((t) => t && (t.content || t.description || t.title || t.id))
            .map((t, idx) => {
                const rawSt = String(t.status || 'pending').trim().toLowerCase();
                const status = ['completed', 'in_progress', 'pending', 'cancelled'].includes(rawSt)
                    ? rawSt
                    : (rawSt === 'done' ? 'completed' : 'pending');
                const title = String(t.content || t.title || '').trim();
                const descRaw = String(t.description || t.details || t.notes || '').trim();
                const content = title || descRaw;
                const description = (title && descRaw && descRaw !== title) ? descRaw : '';
                return {
                    id: String(t.id !== undefined && t.id !== null ? t.id : idx + 1),
                    content,
                    description,
                    status,
                    parent: t.parent ? String(t.parent) : null,
                };
            });
    }

    function todoStatusMeta(status) {
        switch (status) {
            case 'completed':
                return { icon: '✅', label: 'Erledigt', cls: 'is-completed' };
            case 'in_progress':
                return { icon: '🔄', label: 'In Arbeit', cls: 'is-in_progress' };
            case 'cancelled':
                return { icon: '🚫', label: 'Abgebrochen', cls: 'is-cancelled' };
            default:
                return { icon: '⬜', label: 'Offen', cls: 'is-pending' };
        }
    }

    function computeTodoCounts(items) {
        const total = items.length;
        const completed = items.filter((i) => i.status === 'completed').length;
        const inProgress = items.filter((i) => i.status === 'in_progress').length;
        const pending = items.filter((i) => i.status === 'pending').length;
        const cancelled = items.filter((i) => i.status === 'cancelled').length;
        const effectiveTotal = Math.max(0, total - cancelled);
        const pct = effectiveTotal > 0 ? Math.min(100, Math.round((completed / effectiveTotal) * 100)) : (total > 0 ? 100 : 0);
        return { total, completed, inProgress, pending, cancelled, pct };
    }

    function buildTodoToolCard(tc, opts) {
        const o = opts || {};
        const payload = extractTodoListPayload(tc);
        const items = payload ? normalizeTodoItems(payload.todos) : [];
        if (!items.length) {
            const done = tc && tc.output !== null && tc.output !== undefined;
            const fallbackText = done ? String(tc.output || 'Keine Aufgaben Einträge.') : 'Aufgabenliste wird aktualisiert…';
            return `
                <details class="todo-tool-card" data-todo-card="" open>
                    <summary class="todo-tool-header">
                        <span class="todo-tool-title">📋 Aufgabenplan (todo_list)</span>
                        <span class="todo-status-pill is-pending">${done ? 'Aktualisiert' : '⏳ Läuft…'}</span>
                    </summary>
                    <div class="delegate-tool-summary">${esc(fallbackText.slice(0, 600))}</div>
                </details>
            `;
        }
        const counts = computeTodoCounts(items);
        const allDone = counts.total > 0 && counts.completed + counts.cancelled === counts.total;
        const shouldOpen = o.open !== undefined ? !!o.open : (!allDone || items.length <= 8);
        const activeItem = items.find((i) => i.status === 'in_progress');
        const rowsHtml = items.map((item) => {
            const meta = todoStatusMeta(item.status);
            const isChild = Boolean(item.parent);
            const descHtml = item.description
                ? `<div class="todo-item-desc">${esc(item.description)}</div>`
                : '';
            return `
                <div class="todo-item-row ${meta.cls}${isChild ? ' is-child' : ''}" data-todo-id="${esc(item.id)}">
                    <span class="todo-item-icon" title="${meta.label}">${meta.icon}</span>
                    <span class="todo-item-id">#${esc(item.id)}</span>
                    <div class="todo-item-main">
                        <div class="todo-item-content">${esc(item.content)}</div>
                        ${descHtml}
                    </div>
                    <span class="todo-status-pill ${meta.cls}">${meta.label}</span>
                </div>
            `;
        }).join('');

        const summaryBadges = [];
        if (o.updateCount && o.updateCount > 1) summaryBadges.push(`v${o.updateCount}`);
        summaryBadges.push(`${counts.completed}/${counts.total} erledigt (${counts.pct}%)`);
        if (counts.inProgress > 0) summaryBadges.push(`${counts.inProgress} in Arbeit`);
        if (counts.pending > 0) summaryBadges.push(`${counts.pending} offen`);

        return `
            <details class="todo-tool-card ${allDone ? 'is-done' : ''}" data-todo-card=""${shouldOpen ? ' open' : ''}>
                <summary class="todo-tool-header">
                    <span class="todo-tool-title">📋 Aufgabenplan${activeItem ? ` · Aktuell: ${esc(activeItem.content.slice(0, 58))}` : ''}</span>
                    <span class="todo-tool-summary-badge">${esc(summaryBadges.join(' · '))}</span>
                </summary>
                <div class="todo-progress-track" title="Fortschritt: ${counts.pct}%">
                    <div class="todo-progress-fill" style="width:${counts.pct}%;"></div>
                </div>
                <div class="todo-items-list">${rowsHtml}</div>
            </details>
        `;
    }

    function syncTodosFromMessages(sessionId, messages) {
        const sid = sessionId || activeSessionId || global.__activeSessionId;
        if (!sid) return;
        activeSessionId = sid;
        let latestPayload = null;
        if (Array.isArray(messages)) {
            for (const m of messages) {
                if (!m || !Array.isArray(m.toolCalls)) continue;
                for (const tc of m.toolCalls) {
                    if (!tc || tc.name !== 'todo_list') continue;
                    const p = extractTodoListPayload(tc);
                    if (p && Array.isArray(p.todos) && p.todos.length > 0) {
                        latestPayload = p;
                    }
                }
            }
        }
        if (latestPayload) {
            const norm = normalizeTodoItems(latestPayload.todos);
            const prev = todosBySession.get(sid);
            if (!prev || JSON.stringify(prev.todos) !== JSON.stringify(norm)) {
                dismissedTodoSessions.delete(sid);
            }
            todosBySession.set(sid, {
                todos: norm,
                revision: latestPayload.revision || 1,
            });
        } else {
            todosBySession.delete(sid);
        }
        renderTodoBar();
    }

    function renderTodoBar() {
        const doc = global.document;
        if (!doc) return;
        const bar = doc.getElementById('hermes-todo-bar');
        if (!bar) return;

        const sid = activeSessionId || global.__activeSessionId;
        const entry = sid ? todosBySession.get(sid) : null;
        const items = entry && Array.isArray(entry.todos) ? entry.todos : [];
        if (!items.length || (sid && dismissedTodoSessions.has(sid))) {
            bar.style.display = 'none';
            bar.innerHTML = '';
            if (typeof global.syncComposerLayout === 'function') global.syncComposerLayout();
            return;
        }

        const counts = computeTodoCounts(items);
        const activeItem = items.find((i) => i.status === 'in_progress');
        bar.style.display = 'flex';

        const rowsHtml = collapsedTodoSection ? '' : items.map((item) => {
            const meta = todoStatusMeta(item.status);
            const isChild = Boolean(item.parent);
            const descHtml = item.description
                ? `<div class="todo-item-desc">${esc(item.description)}</div>`
                : '';
            return `
                <div class="todo-item-row ${meta.cls}${isChild ? ' is-child' : ''}" data-todo-id="${esc(item.id)}">
                    <span class="todo-item-icon" title="${meta.label}">${meta.icon}</span>
                    <span class="todo-item-id">#${esc(item.id)}</span>
                    <div class="todo-item-main">
                        <div class="todo-item-content">${esc(item.content)}</div>
                        ${descHtml}
                    </div>
                    <span class="todo-status-pill ${meta.cls}">${meta.label}</span>
                </div>
            `;
        }).join('');

        const activeHint = activeItem
            ? ` · 🔄 ${esc(activeItem.content.slice(0, 55))}`
            : (counts.completed === counts.total ? ' · ✅ Alle erledigt' : '');

        bar.innerHTML = `
            <div class="h-subagent-header">
                <button type="button" class="h-subagent-header-toggle" data-todo-action="toggle-collapse">
                    <span>📋 AUFGABEN (${counts.completed}/${counts.total} erledigt · ${counts.pct}%)${activeHint}</span>
                    <span>${collapsedTodoSection ? '▾' : '▴'}</span>
                </button>
                <span class="h-queue-header-actions">
                    <button type="button" class="h-queue-btn" data-todo-action="dismiss" title="Aufgabenleiste ausblenden">✕</button>
                </span>
            </div>
            <div class="todo-progress-track" style="margin: 0.15rem 0 0.25rem;">
                <div class="todo-progress-fill" style="width:${counts.pct}%;"></div>
            </div>
            ${collapsedTodoSection ? '' : `<div class="todo-items-list">${rowsHtml}</div>`}
        `;

        if (typeof global.syncComposerLayout === 'function') global.syncComposerLayout();

        if (typeof bar.querySelectorAll === 'function') {
            bar.querySelectorAll('[data-todo-action]').forEach((el) => {
                el.addEventListener('click', (e) => {
                    e.stopPropagation();
                    const act = el.dataset.todoAction;
                    if (act === 'toggle-collapse') {
                        collapsedTodoSection = !collapsedTodoSection;
                        renderTodoBar();
                    } else if (act === 'dismiss' && sid) {
                        dismissedTodoSessions.add(sid);
                        renderTodoBar();
                    }
                });
            });
        }
    }

    function mergeDelegateToolCalls(toolCalls) {
        if (!Array.isArray(toolCalls)) return [];
        const byDelId = new Map();
        const ordered = [];
        for (const tc of toolCalls) {
            if (!tc || tc.name !== 'delegate_task') continue;
            const done = tc.output !== null && tc.output !== undefined;
            const parsed = done ? parseJsonSafe(tc.output) : null;
            const parsedArgs = parseJsonSafe(tc.args_summary || tc.input);
            const delObj = (parsed && parsed.delegation) || parsed || {};
            const argObj = parsedArgs || {};
            const delId = String(delObj.delegation_id || delObj.id || argObj.id || argObj.delegation_id || '').trim();
            const childSid = String(delObj.child_session_id || delObj.child_session || '').trim();
            const goal = String(delObj.goal || argObj.goal || argObj.task || argObj.prompt || '').trim();
            const context = String(delObj.context || argObj.context || argObj.description || '').trim();
            const resultSummary = String(delObj.result_summary || delObj.error || delObj.note || '').trim();
            const status = delObj.status || (done ? 'started' : 'running');

            if (delId && byDelId.has(delId)) {
                const entry = byDelId.get(delId);
                const m = entry._merged;
                if (goal && (!m.goal || m.goal === 'Subagent-Delegation')) m.goal = goal;
                if (context && !m.context) m.context = context;
                if (childSid) m.childSid = childSid;
                if (resultSummary) m.resultSummary = resultSummary;
                else if (done && tc.output && !m.resultSummary) m.rawOutput = tc.output;
                if (status) m.status = status;
                if (done) entry.output = tc.output;
            } else {
                const mergedTc = {
                    ...tc,
                    _merged: {
                        delId,
                        childSid,
                        goal: goal || (tc.args_summary && !String(tc.args_summary).trim().startsWith('{') ? String(tc.args_summary) : ''),
                        context,
                        resultSummary,
                        rawOutput: done ? tc.output : '',
                        status,
                    },
                };
                if (delId) byDelId.set(delId, mergedTc);
                ordered.push(mergedTc);
            }
        }
        return ordered;
    }

    function buildDelegateToolCard(tc) {
        const done = tc && tc.output !== null && tc.output !== undefined;
        const m = tc && tc._merged ? tc._merged : null;
        const parsed = done ? parseJsonSafe(tc.output) : null;
        const parsedArgs = parseJsonSafe(tc && (tc.args_summary || tc.input));
        const delObj = (parsed && parsed.delegation) || parsed || {};
        const argObj = parsedArgs || {};
        const delId = (m && m.delId) || delObj.delegation_id || delObj.id || argObj.id || argObj.delegation_id || '';
        const childSid = (m && m.childSid) || delObj.child_session_id || delObj.child_session || '';
        const rawOutStr = (done && tc && tc.output !== null && tc.output !== undefined) ? String(tc.output).trim() : '';
        const looksLikePlainError = done && !parsed && /^(?:Fehler\b|Delegation(?:s-|\b.*(?:abgelehnt|blockiert|fehlgeschlagen|gescheitert))|Subagent\b.*(?:abgelehnt|blockiert|fehlgeschlagen)|Befehl blockiert|Unbekannte delegate_task)/i.test(rawOutStr);
        const isJsonError = Boolean(parsed && (parsed.ok === false || parsed.status === 'failed' || (parsed.error && !parsed.delegation_id && !parsed.child_session_id)));
        const rawStatus = (m && m.status)
            || (isJsonError ? 'failed' : '')
            || (looksLikePlainError ? 'failed' : '')
            || delObj.status
            || (done ? 'started' : 'running');
        const statusLabel = rawStatus === 'completed'
            ? '✅ Abgeschlossen'
            : rawStatus === 'queued'
              ? '🕒 In Warteschlange'
              : rawStatus === 'stopped'
                ? '⏹ Gestoppt'
                : rawStatus === 'failed' || rawStatus === 'timed_out'
                  ? '⚠️ Abgelehnt / Fehlgeschlagen'
                  : rawStatus === 'started'
                    ? '🤖 Gestartet (Asynchron)'
                    : '⏳ Läuft…';
        const statusCls = rawStatus === 'completed'
            ? 'is-done'
            : (rawStatus === 'failed' || rawStatus === 'timed_out' || rawStatus === 'stopped')
              ? 'is-error'
              : 'is-running';
        const rawAction = String(argObj.action || delObj.action || '').trim().toLowerCase();
        const shortId = delId ? String(delId).slice(0, 8) : '';
        const idSuffix = shortId ? ` #${esc(shortId)}` : '';
        const explicitGoal = String((m && m.goal) || delObj.goal || argObj.goal || argObj.task || argObj.prompt || '').trim();
        const rawArgsSummary = tc && tc.args_summary ? String(tc.args_summary).trim() : '';
        const nonJsonSummary = (rawArgsSummary && !rawArgsSummary.startsWith('{') && !rawArgsSummary.startsWith('['))
            ? rawArgsSummary
            : '';
        let titleHtml = '';
        if (rawAction === 'wait' && !argObj.goal && !argObj.task && !argObj.prompt) {
            titleHtml = explicitGoal
                ? `⏳ Warte auf Subagent${idSuffix}: ${esc(explicitGoal.slice(0, 90))}`
                : `⏳ Warte auf Subagent${idSuffix}`;
        } else if (rawAction === 'status' && !argObj.goal && !argObj.task && !argObj.prompt) {
            titleHtml = explicitGoal
                ? `🔎 Status Subagent${idSuffix}: ${esc(explicitGoal.slice(0, 90))}`
                : `🔎 Status von Subagent${idSuffix}`;
        } else if ((rawAction === 'stop' || rawAction === 'cancel' || rawAction === 'interrupt') && !argObj.goal && !argObj.task && !argObj.prompt) {
            titleHtml = explicitGoal
                ? `⏹ Stoppe Subagent${idSuffix}: ${esc(explicitGoal.slice(0, 90))}`
                : `⏹ Stoppe Subagent${idSuffix}`;
        } else if (rawAction === 'steer' && !argObj.goal && !argObj.task && !argObj.prompt) {
            titleHtml = `🧭 Steuere Subagent${idSuffix}`;
        } else if (rawAction === 'list' && !argObj.goal && !argObj.task && !argObj.prompt) {
            titleHtml = '📋 Subagenten-Übersicht';
        } else {
            const goalTitle = explicitGoal || nonJsonSummary || (shortId ? `#${shortId}` : 'Subagent-Delegation');
            titleHtml = `🤖 Subagent: ${esc(String(goalTitle).slice(0, 110))}`;
        }
        const descFromArgs = (m && m.context) || delObj.context || argObj.context || argObj.description || '';
        const assignedProfile = delObj.assigned_profile || argObj.profile || '';
        const assignedRole = delObj.assigned_role || argObj.role || '';
        const resultText = (m && m.resultSummary) || delObj.result_summary || delObj.error || delObj.note || '';
        let fallbackOutput = '';
        if (done && tc && tc.output !== null && tc.output !== undefined) {
            if (parsed && typeof parsed === 'object') {
                fallbackOutput = String(parsed.message || parsed.summary || '').trim()
                    || (rawStatus === 'completed'
                        ? 'Subagent erfolgreich abgeschlossen.'
                        : rawStatus === 'stopped'
                            ? 'Subagent wurde gestoppt.'
                            : rawStatus === 'running' || rawStatus === 'started'
                                ? 'Subagent arbeitet noch…'
                                : String(tc.output || ''));
            } else {
                fallbackOutput = String(tc.output || '');
            }
        }
        const isErrStatus = rawStatus === 'failed' || rawStatus === 'timed_out' || rawStatus === 'stopped';
        const summaryText = isErrStatus
            ? (resultText || fallbackOutput || descFromArgs || 'Subagent fehlgeschlagen.')
            : (resultText || descFromArgs || fallbackOutput || (rawAction === 'wait' ? 'Warte auf Ergebnis des Subagenten…' : 'Subagent arbeitet…'));
        const contextBlock = (descFromArgs && resultText && descFromArgs !== resultText)
            ? `<div class="delegate-tool-context">${esc(String(descFromArgs).slice(0, 400))}</div>`
            : '';
        const openChildBtn = childSid
            ? `<button type="button" class="h-delegate-btn" data-session-id="${esc(childSid)}" data-on-click="event.stopPropagation(); if (typeof openAgentSession === 'function') openAgentSession(this.dataset.sessionId)">↗ Child-Session</button>`
            : '';
        const inspectBtn = delId
            ? `<button type="button" class="h-delegate-btn" data-delegate-id="${esc(delId)}" data-on-click="event.stopPropagation(); if (window.HermesSubagents) window.HermesSubagents.inspectFromChat(null, this.dataset.delegateId)">👁 Transkript</button>`
            : '';

        return `
            <div class="delegate-tool-card ${statusCls}" data-delegate-card="">
                <div class="delegate-tool-header">
                    <span class="delegate-tool-title">${titleHtml}</span>
                    <span class="delegate-tool-badge ${statusCls}">${statusLabel}</span>
                </div>
                <div class="delegate-tool-meta">
                    ${assignedProfile ? `<span class="delegate-tool-badge">👤 ${esc(assignedProfile)}</span>` : ''}
                    ${assignedRole ? `<span class="delegate-tool-badge">🎯 ${esc(assignedRole)}</span>` : ''}
                    ${delId ? `<span>ID: <code>${esc(delId.slice(0, 8))}</code></span>` : ''}
                    ${childSid ? `<span>Session: <code>${esc(childSid)}</code></span>` : ''}
                    <span class="delegate-tool-actions">${inspectBtn}${openChildBtn}</span>
                </div>
                ${contextBlock}
                <div class="delegate-tool-summary">${esc(String(summaryText).slice(0, 900))}</div>
            </div>
        `;
    }

    global.HermesSubagents = {
        refresh,
        onEvent,
        setActiveSession,
        select,
        steer,
        interrupt,
        inspectFromChat,
        render,
        renderTodoBar,
        syncTodosFromMessages,
        mergeDelegateToolCalls,
        buildDelegateToolCard,
        buildTodoToolCard,
        getItemsForSession: (sid) => getVisibleItems(sid),
        getAllDelegations,
        getTodosForSession: (sid) => (todosBySession.get(sid) ? todosBySession.get(sid).todos : []),
        clearAllForTests: () => {
            bySession.clear();
            todosBySession.clear();
            dismissedTodoSessions.clear();
            collapsedTodoSection = false;
            drafts.clear();
            tails.clear();
            dismissedCompleted.clear();
            feedbackMap.clear();
            selectedId = null;
            collapsedSection = false;
            stopTimers();
        }
    };
})(typeof window !== 'undefined' ? window : globalThis);
