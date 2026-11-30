// Prompt-Queue-Panel (inspiriert von apps/desktop/src/app/chat/composer/queue-panel.tsx)
(function () {
    const queue = [];
    const expandedIds = new Set();
    let nextEntrySeq = 1;
    let editingIndex = -1;
    let parked = false;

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
        if (typeof window.API_BASE === 'string') return window.API_BASE;
        if (typeof API_BASE === 'string') return API_BASE;
        return '';
    }

    function getActiveSessionId() {
        return window.__activeSessionId || null;
    }

    function getSessionLabel(sid) {
        if (!sid) return '';
        if (typeof window.getSessionDisplayTitle === 'function') {
            return window.getSessionDisplayTitle(sid) || sid;
        }
        return sid;
    }

    function isGatewayOnline() {
        if (window.HermesConnectivity && typeof window.HermesConnectivity.isGatewayOnline === 'function') {
            return !!window.HermesConnectivity.isGatewayOnline();
        }
        return true;
    }

    function notify(msg, tone) {
        if (typeof window.showToast === 'function') {
            window.showToast(msg, tone || 'info');
        }
    }

    function ensureBar() {
        let bar = document.getElementById('hermes-queue-bar');
        if (bar) return bar;
        const inp = document.getElementById('chat-input');
        const composer = inp ? inp.closest('.composer-box, .chat-composer, .input-area') || inp.parentElement?.parentElement : null;
        if (!composer) return null;
        bar = document.createElement('div');
        bar.id = 'hermes-queue-bar';
        bar.className = 'h-queue-bar';
        bar.style.display = 'none';
        composer.insertBefore(bar, composer.firstChild);
        return bar;
    }

    function dispatchItem(item) {
        if (!item) return false;
        const atts = Array.isArray(item.attachments) ? item.attachments : [];
        if (typeof window.sendQueuedMessageNow === 'function') {
            setTimeout(() => window.sendQueuedMessageNow(item), 10);
            return true;
        }
        const inp = document.getElementById('chat-input');
        if (inp) inp.value = item.text || '';
        if (typeof window.sendChatMessage === 'function') {
            setTimeout(
                () =>
                    window.sendChatMessage(item.text || '', {
                        targetSessionId: item.sessionId || null,
                        fromQueue: true,
                        attachments: atts
                    }),
                40
            );
            return true;
        }
        return !!inp;
    }

    function isTargetSessionBusy(sid) {
        if (!sid) return !!window.__activeTurnSessionId;
        if (typeof window.__isSessionTurnRunning === 'function') {
            return !!window.__isSessionTurnRunning(sid);
        }
        return window.__activeTurnSessionId === sid;
    }

    function shouldOfferExpandedPreview(preview) {
        return preview.length > 140 || preview.includes('\n');
    }

    function formatItemPreview(item) {
        const text = String((item && item.text) || '').trim();
        const atts = Array.isArray(item && item.attachments) ? item.attachments : [];
        const attNames = atts.map((a) => (a && a.name) || 'Datei');
        if (text) {
            return {
                display: text,
                attBadge: atts.length > 0 ? `📎${atts.length}` : '',
                attNames,
                full: text + (atts.length ? ` (${atts.length} Anhang/Anhänge)` : '')
            };
        }
        const namesJoined = attNames.join(', ');
        return {
            display: `📎 ${namesJoined || 'Dateianhang'}`,
            attBadge: atts.length > 0 ? `📎${atts.length}` : '',
            attNames,
            full: `Dateianhang: ${namesJoined}`
        };
    }

    function render() {
        const bar = ensureBar();
        if (!bar) return;
        if (editingIndex >= queue.length) editingIndex = -1;
        if (queue.length === 0) {
            editingIndex = -1;
            parked = false;
            expandedIds.clear();
            bar.style.display = 'none';
            bar.innerHTML = '';
            if (typeof window.syncComposerLayout === 'function') window.syncComposerLayout();
            return;
        }
        bar.style.display = 'flex';
        const activeSid = getActiveSessionId();
        const itemsHtml = queue.map((item, idx) => {
            const diffSess = item.sessionId && activeSid && item.sessionId !== activeSid;
            const sessBadge = diffSess
                ? `<span class="h-queue-sess-tag" title="Ziel-Session: ${esc(item.sessionId)}">${esc(getSessionLabel(item.sessionId).slice(0, 18))}</span>`
                : '';
            const preview = formatItemPreview(item);
            const atts = Array.isArray(item.attachments) ? item.attachments : [];
            if (editingIndex === idx) {
                return `<div class="h-queue-pill h-queue-row editing" data-q-idx="${idx}">
                    <div class="h-queue-row-main">
                        ${sessBadge}
                        <span class="h-queue-index">#${idx + 1}</span>
                        <input type="text" class="h-queue-edit-input" data-q-idx="${idx}" value="${esc(item.text)}" aria-label="Warteschlangen-Nachricht bearbeiten" />
                        <div class="h-queue-actions is-visible">
                            <button type="button" class="h-queue-btn h-queue-save" data-q-action="save-edit" data-q-idx="${idx}" title="Änderung speichern (Enter)">✓</button>
                            <button type="button" class="h-queue-btn h-queue-compose" data-q-action="compose" data-q-idx="${idx}" title="In Texteingabe übernehmen">↩</button>
                            <button type="button" class="h-queue-btn h-queue-cancel" data-q-action="cancel-edit" data-q-idx="${idx}" title="Abbrechen (Esc)">✕</button>
                        </div>
                    </div>
                    <div class="h-queue-subrow">Bearbeitung aktiv — automatisches Senden pausiert</div>
                </div>`;
            }

            const willSteer = isTargetSessionBusy(item.sessionId);
            const sendIcon = willSteer ? '⚡' : '▶';
            const sendTitle = willSteer
                ? 'Sofort als Steering in laufenden Turn einspeisen'
                : 'Sofort senden';
            const canExpand = shouldOfferExpandedPreview(preview.display);
            const isExpanded = expandedIds.has(item.id);
            const upBtn = idx > 0
                ? `<button type="button" class="h-queue-btn h-queue-up" data-q-action="up" data-q-idx="${idx}" title="In Warteschlange nach oben verschieben">▲</button>`
                : '';
            const expandBtn = canExpand
                ? `<button type="button" class="h-queue-btn h-queue-expand" data-q-action="toggle-expand" data-q-idx="${idx}" aria-expanded="${isExpanded}" title="${isExpanded ? 'Vorschau einklappen' : 'Vollständig anzeigen'}">${isExpanded ? '▴' : '▾'}</button>`
                : '';
            const subMeta = atts.length > 0
                ? `<div class="h-queue-subrow">${esc(preview.attBadge)} ${atts.length} Anhang/Anhänge: ${esc(preview.attNames.join(', '))}</div>`
                : '';

            return `<div class="h-queue-pill h-queue-row" data-q-idx="${idx}" title="${esc(preview.full)}">
                <div class="h-queue-row-main">
                    <span class="h-queue-leading">${willSteer ? '⚡' : '⏳'}</span>
                    <span class="h-queue-index">#${idx + 1}</span>
                    ${sessBadge}
                    <span class="h-queue-text ${isExpanded ? 'is-expanded' : 'is-clamped'}" data-q-action="edit" data-q-idx="${idx}">${esc(preview.display)}</span>
                    <div class="h-queue-actions">
                        ${expandBtn}
                        ${upBtn}
                        <button type="button" class="h-queue-btn h-queue-send" data-q-action="send" data-q-idx="${idx}" title="${sendTitle}">${sendIcon}</button>
                        <button type="button" class="h-queue-btn h-queue-edit" data-q-action="edit" data-q-idx="${idx}" title="Nachricht bearbeiten">✎</button>
                        <button type="button" class="h-queue-btn h-queue-compose" data-q-action="compose" data-q-idx="${idx}" title="Zurück in Texteingabe verschieben">↩</button>
                        <button type="button" class="h-queue-btn h-queue-remove" data-q-action="remove" data-q-idx="${idx}" title="Aus Warteschlange löschen">✕</button>
                    </div>
                </div>
                ${subMeta}
            </div>`;
        }).join('');

        const resumeBtn = parked
            ? `<button type="button" class="h-queue-btn h-queue-resume" data-q-action="resume" title="Warteschlange fortsetzen">▶ Fortsetzen</button>`
            : '';
        const clearAllBtn = queue.length > 1
            ? `<button type="button" class="h-queue-btn h-queue-clear-all" data-q-action="clear" title="Alle aus Warteschlange löschen">Alle ✕</button>`
            : '';
        const headerHint = parked
            ? 'Pausiert — Warteschlange wartet auf Fortsetzen'
            : (editingIndex >= 0 ? 'Bearbeitung aktiv' : 'Wird automatisch nach Abschluss des Turns gesendet');

        bar.innerHTML = `
            <div class="h-queue-header">
                <span class="h-queue-label">${parked ? '⏸' : '📚'} Warteschlange (${queue.length}):</span>
                <span class="h-queue-hint">${headerHint}</span>
                <span class="h-queue-header-actions">${resumeBtn}${clearAllBtn}</span>
            </div>
            <div class="h-queue-list">${itemsHtml}</div>
        `;
        if (typeof window.syncComposerLayout === 'function') window.syncComposerLayout();

        if (typeof bar.querySelectorAll !== 'function') return;
        bar.querySelectorAll('[data-q-action]').forEach((el) => {
            const action = el.dataset.qAction;
            const i = parseInt(el.dataset.qIdx, 10);
            if (el.classList.contains('h-queue-text')) {
                el.addEventListener('dblclick', (e) => {
                    e.preventDefault();
                    startEdit(i);
                });
                return;
            }
            el.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                if (action === 'clear') {
                    clear();
                    return;
                }
                if (action === 'resume') {
                    resume();
                    return;
                }
                if (!Number.isFinite(i)) return;
                if (action === 'remove') removeAt(i);
                else if (action === 'edit') startEdit(i);
                else if (action === 'up') moveToTop(i);
                else if (action === 'toggle-expand') toggleExpanded(i);
                else if (action === 'cancel-edit') cancelEdit();
                else if (action === 'save-edit') {
                    const inp = bar.querySelector(`.h-queue-edit-input[data-q-idx="${i}"]`);
                    if (inp) updateAt(i, inp.value);
                } else if (action === 'compose') editToInput(i);
                else if (action === 'send') sendNow(i);
            });
        });

        if (editingIndex >= 0) {
            const editInp = bar.querySelector(`.h-queue-edit-input[data-q-idx="${editingIndex}"]`);
            if (editInp) {
                editInp.focus();
                if (typeof editInp.setSelectionRange === 'function') {
                    const len = editInp.value.length;
                    editInp.setSelectionRange(len, len);
                }
                editInp.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                        e.preventDefault();
                        updateAt(editingIndex, editInp.value);
                    } else if (e.key === 'Escape') {
                        e.preventDefault();
                        cancelEdit();
                    }
                });
            }
        }
    }

    function canDrainNow(preferredSessionId) {
        if (queue.length === 0) return false;
        if (parked || editingIndex >= 0) return false;
        if (!isGatewayOnline()) return false;
        if (preferredSessionId) {
            if (isTargetSessionBusy(preferredSessionId)) return false;
            return queue.some((item) => {
                const sid = item.sessionId || preferredSessionId;
                return !isTargetSessionBusy(sid);
            });
        }
        if (window.__activeTurnSessionId && typeof window.__isSessionTurnRunning !== 'function') {
            return false;
        }
        return queue.some((item) => !isTargetSessionBusy(item.sessionId));
    }

    function enqueue(text, sessionId, meta) {
        const clean = String(text || '').trim();
        const attachments = Array.isArray(meta && meta.attachments) ? meta.attachments : [];
        if (!clean && attachments.length === 0) return false;
        queue.push({
            id: `q_${nextEntrySeq++}`,
            text: clean,
            sessionId: sessionId || null,
            reason: (meta && meta.reason) || 'busy',
            attachments
        });
        render();
        return true;
    }

    function removeAt(index) {
        if (!Number.isInteger(index) || index < 0 || index >= queue.length) return false;
        const removed = queue.splice(index, 1)[0];
        if (removed && removed.id) expandedIds.delete(removed.id);
        if (editingIndex === index) editingIndex = -1;
        else if (editingIndex > index) editingIndex -= 1;
        render();
        return true;
    }

    function moveToTop(index) {
        if (!Number.isInteger(index) || index <= 0 || index >= queue.length) return false;
        const [item] = queue.splice(index, 1);
        queue.unshift(item);
        if (editingIndex === index) editingIndex = 0;
        else if (editingIndex >= 0 && editingIndex < index) editingIndex += 1;
        render();
        return true;
    }

    function toggleExpanded(index) {
        if (!Number.isInteger(index) || index < 0 || index >= queue.length) return false;
        const item = queue[index];
        if (!item || !item.id) return false;
        if (expandedIds.has(item.id)) expandedIds.delete(item.id);
        else expandedIds.add(item.id);
        render();
        return true;
    }

    function updateAt(index, newText) {
        if (!Number.isInteger(index) || index < 0 || index >= queue.length) return false;
        const clean = String(newText || '').trim();
        const hasAtts = Array.isArray(queue[index].attachments) && queue[index].attachments.length > 0;
        if (!clean && !hasAtts) return false;
        queue[index] = { ...queue[index], text: clean };
        editingIndex = -1;
        render();
        return true;
    }

    function startEdit(index) {
        if (!Number.isInteger(index) || index < 0 || index >= queue.length) return false;
        editingIndex = index;
        render();
        return true;
    }

    function cancelEdit() {
        editingIndex = -1;
        render();
    }

    function park() {
        parked = true;
        render();
    }

    function resume() {
        parked = false;
        render();
        drainIfReady(getActiveSessionId());
    }

    function editToInput(index) {
        if (!Number.isInteger(index) || index < 0 || index >= queue.length) return false;
        const item = queue.splice(index, 1)[0];
        if (item && item.id) expandedIds.delete(item.id);
        if (editingIndex === index) editingIndex = -1;
        else if (editingIndex > index) editingIndex -= 1;
        render();
        const inp = document.getElementById('chat-input');
        if (inp) {
            const existing = String(inp.value || '').trim();
            const itemText = String(item.text || '');
            inp.value = existing && itemText ? `${itemText}\n${existing}` : (itemText || existing);
            if (typeof inp.focus === 'function') inp.focus();
            if (typeof inp.dispatchEvent === 'function' && typeof Event === 'function') {
                inp.dispatchEvent(new Event('input'));
            }
            if (typeof window.syncComposerLayout === 'function') window.syncComposerLayout();
        }
        if (Array.isArray(item.attachments) && item.attachments.length > 0 && typeof window.restoreQueuedAttachments === 'function') {
            window.restoreQueuedAttachments(item.attachments);
        }
        return true;
    }

    async function sendNow(index, opts) {
        if (!Number.isInteger(index) || index < 0 || index >= queue.length) return false;
        if (!isGatewayOnline()) {
            notify('Gateway offline — Nachricht verbleibt in der Warteschlange.', 'warning');
            return false;
        }
        const item = queue.splice(index, 1)[0];
        if (item && item.id) expandedIds.delete(item.id);
        if (editingIndex === index) editingIndex = -1;
        else if (editingIndex > index) editingIndex -= 1;
        render();

        const targetSid = item.sessionId || getActiveSessionId();
        const atts = Array.isArray(item.attachments) ? item.attachments : [];
        const interrupt = !!(opts && opts.interrupt);
        if (isTargetSessionBusy(targetSid) && targetSid && typeof fetch === 'function') {
            try {
                const res = await fetch(`${getApiBase()}/api/chat/steer`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        session_id: targetSid,
                        message: item.text || '',
                        attachments: atts,
                        interrupt
                    })
                });
                const data = res && res.ok ? await res.json().catch(() => ({})) : null;
                if (data && data.queued) {
                    if (typeof window.appendQueuedSteerMessage === 'function') {
                        window.appendQueuedSteerMessage(targetSid, item.text || (atts.length ? `[${atts.length} Anhang/Anhänge]` : ''), interrupt);
                    }
                    notify(interrupt ? 'Interrupt-Steuerung an laufenden Turn gesendet.' : 'Nachricht in laufenden Turn eingespeist (Steering).', 'success');
                    return true;
                }
                if (res && !res.ok) {
                    queue.splice(Math.min(index, queue.length), 0, item);
                    render();
                    notify(`Sofort-Senden fehlgeschlagen (HTTP ${res.status}).`, 'error');
                    return false;
                }
            } catch (e) {
                queue.splice(Math.min(index, queue.length), 0, item);
                render();
                notify(`Sofort-Senden fehlgeschlagen: ${e.message || e}`, 'error');
                return false;
            }
        }
        return dispatchItem(item);
    }

    function drainNext(preferredSessionId) {
        if (queue.length === 0 || parked || editingIndex >= 0) return false;
        let idx = -1;
        if (preferredSessionId) {
            idx = queue.findIndex(
                (item) => item.sessionId === preferredSessionId && !isTargetSessionBusy(item.sessionId || preferredSessionId)
            );
        }
        if (idx < 0) {
            idx = queue.findIndex((item) => !isTargetSessionBusy(item.sessionId));
        }
        if (idx < 0) return false;
        const next = queue.splice(idx, 1)[0];
        if (next && next.id) expandedIds.delete(next.id);
        if (editingIndex === idx) editingIndex = -1;
        else if (editingIndex > idx) editingIndex -= 1;
        render();
        return dispatchItem(next);
    }

    function drainIfReady(preferredSessionId) {
        if (!canDrainNow(preferredSessionId)) return false;
        return drainNext(preferredSessionId);
    }

    function clear() {
        queue.length = 0;
        expandedIds.clear();
        editingIndex = -1;
        parked = false;
        render();
    }

    window.HermesQueue = {
        enqueue,
        canDrainNow,
        drainNext,
        drainIfReady,
        sendNow,
        updateAt,
        removeAt,
        moveToTop,
        toggleExpanded,
        startEdit,
        cancelEdit,
        editToInput,
        park,
        resume,
        isParked: () => parked,
        rerender: render,
        peekAll: () => queue.slice(),
        size: () => queue.length,
        clear
    };
})();
