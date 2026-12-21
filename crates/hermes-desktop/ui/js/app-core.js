        const API_BASE = window.location.origin;
        // Stufe 3: Client-/Tab-lokales Profil-Scoping via X-Hermes-Profile Header
        (function () {
            try {
                const urlProf = new URLSearchParams(window.location.search).get('profile');
                const savedProf = localStorage.getItem('hermes_client_profile');
                if (urlProf && urlProf.trim()) {
                    window.__activeProfileName = urlProf.trim();
                    localStorage.setItem('hermes_client_profile', window.__activeProfileName);
                } else if (savedProf && savedProf.trim()) {
                    window.__activeProfileName = savedProf.trim();
                }
            } catch (_) {}
            const origFetch = window.fetch.bind(window);
            window.fetch = function (input, init) {
                try {
                    const urlStr = typeof input === 'string' ? input : (input && input.url) || '';
                    const prof = window.__activeProfileName;
                    const isApi = urlStr.startsWith('/api/') || urlStr.startsWith('/v1/') || urlStr.startsWith(API_BASE + '/api/') || urlStr.startsWith(API_BASE + '/v1/');
                    if (prof && isApi) {
                        const nextInit = Object.assign({}, init || {});
                        const hdrs = new Headers(nextInit.headers || (typeof input !== 'string' && input && input.headers) || undefined);
                        if (!hdrs.has('X-Hermes-Profile')) hdrs.set('X-Hermes-Profile', prof);
                        nextInit.headers = hdrs;
                        return origFetch(input, nextInit);
                    }
                } catch (_) {}
                return origFetch(input, init);
            };
        })();

        /* ==========================================================================
           0. NATIVE RUST DESKTOP IPC BRIDGE (Parität für window.hermesDesktop)
           ========================================================================== */
        window.hermesDesktop = {
            getRecentLogs: async () => {
                try {
                    const res = await fetch(`${API_BASE}/api/system/logs`);
                    const data = await res.json();
                    return { lines: data.logs || [] };
                } catch {
                    return { lines: ["[System] 100% Native Rust Engine aktiv."] };
                }
            },
            getBootstrapState: async () => { try { const [s, v] = await Promise.all([fetch(`${API_BASE}/api/status`).then(r => r.json()), fetch(`${API_BASE}/api/version`).then(r => r.json())]); return { bundled: true, ready: true, mode: 'local', status: s, version: v }; } catch { return { bundled: true, ready: false, mode: 'local' }; } },
            getConnectionConfig: async () => ({ mode: 'local', remoteUrl: API_BASE || window.location.origin }),
            probeConnectionConfig: async (url) => { try { const r = await fetch(`${url || API_BASE}/api/status`); return { ok: r.ok, status: r.status, providers: ['local', 'sqlite', 'axum'] }; } catch (e) { return { ok: false, error: e.message }; } },
            resetBootstrap: async () => {
                await fetch(`${API_BASE}/api/system/repair`, { method: 'POST' }).catch(() => undefined);
                return { ok: true };
            },
            repairBootstrap: async () => {
                try {
                    const res = await fetch(`${API_BASE}/api/system/repair`, { method: 'POST' });
                    return await res.json();
                } catch (e) {
                    return { ok: false, error: e.message };
                }
            },
            applyConnectionConfig: async (_cfg) => ({ ok: true }),
            openLogs: () => {
                applyPreset('terminal-deck');
            },
            openExternalLink: (url) => {
                window.open(url, '_blank');
            }
        };

        /* ==========================================================================
           1. NAVIGATION & TABS
           ========================================================================== */
        const CC_MODULE_TABS = ['capabilities', 'messaging', 'artifacts', 'cron', 'agents', 'quality'];
        window.__ccActiveTab = 'usage';
        function switchCommandCenterTab(tab) {
            const normalized = (tab === 'monitor' || CC_MODULE_TABS.includes(tab)) ? tab : 'usage';
            window.__ccActiveTab = normalized;
            const navMap = {
                usage: 'cc-nav-usage',
                monitor: 'cc-nav-lm-monitor',
                capabilities: 'cc-nav-capabilities',
                messaging: 'cc-nav-messaging',
                artifacts: 'cc-nav-artifacts',
                cron: 'cc-nav-cron',
                agents: 'cc-nav-agents',
                quality: 'cc-nav-quality'
            };
            Object.entries(navMap).forEach(([k, id]) => {
                const el = document.getElementById(id);
                if (el) el.classList.toggle('active', normalized === k);
            });
            const isModule = CC_MODULE_TABS.includes(normalized);
            const ccPane = document.getElementById('cc-content-pane');
            if (ccPane) ccPane.style.display = isModule ? 'none' : '';
            CC_MODULE_TABS.forEach(m => {
                const sub = document.getElementById('view-' + m);
                if (sub) sub.classList.toggle('active', normalized === m);
            });
            if (normalized === 'monitor') {
                renderLmMonitorCommandCenter();
                if (typeof startCenterPolling === 'function') startCenterPolling();
            } else {
                if (typeof stopCenterPolling === 'function') stopCenterPolling();
                if (normalized === 'usage') {
                    renderCommandCenter(activeCcDays || 30);
                } else if (normalized === 'capabilities' && typeof renderCapabilities === 'function') {
                    renderCapabilities('skills');
                } else if (normalized === 'messaging' && typeof renderMessaging === 'function') {
                    renderMessaging('telegram');
                } else if (normalized === 'artifacts' && typeof switchArtTab === 'function') {
                    switchArtTab('all');
                } else if (normalized === 'cron' && typeof switchCronTab === 'function') {
                    switchCronTab(window.__activeCronTab || 'scheduled');
                } else if (normalized === 'agents' && typeof renderAgentsPanel === 'function') {
                    renderAgentsPanel();
                } else if (normalized === 'quality' && window.HermesBackendHub) {
                    window.HermesBackendHub.switchQualityTab('tc');
                }
            }
        }
        function switchNav(viewId) {
            let requestedTab = null;
            if (viewId === 'center') {
                viewId = 'command-center';
                requestedTab = 'monitor';
            } else if (CC_MODULE_TABS.includes(viewId)) {
                requestedTab = viewId;
                viewId = 'command-center';
            }
            if (window.innerWidth <= 820) {
                toggleSessionsSidebar(false);
            }
            document.querySelectorAll(".rail-btn").forEach(btn => btn.classList.remove("active"));
            const activeBtn = document.getElementById("rail-" + viewId);
            if (activeBtn) activeBtn.classList.add("active");

            document.querySelectorAll(".view-content").forEach(view => view.classList.remove("active"));
            const activeView = document.getElementById("view-" + viewId);
            if (activeView) activeView.classList.add("active");

            if (viewId === 'command-center') {
                switchCommandCenterTab(requestedTab || window.__ccActiveTab || 'usage');
            } else {
                if (typeof stopCenterPolling === 'function') stopCenterPolling();
            }
            if (viewId === 'settings') renderSettingsNav();
            if (viewId === 'about') {
                if (typeof loadSystemDiagnostics === 'function') loadSystemDiagnostics();
                if (typeof loadUpdateSettings === 'function') loadUpdateSettings();
            }
        }

        /* ── WP-8.3b: Deep-Link-Einstiegspunkt (rusty-hermes://) — vom nativen Shell-Faden per JS-eval aufgerufen ──
           Lieferungen können eintreffen, während dieses Skript noch lädt → der <head>-Stub persistiert
           nach localStorage; initDeepLink() unten spielt sie ab. Diese Zuweisung ersetzt den Stub. */
        window.__hermesDeepLink = function (route, query) {
            try { localStorage.setItem('hermes.pendingDeepLink', JSON.stringify({ route: String(route || ''), query: String(query || '') })); } catch (e) {}
            applyHermesDeepLink(route, query);
        };
        function applyHermesDeepLink(route, query) {
            const p = new URLSearchParams(String(query || ''));
            const tab = p.get('tab');
            if (route === 'chat') {
                switchNav('chat');
                const sid = p.get('session');
                if (sid && typeof selectSession === 'function') {
                    selectSession(sid);
                } else if (!sid && typeof createNewChatTab === 'function') {
                    createNewChatTab();
                }
            } else if (route === 'skill' || route === 'skill/install') {
                switchNav('capabilities');
                if (typeof switchCapTab === 'function') switchCapTab('skills');
                const ident = p.get('identifier') || p.get('name') || '';
                if (window.HermesCapabilities) {
                    window.HermesCapabilities.switchSkillsSubTab('hub');
                    if (ident) setTimeout(() => window.HermesCapabilities.previewHubSkill(ident), 150);
                }
            } else if (route === 'plugin' || route === 'plugin/install') {
                switchNav('capabilities');
                if (typeof switchCapTab === 'function') switchCapTab('plugins');
                if (window.HermesCapabilities) {
                    window.HermesCapabilities.switchPluginsSubTab('marketplace');
                }
            } else if (route) {
                switchNav(route);
                if (tab && route === 'messaging' && typeof renderMessaging === 'function') renderMessaging(tab);
                if (tab && route === 'capabilities' && typeof switchCapTab === 'function') switchCapTab(tab);
                if (tab && route === 'artifacts' && typeof switchArtTab === 'function') switchArtTab(tab);
            }
            try { localStorage.removeItem('hermes.pendingDeepLink'); } catch (e) {}
        }
        // Replay einer Deep-Link, die während des Seitenladevorgangs zugestellt wurde (Head-Stub-Persistenz).
        (function initDeepLink() {
            let raw = null;
            try { raw = localStorage.getItem('hermes.pendingDeepLink'); if (!raw) return; localStorage.removeItem('hermes.pendingDeepLink'); } catch (e) { return; }
            let d = {};
            try { d = JSON.parse(raw); } catch (e) { return; }
            applyHermesDeepLink(d.route, d.query);
        })();

        /* ── Non-blocking Notice & In-DOM Confirm Modal (zero blocking Win32 native dialogs) ── */
        function hermesNotice(message, level) {
            const text = String(message ?? '').trim();
            if (!text) return;
            const lvl = String(level || 'info').toLowerCase();
            const prefix = (lvl === 'error' && !/^[⚠✖❌]/.test(text))
                ? '✖ '
                : (lvl === 'warn' && !/^[⚠]/.test(text))
                    ? '⚠ '
                    : '';
            const full = prefix + text;
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(full, {
                    durationMs: lvl === 'error' ? 8500 : (lvl === 'warn' ? 7000 : 4800)
                });
            } else {
                const bb = document.getElementById('butterbar');
                const lbl = document.getElementById('butterbar-text');
                if (bb && lbl) {
                    lbl.textContent = full;
                    bb.style.display = 'flex';
                }
            }
            if (typeof showToast === 'function') {
                showToast(full);
            }
        }
        window.hermesNotice = hermesNotice;

        const __hermesConfirmQueue = [];
        let __hermesConfirmActive = false;

        function __pumpHermesConfirmQueue() {
            if (__hermesConfirmActive || __hermesConfirmQueue.length === 0) return;
            const item = __hermesConfirmQueue.shift();
            if (!item) return;

            const modal = document.getElementById('modal-hermes-confirm');
            const titleEl = document.getElementById('hermes-confirm-title');
            const msgEl = document.getElementById('hermes-confirm-message');
            const okBtn = document.getElementById('hermes-confirm-ok-btn');
            const cancelBtn = document.getElementById('hermes-confirm-cancel-btn');
            const closeBtn = document.getElementById('hermes-confirm-close-btn');

            if (!modal || !msgEl || !okBtn) {
                item.resolve(false);
                __pumpHermesConfirmQueue();
                return;
            }

            __hermesConfirmActive = true;
            const opts = (item.opts && typeof item.opts === 'object') ? item.opts : {};
            const prevFocus = (typeof document !== 'undefined' && document.activeElement) ? document.activeElement : null;

            if (titleEl) {
                titleEl.textContent = String(opts.title || 'Bestätigung erforderlich');
            }
            msgEl.textContent = String(item.message ?? '');
            okBtn.textContent = String(opts.okLabel || opts.confirmLabel || 'Bestätigen');
            if (opts.danger) {
                okBtn.style.background = '#ef4444';
                okBtn.style.color = '#ffffff';
            } else {
                okBtn.style.background = '#38bdf8';
                okBtn.style.color = '#041019';
            }
            if (cancelBtn) {
                cancelBtn.textContent = String(opts.cancelLabel || 'Abbrechen');
                cancelBtn.style.display = opts.hideCancel ? 'none' : '';
            }

            let settled = false;
            const finish = (result) => {
                if (settled) return;
                settled = true;
                modal.classList.remove('open');
                okBtn.removeEventListener('click', onOk);
                if (cancelBtn) cancelBtn.removeEventListener('click', onCancel);
                if (closeBtn) closeBtn.removeEventListener('click', onCancel);
                modal.removeEventListener('click', onBackdrop);
                document.removeEventListener('keydown', onKeydown, true);
                __hermesConfirmActive = false;
                if (prevFocus && typeof prevFocus.focus === 'function') {
                    try { prevFocus.focus(); } catch (_) {}
                }
                item.resolve(Boolean(result));
                __pumpHermesConfirmQueue();
            };

            const onOk = (e) => {
                if (e && typeof e.preventDefault === 'function') e.preventDefault();
                finish(true);
            };
            const onCancel = (e) => {
                if (e && typeof e.preventDefault === 'function') e.preventDefault();
                finish(false);
            };
            const onBackdrop = (e) => {
                if (e && e.target === modal) finish(false);
            };
            const onKeydown = (e) => {
                if (!e) return;
                if (e.key === 'Escape') {
                    if (typeof e.preventDefault === 'function') e.preventDefault();
                    if (typeof e.stopPropagation === 'function') e.stopPropagation();
                    finish(false);
                } else if (e.key === 'Enter') {
                    if (typeof e.preventDefault === 'function') e.preventDefault();
                    if (typeof e.stopPropagation === 'function') e.stopPropagation();
                    const active = document.activeElement;
                    if (active && (active === cancelBtn || active === closeBtn)) {
                        finish(false);
                    } else {
                        finish(true);
                    }
                }
            };

            okBtn.addEventListener('click', onOk);
            if (cancelBtn) cancelBtn.addEventListener('click', onCancel);
            if (closeBtn) closeBtn.addEventListener('click', onCancel);
            modal.addEventListener('click', onBackdrop);
            document.addEventListener('keydown', onKeydown, true);

            modal.classList.add('open');
            const initialFocus = (opts.danger && cancelBtn && !opts.hideCancel) ? cancelBtn : okBtn;
            if (initialFocus && typeof initialFocus.focus === 'function') {
                try { initialFocus.focus(); } catch (_) {}
            }
        }

        function hermesConfirm(message, opts) {
            return new Promise((resolve) => {
                const modal = document.getElementById('modal-hermes-confirm');
                const msgEl = document.getElementById('hermes-confirm-message');
                const okBtn = document.getElementById('hermes-confirm-ok-btn');
                if (!modal || !msgEl || !okBtn) {
                    resolve(false);
                    return;
                }
                __hermesConfirmQueue.push({ message, opts, resolve });
                __pumpHermesConfirmQueue();
            });
        }
        window.hermesConfirm = hermesConfirm;

        /* ── Native Tauri Menu & Deep-Link Relay (works with withGlobalTauri: false via WebviewWindow::eval) ── */
        window.__hermesDeepLinkEventReady = true;
        window.addEventListener('hermes:native-menu', function (ev) {
            const detail = ev && ev.detail;
            const action = (typeof detail === 'string')
                ? detail
                : (detail && detail.action ? String(detail.action) : '');
            if (action === 'reload') {
                if (window.location && typeof window.location.reload === 'function') {
                    window.location.reload();
                }
            } else if (action === 'about') {
                if (typeof switchNav === 'function') switchNav('about');
                const gwUrl = (detail && detail.gatewayUrl)
                    ? String(detail.gatewayUrl)
                    : ((window.location && window.location.origin) || '');
                hermesNotice(`Rainbow Hermes Desktop (Rust/Tauri) • Gateway: ${gwUrl}`, 'info');
            }
        });
        window.addEventListener('hermes:deep-link', function (ev) {
            const detail = ev && ev.detail;
            if (!detail) return;
            const parseUrl = (urlStr) => {
                const raw = String(urlStr || '').replace(/^rusty[-_]hermes:\/\//i, '');
                const sepIdx = raw.search(/[?/]/);
                const route = sepIdx >= 0 ? raw.slice(0, sepIdx) : raw;
                const query = sepIdx >= 0 ? raw.slice(sepIdx).replace(/^\?/, '') : '';
                return { route, query };
            };
            if (typeof detail === 'string') {
                const parsed = parseUrl(detail);
                if (parsed.route) applyHermesDeepLink(parsed.route, parsed.query);
            } else if (typeof detail === 'object') {
                const route = String(detail.route || '');
                const query = String(detail.query || '');
                if (route) {
                    applyHermesDeepLink(route, query);
                } else if (typeof detail.url === 'string' && detail.url) {
                    const parsed = parseUrl(detail.url);
                    if (parsed.route) applyHermesDeepLink(parsed.route, parsed.query);
                }
            }
        });

        /* ==========================================================================
           2. DOCKVIEW VARIABLE UI & SPLITTER RESIZING ENGINE
           ========================================================================== */
        let activePreset = 'default';

        // ── Splitter-Resizing Engine (sessions/side-tools: Breite, terminal: Höhe) ──
        function initResize(e, target) {
            e.preventDefault();
            const pane = document.getElementById("pane-" + target);
            if (!pane || pane.style.display === "none") return;
            const isVertical = target === 'terminal';
            const startSize = isVertical ? pane.offsetHeight : pane.offsetWidth;
            const startX = e.clientX, startY = e.clientY;
            const dockRoot = document.getElementById("dock-root");
            function onMove(ev) {
                if (isVertical) {
                    let h = startSize + (startY - ev.clientY);
                    h = Math.max(120, Math.min(h, dockRoot.offsetHeight * 0.7));
                    pane.style.height = h + "px";
                } else {
                    const delta = target === 'sessions' ? (ev.clientX - startX) : (startX - ev.clientX);
                    let w = startSize + delta;
                    w = Math.max(160, Math.min(w, dockRoot.offsetWidth * 0.5));
                    pane.style.width = w + "px";
                }
            }
            function onUp() {
                document.removeEventListener("mousemove", onMove);
                document.removeEventListener("mouseup", onUp);
                try { localStorage.setItem("hermes.pane." + target, String(isVertical ? pane.offsetHeight : pane.offsetWidth)); } catch (err) {}
            }
            document.addEventListener("mousemove", onMove);
            document.addEventListener("mouseup", onUp);
        }

        function restorePaneSizes() {
            try {
                const w = localStorage.getItem("hermes.pane.sessions");
                if (w) { const p = document.getElementById("pane-sessions"); if (p) p.style.width = w + "px"; }
                const ws = localStorage.getItem("hermes.pane.side-tools");
                if (ws) { const p = document.getElementById("pane-side-tools"); if (p) p.style.width = ws + "px"; }
                const ht = localStorage.getItem("hermes.pane.terminal");
                if (ht) { const p = document.getElementById("pane-terminal"); if (p) p.style.height = ht + "px"; }
            } catch (err) {}
        }

        // ── Multi-Window (Mehrfenster) Split Mode: mehrere Sessions nebeneinander ──
        let splitMode = false;
        let splitRatios = { row0: 50, row1: 50, rows: 50 };
        try { const _sr = localStorage.getItem("hermes.split.ratios"); if (_sr) splitRatios = Object.assign(splitRatios, JSON.parse(_sr)); } catch (err) {}
        let _cmRef = null; // bleibt gültig, auch wenn #chat-messages in einen Split-Pane verschoben wird

        function getChatMessages() {
            if (!_cmRef) _cmRef = document.getElementById("chat-messages");
            return _cmRef;
        }

        function toggleSplitMode() {
            if (!splitMode && chatTabs.length < 2) { showButterbarNotice("Mehrfenster-Modus: bitte zuerst einen zweiten Tab öffnen (Ctrl+T)"); return; }
            splitMode = !splitMode;
            const btn = document.getElementById("btn-split-mode");
            if (btn) btn.classList.toggle("active", splitMode);
            renderSplitView();
        }

        function saveSplitRatios() { try { localStorage.setItem("hermes.split.ratios", JSON.stringify(splitRatios)); } catch (err) {} }

        function initSplitHandle(e, axis, which) {
            e.preventDefault(); e.stopPropagation();
            const grid = document.getElementById("chat-split-grid"); if (!grid) return;
            const rect = grid.getBoundingClientRect();
            function onMove(ev) {
                let pct = (axis === 'v') ? ((ev.clientX - rect.left) / rect.width) * 100 : ((ev.clientY - rect.top) / rect.height) * 100;
                pct = Math.max(15, Math.min(pct, 85));
                if (axis === 'v') { if (which === 'row0') splitRatios.row0 = pct; else splitRatios.row1 = pct; }
                else splitRatios.rows = pct;
                applySplitRatios();
            }
            function onUp() { document.removeEventListener("mousemove", onMove); document.removeEventListener("mouseup", onUp); saveSplitRatios(); }
            document.addEventListener("mousemove", onMove);
            document.addEventListener("mouseup", onUp);
        }

        function applySplitRatios() {
            const grid = document.getElementById("chat-split-grid"); if (!grid) return;
            const clampRatio = (v) => Math.max(20, Math.min(80, Number(v) || 50));
            const rows = Array.from(grid.querySelectorAll(".split-row"));
            if (rows.length === 2) {
                const rr = clampRatio(splitRatios.rows);
                rows[0].style.flex = `${rr} 1 0%`;
                rows[1].style.flex = `${100 - rr} 1 0%`;
            } else if (rows.length === 1) {
                rows[0].style.flex = "1 1 0%";
            }
            rows.forEach((row, i) => {
                const panes = row.querySelectorAll(".split-pane");
                if (panes.length === 2) {
                    const r = clampRatio(i === 0 ? splitRatios.row0 : splitRatios.row1);
                    panes[0].style.flex = `${r} 1 0%`;
                    panes[1].style.flex = `${100 - r} 1 0%`;
                } else if (panes.length === 1) {
                    panes[0].style.flex = "1 1 0%";
                }
            });
        }

        function paneMessagesHtml(tab) {
            if (!tab || !Array.isArray(tab.messages) || tab.messages.length === 0) {
                return `<div class="split-pane-empty">
                    <div class="split-pane-empty-title">RAINBOW HERMES</div>
                    <div>Stelle diesem Chat unten direkt eine Frage.</div>
                </div>`;
            }
            let html = '';
            tab.messages.forEach(m => {
                const isUser = m.role === 'user';
                const roleIcon = isUser ? '🧑' : (m.role === 'system' ? '⚙️' : '☤');
                const roleName = formatMessageRoleLabel(m.role);
                const roleLabel = `${roleIcon} ${escapeHtml(roleName)}`;
                const splitTs = formatChatTimestamp(m.timestamp, { fallbackNow: true });
                const tsPill = splitTs
                    ? `<span class="msg-timestamp" title="${escapeHtml(splitTs.full)}">🕒 ${escapeHtml(splitTs.label)}</span>`
                    : '';
                const rawText = String(m.text ?? m.content ?? '');
                const bodyHtml = (!isUser && typeof renderMarkdown === 'function')
                    ? `<div class="md-content">${renderMarkdown(rawText)}</div>`
                    : `<div style="white-space:pre-wrap;">${escapeHtml(rawText)}</div>`;
                const tcCount = Array.isArray(m.toolCalls) ? m.toolCalls.length : 0;
                const toolBadge = tcCount > 0 ? `<span class="split-msg-badge">⚙️ ${tcCount} Tool${tcCount > 1 ? 's' : ''}</span>` : '';
                const streamBadge = m.streaming ? `<span class="split-msg-badge">⏳ schreibt…</span>` : '';
                html += `<div class="split-msg-card ${isUser ? 'is-user' : 'is-assistant'}">
                    <div class="split-msg-role"><span>${roleLabel}</span>${tsPill}${toolBadge}${streamBadge}</div>
                    <div class="split-msg-body">${bodyHtml}</div>
                </div>`;
            });
            return html;
        }

        function refreshSplitPaneMessages(tabOrSid) {
            if (!splitMode) return;
            const sid = (typeof tabOrSid === 'string') ? tabOrSid : (tabOrSid && tabOrSid.sessionId);
            if (!sid) return;
            const tab = (typeof tabOrSid === 'object' && tabOrSid) ? tabOrSid : chatTabs.find(t => t && t.sessionId === sid);
            if (!tab) return;
            const pane = Array.from(document.querySelectorAll('#chat-split-grid .split-pane')).find(p => p.dataset.splitSessionId === sid);
            if (!pane) return;
            const body = pane.querySelector('.split-pane-messages');
            if (!body) return;
            const stickBottom = body.scrollHeight - body.scrollTop - body.clientHeight < 48;
            body.innerHTML = paneMessagesHtml(tab);
            if (stickBottom) body.scrollTop = body.scrollHeight;
            syncSplitPaneStatuses();
        }

        function syncSplitPaneStatuses() {
            const panes = document.querySelectorAll('#chat-split-grid .split-pane');
            panes.forEach(pane => {
                const sid = pane.dataset.splitSessionId;
                const tabIdx = Number(pane.dataset.splitTabIdx);
                const isFocused = tabIdx === activeChatTabIndex;
                const isRunning = isSessionTurnRunning(sid);
                pane.classList.toggle('focused', isFocused);
                const dot = pane.querySelector('.split-pane-dot');
                if (dot) {
                    dot.classList.toggle('is-running', isRunning);
                    dot.classList.toggle('is-focused', !isRunning && isFocused);
                }
                const st = pane.querySelector('.split-pane-status');
                if (st) st.textContent = isRunning ? 'Läuft…' : (isFocused ? 'Aktiv' : 'Bereit');
                const stopBtn = pane.querySelector('[data-split-stop]');
                if (stopBtn) stopBtn.style.display = isRunning ? 'inline-flex' : 'none';
            });
        }

        function buildSplitPaneComposer(tab, tabIdx) {
            const box = document.createElement("div");
            box.className = "split-pane-composer";
            box.onclick = e => e.stopPropagation();

            const ta = document.createElement("textarea");
            ta.className = "split-pane-textarea";
            ta.rows = 1;
            ta.dataset.splitTab = String(tabIdx);
            ta.dataset.splitSessionId = tab.sessionId || '';
            ta.placeholder = `Nachricht an „${tab.title || 'Chat'}“… (Enter = Senden)`;
            ta.value = tab.draft || '';
            ta.oninput = () => {
                tab.draft = ta.value;
                ta.style.height = 'auto';
                ta.style.height = Math.min(120, Math.max(34, ta.scrollHeight)) + 'px';
            };
            ta.onfocus = () => {
                if (activeChatTabIndex !== tabIdx) {
                    activeChatTabIndex = tabIdx;
                    syncSplitPaneStatuses();
                    renderChatTabs();
                }
            };
            ta.onkeydown = (e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    sendFromSplitPane(tabIdx);
                }
            };

            const actions = document.createElement("div");
            actions.className = "split-pane-actions";

            const stopBtn = document.createElement("button");
            stopBtn.type = "button";
            stopBtn.className = "split-pane-btn split-pane-btn-stop";
            stopBtn.setAttribute("data-split-stop", "1");
            stopBtn.title = "Generierung stoppen";
            stopBtn.textContent = "⏹";
            stopBtn.style.display = isSessionTurnRunning(tab.sessionId) ? "inline-flex" : "none";
            stopBtn.onclick = (e) => {
                e.stopPropagation();
                stopCurrentTurn(tab.sessionId);
            };

            const sendBtn = document.createElement("button");
            sendBtn.type = "button";
            sendBtn.className = "split-pane-btn split-pane-btn-send";
            sendBtn.setAttribute("data-split-send", "1");
            sendBtn.title = "Nachricht an diesen Chat senden (Enter)";
            sendBtn.textContent = "➔";
            sendBtn.onclick = (e) => {
                e.stopPropagation();
                sendFromSplitPane(tabIdx);
            };

            actions.appendChild(stopBtn);
            actions.appendChild(sendBtn);
            box.appendChild(ta);
            box.appendChild(actions);
            return box;
        }

        function sendFromSplitPane(tabIdx) {
            const tab = chatTabs[tabIdx];
            if (!tab) return;
            const ta = document.querySelector(`.split-pane-textarea[data-split-tab="${tabIdx}"]`);
            const text = ta ? ta.value.trim() : '';
            if (!text) return;
            tab.draft = '';
            if (ta) {
                ta.value = '';
                ta.style.height = '34px';
            }
            sendChatMessage(text, { targetSessionId: tab.sessionId, fromSplitPane: true });
        }

        function renderSplitView() {
            const container = document.getElementById("chat-split-container");
            const cm = getChatMessages();
            const viewChat = document.getElementById("view-chat");
            if (!container || !cm) return;
            const activeSplit = Boolean(splitMode && chatTabs.length >= 2);
            if (viewChat) viewChat.classList.toggle("is-split-mode", activeSplit);
            if (!activeSplit) {
                const grid = document.getElementById("chat-split-grid");
                if (grid) { grid.remove(); container.appendChild(cm); renderActiveTabMessages(); }
                else if (!container.contains(cm)) container.appendChild(cm);
                return;
            }
            let grid = document.getElementById("chat-split-grid");
            if (!grid) {
                grid = document.createElement("div");
                grid.id = "chat-split-grid";
                grid.className = "split-grid";
                container.appendChild(grid);
            }
            const n = Math.min(chatTabs.length, 4);
            const rowDefs = (n === 2) ? [[0, 1]] : [[0, 1], [2, n > 3 ? 3 : null]];
            grid.innerHTML = ""; // cm bleibt per Referenz (_cmRef) erhalten und wird neu eingehängt
            rowDefs.forEach((rowDef, ri) => {
                if (ri > 0 && rowDefs.length > 1) {
                    const h = document.createElement("div");
                    h.className = "split-handle-h";
                    h.onmousedown = e => initSplitHandle(e, 'h', 'rows');
                    h.ondblclick = () => { splitRatios.rows = 50; applySplitRatios(); saveSplitRatios(); };
                    grid.appendChild(h);
                }
                const row = document.createElement("div");
                row.className = "split-row";
                rowDef.forEach((tabIdx, pi) => {
                    if (pi > 0 && tabIdx !== null) {
                        const hv = document.createElement("div");
                        hv.className = "split-handle-v";
                        hv.onmousedown = e => initSplitHandle(e, 'v', ri === 0 ? 'row0' : 'row1');
                        hv.ondblclick = () => { if (ri === 0) splitRatios.row0 = 50; else splitRatios.row1 = 50; applySplitRatios(); saveSplitRatios(); };
                        row.appendChild(hv);
                    }
                    if (tabIdx === null) return;
                    const tab = chatTabs[tabIdx];
                    const isFocused = tabIdx === activeChatTabIndex;

                    const wrap = document.createElement("div");
                    wrap.className = "split-pane" + (isFocused ? " focused" : "");
                    wrap.dataset.splitTabIdx = String(tabIdx);
                    wrap.dataset.splitSessionId = tab.sessionId || '';

                    const hdr = document.createElement("div");
                    hdr.className = "split-pane-header";
                    hdr.onclick = () => { if (activeChatTabIndex !== tabIdx) switchChatTab(tabIdx); };
                    hdr.innerHTML = `<span class="split-pane-dot"></span><span class="split-pane-title">${escapeHtml(tab.title)}</span><span class="split-pane-status"></span>`;

                    const closeBtn = document.createElement("button");
                    closeBtn.type = "button";
                    closeBtn.className = "split-pane-close";
                    closeBtn.title = "Chat-Tab schließen";
                    closeBtn.textContent = "×";
                    closeBtn.onclick = (e) => {
                        e.stopPropagation();
                        closeChatTab(e, tabIdx);
                    };
                    hdr.appendChild(closeBtn);
                    wrap.appendChild(hdr);

                    if (isFocused) {
                        const body = document.createElement("div");
                        body.style.cssText = "flex:1; min-height:0; display:flex; flex-direction:column; overflow:hidden;";
                        body.appendChild(cm);
                        wrap.appendChild(body);
                    } else {
                        const body = document.createElement("div");
                        body.className = "split-pane-messages";
                        body.innerHTML = paneMessagesHtml(tab);
                        body.onclick = () => switchChatTab(tabIdx);
                        wrap.appendChild(body);
                    }

                    wrap.appendChild(buildSplitPaneComposer(tab, tabIdx));
                    row.appendChild(wrap);
                });
                grid.appendChild(row);
            });
            applySplitRatios();
            syncSplitPaneStatuses();
        }

        // Tab-Reihenfolge per Drag & Drop ändern (Anordnung)
        let tabDragIndex = null;
        function tabDragStart(e, idx) { tabDragIndex = idx; e.dataTransfer.effectAllowed = "move"; }
        document.addEventListener('dragend', () => { tabDragIndex = null; });
        function tabDrop(e, targetIdx) {
            e.preventDefault();
            if (tabDragIndex === null || tabDragIndex === targetIdx) return;
            const [moved] = chatTabs.splice(tabDragIndex, 1);
            chatTabs.splice(targetIdx, 0, moved);
            if (activeChatTabIndex === tabDragIndex) activeChatTabIndex = targetIdx;
            else if (tabDragIndex < activeChatTabIndex && targetIdx >= activeChatTabIndex) activeChatTabIndex--;
            else if (targetIdx < activeChatTabIndex && tabDragIndex >= activeChatTabIndex) activeChatTabIndex++;
            tabDragIndex = null;
            renderChatTabs();
            renderSplitView();
        }
        function closeAllHeaderMenus(exceptId) {
            ['profile-dropdown', 'popover-params', 'layout-presets-dropdown', 'notification-panel', 'composer-reasoning-menu', 'header-more-dropdown', 'chat-export-menu'].forEach(id => {
                if (id !== exceptId) {
                    const el = document.getElementById(id);
                    if (el) el.classList.remove("open");
                }
            });
        }

        function toggleHeaderMoreMenu(e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            closeAllHeaderMenus("header-more-dropdown");
            const dd = document.getElementById("header-more-dropdown");
            if (!dd) return;
            const opening = !dd.classList.contains("open");
            if (opening) renderHeaderMoreDropdown();
            dd.classList.toggle("open");
        }

        function renderHeaderMoreDropdown() {
            const dd = document.getElementById("header-more-dropdown");
            if (!dd) return;
            const hiddenEls = Array.from(document.querySelectorAll('.top-header .hdr-collapse-cand.hdr-overflow-hidden'));
            if (!hiddenEls.length) {
                dd.innerHTML = `<div style="padding:0.45rem 0.65rem; font-size:0.75rem; color:var(--text-secondary);">Alle Header-Aktionen sichtbar</div>`;
                return;
            }
            let html = '';
            hiddenEls.forEach((el, idx) => {
                const rawLabel = el.getAttribute('data-hdr-label') || el.textContent.trim();
                const id = el.id || '';
                if (id === 'header-layout-wrap') {
                    const cur = document.getElementById('active-layout-name')?.innerText || 'Default';
                    html += `<div style="padding:0.35rem 0.65rem 0.15rem; font-size:0.68rem; font-weight:700; color:var(--text-secondary); text-transform:uppercase;">📐 Layout (${escapeHtml(cur)})</div>`;
                    html += `<div class="dropdown-item" data-on-click="applyPreset('default'); closeAllHeaderMenus();">🔲 Default</div>`;
                    html += `<div class="dropdown-item" data-on-click="applyPreset('terminal-deck'); closeAllHeaderMenus();">💻 Terminal Deck</div>`;
                    html += `<div class="dropdown-item" data-on-click="applyPreset('quad'); closeAllHeaderMenus();">🪟 Quad</div>`;
                    html += `<div class="dropdown-item" data-on-click="applyPreset('focus'); closeAllHeaderMenus();">🎯 Focus</div>`;
                    if (idx < hiddenEls.length - 1) html += `<div class="header-more-sep"></div>`;
                } else {
                    const liveText = id === 'header-tokens-badge'
                        ? `⚡ Speed: ${(document.getElementById('header-tokens-badge')?.innerText || '–').replace(/^⚡\s*/, '')}`
                        : rawLabel;
                    html += `<div class="dropdown-item" data-more-target="${escapeHtml(id)}">${escapeHtml(liveText)}</div>`;
                }
            });
            dd.innerHTML = html;
            dd.querySelectorAll('[data-more-target]').forEach(row => {
                row.onclick = () => {
                    const target = document.getElementById(row.getAttribute('data-more-target'));
                    closeAllHeaderMenus();
                    if (target && typeof target.click === 'function') target.click();
                };
            });
        }

        let _headerLayoutRaf = null;
        let _headerLayoutLastWidth = -1;
        function updateHeaderResponsiveLayout(force) {
            if (_headerLayoutRaf) cancelAnimationFrame(_headerLayoutRaf);
            _headerLayoutRaf = requestAnimationFrame(() => {
                _headerLayoutRaf = null;
                const bar = document.getElementById('top-header-bar') || document.querySelector('.top-header');
                const actions = document.getElementById('header-actions-bar') || document.querySelector('.header-actions');
                const moreWrap = document.getElementById('header-more-wrap');
                if (!bar || !actions) return;

                const barW = bar.clientWidth;
                if (!barW) return;
                if (!force && barW === _headerLayoutLastWidth) return;
                _headerLayoutLastWidth = barW;

                bar.classList.remove('header-compact-labels');
                const candidates = Array.from(actions.querySelectorAll('.hdr-collapse-cand'));
                candidates.forEach(el => el.classList.remove('hdr-overflow-hidden'));
                if (moreWrap) moreWrap.style.display = 'none';
                const gapReserve = 24;
                const leftComfortFull = 445;
                if (actions.scrollWidth + leftComfortFull + gapReserve > barW) {
                    bar.classList.add('header-compact-labels');
                }

                const leftMinCompact = 310;
                const orderedToHide = [...candidates].sort((a, b) => {
                    return Number(a.getAttribute('data-hdr-prio') || 99) - Number(b.getAttribute('data-hdr-prio') || 99);
                });
                let hidAny = false;
                for (const el of orderedToHide) {
                    const moreReserve = hidAny ? 0 : 42;
                    if (actions.scrollWidth + leftMinCompact + gapReserve + moreReserve <= barW) {
                        break;
                    }
                    el.classList.add('hdr-overflow-hidden');
                    hidAny = true;
                    if (moreWrap) moreWrap.style.display = 'inline-flex';
                }
                if (hidAny && document.getElementById('header-more-dropdown')?.classList.contains('open')) {
                    renderHeaderMoreDropdown();
                }
            });
        }

        let _chatLayoutRaf = null;
        function updateChatResponsiveLayout() {
            if (_chatLayoutRaf) cancelAnimationFrame(_chatLayoutRaf);
            _chatLayoutRaf = requestAnimationFrame(() => {
                _chatLayoutRaf = null;
                const center = document.getElementById('pane-chat-center');
                if (!center) return;
                const paneW = center.clientWidth || window.innerWidth || 0;
                if (!paneW) return;
                const targetMax = paneW <= 960
                    ? '100%'
                    : `${Math.max(760, paneW - 28)}px`;
                center.style.setProperty('--chat-content-max-width', targetMax);
                document.documentElement.style.setProperty('--chat-content-max-width', targetMax);
                if (typeof resizeComposerInput === 'function') resizeComposerInput();
            });
        }

        function toggleLayoutMenu(e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            closeAllHeaderMenus("layout-presets-dropdown");
            const menu = document.getElementById("layout-presets-dropdown");
            if (menu) menu.classList.toggle("open");
        }

        function toggleProfileDropdown(e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            closeAllHeaderMenus("profile-dropdown");
            const menu = document.getElementById("profile-dropdown");
            if (!menu) return;
            const opening = !menu.classList.contains("open");
            menu.classList.toggle("open");
            if (opening) {
                if (typeof renderProfileList === 'function' && (!window.__profiles || !window.__profiles.length)) {
                    renderProfileList(window.__activeProfileName || 'default');
                }
                if (typeof loadProfiles === 'function') loadProfiles();
            }
        }

        // Phase 4: switchProfile(name) wird im Profil-Manager unten (/api/profiles/switch) definiert.

        function applyPreset(preset) {
            activePreset = preset;
            const termPane = document.getElementById("pane-terminal");
            const sidePane = document.getElementById("pane-side-tools");
            const sideResizer = document.getElementById("resizer-side-tools");
            const sessionsPane = document.getElementById("pane-sessions");
            const sessResizer = document.getElementById("resizer-sessions");
            const lbl = document.getElementById("active-layout-name");

            const menu = document.getElementById("layout-presets-dropdown");
            if (menu) menu.classList.remove("open");

            if (preset === 'default') {
                sessionsPane.classList.remove("sidebar-collapsed");
                sessionsPane.style.display = "";
                sessResizer.style.display = "";
                termPane.style.display = "none";
                sidePane.style.display = "none";
                sideResizer.style.display = "none";
                lbl.innerText = "Default";
            } else if (preset === 'terminal-deck') {
                sessionsPane.classList.remove("sidebar-collapsed");
                sessionsPane.style.display = "";
                sessResizer.style.display = "";
                termPane.style.display = "flex";
                sidePane.style.display = "none";
                sideResizer.style.display = "none";
                lbl.innerText = "Terminal";
            } else if (preset === 'quad') {
                sessionsPane.classList.remove("sidebar-collapsed");
                sessionsPane.style.display = "";
                sessResizer.style.display = "";
                termPane.style.display = "flex";
                sidePane.style.display = "flex";
                sideResizer.style.display = "block";
                lbl.innerText = "Quad";
                switchSideToolTab('files');
            } else if (preset === 'focus') {
                sessionsPane.classList.add("sidebar-collapsed");
                sessionsPane.classList.remove("drawer-open");
                const bd = document.getElementById("sidebar-drawer-backdrop");
                if (bd) bd.classList.remove("open");
                sessionsPane.style.display = "";
                sessResizer.style.display = "";
                termPane.style.display = "none";
                sidePane.style.display = "none";
                sideResizer.style.display = "none";
                lbl.innerText = "Focus";
            }
            if (typeof syncSessionsSidebarToggleUi === 'function') syncSessionsSidebarToggleUi();
            const termResizer = document.getElementById("resizer-terminal");
            if (termResizer) termResizer.style.display = (termPane.style.display !== "none") ? "block" : "none";
            if (termPane.style.display !== "none" && typeof ptyEnsureLocalSession === 'function') {
                ptyEnsureLocalSession();
            }
            if (typeof updateHeaderResponsiveLayout === 'function') updateHeaderResponsiveLayout();
        }

        function toggleTerminalDeck() {
            const term = document.getElementById("pane-terminal");
            if (term.style.display === "none") {
                term.style.display = "flex";
                if (typeof ptyEnsureLocalSession === 'function') ptyEnsureLocalSession();
            } else {
                term.style.display = "none";
            }
            const tr = document.getElementById("resizer-terminal");
            if (tr) tr.style.display = (term.style.display !== "none") ? "block" : "none";
        }

        function closeTerminalPane() {
            document.getElementById("pane-terminal").style.display = "none";
            const tr = document.getElementById("resizer-terminal"); if (tr) tr.style.display = "none";
            document.getElementById("active-layout-name").innerText = "Custom";
        }

        function closeSideToolsPane() {
            document.getElementById("pane-side-tools").style.display = "none";
            document.getElementById("resizer-side-tools").style.display = "none";
            document.getElementById("active-layout-name").innerText = "Custom";
        }

        async function switchSideToolTab(tab) {
            document.getElementById("tab-files").classList.remove("active");
            document.getElementById("tab-review").classList.remove("active");
            document.getElementById("tab-preview-app").classList.remove("active");
            const content = document.getElementById("side-tools-content");

            if (tab === 'files') {
                document.getElementById("tab-files").classList.add("active");
                content.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.5rem;">
                        <div style="color:var(--text-secondary); font-weight:600; font-size:0.8rem;">WORKSPACE FILES</div>
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="switchDirectory('.')">Root ⌂</button>
                    </div>
                    <div id="file-tree-list" style="display:flex; flex-direction:column; gap:0.25rem; font-family:monospace; font-size:0.8rem;">Lade Dateien...</div>
                `;
                loadWorkspaceFiles(currentWorkspacePath);
            } else if (tab === 'review') {
                document.getElementById("tab-review").classList.add("active");
                content.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.5rem;">
                        <div style="color:var(--text-secondary); font-weight:600; font-size:0.8rem;">GIT STATUS &amp; DIFFS</div>
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="loadGitReviewView()">🔄 Aktualisieren</button>
                    </div>
                    <div id="git-review-container" style="display:flex; flex-direction:column; gap:0.5rem; height:calc(100% - 32px);">
                        <div style="color:var(--text-secondary); font-size:0.75rem;">Prüfe Git-Repository...</div>
                    </div>
                `;
                loadGitReviewView();
            } else if (tab === 'preview') {
                document.getElementById("tab-preview-app").classList.add("active");
                if (window.HermesArtifacts) {
                    window.HermesArtifacts.renderSidePreviewPane(content);
                    return;
                }
                content.innerHTML = `
                    <div style="color:var(--text-secondary); margin-bottom:0.5rem; font-weight:600;">HTML ARTIFAKT SANDBOX (Issue #85)</div>
                    <div style="margin-bottom:0.5rem; display:flex; gap:0.5rem;">
                        <button class="btn-outline" style="padding:2px 8px; font-size:0.7rem;" data-on-click="reloadSandbox()">Neu laden</button>
                    </div>
                    <iframe id="artifact-sandbox-iframe" sandbox="allow-scripts allow-modals" style="width:100%; height:320px; border:1px solid var(--border); border-radius:6px; background:#ffffff;"></iframe>
                `;
                loadDemoArtifact();
            }
        }

        function loadDemoArtifact() {
            if (window.HermesArtifacts) {
                window.HermesArtifacts.loadSampleSandbox();
                return;
            }
            const ifr = document.getElementById("artifact-sandbox-iframe");
            if (ifr) {
                const sOpen = '<' + 'script>';
                const sClose = '</' + 'script>';
                ifr.srcdoc = `<!DOCTYPE html><html><head><meta charset="utf-8"><style>body{font-family:sans-serif;padding:1.5rem;text-align:center;background:#0f172a;color:#f8fafc;}h2{color:#38bdf8;}button{background:#38bdf8;border:none;padding:8px 16px;border-radius:6px;color:#041019;font-weight:bold;cursor:pointer;margin-top:10px;}</style></head><body><h2>🎨 Live HTML Sandbox</h2><p>Vollständig isoliert gerendertes Artefakt.</p><button id="demo-btn" type="button">Interaktion testen</button><div id="demo-out" style="margin-top:10px;color:#38bdf8;"></div>${sOpen}document.getElementById('demo-btn').addEventListener('click',function(){document.getElementById('demo-out').textContent='JavaScript in Sandbox aktiv!';});${sClose}</body></html>`;
            }
        }

        function reloadSandbox() {
            loadDemoArtifact();
        }

        async function loadGitReviewView() {
            if (window.HermesBackendHub && typeof window.HermesBackendHub.renderGitReviewPane === "function") {
                return window.HermesBackendHub.renderGitReviewPane();
            }
            const box = document.getElementById("git-review-container");
            if (!box) return;
            box.innerHTML = `<div style="color:var(--text-secondary); font-size:0.75rem;">Git-Review-Modul nicht geladen.</div>`;
        }

        const __hermesCopyBuffer = new Map();
        let __hermesCopySeq = 0;

        function registerCopyBuffer(text) {
            const id = ++__hermesCopySeq;
            __hermesCopyBuffer.set(id, String(text ?? ""));
            if (__hermesCopyBuffer.size > 64) {
                const oldest = __hermesCopyBuffer.keys().next().value;
                __hermesCopyBuffer.delete(oldest);
            }
            return id;
        }

        function copyStoredText(id) {
            const key = Number(id);
            if (__hermesCopyBuffer.has(key)) {
                copyToClipboard(__hermesCopyBuffer.get(key));
            }
        }

        let currentWorkspacePath = ".";

        async function loadWorkspaceFiles(dirPath) {
            currentWorkspacePath = dirPath || ".";
            const treeEl = document.getElementById("file-tree-list");
            if (!treeEl) return;
            treeEl.innerHTML = `<div style="color:var(--text-secondary); font-size:0.75rem;">Lade '${escapeHtml(currentWorkspacePath)}'...</div>`;

            try {
                const queryPath = (currentWorkspacePath === "." || !currentWorkspacePath) ? "" : `?path=${encodeURIComponent(currentWorkspacePath)}`;
                const res = await fetch(`${API_BASE}/api/files/list${queryPath}`);
                const data = await res.json();
                let html = '';

                if (currentWorkspacePath !== "." && currentWorkspacePath !== "") {
                    const normalized = currentWorkspacePath.replace(/\\/g, '/');
                    const parts = normalized.split('/').filter(Boolean);
                    parts.pop();
                    const parentDir = parts.length > 0 ? parts.join('/') : ".";
                    html += `
                        <div style="cursor:pointer; padding:3px 6px; border-radius:4px; color:#38bdf8; font-weight:600; display:flex; align-items:center; gap:6px; background:rgba(56,189,248,0.06); margin-bottom:4px;" 
                             data-dir-path="${escHtmlAttr(parentDir)}"
                             data-on-click="switchDirectory(this.dataset.dirPath)">
                            <span>📁</span> .. (Übergeordnetes Verzeichnis)
                        </div>
                    `;
                }

                if (data.entries && data.entries.length > 0) {
                    const sorted = [...data.entries].sort((a, b) => {
                        if (a.is_dir !== b.is_dir) return b.is_dir ? 1 : -1;
                        return a.name.localeCompare(b.name);
                    });

                    sorted.forEach(ent => {
                        const icon = ent.is_dir ? '📁' : '📄';
                        const targetPath = (currentWorkspacePath === "." || !currentWorkspacePath)
                            ? ent.name
                            : `${currentWorkspacePath.replace(/\\/g, '/')}/${ent.name}`;
                        const clickAttr = ent.is_dir
                            ? 'data-on-click="switchDirectory(this.dataset.targetPath)"'
                            : 'data-on-click="previewFile(this.dataset.targetPath)"';
                        const sizeStr = ent.is_dir ? '' : `<span style="font-size:0.65rem; color:#64748b; margin-left:auto;">${ent.size > 1024 ? Math.round(ent.size/1024) + ' KB' : ent.size + ' B'}</span>`;

                        html += `
                            <div style="cursor:pointer; padding:3px 6px; border-radius:4px; display:flex; align-items:center; gap:6px;" 
                                 data-on-mouseover="this.style.background='rgba(56,189,248,0.1)'" 
                                 data-on-mouseout="this.style.background='transparent'" 
                                 data-target-path="${escHtmlAttr(targetPath)}"
                                 ${clickAttr}>
                                <span>${icon}</span>
                                <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(ent.name)}</span>
                                ${sizeStr}
                            </div>
                        `;
                    });
                } else {
                    html += `<div style="color:var(--text-secondary); font-style:italic; padding:4px;">(Verzeichnis leer)</div>`;
                }
                treeEl.innerHTML = html;
            } catch (e) {
                treeEl.innerHTML = `
                    <div style="color:#f87171; font-size:0.75rem; padding:4px;">Fehler beim Laden von ${escapeHtml(currentWorkspacePath)}</div>
                    <div data-on-click="switchDirectory('.')" style="cursor:pointer; color:#38bdf8; font-size:0.75rem; padding:4px;">Zurück zum Root-Verzeichnis</div>
                `;
            }
        }

        function switchDirectory(name) {
            loadWorkspaceFiles(name);
        }

        async function previewFile(path) {
            const content = document.getElementById("side-tools-content");
            if (!content) return;
            content.innerHTML = `<div style="color:var(--text-secondary); font-size:0.75rem;">Lade '${escapeHtml(path)}'...</div>`;

            try {
                const res = await fetch(`${API_BASE}/api/files/read?path=${encodeURIComponent(path)}`);
                const data = await res.json();
                if (!data.ok) throw new Error(data.error || "Lesefehler");

                const fileContent = data.content || "";
                if (window.HermesArtifacts) {
                    window.HermesArtifacts.renderWorkspaceFilePreview(content, path, data);
                    return;
                }
                const lines = fileContent.split('\n');
                const lineCount = lines.length;
                const sizeStr = fileContent.length > 1024 ? Math.round(fileContent.length / 1024) + ' KB' : fileContent.length + ' B';

                const linesNumberedHtml = lines.map((l, i) => {
                    return `<div style="display:flex; line-height:1.45;"><span style="color:#475569; width:36px; user-select:none; text-align:right; padding-right:10px; flex-shrink:0;">${i+1}</span><span style="white-space:pre-wrap; word-break:break-all;">${escapeHtml(l)}</span></div>`;
                }).join('');

                content.innerHTML = `
                    <div style="display:flex; flex-direction:column; height:100%;">
                        <div style="display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:0.4rem; margin-bottom:0.5rem;">
                            <div style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:180px;">
                                <span style="font-weight:700; color:#38bdf8; font-size:0.8rem;" title="${escapeHtml(path)}">📄 ${escapeHtml(path.split('/').pop() || path)}</span>
                                <span style="font-size:0.68rem; color:#64748b; margin-left:4px;">(${lineCount} Z., ${sizeStr})</span>
                            </div>
                            <div style="display:flex; gap:4px;">
                                <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-copy-id="${registerCopyBuffer(fileContent)}" data-on-click="copyStoredText(this.dataset.copyId)" title="Inhalt kopieren">📋</button>
                                <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="switchSideToolTab('files')" title="Zurück zur Dateiliste">✕ Zurück</button>
                            </div>
                        </div>
                        <div style="flex:1; overflow-y:auto; overflow-x:hidden; background:#060911; border:1px solid #1e293b; border-radius:6px; padding:0.5rem; font-family:monospace; font-size:0.75rem; color:#e2e8f0;">
                            ${linesNumberedHtml}
                        </div>
                    </div>
                `;
            } catch (e) {
                content.innerHTML = `
                    <div style="color:#ef4444; font-size:0.8rem; padding:0.5rem 0;">Konnte '${escapeHtml(path)}' nicht lesen: ${escapeHtml(e.message)}</div>
                    <button class="btn-outline" style="font-size:0.75rem; padding:3px 8px;" data-on-click="switchSideToolTab('files')">Zurück zur Dateiliste</button>
                `;
            }
        }

        /* ==========================================================================
           3. CHAT ENGINE, MULTI-TABS & CLIPBOARD IMAGE PASTING
           ========================================================================== */
        function makeFreshEphemeralTab(label) {
            const newId = 'sess-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
            return {
                id: 'tab-' + newId,
                title: label || 'Neuer Chat',
                sessionId: newId,
                messages: [],
                ephemeral: true,
                loadedFromDb: true
            };
        }

        let chatTabs = [makeFreshEphemeralTab('Chat 1')];
        let activeChatTabIndex = 0;
        let pendingAttachments = [];
        window.__activeProfileName = window.__activeProfileName || 'default';
        window.__activeSessionId = chatTabs[0].sessionId;

        function escAttrJs(s) {
            return String(s || '').replace(/\\/g, '\\\\').replace(/'/g, "\\'");
        }

        function escHtmlAttr(s) {
            return String(s ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;')
                .replace(/`/g, '&#96;');
        }

        function getSessionDisplayTitle(sid, fallbackTitle) {
            if (!sid) return fallbackTitle || 'Neuer Chat';
            if (typeof allDbSessions !== 'undefined' && Array.isArray(allDbSessions)) {
                const dbEntry = allDbSessions.find(s => s && s.id === sid);
                if (dbEntry && dbEntry.title && dbEntry.title.trim()) return dbEntry.title.trim();
            }
            if (fallbackTitle && String(fallbackTitle).trim() && !/^Chat \d+(?:-\d+)?$/.test(String(fallbackTitle).trim())) {
                return String(fallbackTitle).trim();
            }
            const tabEntry = Array.isArray(chatTabs) ? chatTabs.find(t => t && t.sessionId === sid) : null;
            if (tabEntry && tabEntry.customTitle && tabEntry.title) return tabEntry.title;
            if (tabEntry && tabEntry.title && tabEntry.title !== sid) return tabEntry.title;
            if (fallbackTitle && String(fallbackTitle).trim()) return String(fallbackTitle).trim();
            return sid.startsWith('sess-') ? 'Chat ' + sid.slice(5) : sid;
        }
        window.getSessionDisplayTitle = getSessionDisplayTitle;

        function getTabsStorageKey(profileName) {
            return 'hermes.openTabs.' + (profileName || window.__activeProfileName || 'default');
        }

        function persistOpenTabs(profileName) {
            try {
                const payload = {
                    activeIndex: activeChatTabIndex,
                    tabs: chatTabs.map(t => ({
                        id: t.id,
                        sessionId: t.sessionId,
                        title: t.title,
                        customTitle: !!t.customTitle,
                        ephemeral: !!t.ephemeral
                    }))
                };
                localStorage.setItem(getTabsStorageKey(profileName), JSON.stringify(payload));
            } catch (_) { /* localStorage optional */ }
        }

        function syncActiveSessionHighlight() {
            const curTab = chatTabs[activeChatTabIndex] || null;
            const curSid = curTab ? curTab.sessionId : null;
            if (typeof activeSessionId !== 'undefined') activeSessionId = curSid;
            window.__activeSessionId = curSid;
            document.querySelectorAll('.session-item[data-sid]').forEach(item => {
                item.classList.toggle('active', item.dataset.sid === curSid);
            });
            if (typeof updateTurnUiForActiveTab === 'function') updateTurnUiForActiveTab();
            if (typeof refreshSessionLiveLeaseBar === 'function') {
                refreshSessionLiveLeaseBar({ resetFirst: true });
            }
            if (typeof refreshActiveSessionCwd === 'function') {
                refreshActiveSessionCwd({ resetFirst: true });
            }
            if (window.HermesQueue && typeof window.HermesQueue.rerender === 'function') {
                window.HermesQueue.rerender();
            }
        }

        async function ensureSessionInDb(sessionId, optionalTitle) {
            if (!sessionId) return false;
            const existsInDb = typeof allDbSessions !== 'undefined' && Array.isArray(allDbSessions) && allDbSessions.some(s => s && s.id === sessionId);
            const matchingTab = chatTabs.find(t => t.sessionId === sessionId);
            if (existsInDb && (!matchingTab || !matchingTab.ephemeral)) return true;
            try {
                const res = await fetch(`${API_BASE}/api/sessions`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        id: sessionId,
                        source: 'desktop-tab',
                        title: optionalTitle && optionalTitle.trim() ? optionalTitle.trim() : undefined
                    })
                });
                const d = await res.json().catch(() => ({}));
                if (matchingTab && (res.ok || d.ok)) matchingTab.ephemeral = false;
                return !!(res.ok || d.ok);
            } catch (_) {
                return false;
            }
        }

        async function hydrateTabMessages(tab) {
            if (!tab || !tab.sessionId) return;
            if (tab.ephemeral) {
                tab.loadedFromDb = true;
                return;
            }
            const sid = tab.sessionId;
            tab._loadSeq = (tab._loadSeq || 0) + 1;
            const seq = tab._loadSeq;
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/messages`);
                if (!res.ok) {
                    tab.loadedFromDb = true;
                    return;
                }
                const d = await res.json();
                if (tab._loadSeq !== seq || tab.sessionId !== sid) return;
                if (window.HermesChatStream && typeof window.HermesChatStream.isStreamActive === 'function' && window.HermesChatStream.isStreamActive(sid)) {
                    return;
                }
                if (Array.isArray(tab.messages) && tab.messages.some(m => m && m.streaming === true)) {
                    return;
                }
                if (!d.ok || !Array.isArray(d.messages)) {
                    tab.loadedFromDb = true;
                    return;
                }
                tab.loadedFromDb = true;
                if (d.usage && window.HermesStatusMetrics) {
                    window.HermesStatusMetrics.setSessionUsage(sid, d.usage);
                }
                if (d.messages.length > 0 || (typeof isSessionTurnRunning === 'function' && !isSessionTurnRunning(sid))) {
                    let msgs = window.HermesChatStream
                        ? window.HermesChatStream.normalizeSessionMessages(d.messages)
                        : d.messages;
                    if (window.HermesChatStream && typeof window.HermesChatStream.mergePreservedTurnMeta === 'function') {
                        msgs = window.HermesChatStream.mergePreservedTurnMeta(msgs, tab.messages, loadTurnMetaCache(), sid);
                    }
                    syncTabTurnMetaCache(sid, msgs);
                    const wasEmpty = !tab.messages || tab.messages.length === 0;
                    tab.messages = msgs;
                    if (chatTabs[activeChatTabIndex] === tab) renderActiveTabMessages({ forceBottom: wasEmpty });
                    renderSplitView();
                }
            } catch (_) {
                /* offline oder noch nicht persistiert */
            }
        }

        function deriveLocalSessionTitle(prompt) {
            if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.deriveSessionTitle === 'function') {
                return window.HermesStatusMetrics.deriveSessionTitle(prompt);
            }
            const first = String(prompt || '').split(/\r?\n/).map(l => l.trim()).find(Boolean) || '';
            const collapsed = first.replace(/\s+/g, ' ').trim();
            if (!collapsed || collapsed.startsWith('/')) return '';
            return collapsed.length <= 56 ? collapsed : collapsed.slice(0, 55).trimEnd() + '…';
        }

        function upsertLocalDbSession(sid, patch) {
            if (!sid) return;
            if (typeof allDbSessions === 'undefined' || !Array.isArray(allDbSessions)) {
                allDbSessions = [];
            }
            if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.upsertSessionEntry === 'function') {
                window.HermesStatusMetrics.upsertSessionEntry(allDbSessions, sid, patch);
            } else {
                const existing = allDbSessions.find(s => s && s.id === sid);
                if (existing) {
                    if (patch?.title) existing.title = patch.title;
                } else {
                    allDbSessions.unshift({
                        id: sid,
                        title: patch?.title || null,
                        model: patch?.model || null,
                        message_count: Number(patch?.message_count || 0),
                        last_activity: patch?.last_activity || (Date.now() / 1000),
                        pinned: !!patch?.pinned,
                        source: patch?.source || 'chat'
                    });
                }
            }
            if (typeof renderSessionTree === 'function') renderSessionTree();
            syncActiveSessionHighlight();
        }

        function applySessionTitleLocally(sid, title, opts) {
            const clean = String(title || '').trim();
            if (!sid || !clean) return;
            const markCustom = !(opts && opts.auto);
            upsertLocalDbSession(sid, { title: clean, last_activity: Date.now() / 1000 });
            let tabUpdated = false;
            chatTabs.forEach(tab => {
                if (tab.sessionId === sid) {
                    tab.title = clean;
                    if (markCustom) tab.customTitle = true;
                    tab.ephemeral = false;
                    tabUpdated = true;
                }
            });
            if (tabUpdated) persistOpenTabs();
            renderChatTabs();
            renderSplitView();
            if (window.HermesQueue && typeof window.HermesQueue.rerender === 'function') {
                window.HermesQueue.rerender();
            }
        }

        function renderChatTabs(force) {
            if (!force && document.querySelector('.chat-tab-rename-input')) return;
            const bar = document.getElementById("chat-tabs-bar");
            if (!bar) return;
            let html = `
                <button class="btn-sidebar-toggle" id="btn-toggle-sidebar" data-on-click="toggleSessionsSidebar()" title="Chathistorie ein-/ausblenden" data-i18n-title="sidebar_toggle_tip">☰</button>
                <div style="display:flex; align-items:center; gap:0.4rem; padding-right:0.5rem; border-right:1px solid var(--border); font-size:1.1rem; color:var(--accent);">☤</div>
            `;
            chatTabs.forEach((tab, idx) => {
                const isActive = idx === activeChatTabIndex;
                const isBusy = typeof isSessionTurnRunning === 'function' && isSessionTurnRunning(tab.sessionId);
                const displayTitle = getSessionDisplayTitle(tab.sessionId, tab.title);
                html += `
                    <div class="chat-tab ${isActive ? 'active' : ''}" data-tab-idx="${idx}" data-sid="${escHtmlAttr(tab.sessionId)}" data-on-click="switchChatTab(Number(this.dataset.tabIdx))" draggable="true" data-on-dragstart="tabDragStart(event, Number(this.dataset.tabIdx))" data-on-dragover="event.preventDefault()" data-on-drop="tabDrop(event, Number(this.dataset.tabIdx))" title="Klicken: fokussieren • Doppelklick: umbenennen • Rechtsklick: Menü • Ziehen: neu anordnen">
                        ${isBusy ? '<span class="tab-busy-dot" title="Antwort wird generiert..."></span>' : '<span>💬</span>'}
                        <span class="tab-title" data-tab-idx="${idx}" data-on-dblclick="event.stopPropagation(); startInlineRenameTab(Number(this.dataset.tabIdx))">${escapeHtml(displayTitle)}</span>
                        ${chatTabs.length > 1 ? `<span class="chat-tab-close" data-tab-idx="${idx}" data-on-click="closeChatTab(Number(this.dataset.tabIdx), event)">✕</span>` : ''}
                    </div>
                `;
            });
            html += `<button class="chat-tab-add" data-on-click="createNewChatTab()" title="Neuen Chat-Tab öffnen (Ctrl+T)">➕</button>`;
            html += `<button class="chat-tab-add ${splitMode ? 'active' : ''}" id="btn-split-mode" data-on-click="toggleSplitMode()" title="Mehrfenster-Modus: mehrere Sessions nebeneinander, Größen per Griff anpassbar">⧉</button>`;
            bar.innerHTML = html;
            if (typeof syncSessionsSidebarToggleUi === 'function') syncSessionsSidebarToggleUi();
        }

        function switchChatTab(index) {
            if (!Number.isInteger(index) || index < 0 || index >= chatTabs.length) return;
            if (window.innerWidth <= 820) {
                toggleSessionsSidebar(false);
            }
            activeChatTabIndex = index;
            const curTab = chatTabs[activeChatTabIndex];
            syncActiveSessionHighlight();
            renderChatTabs();
            renderActiveTabMessages({ forceBottom: true });
            renderSplitView(); // Fokus-Pane im Mehrfenster-Modus neu zuordnen
            persistOpenTabs();
            if (curTab && !curTab.loadedFromDb && curTab.messages.length === 0) {
                hydrateTabMessages(curTab);
            } else if (curTab && !curTab.ephemeral && curTab.sessionId && typeof reloadActiveTabMessages === 'function') {
                reloadActiveTabMessages(curTab.sessionId);
            }
            if (window.HermesSubagents) {
                window.HermesSubagents.setActiveSession(curTab ? curTab.sessionId : null);
            }
        }

        function createNewChatTab() {
            if (window.innerWidth <= 820) {
                toggleSessionsSidebar(false);
            }
            const newIndex = chatTabs.length;
            chatTabs.push(makeFreshEphemeralTab(`Chat ${newIndex + 1}`));
            switchChatTab(newIndex);
        }

        function closeChatTab(index, e) {
            if (e) e.stopPropagation();
            if (chatTabs.length <= 1) return;
            chatTabs.splice(index, 1);
            if (activeChatTabIndex >= chatTabs.length) {
                activeChatTabIndex = chatTabs.length - 1;
            }
            syncActiveSessionHighlight();
            renderChatTabs();
            renderActiveTabMessages({ forceBottom: true });
            renderSplitView(); // Pane im Mehrfenster-Modus entfernen
            persistOpenTabs();
            const curTab = chatTabs[activeChatTabIndex];
            if (curTab && !curTab.loadedFromDb && curTab.messages.length === 0) {
                hydrateTabMessages(curTab);
            } else if (curTab && !curTab.ephemeral && curTab.sessionId && typeof reloadActiveTabMessages === 'function') {
                reloadActiveTabMessages(curTab.sessionId);
            }
            if (window.HermesSubagents) {
                window.HermesSubagents.setActiveSession(curTab ? curTab.sessionId : null);
            }
        }

        const TURN_META_STORAGE_KEY = 'hermes_turn_meta_v1';

        function getActiveChatModel() {
            if (typeof currentSelectedModel === 'string' && currentSelectedModel.trim()) {
                return currentSelectedModel.trim();
            }
            const cfg = (window.__configCache && typeof window.__configCache === 'object') ? window.__configCache : {};
            const m = cfg['model'] || cfg['model.default'] || '';
            return String(m || '').trim();
        }

        function loadTurnMetaCache() {
            try {
                const raw = localStorage.getItem(TURN_META_STORAGE_KEY);
                const parsed = raw ? JSON.parse(raw) : {};
                return (parsed && typeof parsed === 'object') ? parsed : {};
            } catch (_) {
                return {};
            }
        }

        function writeTurnMetaCache(map) {
            try {
                const keys = Object.keys(map);
                if (keys.length > 220) {
                    keys.slice(0, keys.length - 200).forEach(k => { delete map[k]; });
                }
                localStorage.setItem(TURN_META_STORAGE_KEY, JSON.stringify(map));
            } catch (_) {}
        }

        function saveTurnMetaEntry(sessionId, assistantIdx, rowId, turnUsage, timestamp) {
            if (!turnUsage && !timestamp) return;
            const cache = loadTurnMetaCache();
            const entry = {};
            if (turnUsage && typeof turnUsage === 'object') entry.turnUsage = turnUsage;
            if (timestamp) entry.timestamp = timestamp;
            if (rowId) cache[`row:${rowId}`] = entry;
            if (sessionId && typeof assistantIdx === 'number' && assistantIdx >= 0) {
                cache[`turn:${sessionId}:${assistantIdx}`] = entry;
            }
            writeTurnMetaCache(cache);
        }

        function syncTabTurnMetaCache(sessionId, msgs) {
            if (!Array.isArray(msgs) || msgs.length === 0) return;
            let aIdx = 0;
            for (const m of msgs) {
                if (!m || m.role !== 'assistant') continue;
                if ((m.turnUsage || m.timestamp) && (m.rowId || sessionId)) {
                    saveTurnMetaEntry(sessionId, aIdx, m.rowId, m.turnUsage || null, m.timestamp || null);
                }
                aIdx++;
            }
        }

        function formatMessageRoleLabel(role) {
            const tr = (key, fallback) => {
                if (typeof t === 'function') return t(key);
                if (typeof window !== 'undefined' && typeof window.hermesTranslate === 'function') {
                    const lang = (typeof localStorage !== 'undefined' && localStorage.getItem('hermes_lang')) || 'de';
                    return window.hermesTranslate(lang, key, fallback);
                }
                return fallback;
            };
            if (role === 'user') return tr('msg_role_user', 'Du');
            if (role === 'system') return tr('msg_role_system', 'System');
            return tr('msg_role_assistant', 'Hermes');
        }

        function formatChatTimestamp(iso, opts) {
            const fallbackNow = !!(opts && opts.fallbackNow);
            let d = null;
            if (iso !== undefined && iso !== null && iso !== '') {
                if (typeof iso === 'number' && Number.isFinite(iso)) {
                    d = new Date(iso < 1e12 ? iso * 1000 : iso);
                } else if (typeof iso === 'string' && /^\d+(?:\.\d+)?$/.test(iso.trim())) {
                    const num = Number(iso.trim());
                    d = new Date(num < 1e12 ? num * 1000 : num);
                } else {
                    d = new Date(iso);
                }
            }
            if (!d || !Number.isFinite(d.getTime())) {
                if (!fallbackNow) return null;
                d = new Date();
            }
            const now = new Date();
            const sameDay =
                d.getFullYear() === now.getFullYear() &&
                d.getMonth() === now.getMonth() &&
                d.getDate() === now.getDate();
            const pad2 = (n) => String(n).padStart(2, '0');
            const hhmmss = `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
            const hhmm = `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
            const ddmm = `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.`;
            const full = `${ddmm}${d.getFullYear()} ${hhmmss}`;
            if (sameDay) return { label: hhmmss, full };
            return { label: `${ddmm} ${hhmm}`, full };
        }

        function openParentSessionFromBadge(btn) {
            if (!btn || !btn.dataset) return;
            const parentSid = String(btn.dataset.parentSid || '').trim();
            if (!parentSid) return;
            if (typeof switchNav === 'function') switchNav('chat');
            if (typeof selectSession === 'function') selectSession(parentSid);
        }

        function listChildForkSessions(parentSid) {
            if (!parentSid) return [];
            const sessionsList = (typeof allDbSessions !== 'undefined' && Array.isArray(allDbSessions)) ? allDbSessions : [];
            const isSub = (s) => (typeof isSubagentSessionEntry === 'function')
                ? isSubagentSessionEntry(s)
                : Boolean(s && (String(s.source || '').toLowerCase() === 'delegation' || String(s.id || '').startsWith('subagent_')));
            return sessionsList.filter(s => s && s.id !== parentSid && String(s.parent_session_id || '').trim() === parentSid && !isSub(s));
        }

        function openForkSessionFromBadge(btn) {
            if (!btn || !btn.dataset) return;
            const forkSid = String(btn.dataset.forkSid || '').trim();
            if (!forkSid) return;
            if (typeof switchNav === 'function') switchNav('chat');
            if (typeof selectSession === 'function') selectSession(forkSid, null, { inNewTab: true });
        }

        function updateForkProvenanceBanner(sessionIdOverride) {
            const el = document.getElementById('chat-fork-provenance');
            if (!el) return;
            const curTab = (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number' && activeChatTabIndex >= 0)
                ? chatTabs[activeChatTabIndex]
                : null;
            const sid = sessionIdOverride || (curTab && curTab.sessionId) || '';
            const sessionsList = (typeof allDbSessions !== 'undefined' && Array.isArray(allDbSessions)) ? allDbSessions : [];
            const entry = sid ? sessionsList.find(s => s && s.id === sid) : null;
            const parentSid = entry && entry.parent_session_id ? String(entry.parent_session_id).trim() : '';
            const childForks = listChildForkSessions(sid);
            if (!parentSid && childForks.length === 0) {
                el.style.display = 'none';
                el.innerHTML = '';
                return;
            }
            const parts = [];
            if (parentSid) {
                const parentTitle = (typeof getSessionDisplayTitle === 'function')
                    ? getSessionDisplayTitle(parentSid)
                    : parentSid;
                const prefix = (typeof t === 'function') ? t('fork_provenance_prefix') : 'Verzweigt aus';
                const openTitle = (typeof t === 'function') ? t('fork_open_parent') : 'Ursprungs-Chat öffnen';
                parts.push(`
                    <span class="chat-fork-provenance-label">⑂ ${escapeHtml(prefix)}:</span>
                    <button type="button" class="chat-fork-parent-btn" data-parent-sid="${escHtmlAttr(parentSid)}" title="${escapeHtml(openTitle)}" data-on-click="openParentSessionFromBadge(this)">${escapeHtml(parentTitle)} ↗</button>
                `);
            }
            if (childForks.length > 0) {
                const childPrefix = (typeof t === 'function') ? t('fork_children_prefix', 'Abgeleitete Forks') : 'Abgeleitete Forks';
                const btns = childForks.slice(0, 6).map(cf => {
                    const cfTitle = (typeof getSessionDisplayTitle === 'function') ? getSessionDisplayTitle(cf.id, cf.title) : (cf.title || cf.id);
                    return `<button type="button" class="chat-fork-parent-btn" data-fork-sid="${escHtmlAttr(cf.id)}" title="${escapeHtml(cfTitle)}" data-on-click="openForkSessionFromBadge(this)">⑂ ${escapeHtml(cfTitle)} ↗</button>`;
                }).join('');
                parts.push(`<span class="chat-fork-provenance-label" style="${parentSid ? 'margin-left:0.45rem;' : ''}">${escapeHtml(childPrefix)} (${childForks.length}):</span>${btns}`);
            }
            el.innerHTML = parts.join('');
            el.style.display = 'flex';
        }

        function formatCompactTok(n) {
            const v = Math.max(0, Math.round(Number(n) || 0));
            if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.formatTokensCompact === 'function') {
                return window.HermesStatusMetrics.formatTokensCompact(v);
            }
            if (v < 1000) return String(v);
            if (v < 1000000) {
                const k = v / 1000;
                return (k >= 10 ? k.toFixed(0) : k.toFixed(1).replace(/\.0$/, '')) + 'k';
            }
            return (v / 1000000).toFixed(2).replace(/\.?0+$/, '') + 'M';
        }

        function toggleAllToolCards(btn) {
            if (!btn) return;
            const grp = btn.closest('.tool-calls-group');
            if (!grp) return;
            if (!grp.open) grp.open = true;
            const cards = Array.from(grp.querySelectorAll('details.tool-card-details'));
            if (cards.length === 0) return;
            const shouldOpen = cards.some(c => !c.open);
            cards.forEach(c => {
                c.open = shouldOpen;
                c.dataset.userToggled = shouldOpen ? 'open' : 'closed';
            });
        }

        function snapshotChatDetailsStates(container) {
            if (!container) return [];
            return Array.from(container.querySelectorAll('.msg-bubble')).map(b => {
                const reasonings = {};
                b.querySelectorAll('details.reasoning-block').forEach((r, idx) => {
                    const key = (r.dataset && r.dataset.rIdx) ? r.dataset.rIdx : String(idx);
                    if (r.dataset && r.dataset.userToggled) {
                        reasonings[key] = { open: r.open, userToggled: r.dataset.userToggled };
                    }
                });
                const groups = {};
                b.querySelectorAll('details.tool-calls-group').forEach((g, idx) => {
                    const key = (g.dataset && g.dataset.tgIdx) ? g.dataset.tgIdx : String(idx);
                    if (g.dataset && g.dataset.userToggled) {
                        groups[key] = { open: g.open, userToggled: g.dataset.userToggled };
                    }
                });
                const td = b.querySelector('details.todo-tool-card[data-todo-card]');
                const comp = b.querySelector('details.compaction-checkpoint-card');
                const cards = {};
                b.querySelectorAll('details.tool-card-details[data-tc-idx]').forEach(c => {
                    cards[c.dataset.tcIdx] = {
                        open: c.open,
                        userToggled: c.dataset.userToggled || (c.open ? 'open' : 'closed')
                    };
                });
                return {
                    rowId: b.dataset.rowId || '',
                    reasonings,
                    groups,
                    todo: td ? { open: td.open, userToggled: td.dataset.userToggled || '' } : null,
                    compaction: comp ? { open: comp.open } : null,
                    cards
                };
            });
        }

        function restoreChatDetailsStates(container, snap) {
            if (!container || !Array.isArray(snap) || snap.length === 0) return;
            const bubbles = Array.from(container.querySelectorAll('.msg-bubble'));
            bubbles.forEach((b, idx) => {
                const st = (b.dataset.rowId && snap.find(s => s.rowId && s.rowId === b.dataset.rowId)) || snap[idx];
                if (!st) return;
                if (st.reasonings) {
                    b.querySelectorAll('details.reasoning-block').forEach((r, rIdx) => {
                        const key = (r.dataset && r.dataset.rIdx) ? r.dataset.rIdx : String(rIdx);
                        const rs = st.reasonings[key];
                        if (rs && rs.userToggled) {
                            r.open = rs.userToggled === 'open';
                            r.dataset.userToggled = rs.userToggled;
                        }
                    });
                }
                if (st.groups) {
                    b.querySelectorAll('details.tool-calls-group').forEach((g, gIdx) => {
                        const key = (g.dataset && g.dataset.tgIdx) ? g.dataset.tgIdx : String(gIdx);
                        const gs = st.groups[key];
                        if (gs && gs.userToggled) {
                            g.open = gs.userToggled === 'open';
                            g.dataset.userToggled = gs.userToggled;
                        }
                    });
                }
                const td = b.querySelector('details.todo-tool-card[data-todo-card]');
                if (td && st.todo && st.todo.userToggled) {
                    td.open = st.todo.userToggled === 'open';
                    td.dataset.userToggled = st.todo.userToggled;
                }
                const comp = b.querySelector('details.compaction-checkpoint-card');
                if (comp && st.compaction && typeof st.compaction.open === 'boolean') {
                    comp.open = st.compaction.open;
                }
                if (st.cards) {
                    b.querySelectorAll('details.tool-card-details[data-tc-idx]').forEach(c => {
                        const cs = st.cards[c.dataset.tcIdx];
                        if (cs && cs.userToggled) {
                            c.open = cs.userToggled === 'open';
                            c.dataset.userToggled = cs.userToggled;
                        }
                    });
                }
            });
        }

        function buildMessageMetaFooterHtml(m, ctx) {
            if (!m || m.streaming) return '';
            const parts = [];
            const ts = formatChatTimestamp(m.timestamp);
            if (ts) {
                parts.push(`<span title="Zeitstempel: ${escapeHtml(ts.full)}">🕒 ${escapeHtml(ts.label)}</span>`);
            }
            if (m.role === 'assistant') {
                const u = m.turnUsage;
                if (u && (u.prompt_tokens > 0 || u.completion_tokens > 0 || u.total_tokens > 0)) {
                    const pt = Number(u.prompt_tokens || 0);
                    const ct = Number(u.completion_tokens || 0);
                    const tt = Number(u.total_tokens || (pt + ct));
                    const lastPt = Number(u.last_prompt_tokens || 0);
                    const calls = Number(u.api_calls || 0);
                    const isMultiStep = calls > 1 || (lastPt > 0 && lastPt < pt);
                    if (isMultiStep) {
                        const stepsHint = calls > 1 ? ` über ${calls} Schritte` : '';
                        const ctxHint = lastPt > 0 ? ` · Aktueller Kontext: ${lastPt.toLocaleString('de-DE')} tok` : '';
                        const titleTok = `Summe über Turn${stepsHint}: ${pt.toLocaleString('de-DE')} Prompt + ${ct.toLocaleString('de-DE')} Antwort = ${tt.toLocaleString('de-DE')} gesamt${ctxHint}`;
                        const callsTag = calls > 1 ? ` (${calls}×)` : '';
                        const tailTag = (lastPt > 0 && lastPt < pt) ? ` · ctx ${formatCompactTok(lastPt)}` : ` · ${formatCompactTok(tt)} tok`;
                        parts.push(
                            `<span class="msg-meta-pill" title="${escapeHtml(titleTok)}">🪙 ${formatCompactTok(pt)} in${callsTag} / ${formatCompactTok(ct)} out${tailTag}</span>`
                        );
                    } else {
                        const titleTok = `Verbrauchte Tokens (Turn): ${pt.toLocaleString('de-DE')} Prompt + ${ct.toLocaleString('de-DE')} Antwort = ${tt.toLocaleString('de-DE')} gesamt`;
                        parts.push(
                            `<span class="msg-meta-pill" title="${escapeHtml(titleTok)}">🪙 ${formatCompactTok(pt)} in / ${formatCompactTok(ct)} out · ${formatCompactTok(tt)} tok</span>`
                        );
                    }
                }
                if (u && Number(u.tps || 0) > 0) {
                    parts.push(`<span class="msg-meta-pill" title="Generierungsgeschwindigkeit">⚡ ${Number(u.tps).toFixed(1)} tok/s</span>`);
                }
                if (u && u.model && u.model !== 'default') {
                    const shortM = String(u.model).length > 34 ? String(u.model).slice(0, 32) + '…' : String(u.model);
                    parts.push(`<span class="msg-meta-pill" title="Modell: ${escapeHtml(u.model)}">🤖 ${escapeHtml(shortM)}</span>`);
                }
            }
            const sidForFork = (ctx && ctx.sessionId) || '';
            if (sidForFork && m.rowId && (m.role === 'assistant' || m.role === 'user')) {
                const msgForks = listChildForkSessions(sidForFork).filter(cf => Number(cf.parent_fork_msg_id) === Number(m.rowId));
                msgForks.forEach(cf => {
                    const cfTitle = (typeof getSessionDisplayTitle === 'function') ? getSessionDisplayTitle(cf.id, cf.title) : (cf.title || cf.id);
                    const shortT = cfTitle.length > 26 ? cfTitle.slice(0, 24) + '…' : cfTitle;
                    parts.push(`<button type="button" class="msg-meta-pill msg-meta-child-fork-btn" data-fork-sid="${escHtmlAttr(cf.id)}" title="${escapeHtml(cfTitle)}" data-on-click="event.stopPropagation(); openForkSessionFromBadge(this)">⑂ ${escapeHtml(shortT)} ↗</button>`);
                });
            }
            if (m.role === 'assistant' || m.role === 'user') {
                const trFork = (k, fb) => (typeof t === 'function' ? t(k, fb) : fb);
                const forkTip = trFork('fork_from_msg_tooltip', 'Chat ab dieser Nachricht forken (verzweigen)');
                const forkLbl = trFork('fork_inline_chip', 'Fork');
                parts.push(`<button type="button" class="msg-meta-pill msg-meta-fork-btn" title="${escHtmlAttr(forkTip)}" data-on-click="event.stopPropagation(); forkFromMessageBtn(this)">⑂ ${escapeHtml(forkLbl)}</button>`);
            }
            if (parts.length === 0) return '';
            return `<div class="msg-meta-footer">${parts.join('')}</div>`;
        }

        function unescapeJsonStringFragment(s, newlineReplacement = '\n') {
            return String(s || '').replace(/\\(["\\/bfnrt])/g, (_, ch) => {
                switch (ch) {
                    case 'n': return newlineReplacement;
                    case 'r': return '';
                    case 't': return '\t';
                    case 'b': return '\b';
                    case 'f': return '\f';
                    case '"': return '"';
                    case '\\': return '\\';
                    case '/': return '/';
                    default: return '\\' + ch;
                }
            });
        }

        function formatToolArgsPreview(name, rawArgs) {
            if (!rawArgs) return '';
            const raw = String(rawArgs).trim();
            if (!raw) return '';
            if (raw.startsWith('{')) {
                try {
                    const obj = JSON.parse(raw);
                    if (obj && typeof obj === 'object') {
                        if (name === 'terminal_exec') return String(obj.cmd || obj.command || '').replace(/\s+/g, ' ').trim();
                        if (name === 'search_files') {
                            const pat = obj.pattern ? `"${obj.pattern}"` : '';
                            const p = obj.path ? ` in ${obj.path}` : '';
                            return (pat + p).trim();
                        }
                        if (name === 'web_search') return String(obj.query || '').trim();
                        if (name === 'web_extract') return String(obj.url || '').trim();
                        if (obj.path) return String(obj.path).trim();
                        if (obj.action) {
                            const target = obj.url || obj.id || obj.name || obj.query || '';
                            return target ? `${obj.action}: ${target}` : String(obj.action);
                        }
                        if (obj.url) return String(obj.url).trim();
                        if (obj.goal) return String(obj.goal).trim();
                        if (obj.query) return String(obj.query).trim();
                    }
                } catch (_) {
                    // Fallback bei langen/gekürzten JSON-Payloads (>2000 Zeichen): Hauptfeld sauber extrahieren
                    const m = raw.match(/"(?:cmd|command|path|url|query|pattern|goal)"\s*:\s*"((?:[^"\\]|\\.)*)/);
                    if (m && m[1]) {
                        return unescapeJsonStringFragment(m[1], ' ')
                            .replace(/\s+/g, ' ')
                            .trim();
                    }
                }
            }
            return raw.replace(/\s+/g, ' ').trim();
        }

        function extractRawTerminalCmd(rawArgs) {
            const raw = String(rawArgs || '').trim();
            if (!raw) return '';
            if (raw.startsWith('{')) {
                try {
                    const obj = JSON.parse(raw);
                    if (obj && typeof obj === 'object') {
                        return String(obj.cmd || obj.command || '').trim();
                    }
                } catch (_) {
                    const m = raw.match(/"(?:cmd|command)"\s*:\s*"((?:[^"\\]|\\.)*)/);
                    if (m && m[1]) {
                        return unescapeJsonStringFragment(m[1], '\n').trim();
                    }
                }
            }
            return raw;
        }

        function formatToolArgsFull(name, rawArgs) {
            const raw = String(rawArgs || '').trim();
            if (!raw) return '';
            if (raw.startsWith('{')) {
                try {
                    const obj = JSON.parse(raw);
                    if (obj && typeof obj === 'object') {
                        if (name === 'terminal_exec') {
                            const cmd = String(obj.cmd || obj.command || '').trim();
                            const extras = [];
                            if (obj.cwd) extras.push(`cwd=${obj.cwd}`);
                            if (obj.execution_target && obj.execution_target !== 'sandbox') extras.push(`target=${obj.execution_target}`);
                            if (obj.background) extras.push('background=true');
                            const prefix = extras.length > 0 ? `[${extras.join(' · ')}]\n` : '';
                            return cmd ? `${prefix}$ ${cmd}` : JSON.stringify(obj, null, 2);
                        }
                        if (name === 'execute_code' && typeof obj.code === 'string') {
                            return obj.code;
                        }
                        const keys = Object.keys(obj);
                        if (keys.length === 1 && typeof obj[keys[0]] === 'string' && obj[keys[0]].length <= 600) {
                            return `${keys[0]}: ${obj[keys[0]]}`;
                        }
                        return JSON.stringify(obj, null, 2);
                    }
                } catch (_) {
                    // Edge-Case #7 + v0.5.5: Single-Pass JSON-Unescape verhindert verstümmelte Windows-Pfade (z. B. \ncorrens)
                    const pathMatch = raw.match(/"path"\s*:\s*"((?:[^"\\]|\\.)*)"/);
                    const bodyMatch = raw.match(/"(?:cmd|command|code|content|new_string)"\s*:\s*"((?:[^"\\]|\\.)*)/);
                    if (pathMatch || bodyMatch) {
                        const parts = [];
                        if (pathMatch && pathMatch[1]) parts.push(`path: ${unescapeJsonStringFragment(pathMatch[1], '\n')}`);
                        if (bodyMatch && bodyMatch[1]) parts.push(unescapeJsonStringFragment(bodyMatch[1], '\n'));
                        if (raw.length >= 1950) parts.push('… [Vorschau bei 2000 Zeichen gekürzt]');
                        return parts.join('\n\n');
                    }
                }
            }
            return raw;
        }

        /* ── Vor-WP-8.4 (Flackern): Pro-Nachrichten-Markup als eigener Builder — geteilt vom Full-Render
           und der inkrementellen Stream-Aktualisierung, damit beide Pfade exakt dasselbe Markup erzeugen. */
        function buildMessageHtml(m, ctx) {
            if (m && m.role === 'compaction') {
                const msgIdxAttr = (ctx && Number.isInteger(ctx.msgIndex) && ctx.msgIndex >= 0) ? String(ctx.msgIndex) : '';
                const compTs = formatChatTimestamp(m.timestamp);
                const tsChip = compTs ? `<span class="compaction-checkpoint-ts" title="${escapeHtml(compTs.full)}">🕒 ${escapeHtml(compTs.label)}</span>` : '';
                const bodyHtml = m.text ? renderMarkdown(String(m.text)) : '<em>Zusammenfassung früherer Nachrichten gespeichert.</em>';
                return `
                    <div class="msg-bubble compaction-bubble" data-row-id="${escHtmlAttr(m.rowId || '')}" data-msg-idx="${msgIdxAttr}">
                        <details class="compaction-checkpoint-card">
                            <summary class="compaction-checkpoint-summary">
                                <span class="compaction-checkpoint-title">🗜️ <strong>Kontext komprimiert</strong> — Zwischenfazit früherer Nachrichten</span>
                                <span class="compaction-checkpoint-meta">${tsChip}<span class="compaction-checkpoint-hint">Aufklappen</span></span>
                            </summary>
                            <div class="compaction-checkpoint-body md-content">${bodyHtml}</div>
                        </details>
                    </div>
                `;
            }
            let attachHtml = '';
            if (m.attachments && m.attachments.length > 0) {
                attachHtml = '<div style="display:flex; gap:0.5rem; margin-bottom:0.5rem; flex-wrap:wrap; align-items:center;">';
                m.attachments.forEach(att => {
                    const rawUrl = String((att && (att.dataUrl || att.data_url || att.url)) || '').trim();
                    const isImgUrl = /^(data:image\/[a-zA-Z0-9.+-]+;base64,|https?:\/\/)/i.test(rawUrl);
                    const mimeLower = String((att && (att.mime || att.mime_type)) || '').toLowerCase();
                    const nameLower = String((att && att.name) || '').toLowerCase();
                    const isImg = isImgUrl && (
                        rawUrl.toLowerCase().startsWith('data:image/') ||
                        mimeLower.startsWith('image/') ||
                        /\.(png|jpe?g|gif|webp|bmp)(\?|#|$)/i.test(nameLower || rawUrl)
                    );
                    const label = escapeHtml((att && att.name) || (isImg ? 'Bildanhang' : 'Dateianhang'));
                    const rawLocalPath = String((att && (att.localPath || att.local_path)) || '').trim();
                    const stagedBase = rawLocalPath ? rawLocalPath.split(/[\\/]/).pop() : '';
                    const sandboxPathLabel = stagedBase ? `/attachments/${stagedBase}` : '/attachments';
                    if (isImg) {
                        const imgTitle = stagedBase
                            ? `${label} — Sandbox (RO): ${escapeHtml(sandboxPathLabel)}`
                            : label;
                        attachHtml += `<img src="${escapeHtml(rawUrl)}" alt="${label}" title="${imgTitle}" style="max-width:220px; max-height:160px; object-fit:contain; border-radius:6px; border:1px solid var(--border);">`;
                    } else {
                        const icon = (typeof attachmentFileIcon === 'function') ? attachmentFileIcon(att) : '📄';
                        const sizeStr = (att && typeof att.size === 'number' && typeof formatAttachmentBytes === 'function')
                            ? ` <span style="opacity:0.75; font-size:0.72rem;">(${formatAttachmentBytes(att.size)})</span>`
                            : '';
                        const titleHint = `${label} — Sandbox (schreibgeschützt): ${escapeHtml(sandboxPathLabel)}`;
                        const sandboxChip = `<span class="att-sandbox-badge" style="font-size:0.65rem; padding:1px 5px; border-radius:4px; background:var(--accent-dim); color:var(--accent); border:1px solid var(--accent); opacity:0.9;">📦 ${escapeHtml(sandboxPathLabel)}</span>`;
                        attachHtml += `<div class="attachment-pill" title="${titleHint}" style="background:rgba(15,23,42,0.55);">${icon} <span>${label}</span>${sizeStr} ${sandboxChip}</div>`;
                    }
                });
                attachHtml += '</div>';
            }

            let toolCardsHtml = '';
            let latestTodoTc = null;
            let todoUpdatesCount = 0;
            const delegateCallsRaw = [];
            const regularToolCalls = [];
            const isToolOutputError = (outStr) => {
                const s = String(outStr || '').trim();
                if (!s) return false;
                if (/^(Ungültige Tool-Argumente|Fehler:|Error:|Aktion blockiert|Aktion abgelehnt|Befehl blockiert|Pfad ist gesperrt|Tool '.*' ist in den Einstellungen deaktiviert)/i.test(s)) {
                    return true;
                }
                if (s.startsWith('{') && /"success"\s*:\s*false|"ok"\s*:\s*false/i.test(s)) {
                    return true;
                }
                return false;
            };
            const grpCfg = window.__configCache ? window.__configCache['display.group_tool_calls'] : undefined;
            const groupTools = grpCfg === undefined ? true : (grpCfg === true || grpCfg === 'true');
            const showRCfg = window.__configCache ? window.__configCache['display.show_reasoning'] : undefined;
            const hideReasoningStyle = (showRCfg === false || showRCfg === 'false') ? ' style="display:none;"' : '';

            const isMsgStillRunning = Boolean(m && m.streaming)
                || Boolean(ctx && ctx.isLastAssistant && ctx.sessionId && typeof isSessionTurnRunning === 'function' && isSessionTurnRunning(ctx.sessionId));
            const trTool = (key, fb) => (typeof t === 'function' ? t(key, fb) : fb);

            const renderToolCardHtml = (tc, tcIdx, isSoloInStep, autoOpenSolo) => {
                const done = tc.output !== null && tc.output !== undefined;
                const abortedNoOutput = !done && !isMsgStillRunning;
                const failed = done && isToolOutputError(tc.output);
                const prog = (!done && isMsgStillRunning && tc.progress) ? tc.progress : null;
                const statusText = done
                    ? (failed ? '⚠️ Fehlgeschlagen' : 'Erfolgreich')
                    : abortedNoOutput
                      ? escapeHtml(trTool('tool_status_aborted', '⏹ Abgebrochen'))
                      : prog
                        ? ('⏳ ' + escapeHtml(prog.status || 'Läuft…') + (typeof prog.percent === 'number' ? ' (' + prog.percent + '%)' : ''))
                        : '⏳ Läuft…';
                const statusColor = done
                    ? (failed ? '#f87171' : 'var(--success)')
                    : (abortedNoOutput ? '#94a3b8' : '#f59e0b');
                const progressHtml = prog
                    ? `<div class="tool-card-progress">${escapeHtml(prog.status || 'Läuft…')}${typeof prog.percent === 'number' ? ' · ' + prog.percent + '%' : ''}</div>`
                    : '';
                const tcOpenAttr = ((!done && isMsgStillRunning) || failed || (autoOpenSolo && isSoloInStep)) ? ' open' : '';
                let previewRaw = '';
                if (tc.args_summary) {
                    previewRaw = formatToolArgsPreview(tc.name, tc.args_summary);
                } else if (done && tc.output) {
                    previewRaw = String(tc.output).split(/\r?\n/).map(l => l.trim()).find(Boolean) || '';
                }
                const previewShort = previewRaw.length > 160 ? previewRaw.slice(0, 158) + '…' : previewRaw;
                const previewHtml = previewShort
                    ? `<span class="tool-card-preview" title="${escapeHtml(previewRaw)}">${escapeHtml(previewShort)}</span>`
                    : '';
                const argsFullText = tc.args_summary ? formatToolArgsFull(tc.name, tc.args_summary) : '';
                const argsBlockHtml = argsFullText
                    ? `<div class="tool-card-args"><div class="tool-card-args-label">${tc.name === 'terminal_exec' ? 'Befehl' : 'Parameter'}</div><div class="tool-card-args-text">${escapeHtml(argsFullText)}</div></div>`
                    : '';
                const rawLiveCmd = tc.name === 'terminal_exec'
                    ? (extractRawTerminalCmd(tc.args_summary) || previewRaw)
                    : '';
                const livePromoteBtn = (done && tc.name === 'terminal_exec' && rawLiveCmd && rawLiveCmd.trim().length > 0)
                    ? `<div style="margin-top:0.45rem; padding-top:0.35rem; border-top:1px solid rgba(255,255,255,0.06); display:flex; justify-content:flex-end;">
                            <button type="button" class="btn-outline" style="font-size:0.71rem; padding:2px 8px; border-color:rgba(239,68,68,0.45); color:#fca5a5;" data-live-cmd="${escapeHtml(rawLiveCmd)}" data-on-click="promoteSandboxCmdToLiveHost(this.dataset.liveCmd)">▶ Auf Live-PC ausführen</button>
                       </div>`
                    : '';
                const bodyOutputHtml = done
                    ? escapeHtml(tc.output)
                    : abortedNoOutput
                      ? `<em style="color:#64748b;">${escapeHtml(trTool('tool_body_aborted', 'Abgebrochen / kein Ergebnis (Turn beendet).'))}</em>`
                      : '<em style="color:#64748b;">Wird ausgeführt…</em>';
                return `
                    <details class="tool-card tool-card-details" data-tc-idx="${tcIdx}"${tcOpenAttr}>
                        <summary class="tool-card-header">
                            <span class="tool-card-title">
                                <span class="tool-card-chevron"></span>
                                <span style="flex-shrink:0;">⚙️ Tool: ${escapeHtml(tc.name)}</span>
                                ${previewHtml}
                            </span>
                            <span style="font-size:0.7rem; color:${statusColor}; flex-shrink:0;">${statusText}</span>
                        </summary>
                        <div class="tool-card-body">${argsBlockHtml}${bodyOutputHtml}${progressHtml}${livePromoteBtn}</div>
                    </details>
                `;
            };

            const renderToolBatchHtml = (batchTools, tgIdx, tcCounterRef, hasAnswerText) => {
                const regularBatch = (batchTools || []).filter(tc => tc && tc.name !== 'todo_list' && tc.name !== 'delegate_task');
                if (regularBatch.length === 0) return '';
                let failedInBatch = 0;
                let cardsHtml = '';
                const solo = regularBatch.length === 1;
                regularBatch.forEach(tc => {
                    if (tc.output !== null && tc.output !== undefined && isToolOutputError(tc.output)) {
                        failedInBatch += 1;
                    }
                    cardsHtml += renderToolCardHtml(tc, tcCounterRef.val++, solo, false);
                });
                if (!groupTools || solo) {
                    return cardsHtml;
                }
                const tcTotal = regularBatch.length;
                const tcIncomplete = regularBatch.filter(tc => tc.output === null || tc.output === undefined).length;
                const tcRunning = isMsgStillRunning ? tcIncomplete : 0;
                const tcAborted = isMsgStillRunning ? 0 : tcIncomplete;
                const toolOpenAttr = (tcRunning > 0 || (m.streaming && !hasAnswerText)) ? ' open' : '';
                const countsMap = {};
                regularBatch.forEach(tc => {
                    const n = tc.name || 'tool';
                    countsMap[n] = (countsMap[n] || 0) + 1;
                });
                const breakdownStr = Object.entries(countsMap)
                    .slice(0, 3)
                    .map(([n, c]) => (c > 1 ? `${c}× ${n}` : n))
                    .join(', ') + (Object.keys(countsMap).length > 3 ? ', …' : '');
                const breakdownHtml = breakdownStr
                    ? `<span class="tool-group-breakdown" title="${escapeHtml(Object.entries(countsMap).map(([n, c]) => `${c}× ${n}`).join(', '))}">${escapeHtml(breakdownStr)}</span>`
                    : '';
                const statusBadge = tcRunning > 0
                    ? `<span style="margin-left:auto; font-size:0.68rem; color:#f59e0b;">⏳ ${tcRunning} aktiv…</span>`
                    : (tcAborted > 0
                        ? `<span style="margin-left:auto; font-size:0.68rem; color:#94a3b8;">⏹ ${tcAborted} abgebrochen · ${tcTotal} gesamt</span>`
                        : (failedInBatch > 0
                            ? `<span style="margin-left:auto; font-size:0.68rem; color:#f87171;">⚠️ ${failedInBatch} fehlgeschlagen · ${tcTotal} gesamt</span>`
                            : `<span style="margin-left:auto; font-size:0.68rem; color:var(--text-secondary);">${tcTotal} abgeschlossen</span>`));
                const toggleAllBtn = tcTotal > 1
                    ? `<button type="button" class="tool-group-toggle-btn" title="Alle Toolcalls auf- oder zuklappen" data-on-click="event.preventDefault(); event.stopPropagation(); toggleAllToolCards(this);">Auf-/Zuklappen</button>`
                    : '';
                return `
                    <details class="tool-calls-group" data-tg-idx="${tgIdx}"${toolOpenAttr}>
                        <summary><span>🛠️ Toolcalls (${tcTotal})</span>${breakdownHtml}${statusBadge}${toggleAllBtn}</summary>
                        <div class="tool-calls-group-list">${cardsHtml}</div>
                    </details>
                `;
            };

            if (m.toolCalls && m.toolCalls.length > 0) {
                m.toolCalls.forEach(tc => {
                    if (!tc) return;
                    if (tc.name === 'todo_list' && window.HermesSubagents && typeof window.HermesSubagents.buildTodoToolCard === 'function') {
                        latestTodoTc = tc;
                        todoUpdatesCount += 1;
                    } else if (tc.name === 'delegate_task' && window.HermesSubagents && typeof window.HermesSubagents.buildDelegateToolCard === 'function') {
                        delegateCallsRaw.push(tc);
                    } else {
                        regularToolCalls.push(tc);
                    }
                });
            }

            let taskSectionHtml = '';
            let latestTodoCardHtml = '';
            let delegateCardsHtml = '';
            const hasDockedTodoBar = typeof document !== 'undefined' && !!document.getElementById('hermes-todo-bar');
            if (!hasDockedTodoBar && latestTodoTc && window.HermesSubagents && typeof window.HermesSubagents.buildTodoToolCard === 'function') {
                latestTodoCardHtml = window.HermesSubagents.buildTodoToolCard(latestTodoTc, { updateCount: todoUpdatesCount });
            }
            if (delegateCallsRaw.length > 0 && window.HermesSubagents && typeof window.HermesSubagents.buildDelegateToolCard === 'function') {
                const mergedDelegates = typeof window.HermesSubagents.mergeDelegateToolCalls === 'function'
                    ? window.HermesSubagents.mergeDelegateToolCalls(delegateCallsRaw)
                    : delegateCallsRaw;
                delegateCardsHtml = mergedDelegates.map(tc => window.HermesSubagents.buildDelegateToolCard(tc)).join('');
            }
            if (latestTodoCardHtml || delegateCardsHtml) {
                taskSectionHtml = `<div class="msg-tasks-section">${latestTodoCardHtml}${delegateCardsHtml}</div>`;
            }

            const useTimeline = m.role === 'assistant' && Array.isArray(m.timeline) && m.timeline.length > 0;
            const hasTimelineInterim = useTimeline && m.timeline.some(s => s && s.type === 'interim' && s.text && String(s.text).trim());
            const hasSeparatedInterim = !useTimeline
                && m.role === 'assistant'
                && Array.isArray(m.interimParts)
                && m.interimParts.length > 0
                && typeof m.finalText === 'string'
                && m.finalText.trim().length > 0;

            // WP-8.2a: Assistant-Nachrichten als Markdown (sanitized) rendern; User bleibt Plain-Text.
            const mainAnswerText = useTimeline
                ? ((typeof m.finalText === 'string' && m.finalText.trim().length > 0) ? m.finalText : (hasTimelineInterim ? '' : (m.text || '')))
                : (hasSeparatedInterim ? m.finalText : (m.text || ''));
            const hasAnswerText = Boolean(mainAnswerText && mainAnswerText.trim());

            let timelineHtml = '';
            let reasoningHtml = '';
            let interimHtml = '';
            let toolSectionHtml = '';

            if (useTimeline) {
                const renderItems = [];
                m.timeline.forEach(seg => {
                    if (!seg || !seg.type) return;
                    if (seg.type === 'reasoning' && seg.text && String(seg.text).trim()) {
                        renderItems.push({ kind: 'reasoning', text: String(seg.text) });
                    } else if (seg.type === 'interim' && seg.text && String(seg.text).trim()) {
                        renderItems.push({ kind: 'interim', text: String(seg.text) });
                    } else if (seg.type === 'tools' && Array.isArray(seg.toolCalls)) {
                        const reg = seg.toolCalls.filter(tc => tc && tc.name !== 'todo_list' && tc.name !== 'delegate_task');
                        if (reg.length > 0) {
                            renderItems.push({ kind: 'tools', toolCalls: reg });
                        }
                    }
                });
                const totalReasoning = renderItems.filter(it => it.kind === 'reasoning').length;
                let lastToolsItemIdx = -1;
                for (let i = renderItems.length - 1; i >= 0; i--) {
                    if (renderItems[i].kind === 'tools') {
                        lastToolsItemIdx = i;
                        break;
                    }
                }
                const tcCounterRef = { val: 0 };
                let rIdx = 0;
                let tgIdx = 0;
                const parts = [];
                renderItems.forEach((item, itemIdx) => {
                    if (item.kind === 'reasoning') {
                        const rNum = rIdx + 1;
                        const isLastItem = itemIdx === renderItems.length - 1;
                        const isActiveReasoning = !!(m.streaming && isLastItem && !hasAnswerText);
                        const rTokens = Math.max(1, Math.round(item.text.length / 4));
                        const rBadge = `<span style="margin-left:auto; font-size:0.68rem; color:var(--text-secondary);">~${formatCompactTok(rTokens)} tok</span>`;
                        let label;
                        if (totalReasoning <= 1) {
                            label = `🧠 Denkprozess &amp; CoT-Analyse ${isActiveReasoning ? 'läuft…' : 'anzeigen'}`;
                        } else if (lastToolsItemIdx >= 0 && itemIdx > lastToolsItemIdx) {
                            label = `🧠 Denkprozess · Abschluss${isActiveReasoning ? ' läuft…' : ''}`;
                        } else {
                            label = `🧠 Denkprozess · Schritt ${rNum}${isActiveReasoning ? ' läuft…' : ''}`;
                        }
                        parts.push(`
                            <details class="reasoning-block${isActiveReasoning ? ' is-streaming' : ''}" data-r-idx="${rIdx}"${isActiveReasoning ? ' open' : ''}${hideReasoningStyle}>
                                <summary><span>${label}</span>${rBadge}</summary>
                                <div class="reasoning-block-content">${escapeHtml(item.text)}</div>
                            </details>
                        `);
                        rIdx += 1;
                    } else if (item.kind === 'interim') {
                        parts.push(`<div class="msg-interim-steps"><div class="msg-interim-step"><span class="msg-interim-dot">💬</span><div>${renderMarkdown(item.text)}</div></div></div>`);
                    } else if (item.kind === 'tools') {
                        const batchHtml = renderToolBatchHtml(item.toolCalls, tgIdx, tcCounterRef, hasAnswerText);
                        if (batchHtml) {
                            parts.push(batchHtml);
                            tgIdx += 1;
                        }
                    }
                });
                if (parts.length > 0) {
                    timelineHtml = `<div class="msg-timeline">${parts.join('')}</div>`;
                }
            } else {
                let tcFailedCount = 0;
                const soloLegacy = regularToolCalls.length === 1;
                regularToolCalls.forEach((tc, tcIdx) => {
                    if (tc.output !== null && tc.output !== undefined && isToolOutputError(tc.output)) {
                        tcFailedCount += 1;
                    }
                    toolCardsHtml += renderToolCardHtml(tc, tcIdx, soloLegacy, true);
                });

                if (m.reasoning) {
                    const isActiveReasoning = !!(m.streaming && !(m.text && m.text.trim()));
                    const openAttr = isActiveReasoning ? ' open' : '';
                    const rTokens = Math.max(1, Math.round(String(m.reasoning).length / 4));
                    const rBadge = `<span style="margin-left:auto; font-size:0.68rem; color:var(--text-secondary);">~${formatCompactTok(rTokens)} tok</span>`;
                    reasoningHtml = `
                        <details class="reasoning-block${isActiveReasoning ? ' is-streaming' : ''}" data-r-idx="0"${openAttr}${hideReasoningStyle}>
                            <summary><span>🧠 Denkprozess &amp; CoT-Analyse ${isActiveReasoning ? 'läuft…' : 'anzeigen'}</span>${rBadge}</summary>
                            <div class="reasoning-block-content">${escapeHtml(m.reasoning)}</div>
                        </details>
                    `;
                }

                if (hasSeparatedInterim) {
                    const itemsHtml = m.interimParts
                        .filter(p => p && String(p).trim())
                        .map(p => `<div class="msg-interim-step"><span class="msg-interim-dot">💬</span><div>${renderMarkdown(String(p))}</div></div>`)
                        .join('');
                    if (itemsHtml) {
                        interimHtml = `<div class="msg-interim-steps">${itemsHtml}</div>`;
                    }
                }

                if (toolCardsHtml) {
                    if (groupTools) {
                        const tcTotal = regularToolCalls.length;
                        const tcIncomplete = regularToolCalls.filter(tc => tc.output === null || tc.output === undefined).length;
                        const tcRunning = isMsgStillRunning ? tcIncomplete : 0;
                        const tcAborted = isMsgStillRunning ? 0 : tcIncomplete;
                        const toolOpenAttr = (tcRunning > 0 || (m.streaming && !(m.text && m.text.trim()))) ? ' open' : '';
                        const countsMap = {};
                        regularToolCalls.forEach(tc => {
                            const n = tc.name || 'tool';
                            countsMap[n] = (countsMap[n] || 0) + 1;
                        });
                        const breakdownStr = Object.entries(countsMap)
                            .slice(0, 3)
                            .map(([n, c]) => (c > 1 ? `${c}× ${n}` : n))
                            .join(', ') + (Object.keys(countsMap).length > 3 ? ', …' : '');
                        const breakdownHtml = breakdownStr
                            ? `<span class="tool-group-breakdown" title="${escapeHtml(Object.entries(countsMap).map(([n, c]) => `${c}× ${n}`).join(', '))}">${escapeHtml(breakdownStr)}</span>`
                            : '';
                        const statusBadge = tcRunning > 0
                            ? `<span style="margin-left:auto; font-size:0.68rem; color:#f59e0b;">⏳ ${tcRunning} aktiv…</span>`
                            : (tcAborted > 0
                                ? `<span style="margin-left:auto; font-size:0.68rem; color:#94a3b8;">⏹ ${tcAborted} abgebrochen · ${tcTotal} gesamt</span>`
                                : (tcFailedCount > 0
                                    ? `<span style="margin-left:auto; font-size:0.68rem; color:#f87171;">⚠️ ${tcFailedCount} fehlgeschlagen · ${tcTotal} gesamt</span>`
                                    : `<span style="margin-left:auto; font-size:0.68rem; color:var(--text-secondary);">${tcTotal} abgeschlossen</span>`));
                        const toggleAllBtn = tcTotal > 1
                            ? `<button type="button" class="tool-group-toggle-btn" title="Alle Toolcalls auf- oder zuklappen" data-on-click="event.preventDefault(); event.stopPropagation(); toggleAllToolCards(this);">Auf-/Zuklappen</button>`
                            : '';
                        toolSectionHtml = `
                            <details class="tool-calls-group" data-tg-idx="0"${toolOpenAttr}>
                                <summary><span>🛠️ Toolcalls (${tcTotal})</span>${breakdownHtml}${statusBadge}${toggleAllBtn}</summary>
                                <div class="tool-calls-group-list">${toolCardsHtml}</div>
                            </details>
                        `;
                    } else {
                        toolSectionHtml = toolCardsHtml;
                    }
                }
            }

            let providerWaitHtml = '';
            if (m.streaming && m.providerWait) {
                providerWaitHtml = `<div class="provider-wait-pill">⏳ ${escapeHtml(m.providerWait)}</div>`;
            }

            let contentHtml;
            if (m.role === 'assistant') {
                const cursorCls = m.streaming ? ' streaming-cursor' : '';
                contentHtml = `<div class="md-content${cursorCls}">${renderMarkdown(mainAnswerText)}</div>`;
            } else {
                contentHtml = `<div class="msg-user-text">${escapeHtml(m.text).replace(/\n/g, '<br>')}</div>`;
            }

            // WP-8.2b: Rohtext für TTS-Playback pro Assistant-Nachricht merken.
            if (m.role === 'assistant' && m.rowId) {
                window.__ttsTexts = window.__ttsTexts || {};
                window.__ttsTexts[m.rowId] = mainAnswerText || m.text || '';
            }

            let skillBadgesHtml = '';
            if (m.role === 'assistant' && Array.isArray(m.loadedSkills) && m.loadedSkills.length > 0) {
                skillBadgesHtml = '<div class="msg-skill-badges">' + m.loadedSkills.map(sk => {
                    const sName = escapeHtml(sk && sk.name ? sk.name : '');
                    const sTitle = sk && sk.path ? `Skill geladen (${sk.source || 'skill_view'}): ${sk.path}` : `Skill geladen (${(sk && sk.source) || 'skill_view'})`;
                    return `<span class="skill-loaded-badge" title="${escapeHtml(sTitle)}">🧩 Skill: <strong>${sName}</strong></span>`;
                }).join('') + '</div>';
            }

            const msgIdxAttr = (ctx && Number.isInteger(ctx.msgIndex) && ctx.msgIndex >= 0) ? String(ctx.msgIndex) : '';
            const msgTs = formatChatTimestamp(m.timestamp, { fallbackNow: true });
            const roleLabelText = formatMessageRoleLabel(m.role);
            const msgHeaderHtml = `<div class="msg-header"><span class="msg-role-label">${escapeHtml(roleLabelText)}</span>${msgTs ? `<span class="msg-timestamp" title="${escapeHtml(msgTs.full)}">🕒 ${escapeHtml(msgTs.label)}</span>` : ''}</div>`;
            const trMsg = (key, fallback) => {
                if (typeof t === 'function') return t(key);
                if (typeof window !== 'undefined' && typeof window.hermesTranslate === 'function') {
                    const lang = (typeof localStorage !== 'undefined' && localStorage.getItem('hermes_lang')) || 'de';
                    return window.hermesTranslate(lang, key, fallback);
                }
                return fallback;
            };
            const forkBtnHtml = m.rowId
                ? `<button type="button" class="msg-action-btn msg-fork-btn" title="${escHtmlAttr(trMsg('fork_from_msg_tooltip', 'Chat ab dieser Nachricht forken (verzweigen)'))}" data-on-click="event.stopPropagation(); forkFromMessageBtn(this)">⑂</button>`
                : '';
            return `
                <div class="msg-bubble ${m.role}" data-row-id="${m.rowId || ''}" data-msg-idx="${msgIdxAttr}">
                    <div class="msg-avatar">${m.role === 'user' ? '👤' : (m.role === 'system' ? '⚙️' : '☤')}</div>
                    <div class="msg-body">
                        <button type="button" class="msg-action-btn" title="${escHtmlAttr(trMsg('msg_actions_tooltip', 'Nachrichten-Aktionen (Kopieren / Export / Bearbeiten / Zurückspulen / Löschen)'))}" data-on-click="event.stopPropagation(); openMsgContextMenuFromBtn(this)">⋯</button>
                        ${m.role === 'assistant' ? `<button type="button" class="msg-action-btn tts-always" title="Als Sprache abspielen (TTS)" data-on-click="event.stopPropagation(); speakAssistantMessage(this)">🔊</button>` : ''}
                        ${forkBtnHtml}
                        ${msgHeaderHtml}
                        ${attachHtml}
                        ${skillBadgesHtml}
                        ${providerWaitHtml}
                        ${timelineHtml}
                        ${reasoningHtml}
                        ${interimHtml}
                        ${taskSectionHtml}
                        ${toolSectionHtml}
                        ${contentHtml}
                        ${(m.role === 'assistant' && !m.streaming && window.HermesDiff) ? window.HermesDiff.buildChangedFilesCard(m) : ''}
                        ${buildMessageMetaFooterHtml(m, ctx)}
                    </div>
                </div>
            `;
        }

        const CHAT_RENDER_WINDOW_SIZE = 40;

        function loadOlderChatMessages(step) {
            const container = document.getElementById("chat-messages");
            const curTab = chatTabs[activeChatTabIndex];
            if (!container || !curTab) return;
            const prevH = container.scrollHeight;
            const prevTop = container.scrollTop;
            const curLimit = Math.max(CHAT_RENDER_WINDOW_SIZE, Number(curTab.visibleCount) || CHAT_RENDER_WINDOW_SIZE);
            curTab.visibleCount = Number.isFinite(step) ? Math.min(curTab.messages.length, curLimit + step) : curTab.messages.length;
            renderActiveTabMessages({ preserveAnchorHeight: prevH, preserveAnchorTop: prevTop });
        }

        function renderActiveTabMessages(opts) {
            const o = opts || {};
            const container = document.getElementById("chat-messages");
            const curTab = chatTabs[activeChatTabIndex];
            updateForkProvenanceBanner(curTab ? curTab.sessionId : null);
            if (!curTab || curTab.messages.length === 0) {
                if (window.HermesTimeline) window.HermesTimeline.updateTimelineRail([]);
                if (window.HermesStatusMetrics) window.HermesStatusMetrics.refreshContextMeter(null, [], curTab ? curTab.sessionId : null, document);
                if (window.HermesSubagents && typeof window.HermesSubagents.syncTodosFromMessages === 'function') {
                    window.HermesSubagents.syncTodosFromMessages(curTab ? curTab.sessionId : null, []);
                }
                const heroSub = (typeof t === 'function')
                    ? t('hero_subtitle', 'Code durchsuchen, Dateien bearbeiten, Tests ausführen, PRs öffnen. Nenne das Ziel und ich übernehme den mühsamen Teil.')
                    : 'Code durchsuchen, Dateien bearbeiten, Tests ausführen, PRs öffnen. Nenne das Ziel und ich übernehme den mühsamen Teil.';
                container.innerHTML = `
                    <div class="hermes-empty-hero" id="empty-chat-hero">
                        <div class="hermes-hero-title">RAINBOW HERMES</div>
                        <div class="hermes-hero-subtitle">${escapeHtml(heroSub)}</div>
                    </div>
                `;
                return;
            }
            let lastAssistantIdx = -1;
            for (let i = curTab.messages.length - 1; i >= 0; i--) {
                if (curTab.messages[i] && curTab.messages[i].role === 'assistant') {
                    lastAssistantIdx = i;
                    break;
                }
            }
            const limit = Math.max(CHAT_RENDER_WINDOW_SIZE, Number(curTab.visibleCount) || CHAT_RENDER_WINDOW_SIZE);
            const startIdx = curTab.messages.length > limit ? (curTab.messages.length - limit) : 0;
            const snap = snapshotChatDetailsStates(container);
            let html = '';
            if (startIdx > 0) {
                const nextBatch = Math.min(CHAT_RENDER_WINDOW_SIZE, startIdx);
                const hiddenLbl = (typeof t === 'function') ? t('chat_older_hidden', 'ältere Nachricht(en) ausgeblendet') : 'ältere Nachricht(en) ausgeblendet';
                const visLbl = (typeof t === 'function') ? t('chat_visible_of', 'sichtbar') : 'sichtbar';
                const moreLbl = (typeof t === 'function') ? t('chat_load_more', '+ Weitere') : '+ Weitere';
                const allLbl = (typeof t === 'function') ? t('chat_show_all', 'Alle anzeigen') : 'Alle anzeigen';
                html += `
                    <div class="chat-load-older-bar">
                        <span>⬆️ ${startIdx} ${escapeHtml(hiddenLbl)} (${curTab.messages.length - startIdx} / ${curTab.messages.length} ${escapeHtml(visLbl)})</span>
                        <span style="display:flex; gap:0.4rem;">
                            <button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-batch-size="${CHAT_RENDER_WINDOW_SIZE}" data-on-click="loadOlderChatMessages(Number(this.dataset.batchSize))">${escapeHtml(moreLbl)} ${nextBatch}</button>
                            <button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-on-click="loadOlderChatMessages(Infinity)">${escapeHtml(allLbl)}</button>
                        </span>
                    </div>
                `;
            }
            const visibleSlice = curTab.messages.slice(startIdx);
            const curSessionEntry = (typeof allDbSessions !== 'undefined' && Array.isArray(allDbSessions) && curTab.sessionId)
                ? allDbSessions.find(s => s && s.id === curTab.sessionId)
                : null;
            const curIsSubagent = Boolean(curSessionEntry && (
                (typeof isSubagentSessionEntry === 'function' && isSubagentSessionEntry(curSessionEntry))
                || String(curSessionEntry.source || '').toLowerCase() === 'delegation'
                || String(curSessionEntry.id || '').startsWith('subagent_')
            ));
            const forkPointRowId = (!curIsSubagent && curSessionEntry && curSessionEntry.parent_session_id && Number(curSessionEntry.fork_point_msg_id) > 0)
                ? Number(curSessionEntry.fork_point_msg_id)
                : null;
            const forkParentSid = (!curIsSubagent && curSessionEntry && curSessionEntry.parent_session_id)
                ? String(curSessionEntry.parent_session_id).trim()
                : '';
            let forkDividerEmitted = false;
            visibleSlice.forEach((m, relIdx) => {
                const absIdx = startIdx + relIdx;
                html += buildMessageHtml(m, {
                    isLastAssistant: absIdx === lastAssistantIdx,
                    sessionId: curTab.sessionId,
                    msgIndex: absIdx
                });
                if (!forkDividerEmitted && forkPointRowId && forkParentSid && Number(m.rowId) === forkPointRowId) {
                    forkDividerEmitted = true;
                    const pTitle = (typeof getSessionDisplayTitle === 'function') ? getSessionDisplayTitle(forkParentSid) : forkParentSid;
                    const divLbl = (typeof t === 'function') ? t('fork_divider_label', 'Fork-Punkt · Verzweigt aus') : 'Fork-Punkt · Verzweigt aus';
                    const openTip = (typeof t === 'function') ? t('fork_open_parent', 'Ursprungs-Chat öffnen') : 'Ursprungs-Chat öffnen';
                    html += `
                        <div class="chat-fork-divider" data-fork-point="${forkPointRowId}">
                            <span>⑂ ${escapeHtml(divLbl)}:</span>
                            <button type="button" class="chat-fork-parent-btn" data-parent-sid="${escHtmlAttr(forkParentSid)}" title="${escapeHtml(openTip)}" data-on-click="openParentSessionFromBadge(this)">${escapeHtml(pTitle)} ↗</button>
                        </div>
                    `;
                }
            });
            // Vor-WP-8.4 (Flackern): Sticky-Bottom — nur anheften, wenn der Nutzer unten stand oder forceBottom gesetzt ist;
            // nach oben gescrollt bleibt die Leseposition stabil statt des harten Sprungs nach jedem Rebuild.
            const stickBottom = !!o.forceBottom || (!o.preserveAnchorHeight && (container.scrollHeight - container.scrollTop - container.clientHeight < 48));
            const savedTop = container.scrollTop;
            container.innerHTML = html;
            restoreChatDetailsStates(container, snap);
            decorateCodeBlocks(container); // WP-8.2a: Syntax-Highlighting + Copy-Buttons für Code-Blöcke
            if (window.HermesTimeline) window.HermesTimeline.updateTimelineRail(curTab.messages);
            if (window.HermesStatusMetrics) window.HermesStatusMetrics.refreshContextMeter(null, curTab.messages, curTab.sessionId, document);
            if (window.HermesSubagents && typeof window.HermesSubagents.syncTodosFromMessages === 'function') {
                window.HermesSubagents.syncTodosFromMessages(curTab.sessionId, curTab.messages);
            }
            if (typeof _activeInChatHitRowId !== 'undefined' && _activeInChatHitRowId) {
                const activeEl = container.querySelector(`.msg-bubble[data-row-id="${CSS.escape(String(_activeInChatHitRowId))}"]`);
                if (activeEl) activeEl.classList.add('chat-search-hit-active');
            }
            if (o.preserveAnchorHeight) {
                const delta = container.scrollHeight - o.preserveAnchorHeight;
                container.scrollTop = Math.max(0, (o.preserveAnchorTop || 0) + Math.max(0, delta));
            } else {
                container.scrollTop = stickBottom ? container.scrollHeight : Math.min(savedTop, Math.max(0, container.scrollHeight - container.clientHeight));
                if (o.forceBottom) {
                    requestAnimationFrame(() => {
                        container.scrollTop = container.scrollHeight;
                    });
                }
            }
        }

        /* ── WP-8.2a: Markdown (marked + DOMPurify) & Code-Highlighting (highlight.js) ── */
        function isAllowedMarkdownMediaUrl(rawUrl) {
            const u = String(rawUrl || '').trim();
            if (!u || u.startsWith('#')) return true;
            // Relative local paths (excluding protocol-relative //evil.example)
            if ((u.startsWith('/') && !u.startsWith('//')) || u.startsWith('./') || u.startsWith('../')) {
                return true;
            }
            const lower = u.toLowerCase();
            if (lower.startsWith('data:image/') || lower.startsWith('blob:') || lower.startsWith('tauri://')) {
                return true;
            }
            if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/i.test(u)) {
                return true;
            }
            // Reject external https://, http://, //, javascript:, file:, etc. (prevents Markdown image exfiltration).
            return false;
        }

        function sanitizeHermesMarkdownHtml(rawHtml) {
            const clean = (window.DOMPurify && typeof window.DOMPurify.sanitize === 'function')
                ? window.DOMPurify.sanitize(String(rawHtml || ''), {
                    ALLOW_DATA_ATTR: false,
                    ADD_ATTR: ['target', 'data-preview-target', 'data-preview-title', 'data-preview-height', 'data-preview-kind', 'data-media-target']
                })
                : String(rawHtml || '');
            // Defense-in-depth: strip any data-on-* delegated CSP event attributes and inline on*= handlers
            // even if DOMPurify is mocked or disabled, preventing Event-Attribute-Injection into csp-events.js.
            const noEventAttrs = clean.replace(
                /\s+(?:data-on-[a-z0-9_-]+|on[a-z]+)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,
                ''
            );
            // Strip external media attributes on img/source/video/audio/image tags (defense-in-depth beyond CSP).
            return noEventAttrs.replace(/<(img|source|video|audio|image)\b([^>]*)>/gi, (full, tag, attrs) => {
                let blocked = false;
                const safeAttrs = attrs.replace(
                    /\s+(src|srcset|poster|xlink:href|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi,
                    (attrMatch, attrName, dq, sq, bare) => {
                        const val = dq !== undefined ? dq : (sq !== undefined ? sq : (bare || ''));
                        const lowerAttr = attrName.toLowerCase();
                        if (lowerAttr === 'srcset') {
                            const candidates = val.split(',').map(s => s.trim()).filter(Boolean);
                            const allOk = candidates.every(part => isAllowedMarkdownMediaUrl(part.split(/\s+/)[0]));
                            if (!allOk) {
                                blocked = true;
                                return '';
                            }
                            return attrMatch;
                        }
                        if (!isAllowedMarkdownMediaUrl(val)) {
                            blocked = true;
                            return '';
                        }
                        return attrMatch;
                    }
                );
                return blocked
                    ? `<${tag}${safeAttrs} data-blocked-external-src="1">`
                    : `<${tag}${safeAttrs}>`;
            });
        }
        window.isAllowedMarkdownMediaUrl = isAllowedMarkdownMediaUrl;
        window.sanitizeHermesMarkdownHtml = sanitizeHermesMarkdownHtml;

        function renderMarkdown(text) {
            if (!text) return '';
            try {
                if (window.marked && window.DOMPurify) {
                    const preparedText = (window.HermesArtifacts && typeof window.HermesArtifacts.preprocessMarkdownDirectives === 'function')
                        ? window.HermesArtifacts.preprocessMarkdownDirectives(String(text))
                        : String(text);
                    const raw = marked.parse(preparedText, { breaks: true });
                    // Sanitize: kein rohes HTML/Scripting und keine externen Markdown-Tracking-Bilder aus Modell-Ausgaben.
                    return sanitizeHermesMarkdownHtml(raw);
                }
            } catch (e) {
                console.warn('[markdown] render failed:', e);
            }
            // Fallback ohne Vendor-Libs: Plain-Text (keine HTML-Injection möglich).
            return escapeHtml(String(text)).replace(/\n/g, '<br>');
        }

        function decorateCodeBlocks(container, opts) {
            if (!container) return;
            const isStreaming = Boolean(opts && opts.streaming);
            container.querySelectorAll('pre > code').forEach(codeEl => {
                const pre = codeEl.parentElement;
                if (!pre || pre.closest('.codeblock-wrap')) return; // bereits dekoriert
                let lang = '';
                const m = (codeEl.className || '').match(/language-([\w+#.-]+)/);
                if (m) lang = m[1];
                if (!isStreaming && window.hljs && lang) {
                    try {
                        if (hljs.getLanguage(lang)) hljs.highlightElement(codeEl);
                    } catch (e) { /* unbekanntes Language-Tag → ohne Highlighting */ }
                }
                const wrap = document.createElement('div');
                wrap.className = 'codeblock-wrap';
                pre.parentNode.insertBefore(wrap, pre);
                const bar = document.createElement('div');
                bar.className = 'codeblock-bar';
                const label = document.createElement('span');
                label.textContent = lang || 'code';
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'codeblock-copy';
                const copyLbl = (typeof t === 'function') ? t('code_copy', '⧉ Kopieren') : '⧉ Kopieren';
                const copiedLbl = (typeof t === 'function') ? t('code_copied', '✓ Kopiert') : '✓ Kopiert';
                btn.textContent = copyLbl;
                btn.addEventListener('click', () => {
                    navigator.clipboard.writeText(codeEl.innerText).then(() => {
                        btn.textContent = copiedLbl;
                        setTimeout(() => { btn.textContent = copyLbl; }, 1200);
                    }).catch(() => {});
                });
                bar.appendChild(label);
                bar.appendChild(btn);
                wrap.appendChild(bar);
                wrap.appendChild(pre);
            });
            // Skip artifact persistence & inline-preview hydration while still streaming — avoids
            // firing POST /api/artifacts/save on every 60-80ms streaming frame for incomplete blocks.
            if (!isStreaming && window.HermesArtifacts) {
                window.HermesArtifacts.decorateMessageCodeBlocks(container);
                if (typeof window.HermesArtifacts.decorateInlinePreviews === 'function') {
                    window.HermesArtifacts.decorateInlinePreviews(container);
                }
            }
        }

        const MAX_ATTACHMENT_FILE_BYTES = 20 * 1024 * 1024;
        const TEXT_ATTACHMENT_EXT_RE = /\.(txt|md|markdown|json|jsonl|csv|tsv|log|rs|py|js|mjs|cjs|ts|tsx|jsx|yaml|yml|toml|ini|conf|cfg|env|xml|html?|css|scss|sass|sql|sh|bash|zsh|ps1|psm1|bat|cmd|svg|c|cc|cpp|cxx|h|hpp|cs|go|java|kt|kts|rb|php|vue|svelte)$/i;

        function isTextAttachmentFile(file) {
            if (!file) return false;
            const t = String(file.type || '').toLowerCase();
            if (t.startsWith('text/') || t === 'application/json' || t === 'application/xml' || t === 'application/javascript' || t === 'application/typescript' || t === 'application/x-yaml' || t === 'application/yaml' || t === 'application/toml' || t === 'application/sql' || t === 'application/csv' || t.endsWith('+json') || t.endsWith('+xml')) {
                return true;
            }
            return TEXT_ATTACHMENT_EXT_RE.test(String(file.name || ''));
        }

        function formatAttachmentBytes(bytes) {
            if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '';
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
            return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
        }

        function attachmentFileIcon(att) {
            const name = String((att && att.name) || '').toLowerCase();
            const mime = String((att && (att.mime || att.mime_type)) || '').toLowerCase();
            if (mime === 'application/pdf' || name.endsWith('.pdf')) return '📕';
            if (mime.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|flac|webm)$/i.test(name)) return '🎵';
            if (mime.startsWith('video/') || /\.(mp4|mov|mkv|avi)$/i.test(name)) return '🎬';
            if (/\.(zip|tar|gz|7z|rar)$/i.test(name)) return '📦';
            if ((att && typeof att.textContent === 'string') || TEXT_ATTACHMENT_EXT_RE.test(name) || mime.startsWith('text/')) return '📝';
            return '📄';
        }

        function processAttachedFiles(fileList) {
            const files = Array.from(fileList || []);
            for (const file of files) {
                if (!file) continue;
                if (typeof file.size === 'number' && file.size > MAX_ATTACHMENT_FILE_BYTES) {
                    if (typeof showButterbarNotice === 'function') {
                        showButterbarNotice(`⚠️ Datei "${file.name}" ist größer als 20 MB und kann nicht angehängt werden.`);
                    }
                    continue;
                }
                const mime = file.type || '';
                const isImage = mime.startsWith('image/') || /\.(png|jpe?g|gif|webp|bmp)$/i.test(file.name || '');
                const isTextLike = !isImage && isTextAttachmentFile(file);
                const reader = new FileReader();
                // v0.6.2 (P1.7a + Audit MEDIUM-7): Immer Rohbytes via readAsDataURL übertragen (auch für Textdateien),
                // damit UTF-8-BOM (`EF BB BF`), Legacy-CP1252-Bytes und 0-Byte-Dateien 1:1 in `/attachments` erhalten bleiben!
                const effMime = mime || (isImage ? 'image/png' : (isTextLike ? 'text/plain' : 'application/octet-stream'));
                reader.onload = function(ev) {
                    let dataUrl = String(ev.target.result || '');
                    if (dataUrl === '' || dataUrl === 'data:') {
                        dataUrl = `data:${effMime};base64,`;
                    }
                    addAttachment({
                        name: file.name || (isImage ? 'bild.png' : (isTextLike ? 'datei.txt' : 'datei.bin')),
                        mime: effMime,
                        size: typeof file.size === 'number' ? file.size : undefined,
                        dataUrl
                    });
                };
                reader.readAsDataURL(file);
            }
        }

        // Clipboard Image Pasting (Issue #84 Parität)
        document.addEventListener('paste', (e) => {
            const clip = e.clipboardData || e.originalEvent?.clipboardData;
            const items = clip && clip.items ? Array.from(clip.items) : [];
            const files = [];
            for (const item of items) {
                if (item.kind === 'file') {
                    const blob = item.getAsFile();
                    if (blob) {
                        if (!blob.name && item.type && item.type.startsWith('image/')) {
                            try {
                                files.push(new File([blob], 'Clipboard-Image.png', { type: item.type }));
                            } catch {
                                files.push(blob);
                            }
                        } else {
                            files.push(blob);
                        }
                    }
                }
            }
            if (files.length > 0) {
                if (window.HermesScreenLearn && typeof window.HermesScreenLearn.isOpen === 'function' && window.HermesScreenLearn.isOpen()) {
                    e.preventDefault();
                    window.HermesScreenLearn.ingestImageFiles(files, 'paste');
                    return;
                }
                processAttachedFiles(files);
            }
        });

        // Drag-and-Drop für Bild- und Dateianhänge (Variante A: HTML5-Drop, Tauri-Handler deaktiviert)
        let fileDragDepth = 0;
        function setChatDropOverlay(visible) {
            let overlay = document.getElementById('chat-drop-overlay');
            if (!overlay) {
                overlay = document.createElement('div');
                overlay.id = 'chat-drop-overlay';
                overlay.className = 'chat-drop-overlay';
                overlay.innerHTML = `
                    <div class="chat-drop-overlay-card">
                        <div style="font-size:2rem; margin-bottom:0.5rem;">📎</div>
                        <div style="font-size:1rem; font-weight:600; margin-bottom:0.25rem;">Dateien oder Bilder hier ablegen</div>
                        <div style="font-size:0.8rem; color:var(--text-secondary);">Bilder, Code, Text, JSON, CSV oder PDFs (bis 20 MB) werden direkt in den Composer angehängt.</div>
                    </div>
                `;
                document.body.appendChild(overlay);
            }
            overlay.classList.toggle('visible', !!visible);
        }

        function resetFileDragOverlay() {
            fileDragDepth = 0;
            setChatDropOverlay(false);
        }

        function hasDraggedFiles(e) {
            if (typeof tabDragIndex !== 'undefined' && tabDragIndex !== null) return false;
            const dt = e && e.dataTransfer;
            if (!dt || !dt.types) return false;
            return Array.from(dt.types).includes('Files');
        }

        function splitDroppedFilesAndFolders(dt) {
            const files = [];
            let folderCount = 0;
            const items = dt && dt.items ? Array.from(dt.items) : [];
            if (items.length > 0 && items.some(it => typeof it.webkitGetAsEntry === 'function')) {
                for (const item of items) {
                    if (item.kind !== 'file') continue;
                    const entry = item.webkitGetAsEntry();
                    if (entry && entry.isDirectory) {
                        folderCount++;
                        continue;
                    }
                    const f = item.getAsFile();
                    if (f) files.push(f);
                }
                return { files, folderCount };
            }
            const rawFiles = dt && dt.files ? Array.from(dt.files) : [];
            for (const f of rawFiles) {
                if (!f) continue;
                if (f.type === '' && f.size === 0) {
                    folderCount++;
                } else {
                    files.push(f);
                }
            }
            return { files, folderCount };
        }

        document.addEventListener('dragenter', (e) => {
            if (!hasDraggedFiles(e)) return;
            e.preventDefault();
            if (window.HermesScreenLearn && typeof window.HermesScreenLearn.isOpen === 'function' && window.HermesScreenLearn.isOpen()) {
                return;
            }
            fileDragDepth++;
            setChatDropOverlay(true);
        });
        document.addEventListener('dragover', (e) => {
            if (!hasDraggedFiles(e)) return;
            e.preventDefault();
            if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
            if (window.HermesScreenLearn && typeof window.HermesScreenLearn.isOpen === 'function' && window.HermesScreenLearn.isOpen()) {
                return;
            }
            if (fileDragDepth === 0) {
                fileDragDepth = 1;
                setChatDropOverlay(true);
            }
        });
        document.addEventListener('dragleave', (e) => {
            if (fileDragDepth <= 0) return;
            fileDragDepth = Math.max(0, fileDragDepth - 1);
            if (fileDragDepth === 0 || e.relatedTarget === null) {
                resetFileDragOverlay();
            }
        });
        document.addEventListener('drop', (e) => {
            if (!hasDraggedFiles(e)) {
                resetFileDragOverlay();
                return;
            }
            e.preventDefault();
            resetFileDragOverlay();
            const { files, folderCount } = splitDroppedFilesAndFolders(e.dataTransfer);
            if (window.HermesScreenLearn && typeof window.HermesScreenLearn.isOpen === 'function' && window.HermesScreenLearn.isOpen()) {
                if (files.length > 0) window.HermesScreenLearn.ingestImageFiles(files, 'drop');
                return;
            }
            if (folderCount > 0 && typeof showButterbarNotice === 'function') {
                showButterbarNotice('📁 Ordner können nicht direkt hochgeladen werden — bitte einzelne Dateien hineinziehen oder den Ordnerpfad im Chat nennen.');
            }
            if (files.length === 0) return;
            processAttachedFiles(files);
            const inp = document.getElementById('chat-input');
            if (inp) inp.focus();
        });
        window.addEventListener('blur', resetFileDragOverlay);
        document.addEventListener('dragend', resetFileDragOverlay);
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && fileDragDepth > 0) resetFileDragOverlay();
        });

