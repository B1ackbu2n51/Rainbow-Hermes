// Phase 3: Native Tauri v2 IPC Bridge & Multi-Window Surfaces (?win=quick | overlay | wake)
(function (global) {
    const AUX_CHANNEL = 'hermes-aux';

    function getTauriCore() {
        return (global.__TAURI__ && global.__TAURI__.core && typeof global.__TAURI__.core.invoke === 'function')
            ? global.__TAURI__.core
            : null;
    }

    function getTauriEvent() {
        return (global.__TAURI__ && global.__TAURI__.event && typeof global.__TAURI__.event.listen === 'function')
            ? global.__TAURI__.event
            : null;
    }

    const bc = (typeof BroadcastChannel !== 'undefined') ? new BroadcastChannel(AUX_CHANNEL) : null;

    async function postDesktopBridge(path, body) {
        if (typeof fetch !== 'function') return { ok: false, fallback: true };
        try {
            const resp = await fetch(path, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body || {}),
            });
            if (!resp || !resp.ok) return { ok: false, fallback: true };
            const data = await resp.json();
            return (data && typeof data === 'object') ? data : { ok: false, fallback: true };
        } catch (err) {
            return { ok: false, fallback: true, error: String(err) };
        }
    }

    async function getDesktopBridge(path) {
        if (typeof fetch !== 'function') return null;
        try {
            const resp = await fetch(path, {
                method: 'GET',
                credentials: 'same-origin',
            });
            if (!resp || !resp.ok) return null;
            const data = await resp.json();
            return (data && typeof data === 'object') ? data : null;
        } catch (_) {
            return null;
        }
    }

    async function invokeCmd(cmd, args) {
        const core = getTauriCore();
        if (!core) return { ok: false, fallback: true };
        try {
            return await core.invoke(cmd, args || {});
        } catch (err) {
            console.warn('[HermesNative]', cmd, err);
            return { ok: false, error: String(err) };
        }
    }

    async function openAuxWindow(kind) {
        const core = getTauriCore();
        if (core) {
            return await invokeCmd('hermes_open_aux_window', { kind });
        }
        // Same-origin loopback HTTP bridge (normal runtime with withGlobalTauri: false)
        const bridge = await postDesktopBridge('/api/desktop/window/open', { kind });
        if (bridge && bridge.ok === true) {
            return true;
        }
        if (bridge && bridge.fallback !== true) {
            return false;
        }
        // Browser-Fallback (--app Modus): eigenes kompaktes Popup-Fenster öffnen
        const qMap = { 'quick-entry': 'quick', 'pet-overlay': 'overlay', 'wake-indicator': 'wake', 'lm-monitor': 'monitor' };
        const q = qMap[kind] || kind;
        const sizeMap = { quick: 'width=640,height=260', overlay: 'width=270,height=280', wake: 'width=320,height=90', monitor: 'width=1120,height=780' };
        const origin = (global.location && global.location.origin) ? global.location.origin : '';
        const url = `${origin}/?win=${encodeURIComponent(q)}`;
        if (typeof global.open === 'function') {
            global.open(url, `hermes_${q}`, `${sizeMap[q] || 'width=520,height=260'},resizable=yes`);
        }
        return true;
    }

    async function closeAuxWindow(kind) {
        let closed = false;
        const core = getTauriCore();
        if (core) {
            try {
                const res = await invokeCmd('hermes_close_aux_window', { kind });
                closed = res === true || Boolean(res && typeof res === 'object' && res.ok !== false);
                if (closed) return true;
            } catch {}
            try {
                const winMod = global.__TAURI__ && (global.__TAURI__.window || global.__TAURI__.webviewWindow);
                const cur = winMod && typeof winMod.getCurrentWindow === 'function' ? winMod.getCurrentWindow() : null;
                if (cur) {
                    if (kind !== 'lm-monitor' && typeof cur.hide === 'function') {
                        await cur.hide();
                        return true;
                    }
                    if (typeof cur.close === 'function') {
                        await cur.close();
                        return true;
                    }
                }
            } catch {}
            return false;
        }
        const bridge = await postDesktopBridge('/api/desktop/window/close', { kind });
        if (bridge && bridge.ok === true) {
            return true;
        }
        try {
            if (typeof global.close === 'function') global.close();
        } catch {}
        return true;
    }

    async function relayQuickPrompt(prompt, target) {
        const clean = String(prompt || '').trim();
        if (!clean) return false;
        const payload = { prompt: clean, target: target || 'current' };
        const core = getTauriCore();
        if (core) {
            await invokeCmd('hermes_relay_quick_prompt', payload);
        } else {
            await postDesktopBridge('/api/desktop/quick-relay', payload);
            if (bc) {
                bc.postMessage({ type: 'quick-submit', ...payload });
            }
        }
        return true;
    }

    async function getDesktopInfo() {
        const core = getTauriCore();
        if (core) {
            return await invokeCmd('hermes_get_desktop_info');
        }
        const info = await getDesktopBridge('/api/desktop/info');
        if (info && info.ok === true) {
            return info;
        }
        return {
            ok: true,
            native_shell: 'browser-fallback',
            platform: (global.navigator && global.navigator.platform) || '',
        };
    }

    function escapeAux(s) {
        return String(s || '').replace(/[&<>"']/g, c => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        }[c]));
    }

    function handleMainSubmitRelay(payload) {
        if (!payload || !payload.prompt) return;
        const inp = document.getElementById('chat-input');
        if (!inp || typeof sendChatMessage !== 'function') return;
        if (typeof switchNav === 'function') switchNav('chat');
        if (payload.target === 'new' && typeof createNewChatTab === 'function') {
            createNewChatTab();
            setTimeout(() => { inp.value = payload.prompt; sendChatMessage(); }, 180);
            return;
        }
        inp.value = payload.prompt;
        sendChatMessage();
    }

    function wireAuxButtonsNoDrag(root) {
        if (!root || typeof root.querySelectorAll !== 'function') return;
        root.querySelectorAll('button').forEach(btn => {
            ['mousedown', 'pointerdown'].forEach(ev => {
                btn.addEventListener(ev, e => e.stopPropagation());
            });
        });
    }

    function bindAuxEscape(kind) {
        if (typeof document === 'undefined' || !document.addEventListener) return;
        document.addEventListener('keydown', e => {
            if (e.key === 'Escape') {
                e.preventDefault();
                closeAuxWindow(kind);
            }
        });
    }

    function applyAuxThemeSnapshot(snap) {
        if (!snap || typeof snap !== 'object') return;
        const effectiveLight = Boolean(snap.effectiveLight);
        const root = document.documentElement;
        if (root) {
            root.setAttribute('data-theme-mode', effectiveLight ? 'light' : 'dark');
            root.style.setProperty('color-scheme', effectiveLight ? 'light' : 'dark');
            if (snap.vars && typeof snap.vars === 'object') {
                for (const [k, v] of Object.entries(snap.vars)) {
                    if (v) root.style.setProperty(k, String(v));
                }
            }
        }
        if (document.body) {
            document.body.classList.toggle('theme-light', effectiveLight);
        }
    }

    function initAuxThemeSync() {
        try {
            const raw = localStorage.getItem('hermes.activeThemeSnapshot');
            if (raw) {
                applyAuxThemeSnapshot(JSON.parse(raw));
            } else {
                fetch('/api/config', { credentials: 'same-origin' }).then(r => r.json()).then(cfg => {
                    const mode = String((cfg && cfg['appearance.mode']) || 'Dark');
                    const sysLight = Boolean(global.matchMedia && global.matchMedia('(prefers-color-scheme: light)').matches);
                    const effLight = mode === 'Light' || (mode === 'System' && sysLight);
                    applyAuxThemeSnapshot({ effectiveLight: effLight });
                }).catch(() => {});
            }
        } catch (_) {}
        if (!global.__hermesAuxThemeBound) {
            global.__hermesAuxThemeBound = true;
            global.addEventListener('storage', (e) => {
                if (e && e.key === 'hermes.activeThemeSnapshot' && e.newValue) {
                    try { applyAuxThemeSnapshot(JSON.parse(e.newValue)); } catch (_) {}
                }
            });
        }
    }

    function mountAuxQuickEntry() {
        document.title = 'Rainbow Hermes Quick Entry';
        let target = 'current';
        const root = document.createElement('div');
        root.className = 'hermes-aux-shell';
        root.innerHTML = `
            <div class="aux-card">
                <div class="aux-header">
                    <span class="aux-title" data-tauri-drag-region>⚡ Rainbow Hermes Quick Entry</span>
                    <span class="aux-drag-fill" data-tauri-drag-region></span>
                    <div class="aux-header-actions">
                        <button type="button" class="btn-outline aux-btn-xs" id="aux-target-btn">→ Aktive Session</button>
                        <button type="button" class="btn-outline aux-btn-xs" id="aux-close-btn" title="Schließen (Esc)">✕</button>
                    </div>
                </div>
                <textarea id="aux-quick-input" class="aux-textarea" rows="3" placeholder="Aufgabe an Hermes senden… (Enter = Senden, Shift+Enter = Umbruch)"></textarea>
                <div class="aux-footer">
                    <span class="aux-hint">Direktverbindung zum Hauptfenster</span>
                    <button type="button" class="btn-send aux-btn-xs" id="aux-send-btn">Senden ↵</button>
                </div>
            </div>
        `;
        document.body.innerHTML = '';
        document.body.classList.add('hermes-aux-body');
        document.body.appendChild(root);
        initAuxThemeSync();
        wireAuxButtonsNoDrag(root);
        bindAuxEscape('quick-entry');

        const inp = document.getElementById('aux-quick-input');
        const targetBtn = document.getElementById('aux-target-btn');
        const sendNow = async () => {
            const text = inp.value.trim();
            if (!text) return;
            await relayQuickPrompt(text, target);
            inp.value = '';
            closeAuxWindow('quick-entry');
        };
        targetBtn.onclick = () => {
            target = target === 'new' ? 'current' : 'new';
            targetBtn.textContent = target === 'new' ? '➕ Neue Session' : '→ Aktive Session';
        };
        document.getElementById('aux-send-btn').onclick = sendNow;
        document.getElementById('aux-close-btn').onclick = () => closeAuxWindow('quick-entry');
        inp.addEventListener('keydown', e => {
            if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendNow(); }
        });
        window.addEventListener('focus', () => {
            const curInp = document.getElementById('aux-quick-input');
            if (curInp) curInp.focus();
        });
        setTimeout(() => inp.focus(), 40);
    }

    function mountAuxPetOverlay() {
        document.title = 'Rainbow Hermes Begleiter';
        const quotes = [
            'Rust-Core bereit! 🦀',
            'Alles lokal & verschlüsselt. 🔒',
            'Sag Bescheid, wenn ein Diff ansteht!',
            'Klick mich für Motivation! ✨',
        ];
        const root = document.createElement('div');
        root.className = 'hermes-aux-shell';
        root.innerHTML = `
            <div class="aux-pet-card">
                <div class="aux-header">
                    <span class="aux-title" data-tauri-drag-region>🐾 Begleiter</span>
                    <span class="aux-drag-fill" data-tauri-drag-region></span>
                    <button type="button" class="btn-outline aux-btn-xs" id="aux-pet-close" title="Fenster schließen (Esc)">✕</button>
                </div>
                <div id="aux-pet-speech" class="aux-pet-speech">Bereit für Aufgaben! 🚀</div>
                <button type="button" id="aux-pet-avatar" class="aux-pet-avatar" title="Klicken zum Interagieren">🐱</button>
                <div class="aux-hint" id="aux-pet-species">Kira</div>
            </div>
        `;
        document.body.innerHTML = '';
        document.body.classList.add('hermes-aux-body');
        document.body.appendChild(root);
        initAuxThemeSync();
        wireAuxButtonsNoDrag(root);
        bindAuxEscape('pet-overlay');

        const speech = document.getElementById('aux-pet-speech');
        document.getElementById('aux-pet-avatar').onclick = () => {
            speech.textContent = quotes[Math.floor(Math.random() * quotes.length)];
        };
        document.getElementById('aux-pet-close').onclick = () => closeAuxWindow('pet-overlay');
        fetch('/api/config', { credentials: 'same-origin' }).then(r => r.json()).then(cfg => {
            const sp = cfg['pet.species'] || 'kira';
            const map = {
                kira: ['🐈‍⬛', 'Kira'],
                jule: ['🐱', 'Jule'],
                luna: ['🐱', 'Luna'],
                darcy: ['🐯', 'Darcy']
            };
            const hit = map[sp] || map.kira;
            const avatarEl = document.getElementById('aux-pet-avatar');
            if (avatarEl) {
                if (window.HermesPetMascot && typeof window.HermesPetMascot.renderSvg === 'function') {
                    avatarEl.innerHTML = window.HermesPetMascot.renderSvg(sp);
                } else {
                    avatarEl.textContent = hit[0];
                }
            }
            document.getElementById('aux-pet-species').textContent = hit[1];
        }).catch(() => {});
    }

    function mountAuxWakeIndicator() {
        document.title = 'Rainbow Hermes Aktiv';
        const root = document.createElement('div');
        root.className = 'hermes-aux-shell';
        root.innerHTML = `
            <div class="aux-wake-pill">
                <span class="aux-wake-dot" data-tauri-drag-region>●</span>
                <span id="aux-wake-text" data-tauri-drag-region>Rainbow Hermes aktiv</span>
                <span class="aux-drag-fill" data-tauri-drag-region></span>
                <button type="button" class="btn-outline aux-btn-xs" id="aux-wake-close" title="Schließen (Esc)">✕</button>
            </div>
        `;
        document.body.innerHTML = '';
        document.body.classList.add('hermes-aux-body');
        document.body.appendChild(root);
        initAuxThemeSync();
        wireAuxButtonsNoDrag(root);
        bindAuxEscape('wake-indicator');
        document.getElementById('aux-wake-close').onclick = () => closeAuxWindow('wake-indicator');
    }

    function mountAuxLmMonitor() {
        document.title = 'Rainbow Hermes — LM Studio Monitor';
        global.__lmStandaloneWindow = true;
        global.__ccActiveTab = 'monitor';
        document.body.innerHTML = `
            <div style="height:100vh; width:100vw; overflow-y:auto; padding:1.25rem; background:var(--bg-main); color:var(--text-primary); box-sizing:border-box;">
                <div id="cc-content-pane" style="max-width:1360px; margin:0 auto;"></div>
            </div>
        `;
        initAuxThemeSync();
        if (typeof global.renderLmMonitorCommandCenter === 'function') {
            global.renderLmMonitorCommandCenter();
        }
        if (typeof global.startCenterPolling === 'function') {
            global.startCenterPolling();
        }
    }

    function injectPopoutButtons() {
        const hudActions = document.querySelector('#hud-drag-handle');
        if (hudActions && !document.getElementById('hud-popout-btn')) {
            const btn = document.createElement('button');
            btn.id = 'hud-popout-btn';
            btn.className = 'btn-outline';
            btn.style.cssText = 'font-size:0.68rem; padding:1px 7px; margin-left:4px;';
            btn.title = 'Als eigenständiges Quick-Entry-Fenster lösen';
            btn.textContent = '↗ Fenster';
            btn.onclick = () => {
                const hud = document.getElementById('hud-quick-entry');
                if (hud) hud.style.display = 'none';
                openAuxWindow('quick-entry');
            };
            const targetBtn = document.getElementById('hud-target-toggle');
            if (targetBtn && targetBtn.parentElement === hudActions) {
                const wrap = document.createElement('div');
                wrap.style.cssText = 'display:flex; gap:0.35rem; align-items:center;';
                hudActions.replaceChild(wrap, targetBtn);
                wrap.appendChild(targetBtn);
                wrap.appendChild(btn);
            } else {
                hudActions.appendChild(btn);
            }
        }

        const petWrap = document.getElementById('desktop-pet-container');
        if (petWrap && !document.getElementById('pet-popout-btn')) {
            const pop = document.createElement('button');
            pop.id = 'pet-popout-btn';
            pop.className = 'btn-outline';
            pop.style.cssText = 'font-size:0.65rem; padding:1px 6px; margin-top:4px; display:block; margin-left:auto; margin-right:auto;';
            pop.title = 'Begleiter in eigenes Fenster lösen';
            pop.textContent = '↗ Fenster';
            pop.onpointerdown = e => e.stopPropagation();
            pop.onclick = e => { e.stopPropagation(); openAuxWindow('pet-overlay'); };
            petWrap.appendChild(pop);
        }
    }

    async function initMainBridge() {
        injectPopoutButtons();

        if (bc) {
            bc.onmessage = ev => {
                if (ev.data && ev.data.type === 'quick-submit') handleMainSubmitRelay(ev.data);
            };
        }

        const evt = getTauriEvent();
        if (evt) {
            evt.listen('hermes:deep-link', e => {
                const p = (e && e.payload) || {};
                if (typeof global.__hermesDeepLink === 'function') {
                    global.__hermesDeepLink(p.route || '', p.query || '');
                }
            }).catch(() => {});

            evt.listen('hermes:menu-action', e => {
                const p = (e && e.payload) || {};
                if (p.action === 'reload') {
                    location.reload();
                } else if (p.action === 'about') {
                    if (typeof switchNav === 'function') switchNav('about');
                    if (typeof showButterbarNotice === 'function') {
                        showButterbarNotice(`Hermes Desktop (Rust/Tauri) • Gateway: ${escapeAux(p.gatewayUrl || window.location.origin)}`);
                    }
                }
            }).catch(() => {});

            evt.listen('hermes:quick-entry:submit', e => handleMainSubmitRelay(e && e.payload)).catch(() => {});

            evt.listen('hermes:attention', e => {
                const p = (e && e.payload) || {};
                const isActiveQuestion = p.event_type === 'approval_pending' || p.event_type === 'clarify_pending';
                if (typeof setPetMood === 'function') {
                    if (isActiveQuestion) {
                        const waitMsg = p.event_type === 'clarify_pending'
                            ? 'Rückfrage offen!'
                            : (p.kind || 'Freigabe nötig!');
                        setPetMood('waiting', waitMsg);
                    } else {
                        setPetMood('working', p.kind || 'Aufmerksamkeit erforderlich');
                    }
                }
                if (isActiveQuestion) {
                    if (typeof refreshPendingRequests === 'function') refreshPendingRequests();
                    if (typeof showButterbarNotice === 'function') {
                        const toolTag = p.tool_name ? ` · ${p.tool_name}` : '';
                        showButterbarNotice(`🔔 ${p.title || p.kind}${toolTag}`);
                    }
                }
            }).catch(() => {});
        }

        // Cold-start Deep Link abholen (falls beim Boot vor Listener-Registrierung eingegangen)
        const core = getTauriCore();
        if (core) {
            const pending = await invokeCmd('hermes_take_pending_deep_link');
            if (pending && pending.route && typeof global.__hermesDeepLink === 'function') {
                global.__hermesDeepLink(pending.route, pending.query || '');
            }
        }
    }

    function boot() {
        const search = (global.location && global.location.search) || '';
        const winParam = (typeof URLSearchParams === 'function')
            ? new URLSearchParams(search).get('win')
            : null;
        if (winParam === 'quick') return mountAuxQuickEntry();
        if (winParam === 'overlay') return mountAuxPetOverlay();
        if (winParam === 'wake') return mountAuxWakeIndicator();
        if (winParam === 'monitor') return mountAuxLmMonitor();
        initMainBridge();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }

    global.HermesNative = {
        isTauri: () => Boolean(getTauriCore()),
        getDesktopInfo,
        openAuxWindow,
        closeAuxWindow,
        relayQuickPrompt,
    };
})(window);
