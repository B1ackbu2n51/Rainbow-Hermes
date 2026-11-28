// Real Connectivity, Offline-Mode & Auto-Reconnect Controller
// Mirrors Original store/gateway.ts, lib/gateway-health-pill.ts & use-composer-placeholder.ts
(function (global) {
    'use strict';

    const DEFAULT_STATUS_POLL_MS = 15000;
    const PROBE_TIMEOUT_MS = 4000;

    const state = {
        gateway: 'connecting', // 'connecting' | 'online' | 'reconnecting' | 'offline'
        network: typeof navigator !== 'undefined' ? navigator.onLine !== false : true,
        port: (typeof window !== 'undefined' && window.location && window.location.port) ? window.location.port : '8808',
        lastOkAt: null,
        lastError: null,
        reconnectAttempt: 0,
        wsOpen: false,
        probing: false,
        checkingTimer: null
    };

    const listeners = new Set();
    let savedOnlinePlaceholder = null;

    function apiBase() {
        return typeof global.API_BASE === 'string' ? global.API_BASE : '';
    }

    function notifyListeners() {
        const snapshot = getState();
        listeners.forEach(fn => {
            try { fn(snapshot); } catch (e) { console.warn('[HermesConnectivity] listener error:', e); }
        });
    }

    function getState() {
        return {
            gateway: state.gateway,
            network: state.network,
            port: state.port,
            lastOkAt: state.lastOkAt,
            lastError: state.lastError,
            reconnectAttempt: state.reconnectAttempt,
            wsOpen: state.wsOpen
        };
    }

    function isGatewayOnline() {
        return state.gateway === 'online';
    }

    function isNetworkOnline() {
        return state.network === true;
    }

    function updateDom() {
        if (typeof document === 'undefined') return;
        const port = state.port || '8808';
        const online = state.gateway === 'online';
        const reconnecting = state.gateway === 'reconnecting' || state.gateway === 'connecting';

        // 1. Composer Banner Status Pill & Banner Styling
        const pill = document.getElementById('composer-connectivity-pill');
        const banner = document.getElementById('composer-notice-banner');
        const reconnectBtn = document.getElementById('composer-reconnect-btn');
        if (pill) {
            if (online) {
                if (!state.network) {
                    pill.textContent = `🏠 Lokal Bereit :${port} (Kein Internet)`;
                    pill.style.color = 'var(--warning)';
                } else {
                    pill.textContent = state.wsOpen ? `🟢 Gateway Online :${port} (WS)` : `🟢 Gateway Online :${port}`;
                    pill.style.color = 'var(--success)';
                }
            } else if (state.gateway === 'reconnecting') {
                pill.textContent = `🟡 Verbindung unterbrochen — verbinde neu…`;
                pill.style.color = 'var(--warning)';
            } else if (state.gateway === 'connecting') {
                pill.textContent = `⏳ Verbinde mit Gateway :${port}…`;
                pill.style.color = 'var(--text-secondary)';
            } else {
                pill.textContent = `🔴 Gateway Offline — Warteschlange aktiv`;
                pill.style.color = 'var(--danger)';
            }
        }
        if (banner) {
            const isOffline = state.gateway === 'offline';
            const isReconnecting = state.gateway === 'reconnecting';
            const isLocalOnly = online && !state.network;
            banner.classList.toggle('is-offline', isOffline);
            banner.classList.toggle('is-reconnecting', isReconnecting);
            banner.classList.toggle('is-local-only', isLocalOnly);
            banner.style.display = (isOffline || isReconnecting || isLocalOnly) ? 'flex' : 'none';
        }
        if (reconnectBtn) {
            reconnectBtn.style.display = online ? 'none' : 'inline-flex';
        }

        // 2. Statusbar Gateway Indicator (#sb-gateway + #sb-gateway-dot)
        const sbGateway = document.getElementById('sb-gateway');
        const sbDot = document.getElementById('sb-gateway-dot');
        if (sbGateway) {
            if (online) {
                sbGateway.innerText = state.wsOpen ? `Online :${port} (WS Push)` : `Online :${port}`;
            } else if (state.gateway === 'reconnecting') {
                sbGateway.innerText = `Verbinde neu… :${port}`;
            } else if (state.gateway === 'connecting') {
                sbGateway.innerText = `Verbinde… :${port}`;
            } else {
                sbGateway.innerText = `Offline :${port}`;
            }
        }
        if (sbDot) {
            sbDot.style.color = online ? 'var(--success)' : (reconnecting ? 'var(--warning)' : 'var(--danger)');
        }

        // 3. Top Header Badge (#header-status)
        const headerStatus = document.getElementById('header-status');
        if (headerStatus) {
            if (online) {
                headerStatus.textContent = state.network ? '100% Native Rust Engine' : 'Lokal Aktiv (Kein Internet)';
                headerStatus.classList.remove('badge-status-warn', 'badge-status-offline');
            } else if (reconnecting) {
                headerStatus.textContent = 'Gateway verbindet neu…';
                headerStatus.classList.add('badge-status-warn');
                headerStatus.classList.remove('badge-status-offline');
            } else {
                headerStatus.textContent = 'Gateway Offline (Warteschlange)';
                headerStatus.classList.add('badge-status-offline');
                headerStatus.classList.remove('badge-status-warn');
            }
        }

        // 4. Sidebar Status Tag
        const sidebarTag = document.getElementById('sidebar-status-tag') || document.querySelector('.sidebar-status-tag');
        if (sidebarTag) {
            if (online) {
                sidebarTag.textContent = '● Backend bereit';
                sidebarTag.style.color = 'var(--success)';
            } else if (reconnecting) {
                sidebarTag.textContent = '● Verbinde neu…';
                sidebarTag.style.color = 'var(--warning)';
            } else {
                sidebarTag.textContent = '● Backend offline';
                sidebarTag.style.color = 'var(--danger)';
            }
        }

        // 5. Composer Placeholder (stays editable while disconnected, mirrors Original use-composer-placeholder)
        const chatInput = document.getElementById('chat-input');
        if (chatInput) {
            if (!online && state.gateway !== 'connecting') {
                if (savedOnlinePlaceholder === null) {
                    savedOnlinePlaceholder = chatInput.placeholder;
                }
                chatInput.placeholder = state.gateway === 'reconnecting'
                    ? 'Gateway verbindet neu — Entwurf bleibt bearbeitbar und wird bei Reconnect gesendet…'
                    : 'Gateway offline — Nachricht wird beim Senden in die Warteschlange gelegt…';
            } else if (online && savedOnlinePlaceholder !== null) {
                chatInput.placeholder = savedOnlinePlaceholder;
                savedOnlinePlaceholder = null;
                if (typeof global.applyLanguage === 'function') {
                    // Preserve active DE/EN localized placeholder if available
                    try { global.applyLanguage(); } catch {}
                }
            }
        }
    }

    function markGatewayOnline(source) {
        const wasOffline = state.gateway !== 'online';
        state.gateway = 'online';
        state.lastOkAt = Date.now();
        state.lastError = null;
        state.reconnectAttempt = 0;
        if (source === 'ws') state.wsOpen = true;
        updateDom();
        notifyListeners();
        if (wasOffline && global.HermesQueue && typeof global.HermesQueue.drainIfReady === 'function') {
            global.HermesQueue.drainIfReady();
        }
    }

    function markGatewayReconnecting(reason, attempt) {
        state.gateway = attempt >= 3 ? 'offline' : 'reconnecting';
        state.lastError = reason ? String(reason) : 'Verbindung unterbrochen';
        state.reconnectAttempt = Number.isFinite(attempt) ? attempt : state.reconnectAttempt + 1;
        state.wsOpen = false;
        updateDom();
        notifyListeners();
    }

    function markGatewayOffline(reason) {
        state.gateway = 'offline';
        state.lastError = reason ? String(reason) : 'Gateway nicht erreichbar';
        state.wsOpen = false;
        updateDom();
        notifyListeners();
    }

    function handleWsOpen() {
        markGatewayOnline('ws');
    }

    function handleWsClose(attempt) {
        state.wsOpen = false;
        // Verify HTTP /api/status before declaring total Gateway offline (WS might restart transiently)
        markGatewayReconnecting('WebSocket getrennt', attempt || 1);
        checkNow();
    }

    async function checkNow() {
        if (state.probing || typeof fetch !== 'function') return isGatewayOnline();
        state.probing = true;
        const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = ctrl ? setTimeout(() => ctrl.abort(), PROBE_TIMEOUT_MS) : null;
        try {
            const res = await fetch(`${apiBase()}/api/status`, {
                cache: 'no-store',
                signal: ctrl ? ctrl.signal : undefined
            });
            if (res.ok) {
                const data = await res.json().catch(() => null);
                if (!data || data.status === 'healthy' || data.ok === true) {
                    markGatewayOnline('probe');
                    return true;
                }
                markGatewayOffline(data.error || 'Status ungesund');
                return false;
            }
            markGatewayOffline(`HTTP ${res.status}`);
            return false;
        } catch (err) {
            const msg = err && err.name === 'AbortError' ? 'Timeout bei /api/status' : (err && err.message) || 'Netzwerkfehler';
            if (state.reconnectAttempt < 2) {
                markGatewayReconnecting(msg, state.reconnectAttempt + 1);
            } else {
                markGatewayOffline(msg);
            }
            return false;
        } finally {
            if (timer) clearTimeout(timer);
            state.probing = false;
        }
    }

    async function reconnectNow() {
        if (typeof global.showButterbarNotice === 'function') {
            global.showButterbarNotice('🔄 Stelle Verbindung zum Gateway wieder her…');
        }
        state.gateway = 'connecting';
        updateDom();
        const ok = await checkNow();
        if (ok && typeof global.initEventWebSocket === 'function' && !state.wsOpen) {
            try { global.initEventWebSocket(true); } catch {}
        }
        if (ok && typeof global.showButterbarNotice === 'function') {
            global.showButterbarNotice('✔ Gateway wieder online!');
        } else if (!ok && typeof global.showButterbarNotice === 'function') {
            global.showButterbarNotice('⚠️ Gateway derzeit nicht erreichbar.');
        }
        return ok;
    }

    function init() {
        if (typeof window !== 'undefined') {
            window.addEventListener('online', () => {
                state.network = true;
                updateDom();
                checkNow();
            });
            window.addEventListener('offline', () => {
                state.network = false;
                updateDom();
                notifyListeners();
            });
        }
        updateDom();
        checkNow();
        if (!state.checkingTimer && typeof setInterval === 'function') {
            state.checkingTimer = setInterval(checkNow, DEFAULT_STATUS_POLL_MS);
        }
    }

    global.HermesConnectivity = {
        init,
        getState,
        isGatewayOnline,
        isNetworkOnline,
        markGatewayOnline,
        markGatewayReconnecting,
        markGatewayOffline,
        handleWsOpen,
        handleWsClose,
        checkNow,
        reconnectNow,
        onChange: (fn) => {
            if (typeof fn === 'function') listeners.add(fn);
            return () => listeners.delete(fn);
        }
    };

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', init);
        } else {
            init();
        }
    }
})(typeof window !== 'undefined' ? window : globalThis);
