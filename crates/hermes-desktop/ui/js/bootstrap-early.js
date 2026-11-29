        window.__HERMES_AUX_WIN = (function () {
            try { return new URLSearchParams(window.location.search).get('win') || ''; } catch (e) { return ''; }
        })();
        window.__hermesDeepLink = function (route, query) {
            try { localStorage.setItem('hermes.pendingDeepLink', JSON.stringify({ route: String(route || ''), query: String(query || '') })); } catch (e) {}
        };
