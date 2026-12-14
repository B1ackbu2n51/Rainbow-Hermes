// Phase 3: Flexibles Pane-Shell-System (Flip-Seiten, Split-Ausrichtung, Layout-Reset)
(function (global) {
    const STORAGE_KEY = 'hermes.pane.shell.v1';

    function loadState() {
        try {
            const parsed = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
            return {
                flipped: Boolean(parsed.flipped),
                splitOrient: ['auto', 'columns', 'rows'].includes(parsed.splitOrient) ? parsed.splitOrient : 'auto',
            };
        } catch {
            return { flipped: false, splitOrient: 'auto' };
        }
    }

    const shellState = loadState();

    function saveState() {
        try { localStorage.setItem(STORAGE_KEY, JSON.stringify(shellState)); } catch {}
    }

    function applyShellClasses() {
        document.body.classList.toggle('panes-flipped', shellState.flipped);
        const grid = document.getElementById('chat-split-grid');
        if (grid) {
            grid.classList.remove('split-orient-columns', 'split-orient-rows');
            if (shellState.splitOrient === 'columns') grid.classList.add('split-orient-columns');
            if (shellState.splitOrient === 'rows') grid.classList.add('split-orient-rows');
        }
        const orientLabel = document.getElementById('pane-orient-label');
        if (orientLabel) {
            const labels = { auto: 'Auto', columns: 'Spalten', rows: 'Zeilen' };
            orientLabel.textContent = labels[shellState.splitOrient] || 'Auto';
        }
    }

    function toggleFlip() {
        shellState.flipped = !shellState.flipped;
        saveState();
        applyShellClasses();
        if (typeof showButterbarNotice === 'function') {
            showButterbarNotice(shellState.flipped ? '⇄ Seitenleisten gespiegelt' : '⇄ Standard-Seitenanordnung');
        }
    }

    function setSplitOrientation(mode) {
        if (!['auto', 'columns', 'rows'].includes(mode)) return;
        shellState.splitOrient = mode;
        saveState();
        applyShellClasses();
    }

    function cycleSplitOrientation() {
        const order = ['auto', 'columns', 'rows'];
        const next = order[(order.indexOf(shellState.splitOrient) + 1) % order.length];
        setSplitOrientation(next);
        if (typeof showButterbarNotice === 'function') {
            const labels = { auto: 'Auto-Raster', columns: 'Nebeneinander (Spalten)', rows: 'Übereinander (Zeilen)' };
            showButterbarNotice(`⬌ Split-Ausrichtung: ${labels[next]}`);
        }
    }

    function resetLayout() {
        shellState.flipped = false;
        shellState.splitOrient = 'auto';
        saveState();
        try {
            localStorage.removeItem('hermes.pane.sessions');
            localStorage.removeItem('hermes.pane.sessions.collapsed');
            localStorage.removeItem('hermes.pane.side-tools');
            localStorage.removeItem('hermes.pane.terminal');
            localStorage.removeItem('hermes.split.ratios');
        } catch {}
        const ps = document.getElementById('pane-sessions');
        const pst = document.getElementById('pane-side-tools');
        const pt = document.getElementById('pane-terminal');
        if (ps) ps.style.width = '';
        if (pst) pst.style.width = '';
        if (pt) pt.style.height = '';
        applyShellClasses();
        if (typeof applyPreset === 'function') applyPreset('default');
        if (typeof showButterbarNotice === 'function') showButterbarNotice('↺ Workspace-Layout zurückgesetzt');
    }

    function hookRenderSplitView() {
        if (typeof global.renderSplitView === 'function' && !global.renderSplitView.__paneWrapped) {
            const orig = global.renderSplitView;
            const wrapped = function () {
                const res = orig.apply(this, arguments);
                applyShellClasses();
                return res;
            };
            wrapped.__paneWrapped = true;
            global.renderSplitView = wrapped;
        }
    }

    function enhanceLayoutControls() {
        const menu = document.getElementById('layout-presets-dropdown');
        if (menu && !document.getElementById('pane-shell-menu-ext')) {
            const ext = document.createElement('div');
            ext.id = 'pane-shell-menu-ext';
            ext.innerHTML = `
                <div style="border-top:1px solid var(--border); margin:0.35rem 0;"></div>
                <div style="padding:0.25rem 0.5rem; font-size:0.7rem; font-weight:bold; color:var(--text-secondary); text-transform:uppercase;">Pane-Shell</div>
                <div class="dropdown-item" data-on-click="if(typeof toggleSplitMode==='function') toggleSplitMode(); document.getElementById('layout-presets-dropdown')?.classList.remove('open');">◧ Multi-Tab Split ein/aus</div>
                <div class="dropdown-item" data-on-click="HermesPaneShell.toggleFlip(); document.getElementById('layout-presets-dropdown')?.classList.remove('open');">⇄ Seitenleisten tauschen (Flip)</div>
                <div class="dropdown-item" data-on-click="HermesPaneShell.cycleSplitOrientation()">⬌ Split-Richtung: <strong id="pane-orient-label">Auto</strong></div>
                <div class="dropdown-item" data-on-click="HermesPaneShell.reset(); document.getElementById('layout-presets-dropdown')?.classList.remove('open');">↺ Layout zurücksetzen</div>
                <div style="border-top:1px solid var(--border); margin:0.35rem 0;"></div>
                <div style="padding:0.25rem 0.5rem; font-size:0.7rem; font-weight:bold; color:var(--text-secondary); text-transform:uppercase;">Auxiliary Windows</div>
                <div class="dropdown-item" data-on-click="HermesNative?.openAuxWindow('quick-entry'); document.getElementById('layout-presets-dropdown')?.classList.remove('open');">⚡ Quick-Entry Fenster</div>
                <div class="dropdown-item" data-on-click="HermesNative?.openAuxWindow('pet-overlay'); document.getElementById('layout-presets-dropdown')?.classList.remove('open');">🐾 Pet-Overlay Fenster</div>
                <div class="dropdown-item" data-on-click="HermesNative?.openAuxWindow('wake-indicator'); document.getElementById('layout-presets-dropdown')?.classList.remove('open');">🟢 Wake-Indicator</div>
            `;
            menu.appendChild(ext);
        }

        const tabsBar = document.getElementById('chat-tabs-bar');
        if (tabsBar && !document.getElementById('btn-pane-flip')) {
            const flipBtn = document.createElement('button');
            flipBtn.id = 'btn-pane-flip';
            flipBtn.className = 'chat-tab-add';
            flipBtn.title = 'Seitenleisten spiegeln (Links/Rechts)';
            flipBtn.textContent = '⇄';
            flipBtn.onclick = toggleFlip;
            tabsBar.appendChild(flipBtn);
        }

        // Ctrl+Klick auf den Layout-Button setzt das Layout direkt zurück (Original-Konvention)
        const layoutBtn = document.querySelector('[onclick*="toggleLayoutMenu"]');
        if (layoutBtn && !layoutBtn.dataset.ctrlResetBound) {
            layoutBtn.dataset.ctrlResetBound = '1';
            layoutBtn.title = 'Layout wählen · Ctrl+Klick: Layout zurücksetzen';
            layoutBtn.addEventListener('click', ev => {
                if (ev.ctrlKey || ev.metaKey) {
                    ev.stopImmediatePropagation();
                    ev.preventDefault();
                    resetLayout();
                }
            }, true);
        }

        applyShellClasses();
        hookRenderSplitView();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', enhanceLayoutControls);
    } else {
        enhanceLayoutControls();
    }

    global.HermesPaneShell = {
        state: shellState,
        toggleFlip,
        setSplitOrientation,
        cycleSplitOrientation,
        reset: resetLayout,
    };
})(window);
