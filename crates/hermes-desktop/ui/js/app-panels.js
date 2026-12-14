        function escPanelsAttr(s) {
            return String(s ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;')
                .replace(/`/g, '&#96;');
        }

        function onSettingsPersonaInput(val) {
            const targetFile = window.__settingsPersonaFile || 'SOUL.md';
            const profKey = getSettingsPersonaProfileKey();
            const draftKey = `${profKey}::${targetFile}`;
            window.__personaDrafts = window.__personaDrafts || {};
            window.__personaDrafts[draftKey] = {
                content: String(val || ''),
                meta: window.__settingsPersonaMeta || { profile: profKey, scope: 'template', path: '' },
            };
            setSettingsPersonaDirty(true);
            const countEl = document.getElementById('settings-persona-charcount');
            if (countEl) countEl.textContent = `${String(val || '').length.toLocaleString('de-DE')} Zeichen`;
        }

        async function reloadSettingsPersonaFileFromDisk() {
            const targetFile = window.__settingsPersonaFile || 'SOUL.md';
            const draftKey = `${getSettingsPersonaProfileKey()}::${targetFile}`;
            if (window.__personaDrafts) delete window.__personaDrafts[draftKey];
            setSettingsPersonaDirty(false);
            await loadSettingsPersonaFile(targetFile);
            if (typeof showToast === 'function') showToast(`🔄 ${targetFile} neu geladen`);
        }

        async function saveSettingsPersonaFile(opts) {
            const textarea = document.getElementById('settings-persona-textarea');
            if (!textarea) return false;
            const targetFile = window.__settingsPersonaFile || 'SOUL.md';
            const profKey = getSettingsPersonaProfileKey();
            const draftKey = `${profKey}::${targetFile}`;
            const content = textarea.value;
            const quiet = !!(opts && opts.quiet);

            if (!quiet) showButterbarNotice(`Speichere ${targetFile}...`);
            try {
                const res = await fetch(`${API_BASE}/api/memory`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ file: targetFile, content }),
                });
                const data = await res.json();
                if (!res.ok || data.ok === false) {
                    showButterbarNotice(`Fehler beim Speichern von ${targetFile}: ${data.error || res.status}`);
                    return false;
                }
                if (window.__personaDrafts) delete window.__personaDrafts[draftKey];
                setSettingsPersonaDirty(false);
                const savedPath = data.path || (Array.isArray(data.paths) ? data.paths[0] : '') || '';
                const savedScope = (data.profile || profKey).toLowerCase() === 'default' ? 'global' : 'profile';
                window.__settingsPersonaMeta = {
                    profile: data.profile || profKey,
                    scope: savedScope,
                    exists: true,
                    path: savedPath,
                    save_path: savedPath,
                };
                applySettingsPersonaMeta(window.__settingsPersonaMeta, content.length);
                if (typeof loadProfiles === 'function') await loadProfiles();
                if (!quiet) showButterbarNotice(`✔ ${targetFile} (${data.profile || profKey}) gespeichert!`);
                return true;
            } catch (err) {
                showButterbarNotice(`Fehler beim Speichern von ${targetFile}: ${err && err.message ? err.message : '?'}`);
                return false;
            }
        }

        function pnlSt(key, fallback, vars) {
            if (typeof window.hermesSettingsText === 'function') {
                return window.hermesSettingsText(key, fallback, vars);
            }
            if (vars && typeof vars === 'object') {
                return String(fallback).replace(/\{([a-zA-Z0-9_]+)\}/g, (m, k) =>
                    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m
                );
            }
            return fallback;
        }

        /* ── WP-8.2b: Browser Real-Profile-Panel gegen /api/browser/profile ───── */
        async function loadBrowserProfilePanel() {
            const panel = document.getElementById("browser-profile-panel");
            if (!panel) return;
            try {
                const res = await fetch(`${API_BASE}/api/browser/profile`);
                const d = await res.json();
                if (!d.ok) throw new Error(d.error || 'HTTP-Fehler');

                const detected = d.detected || null;
                const snap = d.snapshot || {};
                const activeDir = d.active_user_data_dir || null;
                const snapMb = (Number(snap.bytes || 0) / (1024 * 1024)).toFixed(1);

                panel.innerHTML = `
                    <div class="card">
                        <div class="card-row has-switch">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('browser_use_real_title', 'Echtes Browser-Profil verwenden'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('browser_use_real_hint', 'Browser-Sessions starten mit deinen echten Logins & Cookies (Snapshot-Sandbox bevorzugt, sonst Live-Profil). Neue Sessions greifen ab sofort zu.'))}</div>
                            </div>
                            <label class="switch"><input type="checkbox" ${d.enabled ? 'checked' : ''} data-on-change="toggleBrowserRealProfile(this.checked)"><span class="slider"></span></label>
                        </div>
                    </div>
                    <div class="card">
                        <div style="font-weight:700; font-size:0.85rem; margin-bottom:0.4rem;">${escapeHtml(pnlSt('browser_detected_title', '🔎 Erkanntes Browser-Profil'))}</div>
                        ${detected ? `
                            <div style="font-size:0.8rem; color:var(--text-primary);">
                                <span class="badge-status">${escapeHtml(detected.browser === 'edge' ? 'Microsoft Edge' : 'Chrome')}</span>
                                <code style="font-size:0.72rem; color:#94a3b8;">${escapeHtml(detected.data_dir)}</code>
                            </div>` : `<div style="font-size:0.8rem; color:var(--text-secondary);">${escapeHtml(pnlSt('browser_not_found', 'Kein Edge/Chrome-Profil unter %LOCALAPPDATA% gefunden.'))}</div>`}
                    </div>
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <div style="font-weight:700; font-size:0.85rem;">${escapeHtml(pnlSt('browser_snapshot_title', '📸 Snapshot-Sandbox'))}</div>
                                ${snap.exists ? `
                                    <div style="font-size:0.72rem; color:var(--text-secondary); margin-top:0.25rem;">
                                        ${escapeHtml(pnlSt('browser_snapshot_exists', `✔ Vorhanden — ${snap.files ?? '?'} Dateien, ${snapMb} MB`, { files: snap.files ?? '?', mb: snapMb }))}${snap.created_at ? `, ${escapeHtml(String(snap.created_at))}` : ''}<br>
                                        <code style="font-size:0.68rem;">${escapeHtml(snap.path || '')}</code>
                                    </div>` : `<div style="font-size:0.72rem; color:var(--text-secondary); margin-top:0.25rem;">${escapeHtml(pnlSt('browser_snapshot_none', 'Kein Snapshot vorhanden — „Snapshot erstellen“ kopiert das Profil (ohne Caches) in eine Sandbox.'))}</div>`}
                            </div>
                            <div style="display:flex; gap:0.5rem;">
                                <button class="btn-send" style="padding:0.4rem 1rem; font-size:0.78rem;" data-on-click="browserSnapshotAction('create')">${escapeHtml(pnlSt('browser_snapshot_create', '📸 Snapshot erstellen'))}</button>
                                <button class="btn-outline" style="padding:0.4rem 1rem; font-size:0.78rem;" data-on-click="browserSnapshotAction('reset')">${escapeHtml(pnlSt('browser_snapshot_reset', '♻️ Zurücksetzen'))}</button>
                            </div>
                        </div>
                    </div>
                    <div class="card">
                        <div style="font-weight:700; font-size:0.85rem;">${escapeHtml(pnlSt('browser_override_title', '⚡ Aktive User-Data-Dir-Override'))}</div>
                        <div style="font-size:0.78rem; color:${activeDir ? '#10b981' : 'var(--text-secondary)'}; margin-top:0.3rem;">
                            ${activeDir ? `✔ ${escapeHtml(typeof t === 'function' ? t('active') : 'Aktiv')}: <code style="font-size:0.72rem;">${escapeHtml(activeDir)}</code>` : escapeHtml(pnlSt('browser_override_inactive', 'Inaktiv — Browser-Sessions verwenden eine frische Temp-Dir.'))}
                        </div>
                    </div>
                `;
            } catch (err) {
                panel.innerHTML = `<div class="card"><div style="color:var(--danger); font-size:0.8rem;">${escapeHtml(err.message)}</div></div>`;
            }
        }

        async function toggleBrowserRealProfile(enabled) {
            try {
                await saveConfigField('browser.use_real_profile', enabled ? 'true' : 'false');
                // Override sofort (de)aktivieren — bevorzugt existierenden Snapshot.
                const res = await fetch(`${API_BASE}/api/browser/profile/snapshot`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: enabled ? 'activate' : 'deactivate' }) });
                const data = await res.json();
                if (!data.ok) throw new Error(data.error || ('HTTP ' + res.status));
                showButterbarNotice(enabled ? `✔ Real-Profile aktiviert (${data.source}).` : "✔ Real-Profile deaktiviert.");
            } catch (err) {
                showButterbarNotice("⚠ " + err.message);
            }
            loadBrowserProfilePanel();
        }

        async function browserSnapshotAction(action) {
            if (action === 'reset' && (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm('Snapshot-Sandbox wirklich löschen?', { title: 'Snapshot zurücksetzen', okLabel: 'Löschen', danger: true })))) return;
            try {
                const res = await fetch(`${API_BASE}/api/browser/profile/snapshot`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action }) });
                const data = await res.json();
                if (!data.ok) throw new Error(data.error || ('HTTP ' + res.status));
                if (action === 'create') showButterbarNotice(`✔ Snapshot erstellt: ${data.files} Dateien, ${(Number(data.bytes || 0) / (1024 * 1024)).toFixed(1)} MB.`);
                else showButterbarNotice("✔ Snapshot zurückgesetzt.");
            } catch (err) {
                showButterbarNotice("⚠ " + err.message);
            }
            loadBrowserProfilePanel();
        }

        function syncSecurityFailClosedBadges() {
            if (!window.HermesSecuritySettings) return;
            const cfg = window.__configCache || {};
            const badge = window.HermesSecuritySettings.formatFailClosedBadge(cfg);
            const prof = badge.status.profile;
            const badges = [
                document.getElementById('settings-effective-fail-closed-badge'),
                document.getElementById('pg-effective-fail-closed-badge'),
            ];
            for (const el of badges) {
                if (!el) continue;
                el.textContent = badge.text;
                el.style.background = badge.bg;
                el.style.color = badge.color;
            }
            const sel = document.getElementById('pg-security-profile-select');
            if (sel && sel.value !== prof) sel.value = prof;
        }

        function renderCustomSettingsPage(type, sec, sub, container) {
            if (type === 'promptGuardPanel' && window.HermesBackendHub) {
                const badge = window.HermesSecuritySettings
                    ? window.HermesSecuritySettings.formatFailClosedBadge(window.__configCache || {})
                    : { text: 'Standard', bg: 'rgba(245,158,11,0.14)', color: '#fbbf24', status: { profile: 'standard' } };
                const activeProfile = badge.status ? badge.status.profile : 'standard';
                const targetProfile = activeProfile === 'strict' ? 'standard' : 'strict';
                container.innerHTML = `
                    <div id="pg-security-profile-card" class="card" style="margin-bottom:0.85rem; border-left:4px solid ${badge.active ? '#22c55e' : '#38bdf8'};">
                        <div class="card-row" style="flex-wrap:wrap; gap:0.75rem; align-items:center;">
                            <div class="card-info" style="flex:1; min-width:240px;">
                                <div class="card-label">
                                    ${escapeHtml(pnlSt('pg_profile_title', '🛡️ Sicherheitsprofil & Fail-Closed-Schutz'))}
                                    <span class="badge-status" id="pg-effective-fail-closed-badge" style="background:${badge.bg}; color:${badge.color}; font-size:0.74rem; margin-left:0.35rem;">${escapeHtml(badge.text)}</span>
                                </div>
                                <div class="card-hint">
                                    ${escapeHtml(pnlSt('pg_profile_hint', `Aktives Profil: ${activeProfile} (Zero-Trust: Profilwechsel bewusst nur per CLI, damit kein Browser-Tab das Sicherheitsniveau absenken kann).`, { profile: activeProfile }))}
                                </div>
                            </div>
                            <div style="display:flex; gap:0.4rem; flex-wrap:wrap; align-items:center;">
                                <button type="button" class="btn-outline" style="font-size:0.75rem;" data-cli-cmd="rusty_hermes config set security.profile ${targetProfile}" data-on-click="window.HermesBackendHub.copyCli(this.dataset.cliCmd)">
                                    ${escapeHtml(pnlSt('pg_profile_cli_btn', `📋 CLI: auf ${targetProfile} stellen`, { target: targetProfile }))}
                                </button>
                                <button type="button" class="btn-outline" style="font-size:0.75rem;" data-cli-cmd="rusty_hermes config set security.profile ${targetProfile}" data-on-click="window.HermesBackendHub.sendCliToTerminal(this.dataset.cliCmd)" title="${escapeHtml(pnlSt('cli_send_term_tip', 'Befehl in die lokale Terminal-Eingabezeile einfügen (ohne automatisches Enter)'))}">
                                    ${escapeHtml(pnlSt('cli_send_term', '▶ Terminal'))}
                                </button>
                            </div>
                        </div>
                    </div>
                    <div id="pg-hub-inner-mount"></div>
                `;
                const inner = document.getElementById('pg-hub-inner-mount') || container;
                window.HermesBackendHub.renderPromptGuardPanel(inner);
                return;
            }
            if (type === 'effectiveSecurityPanel' && window.HermesBackendHub && typeof window.HermesBackendHub.renderEffectiveSecurityPanel === 'function') {
                window.HermesBackendHub.renderEffectiveSecurityPanel(container);
                return;
            }
            if (type === 'providerOauthPortalPanel' && window.HermesBackendHub) {
                window.HermesBackendHub.renderProviderOauthPortalPanel(container);
                return;
            }
            // WP-8.2b: Browser Real-Profile-Panel (Status + Snapshot Create/Reset gegen /api/browser/profile).
            if (type === 'browserProfilePanel') {
                container.innerHTML = `
                    <div class="page-header" style="margin-bottom:1rem;">
                        <h1 class="page-title">${sec.icon} ${escapeHtml(sec.title)} → ${escapeHtml(sub.title)}</h1>
                        <p class="page-desc">${escapeHtml(pnlSt('browser_desc', 'Echte Logins & Cookies aus Microsoft Edge / Chrome — per Snapshot-Sandbox oder Live-Profil. Status wird live vom Gateway geladen.'))}</p>
                    </div>
                    <div id="browser-profile-panel" style="display:flex; flex-direction:column; gap:0.75rem;">
                        <div class="card"><div class="card-row"><div class="card-info"><div class="card-label">${escapeHtml(pnlSt('browser_loading', 'Lade Profil-Status…'))}</div></div></div></div>
                    </div>
                `;
                loadBrowserProfilePanel();
                return;
            }
            if (type === 'themeGrid') {
                const themeEntries = Object.entries(THEMES);
                const effLight = isEffectiveLightMode(currentThemeMode);
                const activePreset = effLight
                    ? (isLightThemePreset(currentActiveTheme) ? currentActiveTheme : (isLightThemePreset(lastLightPreset) ? lastLightPreset : 'light'))
                    : (!isLightThemePreset(currentActiveTheme) && THEMES[currentActiveTheme] ? currentActiveTheme : (THEMES[lastDarkPreset] ? lastDarkPreset : 'rusty'));
                const lightEntries = themeEntries.filter(([k]) => isLightThemePreset(k));
                const darkEntries = themeEntries.filter(([k]) => !isLightThemePreset(k));

                const renderCards = (entries) => entries.map(([k, t]) => {
                    const isActive = k === activePreset;
                    const safeKey = escPanelsAttr(k);
                    return `
                        <div class="theme-card ${isActive ? 'active' : ''}" data-theme-preset="${safeKey}" data-on-click="applyTheme(this.dataset.themePreset);">
                            <div class="theme-preview-bars">
                                <div class="theme-bar" style="background:${t.vars['--bg-sidebar']};"></div>
                                <div class="theme-bar" style="background:${t.vars['--bg-card']};"></div>
                                <div class="theme-bar" style="background:${t.vars['--accent']};"></div>
                            </div>
                            <div class="theme-name">${t.name}</div>
                            <div class="theme-desc">${t.desc}</div>
                        </div>
                    `;
                }).join('');

                container.innerHTML = `
                    <div class="page-header" style="margin-bottom:1.5rem; display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:1rem;">
                        <div>
                            <h1 class="page-title">${escapeHtml(pnlSt('theme_title', '🎨 Farbschema & Themes'))}</h1>
                            <p class="page-desc">${escapeHtml(pnlSt('theme_desc', `Wähle zwischen Hell-/Dunkelmodus oder aktiviere eines der ${themeEntries.length} verfügbaren Farbthemen (${lightEntries.length} hell, ${darkEntries.length} dunkel).`, { total: themeEntries.length, light: lightEntries.length, dark: darkEntries.length }))}</p>
                            
                            <div style="margin-top:1rem;">
                                <div style="font-size:0.75rem; color:var(--text-secondary); margin-bottom:0.4rem; font-weight:600;">${escapeHtml(pnlSt('theme_mode_label', 'Theme-Modus:'))}</div>
                                <div class="profile-pills-row" style="margin:0;">
                                    <button class="profile-pill-btn ${currentThemeMode === 'Dark' ? 'active' : ''}" data-theme-mode-btn="Dark" data-on-click="applyThemeMode('Dark');">🌙 Dark</button>
                                    <button class="profile-pill-btn ${currentThemeMode === 'Light' ? 'active' : ''}" data-theme-mode-btn="Light" data-on-click="applyThemeMode('Light');">☀️ Light</button>
                                    <button class="profile-pill-btn ${currentThemeMode === 'System' ? 'active' : ''}" data-theme-mode-btn="System" data-on-click="applyThemeMode('System');">💻 System</button>
                                </div>
                            </div>
                        </div>
                    </div>
                    <div style="font-size:0.8rem; font-weight:700; color:var(--text-primary); text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.75rem;">
                        ${escapeHtml(pnlSt('theme_light_heading', `☀️ Helle Themes (${lightEntries.length})`, { count: lightEntries.length }))}
                    </div>
                    <div class="theme-grid" style="margin-bottom:1.5rem;">${renderCards(lightEntries)}</div>
                    <div style="font-size:0.8rem; font-weight:700; color:var(--text-primary); text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.75rem;">
                        ${escapeHtml(pnlSt('theme_dark_heading', `🌙 Dunkle Themes (${darkEntries.length})`, { count: darkEntries.length }))}
                    </div>
                    <div class="theme-grid">${renderCards(darkEntries)}</div>
                `;
            } else if (type === 'keybindsTable') {
                container.innerHTML = `
                    <div class="page-header">
                        <h1 class="page-title">${escapeHtml(pnlSt('kb_title', '⌨️ Tastaturkürzel (Keybindings)'))}</h1>
                        <p class="page-desc">${escapeHtml(pnlSt('kb_desc', 'Tastenkombinationen für schnelle Navigation und Aktionen.'))}</p>
                    </div>
                    <div class="card" style="padding:0.5rem 1rem;">
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_palette', 'Command Palette öffnen'))}</span><kbd class="kbd-badge">Ctrl + K</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_picker', 'Session-Picker öffnen'))}</span><kbd class="kbd-badge">Ctrl + P / Ctrl + Shift + K</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_hud', 'Quick-Entry HUD'))}</span><kbd class="kbd-badge">Ctrl + Shift + Space</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_new_tab', 'Neuen Chat-Tab öffnen'))}</span><kbd class="kbd-badge">Ctrl + T</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_close_tab', 'Aktiven Tab schließen'))}</span><kbd class="kbd-badge">Ctrl + W</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_term', 'Terminal Deck umschalten'))}</span><kbd class="kbd-badge">Ctrl + \`</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_paste_img', 'Bild aus Zwischenablage anfügen'))}</span><kbd class="kbd-badge">Ctrl + V</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_send', 'Nachricht absenden'))}</span><kbd class="kbd-badge">Enter</kbd></div>
                        <div class="keybind-row"><span>${escapeHtml(pnlSt('kb_newline', 'Neue Zeile im Chat'))}</span><kbd class="kbd-badge">Shift + Enter</kbd></div>
                    </div>
                `;
            } else if (type === 'vaultCredentials') {
                // WP-8.2b: Echter Vault-CRUD gegen /api/env (.env-Tresor) statt Demo-Karten.
                const cancelLbl = (typeof t === 'function') ? t('cancel', 'Abbrechen') : 'Abbrechen';
                container.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <div>
                                <h1 class="page-title">${escapeHtml(pnlSt('vault_title', '🔑 Gespeicherte Zugangsdaten'))}</h1>
                                <p class="page-desc">${escapeHtml(pnlSt('vault_desc', 'Env-Vars & Secrets aus dem lokalen .env-Tresor (At-Rest-Verschlüsselung: Windows DPAPI / Linux AEAD + OS-Keyring). Werte werden maskiert gelistet und erst beim Kopieren aufgelöst.'))}</p>
                            </div>
                            <button class="btn-send" data-on-click="vaultToggleAddForm()">${escapeHtml(pnlSt('vault_add_btn', '➕ Neuer Eintrag'))}</button>
                        </div>
                    </div>
                    <div id="vault-add-form" style="display:none;" class="card">
                        <div style="margin-bottom:0.6rem;">
                            <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem; font-weight:600;">${escapeHtml(pnlSt('vault_key_label', 'Schlüssel (A–Z, 0–9, _)'))}</label>
                            <input type="text" id="vault-new-key" class="input-text" placeholder="${escapeHtml(pnlSt('vault_key_ph', 'z. B. MY_API_KEY'))}" style="width:100%; font-family:monospace;" data-on-keydown="if(event.key==='Enter') vaultSaveEntry()">
                        </div>
                        <div style="margin-bottom:0.6rem;">
                            <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem; font-weight:600;">${escapeHtml(pnlSt('vault_val_label', 'Wert (leer = löschen)'))}</label>
                            <input type="password" id="vault-new-value" class="input-text" placeholder="${escapeHtml(pnlSt('vault_val_ph', 'Secret-Wert'))}" style="width:100%;" data-on-keydown="if(event.key==='Enter') vaultSaveEntry()">
                        </div>
                        <div style="display:flex; gap:0.5rem;">
                            <button class="btn-send" data-on-click="vaultSaveEntry()">${escapeHtml(pnlSt('vault_save_btn', '💾 Speichern'))}</button>
                            <button class="btn-outline" data-on-click="document.getElementById('vault-add-form').style.display='none'">${escapeHtml(cancelLbl)}</button>
                        </div>
                    </div>
                    <div id="vault-list-container" style="display:flex; flex-direction:column; gap:0.5rem;">
                        ${escapeHtml(pnlSt('vault_loading', 'Lade Einträge aus dem .env-Tresor…'))}
                    </div>
                `;
                loadVaultEntries();
            } else if (type === 'billingOverview') {
                container.innerHTML = `
                    <div class="page-header">
                        <h1 class="page-title">💳 Abrechnungsübersicht</h1>
                        <p class="page-desc">Guthaben, monatliche Inferenz-Nutzung und Zahlungsstatus.</p>
                    </div>
                    <div class="billing-summary-grid">
                        <div class="billing-metric-card">
                            <div style="font-size:0.75rem; color:var(--text-secondary);">Verfügbares Guthaben</div>
                            <div class="billing-metric-val">$15.00</div>
                        </div>
                        <div class="billing-metric-card">
                            <div style="font-size:0.75rem; color:var(--text-secondary);">Aktiver Tarif</div>
                            <div class="billing-metric-val" style="color:var(--success);">Community Free</div>
                        </div>
                        <div class="billing-metric-card">
                            <div style="font-size:0.75rem; color:var(--text-secondary);">Token diesen Monat</div>
                            <div class="billing-metric-val">128.450</div>
                        </div>
                        <div class="billing-metric-card">
                            <div style="font-size:0.75rem; color:var(--text-secondary);">Auto-Reload</div>
                            <div class="billing-metric-val" style="font-size:1.1rem; color:var(--text-secondary);">Aus</div>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Auto-Reload aktivieren</div>
                                <div class="card-hint">Lädt automatisch $10 auf, wenn das Guthaben unter $2 fällt.</div>
                            </div>
                            <label class="switch"><input type="checkbox" id="billing-auto-reload" data-config-key="billing.auto_reload" data-on-change="saveConfigField('billing.auto_reload', this.checked)"><span class="slider"></span></label>
                        </div>
                    </div>
                `;
            } else if (type === 'billingPlans') {
                container.innerHTML = `
                    <div class="page-header">
                        <h1 class="page-title">🚀 Verfügbare Tarife &amp; Pläne</h1>
                        <p class="page-desc">Wähle die passende Leistungsstufe für deine Anforderungen.</p>
                    </div>
                    <div class="plans-grid">
                        <div class="plan-tier-card">
                            <div style="font-weight:700; color:var(--text-primary); font-size:1.1rem;">Free / Community</div>
                            <div class="plan-price">$0 <span style="font-size:0.85rem; font-weight:normal; color:var(--text-secondary);">/ Monat</span></div>
                            <div style="font-size:0.8rem; color:var(--text-secondary); line-height:1.5; margin-bottom:1rem;">
                                • Unbegrenzte lokale Inferenz (:1234, :11434)<br>
                                • ConPTY Terminal &amp; File Execution<br>
                                • SQLite StateDb &amp; Git Checkpoints
                            </div>
                            <button class="btn-outline" style="margin-top:auto;" disabled>Aktiver Plan</button>
                        </div>
                        <div class="plan-tier-card featured">
                            <span class="badge-status" style="position:absolute; top:12px; right:12px; font-size:0.65rem;">Empfohlen</span>
                            <div style="font-weight:700; color:var(--accent); font-size:1.1rem;">Rusty Desktop Pro</div>
                            <div class="plan-price">$0 <span style="font-size:0.85rem; font-weight:normal; color:var(--text-secondary);">/ Offline Community</span></div>
                            <div style="font-size:0.8rem; color:var(--text-secondary); line-height:1.5; margin-bottom:1rem;">
                                • Bevorzugter Zugriff auf alle lokalen Inferenz-Backends (:1234, :11434)<br>
                                • Bis zu 5 parallele Subagenten<br>
                                • 100% Privatsphäre &amp; vollständige Offline-Ausführung<br>
                                • Keine externen Server / Telemetrie
                            </div>
                            <button class="btn-outline" style="margin-top:auto;" disabled>Aktiviert (Lokal)</button>
                        </div>
                        <div class="plan-tier-card">
                            <div style="font-weight:700; color:var(--text-primary); font-size:1.1rem;">Team Swarm</div>
                            <div class="plan-price">$50 <span style="font-size:0.85rem; font-weight:normal; color:var(--text-secondary);">/ Monat</span></div>
                            <div style="font-size:0.8rem; color:var(--text-secondary); line-height:1.5; margin-bottom:1rem;">
                                • Geteilter Team-Vault &amp; Credentials<br>
                                • Unbegrenzte gleichzeitige Swarm-Agenten<br>
                                • Dedicated Gateway Cluster
                            </div>
                            <button class="btn-outline" style="margin-top:auto;" data-on-click="showButterbarNotice('ℹ️ Team-Cluster sind in der Offline-Edition direkt über das Remote-Gateway konfigurierbar.')">Team Anfragen</button>
                        </div>
                    </div>
                `;
            } else if (type === 'pluginsInstalled') {
                renderPluginsComponent(container, 'installed');
            } else if (type === 'pluginsMarketplace') {
                renderPluginsComponent(container, 'marketplace');
            } else if (type === 'updatesDisabledSection') {
                container.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">${escapeHtml(pnlSt('upd_sec_title', 'ℹ️ Updates & Version'))}</h1>
                                <p class="page-desc">${escapeHtml(pnlSt('upd_sec_desc', 'Konfiguration von Update-Prüfungen und Release-Kanälen.'))}</p>
                            </div>
                            <span class="badge-status" style="background:rgba(239, 68, 68, 0.2); color:#ef4444; border:1px solid rgba(239, 68, 68, 0.4); padding:0.35rem 0.75rem; border-radius:6px; font-weight:600;">
                                ${escapeHtml(pnlSt('upd_sec_badge', '🚫 Updates Deaktiviert'))}
                            </span>
                        </div>
                    </div>
                    <div class="card" style="border-left: 4px solid var(--danger);">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label" style="color:var(--accent); font-size:0.95rem;">${escapeHtml(pnlSt('upd_sec_bg_title', 'Automatische Hintergrund-Updates deaktiviert'))}</div>
                                <div class="card-hint" style="line-height:1.6; margin-top:0.35rem;">
                                    ${escapeHtml(pnlSt('upd_sec_bg_hint', 'Automatische Update-Pings beim Start sind abgeschaltet. Manuelle Updates (GitHub Releases mit Ed25519-Signatur & Git-Kanal) können in der Ansicht Über gestartet werden.'))}
                                    <a href="#" data-on-click="event.preventDefault(); switchNav('about');" style="color:var(--accent); margin-left:0.35rem;">→ ${escapeHtml(typeof t === 'function' ? t('rail_about') : 'Über')}</a>
                                </div>
                            </div>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('upd_sec_auto_label', 'Automatisch nach Updates suchen'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('upd_sec_auto_hint', 'Prüft beim Start auf neue Versionen (Derzeit gesperrt).'))}</div>
                            </div>
                            <label class="switch" style="opacity:0.5; pointer-events:none;">
                                <input type="checkbox" disabled>
                                <span class="slider"></span>
                            </label>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('upd_sec_chan_label', 'Update-Kanal'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('upd_sec_chan_hint', 'Versionskanal für Desktop-Builds.'))}</div>
                            </div>
                            <select class="input-select" disabled style="opacity:0.6;">
                                <option selected>Stable (Offline Lock)</option>
                            </select>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('upd_sec_build_label', 'Aktueller Release-Build'))}</div>
                                <div class="card-hint" id="settings-release-build">${window.__hermesVersionInfo && window.__hermesVersionInfo.version ? 'v' + window.__hermesVersionInfo.version + ' · build ' + (window.__hermesVersionInfo.git_sha || '?') : 'v—'} • Native Rust Workspace • 0 Electron / Python / Node</div>
                            </div>
                            <span class="badge-status" style="background:rgba(56, 189, 248, 0.15); color:var(--accent); border:1px solid var(--accent);">${escapeHtml(pnlSt('upd_sec_pinned', 'Fixierter Stand'))}</span>
                        </div>
                    </div>
                    <div class="card" id="settings-license-link-card">
                        <div class="card-row" style="flex-wrap:wrap; gap:0.5rem;">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('upd_sec_lic_label', '⚖️ Lizenz & Drittanbieter-Hinweise'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('upd_sec_lic_hint', 'MIT License — Copyright © 2025 Nous Research (Upstream Hermes Agent) & Copyright © 2026 B1ackbu2n51 (Rainbow Hermes). Enthält Hinweise zu Frontend-Bibliotheken, Rust-Crates, Piper TTS (MIT / CC0-1.0) & Prompt Guard 2 (Meta Llama 4 Community License).'))}</div>
                            </div>
                            <button type="button" class="btn-outline" data-on-click="switchNav('about')">${escapeHtml(pnlSt('upd_sec_lic_btn', '📜 Lizenzen anzeigen'))}</button>
                        </div>
                    </div>
                `;
            } else if (type === 'uninstallSection') {
                container.innerHTML = `
                    <div class="page-header">
                        <h1 class="page-title">${escapeHtml(pnlSt('uninst_title', '🗑️ Deinstallation & Reparatur'))}</h1>
                        <p class="page-desc">${escapeHtml(pnlSt('uninst_desc', 'Datenbankwartung, Chatverlauf-Bereinigung und Artefakt-Reset.'))}</p>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('uninst_chat_label', '💬 Gesamten Chatverlauf löschen'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('uninst_chat_hint', 'Löscht alle gespeicherten Sessions, Nachrichten, Token-Statistiken und den FTS5-Suchindex im aktiven Profil. Einstellungen, Modelle, Skills und Plugins bleiben erhalten.'))}</div>
                            </div>
                            <button class="btn-send" id="btn-clear-chat-history" style="background:#ef4444; color:#ffffff;" data-on-click="recoveryActionClearChatHistory()">${escapeHtml(pnlSt('uninst_chat_btn', '🗑️ Chatverlauf löschen'))}</button>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('uninst_art_label', '📦 Generierte Artefakte & Vorschauen löschen'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('uninst_art_hint', 'Entfernt alle gespeicherten HTML-Vorschauen, generierten Dateien im Artefakt-Ordner und ausgeblendeten Session-Verweise.'))}</div>
                            </div>
                            <button class="btn-outline" style="border-color:#ef4444; color:#f87171;" data-on-click="clearAllArtifacts()">${escapeHtml(pnlSt('uninst_art_btn', '🗑️ Artefakte löschen'))}</button>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('uninst_db_label', 'SQLite-Datenbank reparieren & re-indizieren'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('uninst_db_hint', 'Führt PRAGMA integrity_check und VACUUM auf %LOCALAPPDATA%\\rusty-hermes\\hermes.db aus.'))}</div>
                            </div>
                            <button class="btn-send" style="background:#3b82f6;" data-on-click="recoveryActionRepair()">${escapeHtml(pnlSt('uninst_db_btn', 'Jetzt reparieren'))}</button>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(pnlSt('uninst_wipe_label', 'Anwendungsdaten vollständig entfernen'))}</div>
                                <div class="card-hint">${escapeHtml(pnlSt('uninst_wipe_hint', 'Löscht Konfigurationen, Chatverläufe und Caches.'))}</div>
                            </div>
                            <button class="btn-outline" disabled style="opacity:0.5; cursor:not-allowed;">${escapeHtml(pnlSt('uninst_wipe_btn', 'Manuell bereinigen'))}</button>
                        </div>
                    </div>
                `;
            } else if (type === 'localInference' || type === 'customEndpoints' || type === 'localModelsManagerPanel') {
                const scanType = type === 'localInference' ? 'localInference' : 'customEndpoints';
                const optionalGgufHtml = type === 'localModelsManagerPanel'
                    ? `
                    <details class="card" style="margin-top:1.5rem; padding:0.75rem 1rem;">
                        <summary style="cursor:pointer; font-weight:600; font-size:0.84rem; list-style-position:inside;">
                            ${escapeHtml(pnlSt('local_gguf_summary', '🤗 Optional: Interner GGUF-Manager (Download, Katalog & Sideload)'))}
                        </summary>
                        <div style="margin-top:0.65rem; display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:0.5rem;">
                            <span style="font-size:0.78rem; color:var(--text-secondary);">${escapeHtml(pnlSt('local_gguf_hint', 'Wird erst bei Bedarf geladen, damit diese Ansicht sofort reagiert.'))}</span>
                            <button type="button" class="btn-outline" data-on-click="window.HermesBackendHub.mountOptionalLocalModelsManager('local-gguf-optional-mount')">${escapeHtml(pnlSt('local_gguf_btn', '📥 GGUF-Manager laden'))}</button>
                        </div>
                        <div id="local-gguf-optional-mount" style="margin-top:0.75rem;"></div>
                    </details>`
                    : '';
                container.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">${escapeHtml(scanType === 'localInference' ? pnlSt('local_title_inf', '⚡ Lokale Inferenz-Server (:1234/:11434)') : pnlSt('local_title_custom', '🌐 Benutzerdefinierte Endpunkte'))}</h1>
                                <p class="page-desc">${escapeHtml(pnlSt('local_desc', 'Automatische Erkennung und Verwaltung lokaler LLM-Server (LM Studio, Ollama, vLLM, LocalAI) mit VRAM-Preload.'))}</p>
                            </div>
                            <div style="display:flex; gap:0.5rem; flex-wrap:wrap;">
                                <button class="btn-send" data-scan-type="${escPanelsAttr(scanType)}" data-on-click="scanLocalInferenceServers(this.dataset.scanType)">${escapeHtml(pnlSt('local_scan_btn', '⚡ Lokale Server scannen'))}</button>
                                <button class="btn-outline" data-scan-type="${escPanelsAttr(scanType)}" data-on-click="scanLocalInferenceServers(this.dataset.scanType, { lan: true })">${escapeHtml(pnlSt('local_lan_btn', '📡 LAN scannen'))}</button>
                            </div>
                        </div>
                        <div style="display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap; margin-top:0.75rem;">
                            <input type="text" id="lan-direct-host-input" class="input-text" style="flex:1; min-width:240px;" placeholder="${escapeHtml(pnlSt('local_direct_ph', 'Direkt-IP / Tailscale-Host prüfen (z. B. 192.168.178.130 oder 100.82.81.123:1234)'))}" data-scan-type="${escPanelsAttr(scanType)}" data-on-keydown="if(event.key==='Enter'){event.preventDefault();scanDirectInferenceHost(this.dataset.scanType);}">
                            <button type="button" class="btn-outline" data-scan-type="${escPanelsAttr(scanType)}" data-on-click="scanDirectInferenceHost(this.dataset.scanType)">${escapeHtml(pnlSt('local_check_host', '🔎 Host prüfen'))}</button>
                        </div>
                    </div>

                    <!-- External Inference Card (Commit a96b1ea6906 Parität) -->
                    <div id="local-inference-detected-card">
                        <div style="color:var(--text-secondary); font-size:0.8rem; padding:0.5rem 0;">${escapeHtml(pnlSt('local_checking_ports', 'Prüfe lokale Ports (:1234, :11434, :8000, :8080)…'))}</div>
                    </div>

                    <div style="margin-top:1.5rem;">
                        <div class="card-label" style="margin-bottom:0.6rem;">${escapeHtml(pnlSt('local_saved_heading', 'Erkannte & Gespeicherte Endpunkte'))}</div>
                        <div id="custom-endpoints-list">
                            <div style="color:var(--text-secondary); font-size:0.8rem; padding:0.5rem 0;">${escapeHtml(pnlSt('local_saved_loading', 'Lade gespeicherte Endpunkte aus SQLite…'))}</div>
                        </div>
                    </div>

                    <div style="margin-top:1.5rem;">
                        <div class="card-label" style="margin-bottom:0.6rem;">${escapeHtml(pnlSt('local_manual_heading', 'Benutzerdefinierten Endpunkt manuell konfigurieren'))}</div>
                        <div class="card" style="padding:1.25rem;">
                            <div style="display:grid; grid-template-columns: 1fr 1fr; gap:0.75rem; margin-bottom:0.75rem;">
                                <div>
                                    <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem;">${escapeHtml(pnlSt('local_ep_name', 'Name des Endpunkts:'))}</label>
                                    <input type="text" id="ce-name" class="input-text" placeholder="LM Studio Local" style="width:100%;" value="LM Studio Local">
                                </div>
                                <div>
                                    <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem;">${escapeHtml(pnlSt('local_ep_id', 'Provider-ID:'))}</label>
                                    <input type="text" id="ce-id" class="input-text" placeholder="local-proxy" style="width:100%;" value="local-lmstudio">
                                </div>
                            </div>
                            <div style="margin-bottom:0.75rem;">
                                <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem;">${escapeHtml(pnlSt('local_ep_url', 'Basis-URL (Endpoint URL):'))}</label>
                                <input type="text" id="ce-url" class="input-text" placeholder="http://127.0.0.1:1234/v1" style="width:100%;" value="http://127.0.0.1:1234/v1">
                            </div>
                            <div style="display:grid; grid-template-columns: 2fr 1fr; gap:0.75rem; margin-bottom:0.75rem;">
                                <div>
                                    <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem;">${escapeHtml(pnlSt('local_ep_model', 'Standard-Modell (Model ID):'))}</label>
                                    <input type="text" id="ce-model" class="input-text" placeholder="qwen3.5-9b-evil" style="width:100%;" value="qwen3.5-9b-evil">
                                </div>
                                <div>
                                    <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem;">${escapeHtml(pnlSt('local_ep_ctx', 'Kontextfenster:'))}</label>
                                    <input type="number" id="ce-ctx" class="input-text" placeholder="32768" style="width:100%;" value="32768">
                                </div>
                            </div>
                            <div style="display:flex; gap:0.65rem; margin-top:1rem;">
                                <button class="btn-outline" data-on-click="testCustomEndpoint()">${escapeHtml(pnlSt('local_test_btn', '⚡ Verbindung testen'))}</button>
                                <button class="btn-send" data-on-click="saveCustomEndpointForm()">${escapeHtml(pnlSt('local_save_btn', '💾 Speichern & Als Standard setzen'))}</button>
                            </div>
                        </div>
                    </div>
                    ${optionalGgufHtml}
                `;
                if (typeof syncCustomEndpointFormFields === 'function') syncCustomEndpointFormFields(null, { force: true });
                if (typeof loadSavedCustomEndpoints === 'function') loadSavedCustomEndpoints();
                scanLocalInferenceServers(scanType);
            }
        }

        function getFieldDef(key) {
            if (typeof SETTINGS_SECTIONS === 'undefined' || !Array.isArray(SETTINGS_SECTIONS)) return undefined;
            for (const sec of SETTINGS_SECTIONS) {
                if (!sec.subpages) continue;
                for (const sub of sec.subpages) {
                    if (!sub.fields) continue;
                    const f = sub.fields.find(fld => fld.key === key);
                    if (f) return f.def;
                }
            }
            return undefined;
        }

        function syncFieldDef(key, val, opts) {
            SETTINGS_SECTIONS.forEach(sec => {
                if (sec.subpages) {
                    sec.subpages.forEach(sub => {
                        if (sub.fields) {
                            const f = sub.fields.find(fld => fld.key === key);
                            if (f) {
                                f.def = (f.type === 'boolean') ? (val === true || val === 'true') : val;
                            }
                        }
                    });
                }
            });
            const preserveFocused = !!(opts && opts.preserveFocused);
            const el = document.getElementById(`setting-input-${key.replace(/\./g, '-')}`);
            if (el && (!preserveFocused || document.activeElement !== el)) {
                if (el.type === 'checkbox') el.checked = (val === true || val === 'true');
                else el.value = val;
            }
        }

        function applySettingSideEffect(key, val) {
            // 0. Oberflächensprache (i18n)
            if (key === 'ui.language') {
                if (typeof setLanguage === 'function') {
                    setLanguage(String(val || 'de'), { persistConfig: false, notify: false });
                }
            }
            // 1. Theme Modus (Dark, Light, System)
            else if (key === 'appearance.mode') {
                applyThemeMode(val, { persist: false, notify: false });
            }
            // 2. Theme Presets (22 Farbpaletten)
            else if (key === 'appearance.preset') {
                applyTheme(val, { persist: false, notify: false });
            }
            // 3. Desktop Pet Begleiter
            else if (key === 'pet.enabled') {
                const isEn = (val === true || val === 'true');
                const petContainer = document.getElementById("desktop-pet-container");
                const sbPetBtn = document.getElementById("sb-pet-btn");
                const sbPetStatus = document.getElementById("sb-pet-status");
                if (petContainer) {
                    petContainer.style.display = isEn ? "block" : "none";
                    if (sbPetBtn) sbPetBtn.style.color = isEn ? "#38bdf8" : "inherit";
                    if (sbPetStatus) sbPetStatus.innerText = isEn
                        ? (typeof t === 'function' ? t('sb_pet_on', 'Pet: An') : 'Pet: An')
                        : (typeof t === 'function' ? t('sb_pet_off', 'Pet: Aus') : 'Pet: Aus');
                    if (isEn) {
                        if (window.HermesPetDrag) {
                            window.HermesPetDrag.init();
                            window.HermesPetDrag.reclamp();
                        }
                        setPetMood('idle');
                    }
                }
            } else if (key === 'pet.species') {
                updatePetGraphic(val);
            } else if (key === 'pet.scale') {
                const petContainer = document.getElementById("desktop-pet-container");
                if (petContainer) {
                    petContainer.style.transform = `scale(${val})`;
                    petContainer.style.transformOrigin = petContainer.classList.contains('pet-positioned') ? "top left" : "bottom right";
                    if (window.HermesPetDrag) window.HermesPetDrag.reclamp();
                }
            } else if (key === 'pet.position' && window.HermesPetDrag && val) {
                window.HermesPetDrag.restoreFromConfig(val);
            }
            // 4. Working Directory & Basisordner
            else if (key === 'terminal.cwd' || key === 'sessions.default_path') {
                fetch(`${API_BASE}/api/system/cwd`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ cwd: String(val) })
                }).then(r => r.json()).then(data => {
                    if (data && data.ok) {
                        if (typeof applyGlobalWorkspacePayload === 'function') {
                            applyGlobalWorkspacePayload(data);
                        } else {
                            const sbCwd = document.getElementById("sb-cwd");
                            if (sbCwd) sbCwd.innerText = data.cwd;
                        }
                        showButterbarNotice(`✔ Arbeitsverzeichnis gewechselt: ${data.cwd}`);
                    }
                }).catch(() => {});
            }
            // 5. Standard-Modell & Composer Pill
            else if (key === 'model' || key === 'model.default') {
                if (typeof val === 'string' && val.trim()) {
                    currentSelectedModel = val.trim();
                    delete window.__composerModelBaseLabel;
                    window.__configCache = window.__configCache || {};
                    window.__configCache['model'] = currentSelectedModel;
                    window.__configCache['model.default'] = currentSelectedModel;
                }
                const activeModelEl = document.getElementById("active-model-name");
                if (activeModelEl) activeModelEl.innerText = val;
                const compModelEl = document.getElementById("composer-model-pill-name");
                if (compModelEl) compModelEl.innerText = val.length > 25 ? val.slice(0, 25) + '...' : val;
            }
            // 6. Freigabe & Sicherheitsmodus
            else if (key === 'security.approval_mode' || key === 'approvals.mode' || key === 'permissions.approval_mode') {
                if (window.HermesStatusMetrics) {
                    window.HermesStatusMetrics.syncApprovalUi(document, val);
                }
            }
            // 7. Reasoning-Blöcke Anzeige (Phase 4: .reasoning-block ist die aktive Klasse)
            else if (key === 'display.show_reasoning') {
                const show = (val === true || val === 'true');
                document.querySelectorAll(".reasoning-block, .reasoning-accordion").forEach(el => {
                    el.style.display = show ? "" : "none";
                });
            }
            else if (key === 'display.group_tool_calls') {
                syncToolGroupToggle(val);
                if (typeof renderActiveTabMessages === 'function') renderActiveTabMessages();
            }
            // 7b. Reasoning-Effort → Composer-Pill, Menü & Popover synchronisieren
            else if (key === 'agent.reasoning_effort') {
                syncReasoningPill(val);
            }
            // 7c. Context Window / Max Tokens / Parameter → Statusbar & Popover synchronisieren
            else if (key === 'compression.context_length' || key === 'model_context_length') {
                const parsed = Number(val);
                if (parsed > 0) {
                    const cfg = window.__configCache || {};
                    const peerKey = key === 'model_context_length' ? 'compression.context_length' : 'model_context_length';
                    if (String(cfg[peerKey] || '') !== String(parsed)) {
                        window.__configCache[peerKey] = String(parsed);
                        syncFieldDef(peerKey, String(parsed));
                        if (typeof saveConfigField === 'function') {
                            saveConfigField(peerKey, String(parsed), { silent: true });
                        }
                    }
                    window.__configCache['agent.ctx'] = String(parsed);
                    const syncRaw = cfg['agent.max_tokens_sync_context'];
                    const isMaxSynced = syncRaw === undefined ? true : (syncRaw !== 'false' && syncRaw !== false && syncRaw !== '0');
                    if (isMaxSynced) {
                        window.__configCache['agent.max_tokens'] = String(parsed);
                        syncFieldDef('agent.max_tokens', String(parsed));
                    }
                    syncContextControlsUi(parsed);
                }
            } else if (key === 'agent.max_tokens' || key === 'agent.max_tokens_sync_context') {
                syncContextControlsUi();
            } else if (key === 'compression.max_active_tokens') {
                if (typeof syncMaxActiveControlsUi === 'function') syncMaxActiveControlsUi(Number(val) || 0);
            } else if (key === 'agent.temperature') {
                const tEl = document.getElementById("param-input-temp");
                const tLbl = document.getElementById("lbl-temp");
                if (tEl) tEl.value = String(val);
                if (tLbl) tLbl.innerText = Number(val).toFixed(2);
            } else if (key === 'agent.top_p') {
                const pEl = document.getElementById("param-input-topp");
                const pLbl = document.getElementById("lbl-topp");
                if (pEl) pEl.value = String(val);
                if (pLbl) pLbl.innerText = Number(val).toFixed(2);
            }
            // 8. Kompaktmodus für Chat
            else if (key === 'appearance.compact_mode') {
                const isCompact = (val === true || val === 'true');
                const ch = document.getElementById("chat-messages");
                if (ch) {
                    if (isCompact) ch.classList.add("compact-chat");
                    else ch.classList.remove("compact-chat");
                }
                if (typeof window.syncComposerLayout === 'function') window.syncComposerLayout();
            }
            // 9. Vibrancy & Transparenz
            else if (key === 'appearance.vibrancy') {
                const isVibrant = (val === true || val === 'true');
                document.body.classList.toggle("vibrancy-enabled", isVibrant);
            }
            // 10. Schriften, Layout, Vibe Hearts & Gateway WS-Status
            else if (key === 'appearance.font_sans') {
                const fontVal = String(val || 'Segoe UI, system-ui').trim() || 'Segoe UI, system-ui';
                document.documentElement.style.setProperty('--font-sans', fontVal);
                document.body.style.fontFamily = fontVal;
            } else if (key === 'appearance.font_mono') {
                const monoVal = String(val || 'JetBrains Mono, Consolas').trim() || 'JetBrains Mono, Consolas';
                document.documentElement.style.setProperty('--font-mono', monoVal);
                let styleEl = document.getElementById('custom-mono-font-style');
                if (!styleEl) {
                    styleEl = document.createElement('style');
                    styleEl.id = 'custom-mono-font-style';
                    document.head.appendChild(styleEl);
                }
                styleEl.textContent = `pre, code, .code-block, .terminal-output, #memory-editor-textarea, .persona-doc-editor, .h-subagent-transcript-pre { font-family: ${monoVal}, monospace; }`;
            } else if (key === 'ui.experience_mode') {
                const mode = String(val || 'easy').trim().toLowerCase() === 'developer' ? 'developer' : 'easy';
                window.__configCache = window.__configCache || {};
                window.__configCache['ui.experience_mode'] = mode;
                document.documentElement.dataset.experienceMode = mode;
                if (typeof renderSettingsNav === 'function') renderSettingsNav();
            } else if (key === 'appearance.default_layout') {
                if (val && typeof applyPreset === 'function') applyPreset(String(val));
            } else if (key === 'appearance.vibe_hearts') {
                const on = (val !== false && val !== 'false');
                document.body.classList.toggle('vibe-hearts-enabled', on);
            } else if (key === 'gateway.ws_status') {
                const gwEl = document.getElementById('sb-gateway');
                if (gwEl) {
                    const raw = String(val || '').trim();
                    const hidden = raw === 'false' || raw.toLowerCase() === 'aus' || raw.toLowerCase() === 'hidden';
                    gwEl.style.display = hidden ? 'none' : '';
                    if (raw && !hidden && raw !== 'true') gwEl.title = raw;
                }
            } else if (key === 'security.profile' || key === 'security.prompt_guard.fail_closed') {
                window.__configCache = window.__configCache || {};
                window.__configCache[key] = val;
                syncSecurityFailClosedBadges();
                if (key === 'security.profile') {
                    const isStrict = String(val || '').trim().toLowerCase() === 'strict';
                    showButterbarNotice(isStrict
                        ? '🔒 Sicherheitsprofil "strict" aktiv — Prompt Guard Fail-Closed ist eingeschaltet.'
                        : '🛡️ Sicherheitsprofil "standard" aktiv.');
                }
            } else if (key === 'terminal.backend') {
                window.__configCache = window.__configCache || {};
                window.__configCache['terminal.backend'] = String(val || 'local').trim() || 'local';
                if (typeof activeSettingsSection !== 'undefined' && activeSettingsSection === 'advanced'
                    && typeof activeSettingsSubpage !== 'undefined' && activeSettingsSubpage === 'terminal'
                    && typeof renderSettingsContent === 'function') {
                    renderSettingsContent('advanced', 'terminal');
                }
            }
        }

        async function saveConfigField(key, val, opts) {
            // Vorab-Snapshot für sauberes Rollback bei HTTP-/Validierungs-/Netzwerkfehlern
            // (vor syncFieldDef & Approval-Alias-Updates sichern, damit der alte Wert erhalten bleibt).
            window.__configCache = window.__configCache || {};
            const hadPrevCache = Object.prototype.hasOwnProperty.call(window.__configCache, key);
            const prevCachedVal = hadPrevCache ? window.__configCache[key] : undefined;
            const prevFieldDef = getFieldDef(key);
            const rollbackConfigCache = () => {
                if (hadPrevCache) {
                    window.__configCache[key] = prevCachedVal;
                    syncFieldDef(key, prevCachedVal);
                } else {
                    delete window.__configCache[key];
                    if (prevFieldDef !== undefined) {
                        syncFieldDef(key, prevFieldDef);
                    } else if (key === 'toolsets') {
                        syncFieldDef(key, '');
                    }
                }
            };

            // 1. In-Memory Definition aktualisieren
            syncFieldDef(key, val);

            // 2. Synchronisiere verbundene Timeouts & Approval-Mode-Aliase (security / permissions / approvals)
            if ((key === 'permissions.approval_mode' || key === 'security.approval_mode' || key === 'approvals.mode') && window.HermesStatusMetrics) {
                const canon = window.HermesStatusMetrics.normalizeApprovalMode(val);
                const permVal = window.HermesStatusMetrics.approvalModeToSettingsValue(canon);
                const legacyVal = canon === 'auto' ? 'off' : canon;
                const targets = [
                    ['security.approval_mode', canon],
                    ['permissions.approval_mode', permVal],
                    ['approvals.mode', legacyVal],
                ];
                for (const [tKey, tVal] of targets) {
                    syncFieldDef(tKey, tVal);
                    window.__configCache[tKey] = tVal;
                    if (tKey !== key) {
                        try {
                            await fetch(`${API_BASE}/api/config`, {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({ key: tKey, value: tVal })
                            });
                        } catch {}
                    }
                }
            }
            if (key === 'auxiliary.compression.timeout') {
                syncFieldDef('compression.timeout', val);
                try {
                    await fetch(`${API_BASE}/api/config`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ key: 'compression.timeout', value: String(val) })
                    });
                } catch {}
            } else if (key === 'compression.timeout') {
                syncFieldDef('auxiliary.compression.timeout', val);
                try {
                    await fetch(`${API_BASE}/api/config`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ key: 'auxiliary.compression.timeout', value: String(val) })
                    });
                } catch {}
            }

            // 3. Persistieren in SQLite (terminal.cwd über dedizierten /api/system/cwd Endpoint)
            try {
                if (key === 'terminal.cwd') {
                    const cwdRes = await fetch(`${API_BASE}/api/system/cwd`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ cwd: String(val).trim() })
                    });
                    const cwdData = await cwdRes.json().catch(() => null);
                    if (cwdData && cwdData.ok) {
                        if (typeof applyGlobalWorkspacePayload === 'function') {
                            applyGlobalWorkspacePayload(cwdData);
                        } else {
                            const sbCwd = document.getElementById("sb-cwd");
                            if (sbCwd) sbCwd.innerText = cwdData.cwd;
                        }
                        const input = document.getElementById("cwd-input-field");
                        if (input) input.value = cwdData.cwd;
                        window.__configCache[key] = cwdData.cwd;
                        if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
                        if (typeof loadGitReviewView === 'function') loadGitReviewView();
                        if (!(opts && opts.silent)) showButterbarNotice(`✔ Arbeitsverzeichnis gesetzt: ${cwdData.cwd}`);
                    } else if (!(opts && opts.silent)) {
                        showButterbarNotice(`⚠ ${(cwdData && cwdData.error) || 'Verzeichnis konnte nicht gewechselt werden.'}`);
                    }
                    return;
                }
                if (key === 'terminal.sandbox_always_mount_mode' || key === 'terminal.sandbox_always_mount_dir') {
                    const amDir = key === 'terminal.sandbox_always_mount_dir'
                        ? String(val || '').trim()
                        : String((window.__configCache && window.__configCache['terminal.sandbox_always_mount_dir']) || '').trim();
                    const amMode = key === 'terminal.sandbox_always_mount_mode'
                        ? String(val || 'off').trim().toLowerCase()
                        : String((window.__configCache && window.__configCache['terminal.sandbox_always_mount_mode']) || 'off').trim().toLowerCase();
                    if (amMode !== 'off' && !amDir) {
                        if (!(opts && opts.silent)) showButterbarNotice('ℹ️ Bitte zusätzlich ein Immer-Mount-Verzeichnis (/shared) angeben.');
                        return;
                    }
                    const wsRes = await fetch(`${API_BASE}/api/system/workspaces`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ action: 'set_always_mount', path: amDir, mode: amMode })
                    });
                    const wsData = await wsRes.json().catch(() => null);
                    if (wsData && wsData.ok) {
                        if (typeof applyGlobalWorkspacePayload === 'function') applyGlobalWorkspacePayload(wsData);
                        window.__configCache['terminal.sandbox_always_mount_dir'] = wsData.always_mount_dir || '';
                        window.__configCache['terminal.sandbox_always_mount_mode'] = wsData.always_mount_mode || 'off';
                        if (!(opts && opts.silent)) showButterbarNotice(`✔ Immer-Mount (/shared) aktualisiert: ${wsData.always_mount_mode || 'off'}`);
                    } else if (!(opts && opts.silent)) {
                        showButterbarNotice(`⚠ ${(wsData && wsData.error) || 'Immer-Mount konnte nicht gespeichert werden.'}`);
                    }
                    return;
                }
                const res = await fetch(`${API_BASE}/api/config`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ key: key, value: String(val) })
                });
                const respData = await res.json().catch(() => null);
                if (!res.ok || (respData && respData.ok === false)) {
                    rollbackConfigCache();
                    if (!(opts && opts.silent)) {
                        showButterbarNotice(`⚠ ${(respData && respData.error) || `Fehler beim Speichern von '${key}' (HTTP ${res.status}).`}`);
                    }
                    return;
                }
                if (key === 'toolsets' && String(val).trim() === '') {
                    delete window.__configCache['toolsets'];
                    syncFieldDef('toolsets', '');
                } else {
                    window.__configCache[key] = String(val);
                }
                if (!(opts && opts.silent)) showButterbarNotice(`✔ Gespeichert: ${key}`);
            } catch {
                rollbackConfigCache();
                if (!(opts && opts.silent)) showButterbarNotice(`⚠ Netzwerkfehler beim Speichern: ${key}`);
                return;
            }

            // 4. UI-Reaktion & Side-Effects sofort anwenden
            if (!(opts && opts.skipSideEffect)) {
                applySettingSideEffect(key, val);
            }
            const kStr = String(key || '');
            if (kStr.endsWith('_API_KEY') || kStr === 'custom.endpoint.url' || kStr.endsWith('_BASE_URL')) {
                syncConfiguredApiModels(window.__configCache);
                refreshModelUiViews();
                if (typeof refreshAllModels === 'function') {
                    refreshAllModels();
                }
            }
        }

        function togglePasswordVisibility(fieldId, btnEl) {
            const inp = document.getElementById(fieldId);
            if (!inp) return;
            const show = inp.type === 'password';
            inp.type = show ? 'text' : 'password';
            if (btnEl) btnEl.textContent = show ? '🙈' : '👁';
        }

        async function testProviderApiKey(keyName, fieldId) {
            const inp = document.getElementById(fieldId);
            const statusEl = document.getElementById(`provider-test-status-${fieldId}`);
            if (statusEl) {
                statusEl.style.color = 'var(--text-secondary)';
                statusEl.textContent = '⏳ Verbindung & Modelle werden geprüft...';
            }
            const rawVal = inp ? String(inp.value || '').trim() : '';
            const payload = { key_name: keyName };
            if (keyName.endsWith('_BASE_URL')) {
                if (rawVal) payload.base_url = rawVal;
            } else if (rawVal && !rawVal.includes('••') && !rawVal.includes('****')) {
                payload.api_key = rawVal;
            }
            try {
                const res = await fetch(`${API_BASE}/api/providers/test-key`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (statusEl) {
                    statusEl.style.color = data.ok ? '#34d399' : '#f87171';
                    statusEl.textContent = `${data.ok ? '✓' : '✕'} ${data.message || (data.ok ? 'Verbunden' : 'Fehler')}`;
                }
                if (data.ok && typeof refreshAllModels === 'function') {
                    refreshAllModels();
                }
            } catch (e) {
                if (statusEl) {
                    statusEl.style.color = '#f87171';
                    statusEl.textContent = `✕ Test fehlgeschlagen: ${e && e.message ? e.message : 'Offline'}`;
                }
            }
        }

        // Phase 4: Composer-Pill, Popover & Settings spiegeln agent.reasoning_effort wider
        function syncReasoningPill(val) {
            const norm = String(val || 'medium').toLowerCase();
            const canonical = ['none', 'low', 'medium', 'high'].includes(norm) ? norm : 'medium';
            const labels = { none: 'Aus', low: 'Niedrig', medium: 'Mittel', high: 'Hoch' };
            const el = document.getElementById("composer-reasoning-pill-name");
            if (el) el.innerText = labels[canonical] || 'Mittel';
            const sel = document.getElementById("param-select-reasoning");
            if (sel) sel.value = canonical;
            const setSel = document.getElementById("setting-input-agent-reasoning-effort");
            if (setSel) setSel.value = canonical;
            document.querySelectorAll('#composer-reasoning-menu .reasoning-opt-item').forEach(item => {
                const match = item.dataset.effort === canonical;
                item.classList.toggle('selected', match);
                const chk = item.querySelector('.reasoning-opt-check');
                if (chk) chk.textContent = match ? '✓' : '';
            });
        }

        async function loadSavedConfigs() {
            try {
                const res = await fetch(`${API_BASE}/api/config`);
                const configs = await res.json();
                if (configs && typeof configs === 'object') {
                    window.__configCache = Object.assign({}, configs);
                    syncConfiguredApiModels(configs);
                    if (window.HermesConnectivity) window.HermesConnectivity.markGatewayOnline('config');
                    for (const [k, v] of Object.entries(configs)) {
                        syncFieldDef(k, v);
                    }
                    if (!Object.prototype.hasOwnProperty.call(configs, 'toolsets')) {
                        syncFieldDef('toolsets', '', { preserveFocused: true });
                        const legacyTsInput = document.querySelector('[data-config-key="toolsets"]');
                        if (legacyTsInput && document.activeElement !== legacyTsInput) {
                            legacyTsInput.value = '';
                        }
                    }
                    if (configs['appearance.preset'] && THEMES[configs['appearance.preset']]) {
                        currentActiveTheme = configs['appearance.preset'];
                        if (isLightThemePreset(currentActiveTheme)) {
                            lastLightPreset = currentActiveTheme;
                        } else {
                            lastDarkPreset = currentActiveTheme;
                        }
                    }
                    if (configs['appearance.mode']) {
                        applyThemeMode(configs['appearance.mode'], { persist: false, notify: false });
                    } else if (configs['appearance.preset']) {
                        applyTheme(configs['appearance.preset'], { persist: false, notify: false });
                    } else {
                        applyThemeMode('Dark', { persist: false, notify: false });
                    }
                    const mName = configs['model'] || configs['model.default'];
                    const activeModelEl = document.getElementById("active-model-name");
                    const compModelEl = document.getElementById("composer-model-pill-name");
                    delete window.__composerModelBaseLabel;
                    if (mName) {
                        currentSelectedModel = mName;
                        if (activeModelEl) activeModelEl.innerText = mName;
                        if (compModelEl) compModelEl.innerText = mName.length > 25 ? mName.slice(0, 25) + '...' : mName;
                    } else {
                        currentSelectedModel = '';
                        if (activeModelEl) activeModelEl.innerText = 'Kein Modell gewählt';
                        if (compModelEl) compModelEl.innerText = 'Kein Modell gewählt';
                    }
                    if (configs['terminal.cwd']) {
                        window.__globalCwdState = window.__globalCwdState || { cwd: '', extra_dirs: [], all_dirs: [] };
                        window.__globalCwdState.cwd = configs['terminal.cwd'];
                        const hasSessionOverride = !!(window.__activeSessionCwdState && window.__activeSessionCwdState.session_cwd && !window.__activeSessionCwdState.inherited);
                        if (!hasSessionOverride) {
                            const sbCwd = document.getElementById("sb-cwd");
                            if (sbCwd) sbCwd.innerText = configs['terminal.cwd'];
                        }
                    }
                    // Parameter-Popover, Reasoning-Pill & Statusbar-Anzeigen aus gespeicherter Config initialisieren
                    syncParamPopoverFromConfig(configs);
                    const resolvedApproval = configs['security.approval_mode'] || configs['permissions.approval_mode'] || configs['approvals.mode'] || 'smart';
                    if (window.HermesStatusMetrics) {
                        const canonApproval = window.HermesStatusMetrics.normalizeApprovalMode(resolvedApproval);
                        window.__configCache['security.approval_mode'] = canonApproval;
                        syncFieldDef('security.approval_mode', canonApproval);
                        syncFieldDef('permissions.approval_mode', window.HermesStatusMetrics.approvalModeToSettingsValue(canonApproval));
                        syncFieldDef('approvals.mode', canonApproval === 'auto' ? 'off' : canonApproval);
                    } else {
                        window.__configCache['security.approval_mode'] = resolvedApproval;
                    }
                    applySettingSideEffect('security.approval_mode', resolvedApproval);
                    if (window.HermesStatusMetrics) {
                        const curTab = typeof chatTabs !== 'undefined' ? chatTabs[activeChatTabIndex] : null;
                        window.HermesStatusMetrics.refreshContextMeter(null, curTab ? curTab.messages : [], curTab ? curTab.sessionId : null, document);
                    }
                    initDesktopPet(configs);
                    ['appearance.font_sans', 'appearance.font_mono', 'appearance.vibe_hearts', 'gateway.ws_status', 'appearance.compact_mode', 'appearance.vibrancy', 'display.show_reasoning', 'display.group_tool_calls'].forEach(k => {
                        if (configs[k] !== undefined) applySettingSideEffect(k, configs[k]);
                    });
                    applySettingSideEffect('ui.experience_mode', configs['ui.experience_mode'] || 'easy');
                    const startupLayout = String(configs['appearance.default_layout'] || 'default').trim() || 'default';
                    if (startupLayout !== 'default') {
                        applySettingSideEffect('appearance.default_layout', startupLayout);
                    } else if (typeof applyPreset === 'function') {
                        // v0.5.19: Standard-Layout startet sauber ohne geöffnete Konsole.
                        applyPreset('default');
                    }
                    if (startupLayout !== 'focus' && typeof restoreSessionsSidebarState === 'function') {
                        restoreSessionsSidebarState();
                    }
                    if (window.HermesSubagents) {
                        const curTab = typeof chatTabs !== 'undefined' ? chatTabs[activeChatTabIndex] : null;
                        window.HermesSubagents.setActiveSession(curTab ? curTab.sessionId : null);
                    }
                    renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
                }
            } catch (e) {
                if (window.HermesConnectivity) window.HermesConnectivity.markGatewayOffline(e && e.message);
            }
        }

        /* ==========================================================================
           9. CAPABILITIES, MESSAGING, ARTIFACTS, CRON VIEWS
           ========================================================================== */
        function switchCapTab(tab) {
            document.querySelectorAll("#view-capabilities .nav-item").forEach(i => i.classList.remove("active"));
            const btn = document.getElementById("captab-" + tab);
            if (btn) btn.classList.add("active");
            renderCapabilities(tab);
        }

        function renderCapabilities(tab) {
            const body = document.getElementById("capabilities-body");
            if (tab === 'skills') {
                body.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">📚 Skills-Katalog</h1>
                                <p class="page-desc">Modulare Wissens- und Toolpakete aus %LOCALAPPDATA%\\rusty-hermes\\skills.</p>
                            </div>
                            <div style="display:flex; gap:0.5rem; align-items:center;">
                                <button class="btn-send" style="padding:0.35rem 0.85rem; font-size:0.8rem; display:flex; align-items:center; gap:0.4rem;" data-on-click="toggleSkillImportPanel()">
                                    <span>📥</span>
                                    <span>Fremden Skill importieren</span>
                                </button>
                                <span class="badge-status" id="skills-count-badge">Lade...</span>
                            </div>
                        </div>
                    </div>
                    <!-- Expandable Skill Import Panel -->
                    <div id="skill-import-panel" style="display:none; background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:1.25rem; margin-bottom:1.25rem; box-shadow:0 10px 25px -5px rgba(0, 0, 0, 0.5);">
                        <div style="font-weight:700; font-size:0.95rem; margin-bottom:0.5rem; color:var(--text-primary); display:flex; align-items:center; justify-content:space-between;">
                            <span>📥 Fremden Skill in Rainbow Hermes übernehmen</span>
                            <button class="btn-outline" style="padding:2px 8px; font-size:0.75rem;" data-on-click="toggleSkillImportPanel()">✕ Schließen</button>
                        </div>
                        <p style="font-size:0.75rem; color:var(--text-secondary); margin-bottom:1rem; line-height:1.4;">
                            Importiere einen externen Skill aus einer Markdown-Datei (z. B. <code>D:\\TL\\tl\\Frameworkcustomisation.md</code>), einem Skill-Verzeichnis oder füge den Markdown-Inhalt direkt ein. Er wird sofort in <code>%LOCALAPPDATA%\rusty-hermes\skills\</code> registriert.
                        </p>
                        <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.75rem; margin-bottom:0.75rem;">
                            <div>
                                <label style="display:block; font-size:0.75rem; color:var(--text-secondary); margin-bottom:0.25rem; font-weight:600;">Skill-Name / Verzeichnis-ID *</label>
                                <input type="text" id="import-skill-name" class="input-text" placeholder="z. B. timeline-customization" style="width:100%;">
                            </div>
                            <div>
                                <label style="display:block; font-size:0.75rem; color:var(--text-secondary); margin-bottom:0.25rem; font-weight:600;">Quellpfad auf Festplatte (Datei oder Ordner)</label>
                                <input type="text" id="import-skill-path" class="input-text" placeholder="z. B. D:\\TL\\tl\\Frameworkcustomisation.md" style="width:100%;">
                            </div>
                        </div>
                        <div style="margin-bottom:0.75rem;">
                            <label style="display:block; font-size:0.75rem; color:var(--text-secondary); margin-bottom:0.25rem; font-weight:600;">Oder SKILL.md Markdown hier direkt einfügen (Optional):</label>
                            <textarea id="import-skill-content" class="input-text" style="width:100%; height:110px; font-family:'JetBrains Mono', Consolas, monospace; font-size:0.78rem; resize:vertical;" placeholder="# Skill-Name&#10;description: Beschreibe die Fähigkeiten und Workflows..."></textarea>
                        </div>
                        <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                            <button class="btn-outline" data-on-click="toggleSkillImportPanel()">Abbrechen</button>
                            <button class="btn-send" style="padding:0.4rem 1rem;" data-on-click="executeSkillImport()">📥 Skill jetzt importieren & aktivieren</button>
                        </div>
                    </div>
                    <div id="skills-panel-mount">
                        <div style="margin-bottom:1rem; display:flex; gap:0.5rem; align-items:center;">
                            <input type="text" class="input-text" id="skills-search-input" placeholder="Skills durchsuchen (z. B. timeline, github, review, wiki)..." data-on-input="filterSkillsCatalog(this.value)" style="flex:1;">
                            <div style="display:flex; gap:0.25rem;">
                                <button class="profile-pill-btn skill-filter-btn active" id="btn-skill-filter-all" data-on-click="setSkillStatusFilter('all')">Alle</button>
                                <button class="profile-pill-btn skill-filter-btn" id="btn-skill-filter-active" data-on-click="setSkillStatusFilter('active')">🟢 Aktiv</button>
                                <button class="profile-pill-btn skill-filter-btn" id="btn-skill-filter-disabled" data-on-click="setSkillStatusFilter('disabled')">⚪ Deaktiviert</button>
                            </div>
                        </div>
                        <div id="skills-grid-container" style="display:grid; grid-template-columns:repeat(auto-fill, minmax(280px, 1fr)); gap:0.75rem;">
                            <div style="color:var(--text-secondary); font-size:0.8rem;">Lade Skills-Katalog...</div>
                        </div>
                    </div>
                `;
                if (window.HermesCapabilities) {
                    window.HermesCapabilities.renderSkillsTab(document.getElementById("skills-panel-mount"));
                } else {
                    loadSkillsCatalog();
                }
            } else if (tab === 'memory') {
                body.innerHTML = `
                    <div class="page-header" style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:0.75rem;">
                        <div>
                            <h1 class="page-title">🧠 Gedächtnis &amp; Persona (SOUL.md, AGENTS.md, USER.md &amp; MEMORY.md)</h1>
                            <p class="page-desc">Bearbeite das Langzeitgedächtnis, die Agenten-Regeln, das Benutzerprofil und die Kernpersönlichkeit von Rainbow Hermes direkt im Browser.</p>
                        </div>
                        <button type="button" class="btn-outline" id="btn-mem-open-settings" data-on-click="openProfilePersonaSettings(activeMemoryFile)" title="Vollständige Profil-, Persönlichkeits- &amp; Datei-Verwaltung in Einstellungen öffnen">⚙️ In Einstellungen öffnen</button>
                    </div>
                    <div style="display:flex; gap:0.5rem; margin-bottom:0.65rem; flex-wrap:wrap; align-items:center;">
                        <button class="btn-outline" id="btn-mem-soul" data-on-click="loadMemoryEditor('SOUL.md')">SOUL.md (Persönlichkeit)</button>
                        <button class="btn-outline" id="btn-mem-agents" data-on-click="loadMemoryEditor('AGENTS.md')">AGENTS.md (Agent-Regeln)</button>
                        <button class="btn-outline" id="btn-mem-user" data-on-click="loadMemoryEditor('USER.md')">USER.md (Benutzerprofil)</button>
                        <button class="btn-outline active" id="btn-mem-memory" data-on-click="loadMemoryEditor('MEMORY.md')">MEMORY.md (Wissen)</button>
                        <button class="btn-outline" id="btn-mem-archive" data-on-click="loadMemoryEditor('MEMORY_ARCHIVE.md')">📦 Archiv</button>
                        <button type="button" class="btn-outline" id="btn-mem-hygiene" style="margin-left:auto; padding:0.35rem 0.75rem; font-size:0.8rem;" data-on-click="openMemoryHygienePreview()">🧹 Prüfen &amp; archivieren</button>
                        <button class="btn-send" style="padding:0.35rem 0.85rem; font-size:0.8rem;" data-on-click="saveMemoryEditor()">💾 Speichern</button>
                    </div>
                    <div id="memory-hygiene-bar" style="display:none; margin-bottom:0.6rem; padding:0.55rem 0.8rem; border-radius:8px; border:1px solid var(--border); background:var(--bg-card); font-size:0.78rem; align-items:center; justify-content:space-between; gap:0.6rem; flex-wrap:wrap;"></div>
                    <div id="memory-hygiene-panel" style="display:none; margin-bottom:0.75rem; padding:0.8rem; border-radius:8px; border:1px solid var(--accent); background:var(--bg-card);"></div>
                    <div id="memory-editor-meta" style="font-size:0.74rem; color:var(--text-secondary); margin-bottom:0.55rem;">Profil: wird geladen…</div>
                    <textarea id="memory-editor-textarea" style="width:100%; height:420px; background:var(--bg-input); border:1px solid var(--border); border-radius:8px; padding:0.75rem; color:var(--text-primary); font-family:'JetBrains Mono', Consolas, monospace; font-size:0.85rem; resize:vertical; outline:none;"></textarea>
                `;
                loadMemoryEditor('MEMORY.md');
            } else if (tab === 'mcp') {
                body.innerHTML = `<div id="mcp-panel-mount"><div style="color:var(--text-secondary); font-size:0.8rem;">Lade MCP-Server &amp; Katalog...</div></div>`;
                if (window.HermesCapabilities) {
                    window.HermesCapabilities.renderMcpTab(document.getElementById("mcp-panel-mount"));
                } else {
                    loadMcpServers();
                }
            } else if (tab === 'toolsets') {
                body.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">🛠️ Toolsets &amp; Guardrails</h1>
                                <p class="page-desc">Aktiviere oder deaktiviere Werkzeuggruppen und Sicherheits-Schutzplanken für den Agenten.</p>
                            </div>
                            <span class="badge-status" id="toolsets-status-badge" style="background:rgba(34, 197, 94, 0.15); color:#22c55e;">Lade Toolsets...</span>
                        </div>
                    </div>
                    <div id="dynamic-toolsets-mount" style="margin-bottom:1.25rem;"></div>

                    <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin:1.5rem 0 0.5rem 0; text-transform:uppercase; letter-spacing:0.04em;">Enforcement &amp; Sicherheits-Guardrails</div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Terminal Output Clipping (Zeichen / Bytes)</div>
                                <div class="card-hint">Schneidet Ausgaben ab, um Kontextüberlauf zu verhindern (synchron mit Einstellungen → Berechtigungen).</div>
                            </div>
                            <input type="number" id="gr-max-bytes" class="input-text" value="100000" data-on-change="saveConfigField('permissions.output_clip_chars', this.value)" style="width:140px;">
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Stagnations-Erkennung (LoopGuard)</div>
                                <div class="card-hint">Stoppt den Agenten automatisch bei wiederholten Fehlern, Tool-Schleifen oder Polling-Loops (synchron mit Einstellungen).</div>
                            </div>
                            <label class="switch"><input type="checkbox" id="gr-stagnation" checked data-on-change="saveConfigField('permissions.stagnation_detection', this.checked)"><span class="slider"></span></label>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Freigabemodus (Approval Policy)</div>
                                <div class="card-hint">Regelt, ob destruktive oder mutierende Befehle vorab eine Bestätigung erfordern (Live-Sync mit Statusbar &amp; Command Center).</div>
                            </div>
                            <select id="gr-approval-mode" class="input-text" style="width:200px;" data-on-change="saveConfigField('security.approval_mode', this.value)">
                                <option value="smart">Smart Approval (Standard)</option>
                                <option value="auto">Auto-Approve (Autonom)</option>
                                <option value="manual">Vollständig Manuell</option>
                            </select>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Yolo Mode (Zero-Trust CLI-geschützt)</div>
                                <div class="card-hint">Überspringt Approval-Fragen — aus Sicherheitsgründen über HTTP gesperrt und ausschließlich per CLI aktivierbar.</div>
                            </div>
                            <div style="display:flex; align-items:center; gap:0.45rem;">
                                <label class="switch" style="opacity:0.55;"><input type="checkbox" id="gr-yolo-mode" disabled data-cli-only="true"><span class="slider"></span></label>
                                <button type="button" class="btn-outline" style="font-size:0.72rem; padding:3px 8px;" data-cli-cmd="rusty_hermes config set security.yolo_mode true" data-on-click="window.HermesBackendHub && window.HermesBackendHub.copyCli(this.dataset.cliCmd)">📋 CLI</button>
                                <button type="button" class="btn-outline" style="font-size:0.72rem; padding:3px 8px;" data-cli-cmd="rusty_hermes config set security.yolo_mode true" data-on-click="window.HermesBackendHub && window.HermesBackendHub.sendCliToTerminal(this.dataset.cliCmd)" title="Befehl in die lokale Terminal-Eingabezeile einfügen (ohne automatisches Enter)">▶ Terminal</button>
                            </div>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Approval Timeout (Sekunden)</div>
                                <div class="card-hint">Wartezeit auf die Freigabe-Entscheidung im UI, bevor die Aktion automatisch abgelehnt wird.</div>
                            </div>
                            <input type="number" id="gr-approval-timeout" class="input-text" value="300" min="10" data-on-change="saveConfigField('security.approval_timeout', this.value)" style="width:140px;">
                        </div>
                    </div>

                    <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin:1.5rem 0 0.5rem 0; text-transform:uppercase; letter-spacing:0.04em;">Nachvollziehbarkeit, Freigaben &amp; Datenschutz</div>
                    <div class="card" id="dpapi-secrets-card">
                        <div class="card-row" style="flex-wrap:wrap; gap:0.65rem;">
                            <div class="card-info">
                                <div class="card-label">Windows DPAPI Schlüssel-Verschlüsselung <span id="dpapi-status-pill" class="dpapi-status-pill">Prüfe Status…</span></div>
                                <div class="card-hint" id="dpapi-status-detail">Schützt API-Keys und Vault-Einträge lokal pro Windows-Benutzerkonto in SQLite.</div>
                            </div>
                            <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
                                <button class="btn-outline" id="btn-dpapi-encrypt" data-on-click="migrateSecretsEncryption(true)">🔐 Secrets verschlüsseln</button>
                                <button class="btn-outline" id="btn-dpapi-decrypt" data-on-click="migrateSecretsEncryption(false)">🔓 Entschlüsseln</button>
                            </div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="card-row" style="margin-bottom:0.55rem; flex-wrap:wrap; gap:0.5rem;">
                            <div class="card-info">
                                <div class="card-label">Persistente Session-Freigaben („Immer für dieses Pattern“)</div>
                                <div class="card-hint">Dauerhaft in SQLite gespeicherte Tool-Muster — können einzeln oder gesamt widerrufen werden.</div>
                            </div>
                            <div style="display:flex; gap:0.45rem;">
                                <button class="btn-outline" data-on-click="loadApprovedPatterns()">🔄 Aktualisieren</button>
                                <button class="btn-danger" data-on-click="clearAllApprovedPatterns()">🗑️ Alle widerrufen</button>
                            </div>
                        </div>
                        <div id="approved-patterns-list" style="font-size:0.8rem; color:var(--text-secondary);">Lade gespeicherte Freigaben…</div>
                    </div>

                    <div class="card">
                        <div class="card-row" style="margin-bottom:0.6rem; flex-wrap:wrap; gap:0.5rem;">
                            <div class="card-info">
                                <div class="card-label">Sicherheits-Audit-Log &amp; System-Protokoll</div>
                                <div class="card-hint" id="sec-log-file-hint">Guardrail-Blockaden, Freigabe-Entscheidungen, isolierte Terminal-Aufrufe und Laufzeitlogs.</div>
                            </div>
                            <div style="display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;">
                                <button class="btn-outline active" id="btn-sec-tab-audit" data-on-click="loadSecurityAuditAndLogs('audit')">🛡️ Audit-Log</button>
                                <button class="btn-outline" id="btn-sec-tab-logs" data-on-click="loadSecurityAuditAndLogs('logs')">📜 System-Logs</button>
                                <select id="sec-audit-category" class="input-text" style="width:155px;" data-on-change="loadSecurityAuditAndLogs('audit')">
                                    <option value="">Alle Kategorien</option>
                                    <option value="guardrail">Guardrails</option>
                                    <option value="approval">Approvals</option>
                                    <option value="terminal">Terminal-Backend</option>
                                    <option value="security">DPAPI / Security</option>
                                </select>
                                <button class="btn-outline" data-on-click="loadSecurityAuditAndLogs()">🔄</button>
                            </div>
                        </div>
                        <div id="security-audit-log-box" class="audit-log-viewer">Lade Sicherheitsprotokoll…</div>
                    </div>
                `;
                if (window.HermesCapabilities) {
                    window.HermesCapabilities.renderToolsetsTab(document.getElementById("dynamic-toolsets-mount"));
                }
                loadToolsetsConfig();
            } else if (tab === 'connectors') {
                body.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">🌐 Connectors &amp; Accounts</h1>
                                <p class="page-desc">Verbindungen zu lokalen Inferenz-Engines und Cloud-KI-Providern verwalten.</p>
                            </div>
                        </div>
                    </div>
                    <div id="connectors-list-container" style="display:grid; grid-template-columns:repeat(auto-fill, minmax(320px, 1fr)); gap:0.75rem;">
                        <div style="color:var(--text-secondary); font-size:0.8rem;">Lade Connectors...</div>
                    </div>
                    <div id="langflow-bridge-panel" class="card" style="margin-top:1rem; padding:1rem; border:1px solid var(--border); background:var(--bg-card); border-radius:10px;">
                        <div style="color:var(--text-secondary); font-size:0.8rem;">Lade Langflow Workflow-Bridge...</div>
                    </div>
                `;
                loadConnectorsList();
                loadLangflowBridgePanel();
            } else if (tab === 'plugins') {
                renderPluginsComponent(body, 'installed');
            } else {
                body.innerHTML = `<div class="page-header"><h1 class="page-title">${escapeHtml(tab.toUpperCase())}</h1><p class="page-desc">Verwaltung aktiver Module.</p></div>`;
            }
        }

        let activeMemoryFile = 'MEMORY.md';
        let __memoryHygieneState = null;

        async function loadMemoryHygieneStatus(file, showPanel) {
            const bar = document.getElementById("memory-hygiene-bar");
            const panel = document.getElementById("memory-hygiene-panel");
            const btn = document.getElementById("btn-mem-hygiene");
            const target = file || activeMemoryFile;
            const supported = target === 'MEMORY.md' || target === 'USER.md';
            if (btn) btn.style.display = supported ? '' : 'none';
            if (!supported) {
                if (bar) bar.style.display = 'none';
                if (panel) panel.style.display = 'none';
                return;
            }
            try {
                const res = await fetch(`${API_BASE}/api/memory/hygiene?file=${encodeURIComponent(target)}`);
                const data = await res.json();
                if (!res.ok || !data.ok || !data.report) return;
                __memoryHygieneState = {
                    file: target,
                    report: data.report,
                    archive_path: data.archive_path || '',
                    selected: new Set((data.report.candidates || []).map(c => c.line_index)),
                };
                const r = data.report;
                const candCnt = Array.isArray(r.candidates) ? r.candidates.length : 0;
                if (bar) {
                    if (r.needs_hygiene || candCnt > 0) {
                        bar.style.display = 'flex';
                        const badgeColor = candCnt > 0 ? '#fbbf24' : '#38bdf8';
                        bar.innerHTML = `
                            <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                                <span style="padding:1px 7px; border-radius:999px; font-size:0.7rem; font-weight:700; background:rgba(245,158,11,0.14); color:${badgeColor}; border:1px solid rgba(245,158,11,0.32);">🧹 Hygiene-Hinweis</span>
                                <span><strong>${Number(r.total_entries || 0)}</strong> Einträge · <strong>${Number(r.usage_pct || 0)}%</strong> Budget (~${Number(r.estimated_tokens || 0)} tok) · <strong>${candCnt}</strong> Archiv-Kandidat(en) ${candCnt > 0 ? `(−~${Number(r.potential_saved_tokens || 0)} tok)` : ''}</span>
                            </div>
                            <button type="button" class="btn-outline" style="padding:2px 9px; font-size:0.74rem;" data-on-click="openMemoryHygienePreview()">Diff-Vorschau öffnen</button>
                        `;
                    } else {
                        bar.style.display = 'none';
                    }
                }
                if (showPanel) renderMemoryHygienePanel();
            } catch {}
        }

        function renderMemoryHygienePanel() {
            const panel = document.getElementById("memory-hygiene-panel");
            if (!panel || !__memoryHygieneState || !__memoryHygieneState.report) return;
            const r = __memoryHygieneState.report;
            const cands = Array.isArray(r.candidates) ? r.candidates : [];
            const sel = __memoryHygieneState.selected || new Set();
            const catMeta = {
                expired: { label: 'Abgelaufen', color: '#f87171', bg: 'rgba(239,68,68,0.14)' },
                duplicate: { label: 'Duplikat', color: '#a78bfa', bg: 'rgba(167,139,250,0.14)' },
                ephemeral_state: { label: 'Temporärer Zustand', color: '#fbbf24', bg: 'rgba(245,158,11,0.14)' },
                stale_dated: { label: '> 45 Tage', color: '#38bdf8', bg: 'rgba(56,189,248,0.14)' },
            };
            const selectedTok = cands
                .filter(c => sel.has(c.line_index))
                .reduce((acc, c) => acc + (Number(c.estimated_tokens) || 0), 0);
            panel.style.display = 'block';
            if (cands.length === 0) {
                panel.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem;">
                        <span style="font-size:0.82rem; color:#34d399;">✅ <strong>${escapeHtml(__memoryHygieneState.file)}</strong> ist sauber — keine abgelaufenen, doppelten oder temporären Archiv-Kandidaten (${Number(r.total_entries || 0)} Einträge · ~${Number(r.estimated_tokens || 0)} tok).</span>
                        <button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.74rem;" data-on-click="closeMemoryHygienePanel()">Schließen</button>
                    </div>
                `;
                return;
            }
            panel.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem; margin-bottom:0.6rem; flex-wrap:wrap;">
                    <div>
                        <div style="font-weight:700; font-size:0.88rem; color:var(--text-primary);">🧹 Memory-Hygiene Diff-Vorschau (${escapeHtml(__memoryHygieneState.file)} → MEMORY_ARCHIVE.md)</div>
                        <div style="font-size:0.74rem; color:var(--text-secondary);">Ausgewählte Einträge werden <strong>verlustfrei</strong> mit Zeitstempel nach <code>MEMORY_ARCHIVE.md</code> verschoben und aus dem aktiven System-Prompt entfernt.</div>
                    </div>
                    <button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.74rem;" data-on-click="closeMemoryHygienePanel()">✕</button>
                </div>
                <div style="display:flex; flex-direction:column; gap:0.4rem; max-height:240px; overflow-y:auto; margin-bottom:0.65rem;">
                    ${cands.map(c => {
                        const checked = sel.has(c.line_index);
                        const m = Object.prototype.hasOwnProperty.call(catMeta, c.category)
                            ? catMeta[c.category]
                            : { label: c.category, color: '#94a3b8', bg: 'rgba(148,163,184,0.14)' };
                        return `
                            <label style="display:flex; align-items:flex-start; gap:0.5rem; padding:0.45rem 0.6rem; border-radius:6px; border:1px solid var(--border); background:var(--bg-input); cursor:pointer;">
                                <input type="checkbox" ${checked ? 'checked' : ''} data-line-index="${Number(c.line_index)}" data-on-change="toggleMemoryHygieneLine(Number(this.dataset.lineIndex), this.checked)" style="margin-top:3px;">
                                <span style="min-width:0; flex:1;">
                                    <span style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap; margin-bottom:2px;">
                                        <span style="font-size:0.66rem; padding:1px 6px; border-radius:999px; background:${m.bg}; color:${m.color}; font-weight:700;">${escapeHtml(m.label)}</span>
                                        <span style="font-size:0.69rem; color:var(--text-secondary);">${escapeHtml(c.reason || '')}</span>
                                        <span style="font-size:0.67rem; font-family:monospace; color:var(--text-secondary); margin-left:auto;">Z.${Number(c.line_index) + 1} · ~${Number(c.estimated_tokens || 0)} tok</span>
                                    </span>
                                    <code style="display:block; font-size:0.75rem; color:var(--text-primary); white-space:pre-wrap; word-break:break-word;">${escapeHtml(c.entry || '')}</code>
                                </span>
                            </label>
                        `;
                    }).join('')}
                </div>
                <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                    <span style="font-size:0.76rem; color:var(--text-secondary);">Ausgewählt: <strong>${sel.size}/${cands.length}</strong> (spart ca. <strong>${selectedTok} Tokens</strong> im Turn-1-Prompt)</span>
                    <div style="display:flex; gap:0.45rem;">
                        <button type="button" class="btn-outline" style="font-size:0.76rem; padding:0.32rem 0.7rem;" data-on-click="closeMemoryHygienePanel()">Abbrechen</button>
                        <button type="button" class="btn-send" style="font-size:0.76rem; padding:0.32rem 0.8rem;" ${sel.size === 0 ? 'disabled' : ''} data-on-click="applyMemoryHygieneSelection()">📦 Ausgewählte archivieren</button>
                    </div>
                </div>
            `;
        }

        async function openMemoryHygienePreview() {
            await loadMemoryHygieneStatus(activeMemoryFile, true);
        }

        function closeMemoryHygienePanel() {
            const panel = document.getElementById("memory-hygiene-panel");
            if (panel) panel.style.display = 'none';
        }

        function toggleMemoryHygieneLine(lineIndex, checked) {
            if (!__memoryHygieneState || !__memoryHygieneState.selected) return;
            if (checked) __memoryHygieneState.selected.add(lineIndex);
            else __memoryHygieneState.selected.delete(lineIndex);
            renderMemoryHygienePanel();
        }

        async function applyMemoryHygieneSelection() {
            if (!__memoryHygieneState || !__memoryHygieneState.report) return;
            const indices = Array.from(__memoryHygieneState.selected || []);
            if (indices.length === 0) return;
            try {
                const res = await fetch(`${API_BASE}/api/memory/hygiene/apply`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        file: __memoryHygieneState.file,
                        line_indices: indices,
                        expected_sha256: __memoryHygieneState.report.content_sha256 || null,
                    }),
                });
                const data = await res.json();
                if (!res.ok || !data.ok) {
                    showButterbarNotice(`⚠️ Archivierung fehlgeschlagen: ${data.error || res.status}`);
                    return;
                }
                const r = data.result || {};
                showButterbarNotice(`📦 ${Number(r.archived_count || 0)} Einträge nach MEMORY_ARCHIVE.md archiviert (−~${Number(r.saved_tokens || 0)} Tokens)`);
                closeMemoryHygienePanel();
                await loadMemoryEditor(__memoryHygieneState.file);
            } catch (e) {
                showButterbarNotice(`⚠️ Archivierung fehlgeschlagen: ${e.message || e}`);
            }
        }

        async function loadMemoryEditor(file) {
            activeMemoryFile = file;
            const btnMap = {
                'SOUL.md': 'btn-mem-soul',
                'AGENTS.md': 'btn-mem-agents',
                'USER.md': 'btn-mem-user',
                'MEMORY.md': 'btn-mem-memory',
                'MEMORY_ARCHIVE.md': 'btn-mem-archive',
            };
            closeMemoryHygienePanel();
            Object.entries(btnMap).forEach(([fname, id]) => {
                const b = document.getElementById(id);
                if (b) b.classList.toggle("active", fname === file);
            });
            const metaEl = document.getElementById("memory-editor-meta");
            const textarea = document.getElementById("memory-editor-textarea");
            if (!textarea) return;
            textarea.value = `Lade ${file}...`;
            if (metaEl) metaEl.textContent = `Lade ${file} (${getSettingsPersonaProfileKey()})…`;
            try {
                const res = await fetch(`${API_BASE}/api/memory?file=${encodeURIComponent(file)}`);
                const data = await res.json();
                textarea.value = data.content || "";
                if (metaEl) {
                    const scopeInfo = formatPersonaScopeBadge(data.scope || 'template', !!data.exists).text;
                    metaEl.innerHTML = `Profil: <strong>${escapeHtml(data.profile || getSettingsPersonaProfileKey())}</strong> · Status: <strong>${escapeHtml(scopeInfo)}</strong> · Pfad: <code>${escapeHtml(data.path || '—')}</code>`;
                }
                loadMemoryHygieneStatus(file, false);
            } catch (err) {
                textarea.value = `# ${file}\nKonnte nicht geladen werden.`;
                if (metaEl) metaEl.textContent = `Fehler beim Laden von ${file}`;
            }
        }

        async function saveMemoryEditor() {
            const textarea = document.getElementById("memory-editor-textarea");
            if (!textarea) return;
            const content = textarea.value;
            showButterbarNotice(`Speichere ${activeMemoryFile}...`);
            try {
                const res = await fetch(`${API_BASE}/api/memory`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ file: activeMemoryFile, content: content })
                });
                const data = await res.json();
                if (!res.ok || data.ok === false) {
                    showButterbarNotice(`Fehler beim Speichern von ${activeMemoryFile}: ${data.error || res.status}`);
                    return;
                }
                const draftKey = `${getSettingsPersonaProfileKey()}::${activeMemoryFile}`;
                if (window.__personaDrafts) delete window.__personaDrafts[draftKey];
                const metaEl = document.getElementById("memory-editor-meta");
                if (metaEl) {
                    const prof = data.profile || getSettingsPersonaProfileKey();
                    const savedPath = data.path || (Array.isArray(data.paths) ? data.paths[0] : '') || '—';
                    metaEl.innerHTML = `Profil: <strong>${escapeHtml(prof)}</strong> · Status: <strong>Gespeichert</strong> · Pfad: <code>${escapeHtml(savedPath)}</code>`;
                }
                if (typeof loadProfiles === 'function') await loadProfiles();
                loadMemoryHygieneStatus(activeMemoryFile, false);
                showButterbarNotice(`✔ ${activeMemoryFile} erfolgreich gespeichert!`);
            } catch (err) {
                showButterbarNotice(`Fehler beim Speichern von ${activeMemoryFile}`);
            }
        }

        /* ----------------------------------------------------------------------
           MCP CONTROLLER FUNCTIONS
           ---------------------------------------------------------------------- */
        async function loadMcpServers() {
            const mount = document.getElementById("mcp-panel-mount");
            if (mount && window.HermesCapabilities) {
                return window.HermesCapabilities.renderMcpTab(mount);
            }
            const listEl = document.getElementById("mcp-servers-list");
            const catEl = document.getElementById("mcp-catalog-list");
            if (!listEl) return;

            try {
                const res = await fetch(`${API_BASE}/api/mcp/servers`);
                const data = await res.json();
                const servers = data.servers || [];

                const configured = servers.filter(s => !s.is_catalog_entry);
                const catalog = servers.filter(s => s.is_catalog_entry);

                if (configured.length === 0) {
                    listEl.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem; padding:1rem; background:#0f172a; border-radius:8px;">Keine konfigurierten MCP-Server vorhanden. Klicke auf "Server hinzufügen" oder aktiviere ein Paket aus dem Katalog.</div>`;
                } else {
                    listEl.innerHTML = configured.map(s => {
                        const isOk = s.status === 'ok';
                        const statusDotColor = isOk ? '#10b981' : (s.status === 'off' ? '#94a3b8' : '#ef4444');
                        const statusLabel = isOk ? 'Verbunden' : (s.status === 'off' ? 'Deaktiviert' : 'Fehler');
                        const cmdPreview = s.command ? `${s.command} ${(s.args || []).join(' ')}` : (s.url || 'stdio');

                        return `
                            <div class="card" style="margin-bottom:0.4rem;">
                                <div class="card-row" style="align-items:flex-start;">
                                    <div class="card-info" style="flex:1;">
                                        <div style="display:flex; align-items:center; gap:0.5rem; margin-bottom:0.25rem;">
                                            <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:${statusDotColor};"></span>
                                            <strong style="color:var(--text-primary); font-size:0.95rem;">${escapeHtml(s.name)}</strong>
                                            <span class="badge-status" style="font-size:0.7rem; padding:1px 6px;">${statusLabel}</span>
                                            <span style="font-size:0.75rem; color:var(--text-secondary); background:rgba(255,255,255,0.05); padding:1px 6px; border-radius:4px;">${s.tool_count} Tools</span>
                                        </div>
                                        <div class="card-hint" style="margin-bottom:0.35rem;">${escapeHtml(s.description)}</div>
                                        <div style="font-family:monospace; font-size:0.75rem; color:#38bdf8; background:#060911; padding:0.25rem 0.5rem; border-radius:4px; max-width:650px; overflow-x:auto;">
                                            ${escapeHtml(cmdPreview)}
                                        </div>
                                    </div>
                                    <div style="display:flex; align-items:center; gap:0.75rem;">
                                        <button class="btn-outline" style="font-size:0.75rem; padding:3px 8px;" data-mcp-id="${escPanelsAttr(s.id)}" data-on-click="testMcpProbe(this.dataset.mcpId)">🔍 Testen</button>
                                        <label class="switch"><input type="checkbox" ${s.enabled ? 'checked' : ''} data-mcp-id="${escPanelsAttr(s.id)}" data-on-change="toggleMcpServer(this.dataset.mcpId, this.checked)"><span class="slider"></span></label>
                                        <button class="btn-outline" style="font-size:0.75rem; padding:3px 8px; color:var(--danger);" data-mcp-id="${escPanelsAttr(s.id)}" data-on-click="removeMcpServer(this.dataset.mcpId)">🗑️</button>
                                    </div>
                                </div>
                            </div>
                        `;
                    }).join('');
                }

                if (catEl) {
                    if (catalog.length === 0) {
                        catEl.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem;">Keine weiteren Katalog-Einträge gefunden.</div>`;
                    } else {
                        catEl.innerHTML = catalog.slice(0, 15).map(c => `
                            <div class="card" style="padding:0.75rem; display:flex; flex-direction:column; justify-content:space-between;">
                                <div>
                                    <div style="font-weight:700; font-size:0.85rem; color:#f8fafc; margin-bottom:0.25rem; display:flex; align-items:center; justify-content:space-between;">
                                        <span>${escapeHtml(c.name)}</span>
                                        <span style="font-size:0.65rem; color:var(--text-secondary); background:rgba(255,255,255,0.05); padding:1px 5px; border-radius:4px;">MCP</span>
                                    </div>
                                    <div style="font-size:0.75rem; color:var(--text-secondary); line-height:1.3; margin-bottom:0.75rem;">
                                        ${escapeHtml(c.description)}
                                    </div>
                                </div>
                                <div style="display:flex; justify-content:flex-end;">
                                    <button class="btn-send" style="padding:0.25rem 0.65rem; font-size:0.75rem;" data-mcp-id="${escPanelsAttr(c.id)}" data-on-click="toggleMcpServer(this.dataset.mcpId, true)">
                                        ➕ Aktivieren
                                    </button>
                                </div>
                            </div>
                        `).join('');
                    }
                }
            } catch (err) {
                listEl.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler beim Laden der MCP-Server: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function toggleMcpServer(id, enabled) {
            showButterbarNotice(`Aktualisiere MCP-Server ${id}...`);
            try {
                await fetch(`${API_BASE}/api/mcp/toggle`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, enabled })
                });
                showButterbarNotice(`✔ MCP-Server ${id} ${enabled ? 'aktiviert' : 'deaktiviert'}`);
                loadMcpServers();
            } catch (err) {
                showButterbarNotice(`Fehler bei MCP-Toggle`);
            }
        }

        async function testMcpProbe(id) {
            showButterbarNotice(`Teste Verbindung zu ${id}...`);
            try {
                const res = await fetch(`${API_BASE}/api/mcp/probe`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`✔ Verbindung zu ${id} erfolgreich! Ping: ${data.ping_ms || 10}ms (${(data.tools || []).length} Tools)`);
                } else {
                    showButterbarNotice(`⚠ Fehler bei ${id}: ${data.error || 'Verbindung fehlgeschlagen'}`);
                }
            } catch (err) {
                showButterbarNotice(`Fehler beim Verbindungs-Test`);
            }
        }

        async function removeMcpServer(id) {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`MCP-Server "${id}" wirklich entfernen?`, { title: 'MCP-Server entfernen', okLabel: 'Entfernen', danger: true }))) return;
            try {
                await fetch(`${API_BASE}/api/mcp/remove`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                showButterbarNotice(`✔ MCP-Server ${id} entfernt`);
                loadMcpServers();
            } catch (err) {
                showButterbarNotice(`Fehler beim Entfernen`);
            }
        }

        function openMcpAddModal() {
            document.getElementById("modal-mcp-add").classList.add("open");
        }

        function closeMcpAddModal() {
            document.getElementById("modal-mcp-add").classList.remove("open");
        }

        async function submitMcpAdd() {
            if (window.HermesCapabilities) {
                return window.HermesCapabilities.submitMcpAddForm();
            }
            const id = document.getElementById("mcp-add-id").value.trim();
            const cmd = document.getElementById("mcp-add-cmd").value.trim();
            const argsRaw = document.getElementById("mcp-add-args").value.trim();
            const url = document.getElementById("mcp-add-url").value.trim();

            if (!id) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice("Bitte eine Server-ID eingeben.", "warn");
                else showButterbarNotice("⚠ Bitte eine Server-ID eingeben.");
                return;
            }

            const args = argsRaw ? argsRaw.split(/\s+/) : [];
            try {
                await fetch(`${API_BASE}/api/mcp/add`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        id,
                        command: cmd || null,
                        args,
                        url: url || null,
                        enabled: true
                    })
                });
                closeMcpAddModal();
                showButterbarNotice(`✔ MCP-Server ${id} registriert`);
                loadMcpServers();
            } catch (err) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice(`Fehler: ${err.message}`, "error");
                else showButterbarNotice(`✖ Fehler: ${err.message}`);
            }
        }

        async function openMcpEditorModal() {
            const modal = document.getElementById("modal-mcp-editor");
            const ta = document.getElementById("mcp-editor-textarea");
            ta.value = "Lade mcp.json...";
            modal.classList.add("open");
            try {
                const res = await fetch(`${API_BASE}/api/mcp/config`);
                const data = await res.json();
                ta.value = data.content || "{}";
            } catch {
                ta.value = "Fehler beim Laden von mcp.json";
            }
        }

        function closeMcpEditorModal() {
            document.getElementById("modal-mcp-editor").classList.remove("open");
        }

        function formatMcpJson() {
            const ta = document.getElementById("mcp-editor-textarea");
            try {
                const parsed = JSON.parse(ta.value);
                ta.value = JSON.stringify(parsed, null, 2);
            } catch (e) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice(`JSON-Syntaxfehler: ${e.message}`, "error");
                else showButterbarNotice(`✖ JSON-Syntaxfehler: ${e.message}`);
            }
        }

        async function saveMcpJson() {
            const ta = document.getElementById("mcp-editor-textarea");
            const content = ta.value;
            try {
                JSON.parse(content);
            } catch (e) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice(`Ungültiges JSON-Format: ${e.message}`, "error");
                else showButterbarNotice(`✖ Ungültiges JSON-Format: ${e.message}`);
                return;
            }

            showButterbarNotice("Speichere mcp.json...");
            try {
                const res = await fetch(`${API_BASE}/api/mcp/config`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ content })
                });
                const data = await res.json();
                if (data.success) {
                    closeMcpEditorModal();
                    showButterbarNotice("✔ mcp.json erfolgreich gespeichert!");
                    loadMcpServers();
                } else {
                    if (typeof window.hermesNotice === 'function') window.hermesNotice(`Fehler beim Speichern: ${data.error}`, "error");
                    else showButterbarNotice(`✖ Fehler beim Speichern: ${data.error}`);
                }
            } catch (err) {
                showButterbarNotice(`Netzwerkfehler`);
            }
        }

        /* ----------------------------------------------------------------------
           TOOLSETS & GUARDRAILS CONTROLLER
           ---------------------------------------------------------------------- */
        async function loadToolsetsConfig() {
            try {
                const res = await fetch(`${API_BASE}/api/toolsets`);
                const data = await res.json();
                const ts = data.toolsets || {};
                const gr = data.guardrails || {};

                ['filesystem', 'terminal', 'git', 'web', 'memory', 'developer', 'timeline'].forEach(k => {
                    const el = document.getElementById(`ts-${k}`);
                    if (el && ts[k] !== undefined) el.checked = !!ts[k];
                });

                const badge = document.getElementById("toolsets-status-badge");
                if (badge) {
                    const cat = Array.isArray(data.catalog) ? data.catalog : null;
                    const totalCount = cat ? cat.length : Object.keys(ts).length;
                    const activeCount = cat ? cat.filter(c => c.enabled !== false).length : Object.values(ts).filter(Boolean).length;
                    badge.innerText = `${activeCount} / ${totalCount} Toolsets Aktiv`;
                }

                const mbEl = document.getElementById("gr-max-bytes");
                if (mbEl && gr.max_bytes) mbEl.value = gr.max_bytes;

                const stagEl = document.getElementById("gr-stagnation");
                if (stagEl && gr.stagnation_detection !== undefined) stagEl.checked = !!gr.stagnation_detection;

                const appEl = document.getElementById("gr-approval-mode");
                if (appEl && gr.approval_mode) appEl.value = gr.approval_mode;

                // Phase 2.6: Yolo-Mode + Approval-Timeout laden
                const yoloEl = document.getElementById("gr-yolo-mode");
                if (yoloEl) yoloEl.checked = !!gr.yolo_mode;

                const atEl = document.getElementById("gr-approval-timeout");
                if (atEl && gr.approval_timeout) atEl.value = gr.approval_timeout;
            } catch {}
            loadApprovedPatterns();
            loadSecretsEncryptionStatus();
            loadSecurityAuditAndLogs();
        }

        let currentSecurityLogMode = 'audit';

        async function loadApprovedPatterns() {
            const box = document.getElementById("approved-patterns-list");
            if (!box) return;
            try {
                const res = await fetch(`${API_BASE}/api/approvals/patterns`);
                const data = await res.json();
                const items = Array.isArray(data.patterns) ? data.patterns : [];
                if (items.length === 0) {
                    box.innerHTML = '<div style="color:var(--text-secondary);">Keine dauerhaften Pattern-Freigaben gespeichert.</div>';
                    return;
                }
                box.innerHTML = items.map(p => `
                    <div class="approved-pattern-row">
                        <div style="min-width:0; flex:1;">
                            <div><strong>${escapeHtml(String(p.tool_name || ""))}</strong> · <span style="color:var(--text-secondary); font-size:0.72rem;">Session: ${escapeHtml(String(p.session_id || "*"))} · ${escapeHtml(String(p.created_at || ""))}</span></div>
                            <div style="font-family:'JetBrains Mono',Consolas,monospace; font-size:0.74rem; color:var(--text-primary); word-break:break-word;">${escapeHtml(String(p.input_summary || p.pattern_key || ""))}</div>
                        </div>
                        <button class="btn-danger" style="padding:0.25rem 0.55rem; font-size:0.72rem;" data-pattern-id="${escapeHtml(String(p.id))}" data-on-click="revokeApprovedPattern(this.dataset.patternId)">✖ Widerrufen</button>
                    </div>
                `).join("");
            } catch (e) {
                box.innerHTML = `<div style="color:#f87171;">Fehler beim Laden der Freigaben: ${escapeHtml(String(e.message || e))}</div>`;
            }
        }

        async function revokeApprovedPattern(id) {
            if (!id) return;
            try {
                const res = await fetch(`${API_BASE}/api/approvals/patterns/${encodeURIComponent(id)}`, { method: 'DELETE' });
                const data = await res.json();
                if (data && data.ok) {
                    showButterbarNotice("✔ Pattern-Freigabe widerrufen");
                    loadApprovedPatterns();
                    loadSecurityAuditAndLogs();
                }
            } catch {
                showButterbarNotice("Fehler beim Widerrufen der Pattern-Freigabe");
            }
        }

        async function clearAllApprovedPatterns() {
            try {
                const res = await fetch(`${API_BASE}/api/approvals/patterns/clear`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({})
                });
                const data = await res.json();
                if (data && data.ok) {
                    showButterbarNotice(`✔ ${data.removed || 0} Pattern-Freigaben widerrufen`);
                    loadApprovedPatterns();
                    loadSecurityAuditAndLogs();
                }
            } catch {
                showButterbarNotice("Fehler beim Zurücksetzen aller Freigaben");
            }
        }

        async function loadSecretsEncryptionStatus() {
            const pill = document.getElementById("dpapi-status-pill");
            const detail = document.getElementById("dpapi-status-detail");
            const btnEnc = document.getElementById("btn-dpapi-encrypt");
            const btnDec = document.getElementById("btn-dpapi-decrypt");
            if (!pill || !detail) return;
            try {
                const res = await fetch(`${API_BASE}/api/security/secrets/status`);
                const data = await res.json();
                if (!data || !data.ok) return;
                if (!data.supported) {
                    pill.innerText = "Nur Windows";
                    if (btnEnc) btnEnc.disabled = true;
                    if (btnDec) btnDec.disabled = true;
                    detail.innerText = "Windows DPAPI ist auf diesem Betriebssystem nicht verfügbar.";
                    return;
                }
                pill.innerText = data.enabled ? "🔐 Aktiv" : "🔓 Klartext";
                pill.style.borderColor = data.enabled ? "rgba(34, 197, 94, 0.5)" : "rgba(245, 158, 11, 0.45)";
                pill.style.color = data.enabled ? "#4ade80" : "#fbbf24";
                detail.innerText = `Configs: ${data.encrypted_config_keys || 0} verschlüsselt / ${data.plaintext_sensitive_keys || 0} Klartext · Vault: ${data.encrypted_vault_items || 0} verschlüsselt / ${data.plaintext_vault_items || 0} Klartext`;
                if (btnEnc) btnEnc.disabled = false;
                if (btnDec) btnDec.disabled = false;
            } catch {}
        }

        async function migrateSecretsEncryption(encrypt) {
            showButterbarNotice(encrypt ? "Verschlüssele Secrets via Windows DPAPI..." : "Entschlüssele Secrets zurück in Klartext...");
            try {
                const res = await fetch(`${API_BASE}/api/security/secrets/migrate`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ encrypt: !!encrypt })
                });
                const data = await res.json();
                if (data && data.ok) {
                    showButterbarNotice(`✔ DPAPI-Status aktualisiert (${data.migrated || 0} Einträge migriert)`);
                    loadSecretsEncryptionStatus();
                    loadSecurityAuditAndLogs();
                } else {
                    showButterbarNotice(`Fehler: ${(data && data.error) || 'Migration fehlgeschlagen'}`);
                }
            } catch (e) {
                showButterbarNotice(`Fehler: ${e.message || e}`);
            }
        }

        async function loadSecurityAuditAndLogs(mode) {
            if (mode === 'audit' || mode === 'logs') {
                currentSecurityLogMode = mode;
            }
            const btnAudit = document.getElementById("btn-sec-tab-audit");
            const btnLogs = document.getElementById("btn-sec-tab-logs");
            const catSel = document.getElementById("sec-audit-category");
            const box = document.getElementById("security-audit-log-box");
            const hint = document.getElementById("sec-log-file-hint");
            if (btnAudit) btnAudit.classList.toggle("active", currentSecurityLogMode === 'audit');
            if (btnLogs) btnLogs.classList.toggle("active", currentSecurityLogMode === 'logs');
            if (catSel) catSel.style.display = currentSecurityLogMode === 'audit' ? 'inline-block' : 'none';
            if (!box) return;

            try {
                if (currentSecurityLogMode === 'audit') {
                    const cat = catSel ? catSel.value : '';
                    const qs = new URLSearchParams({ limit: '100' });
                    if (cat) qs.set('category', cat);
                    const res = await fetch(`${API_BASE}/api/security/audit?${qs.toString()}`);
                    const data = await res.json();
                    const events = Array.isArray(data.events) ? data.events : [];
                    if (events.length === 0) {
                        box.innerHTML = '<div style="color:var(--text-secondary);">Noch keine Audit-Ereignisse protokolliert.</div>';
                        return;
                    }
                    box.innerHTML = events.map(ev => {
                        const catVal = String(ev.category || 'security');
                        const badgeCls = catVal === 'guardrail'
                            ? 'audit-badge-guardrail'
                            : (catVal === 'terminal' ? 'audit-badge-terminal' : 'audit-badge-approval');
                        const toolTag = ev.tool_name ? ` [${escapeHtml(String(ev.tool_name))}]` : '';
                        return `<div class="audit-log-row">
                            <span style="color:var(--text-secondary);">${escapeHtml(String(ev.timestamp || ""))}</span>
                            <span class="${badgeCls}">${escapeHtml(catVal)}:${escapeHtml(String(ev.action || ""))}</span>${toolTag}
                            <span>${escapeHtml(String(ev.detail || ""))}</span>
                        </div>`;
                    }).join("");
                } else {
                    const res = await fetch(`${API_BASE}/api/system/logs?limit=150`);
                    const data = await res.json();
                    if (hint && data.log_file) {
                        hint.innerText = `Logdatei: ${data.log_file} (Rotation bei 5 MB)`;
                    }
                    const lines = Array.isArray(data.logs) ? data.logs : [];
                    if (lines.length === 0) {
                        box.innerHTML = '<div style="color:var(--text-secondary);">Keine Laufzeit-Logs vorhanden.</div>';
                        return;
                    }
                    box.innerHTML = lines.map(l => `<div class="audit-log-row">${escapeHtml(String(l))}</div>`).join("");
                }
            } catch (e) {
                box.innerHTML = `<div style="color:#f87171;">Fehler beim Laden: ${escapeHtml(String(e.message || e))}</div>`;
            }
        }

        async function saveToolsetEnabled(id, enabled) {
            const nextEnabled = !!enabled;
            showButterbarNotice(`Tool ${id} wird ${nextEnabled ? 'aktiviert' : 'deaktiviert'}...`);
            try {
                const res = await fetch(`${API_BASE}/api/toolsets/toggle`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, enabled: nextEnabled })
                });
                const data = await res.json().catch(() => null);
                if (!res.ok || !data || data.success === false) {
                    const errMsg = (data && data.error) ? data.error : `HTTP ${res.status}`;
                    showButterbarNotice(`⚠️ Fehler beim Speichern des Toolsets „${id}“: ${errMsg}`);
                    return { ok: false, error: errMsg };
                }
                showButterbarNotice(`✔ Toolset "${id}" gespeichert (${nextEnabled ? 'aktiv' : 'inaktiv'})`);
                loadToolsetsConfig();
                return { ok: true, data };
            } catch (e) {
                const errMsg = (e && e.message) ? e.message : String(e || 'Netzwerkfehler');
                showButterbarNotice(`⚠️ Fehler beim Speichern des Toolsets „${id}“: ${errMsg}`);
                return { ok: false, error: errMsg };
            }
        }

        /* ----------------------------------------------------------------------
           CONNECTORS & ACCOUNTS CONTROLLER
           ---------------------------------------------------------------------- */
        async function loadConnectorsList() {
            const cont = document.getElementById("connectors-list-container");
            if (!cont) return;

            try {
                const res = await fetch(`${API_BASE}/api/connectors`);
                const data = await res.json();
                const connectors = data.connectors || [];

                cont.innerHTML = connectors.map(c => {
                    const isLocal = c.type === 'local';
                    const isConnected = isLocal || c.configured;
                    const statusDot = isConnected ? '#10b981' : '#94a3b8';
                    const statusText = isLocal ? 'Lokal Verbunden' : (c.configured ? 'Key Hinterlegt' : 'Nicht Konfiguriert');
                    const detail = isLocal ? (c.endpoint || '') : (c.key_preview || 'Kein API-Key hinterlegt');

                    return `
                        <div class="card" style="padding:1rem; display:flex; flex-direction:column; justify-content:space-between;">
                            <div>
                                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.5rem;">
                                    <div style="display:flex; align-items:center; gap:0.45rem;">
                                        <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:${statusDot};"></span>
                                        <strong style="color:var(--text-primary); font-size:0.95rem;">${escapeHtml(c.name)}</strong>
                                    </div>
                                    <span class="badge-status" style="font-size:0.7rem; padding:1px 6px;">${statusText}</span>
                                </div>
                                <div style="font-family:monospace; font-size:0.75rem; color:var(--text-primary); background:var(--bg-input); border:1px solid var(--border); padding:0.35rem 0.6rem; border-radius:4px; margin-bottom:0.75rem; overflow-x:auto;">
                                    ${escapeHtml(detail)}
                                </div>
                            </div>
                            <div style="display:flex; justify-content:flex-end;">
                                <button class="btn-outline" style="font-size:0.75rem; padding:4px 10px;" data-conn-id="${escPanelsAttr(c.id)}" data-conn-name="${escPanelsAttr(c.name)}" data-conn-endpoint="${escPanelsAttr(c.endpoint || '')}" data-on-click="openConnectorEditModal(this.dataset.connId, this.dataset.connName, this.dataset.connEndpoint)">
                                    🔑 Konfigurieren
                                </button>
                            </div>
                        </div>
                    `;
                }).join('');
            } catch (err) {
                cont.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler beim Laden: ${escapeHtml(err.message)}</div>`;
            }
        }

        function openConnectorEditModal(id, name, endpoint) {
            document.getElementById("connector-target-id").value = id;
            document.getElementById("connector-modal-title").innerText = `🔑 ${name} konfigurieren`;
            document.getElementById("connector-endpoint-input").value = endpoint || '';
            document.getElementById("connector-key-input").value = '';
            document.getElementById("modal-connector-edit").classList.add("open");
        }

        function closeConnectorEditModal() {
            document.getElementById("modal-connector-edit").classList.remove("open");
        }

        async function submitConnectorSave() {
            const id = document.getElementById("connector-target-id").value;
            const endpoint = document.getElementById("connector-endpoint-input").value.trim();
            const key = document.getElementById("connector-key-input").value.trim();

            showButterbarNotice(`Speichere Connector ${id}...`);
            try {
                await fetch(`${API_BASE}/api/connectors/save`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        id,
                        endpoint: endpoint || null,
                        key: key || null
                    })
                });
                closeConnectorEditModal();
                showButterbarNotice(`✔ Connector ${id} aktualisiert!`);
                loadConnectorsList();
            } catch {
                showButterbarNotice(`Fehler beim Speichern`);
            }
        }

        /* ----------------------------------------------------------------------
           BIDIREKTIONALE LANGFLOW WORKFLOW-BRIDGE (Connectors-Tab)
           ---------------------------------------------------------------------- */
        let __langflowState = {
            base_url: '',
            api_key_configured: false,
            allowed_flows: [],
            timeout_secs: 120,
            toolset_enabled: false,
            profile: 'default',
            trigger_url: '',
            discovered_flows: [],
        };

        async function loadLangflowBridgePanel() {
            const box = document.getElementById("langflow-bridge-panel");
            if (!box) return;
            try {
                const res = await fetch(`${API_BASE}/api/integrations/langflow/config`, { cache: 'no-store' });
                const data = await res.json();
                if (!res.ok || !data.ok) {
                    throw new Error(data.error || `HTTP ${res.status}`);
                }
                __langflowState = {
                    ...__langflowState,
                    base_url: data.base_url || '',
                    api_key_configured: !!data.api_key_configured,
                    allowed_flows: Array.isArray(data.allowed_flows) ? data.allowed_flows : [],
                    timeout_secs: Number(data.timeout_secs) || 120,
                    toolset_enabled: !!data.toolset_enabled,
                    profile: data.profile || 'default',
                    trigger_url: data.trigger_url || `${API_BASE || window.location.origin}/api/integrations/langflow/trigger`,
                };
                renderLangflowBridgePanel();
            } catch (err) {
                box.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Langflow-Konfiguration konnte nicht geladen werden: ${escapeHtml(err.message || String(err))}</div>`;
            }
        }

        function renderLangflowBridgePanel() {
            const box = document.getElementById("langflow-bridge-panel");
            if (!box) return;
            const st = __langflowState;
            const configured = !!st.base_url;
            const badgeStyle = configured && st.toolset_enabled
                ? 'background:rgba(16,185,129,0.14); color:#34d399; border:1px solid rgba(16,185,129,0.35);'
                : configured
                    ? 'background:rgba(56,189,248,0.14); color:var(--accent); border:1px solid rgba(56,189,248,0.35);'
                    : 'background:rgba(148,163,184,0.14); color:var(--text-secondary); border:1px solid var(--border);';
            const badgeText = configured && st.toolset_enabled
                ? '🟢 Aktiv (Bidirektional)'
                : configured
                    ? '🔑 Konfiguriert (Toolset aus)'
                    : '⚪ Nicht eingerichtet';
            const triggerUrl = st.trigger_url || `${API_BASE || window.location.origin}/api/integrations/langflow/trigger`;
            const allowedCsv = (st.allowed_flows || []).join(', ');
            const discovered = Array.isArray(st.discovered_flows) ? st.discovered_flows : [];

            const discoveredHtml = discovered.length === 0
                ? `<div style="font-size:0.75rem; color:var(--text-secondary);">Klicke auf <strong>🔍 Flows laden</strong>, um verfügbare Langflow-Workflows per API zu erkennen und per Checkbox freizugeben.</div>`
                : `<div style="display:flex; flex-direction:column; gap:0.35rem; max-height:210px; overflow-y:auto;">
                    ${discovered.map(f => {
                        const fid = String(f.id || '');
                        const ep = f.endpoint_name ? String(f.endpoint_name) : '';
                        const targetId = ep || fid;
                        const checked = (st.allowed_flows || []).some(a => a === '*' || a.toLowerCase() === fid.toLowerCase() || (ep && a.toLowerCase() === ep.toLowerCase()));
                        return `
                            <label style="display:flex; align-items:center; gap:0.55rem; padding:0.4rem 0.55rem; border-radius:6px; background:var(--bg-input); border:1px solid var(--border); cursor:pointer;">
                                <input type="checkbox" ${checked ? 'checked' : ''} data-lf-flow-id="${escPanelsAttr(targetId)}" data-on-change="toggleLangflowAllowedFlow(this.dataset.lfFlowId, this.checked)">
                                <div style="flex:1; min-width:0;">
                                    <div style="font-size:0.79rem; font-weight:600; color:var(--text-primary);">${escapeHtml(f.name || fid)}</div>
                                    <div style="font-size:0.71rem; color:var(--text-secondary); font-family:monospace; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(targetId)}${ep && ep !== fid ? ` (${escapeHtml(fid)})` : ''}</div>
                                </div>
                            </label>
                        `;
                    }).join('')}
                </div>`;

            box.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.75rem; flex-wrap:wrap; margin-bottom:0.85rem;">
                    <div>
                        <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                            <strong style="font-size:1rem; color:var(--text-primary);">⛓️ Langflow Workflow-Bridge (Bidirektional)</strong>
                            <span style="font-size:0.72rem; padding:2px 8px; border-radius:999px; ${badgeStyle}">${badgeText}</span>
                        </div>
                        <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:0.2rem;">
                            Starte freigegebene Langflow-Workflows direkt aus Rainbow Hermes (<code>langflow_run</code>) <strong>und</strong> rufe Rainbow Hermes als Custom Component direkt aus Langflow auf.
                        </div>
                    </div>
                    <label style="display:flex; align-items:center; gap:0.45rem; font-size:0.78rem; color:var(--text-primary); cursor:pointer;">
                        <input type="checkbox" id="lf-toolset-enabled" ${st.toolset_enabled ? 'checked' : ''}>
                        <span>Agent-Toolset <code>langflow</code> aktivieren</span>
                    </label>
                </div>

                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:0.85rem;">
                    <div style="display:flex; flex-direction:column; gap:0.55rem; padding:0.75rem; border-radius:8px; background:var(--bg-sidebar); border:1px solid var(--border);">
                        <div style="font-weight:700; font-size:0.82rem; color:var(--text-primary);">1. Rainbow Hermes → Langflow (Outbound)</div>
                        <label style="font-size:0.74rem; color:var(--text-secondary);">Langflow Basis-URL (Lokal, LAN oder Cloud)
                            <input type="text" id="lf-base-url-input" class="input-text" style="width:100%; margin-top:3px; box-sizing:border-box;" value="${escPanelsAttr(st.base_url)}" placeholder="http://127.0.0.1:7860">
                        </label>
                        <div style="display:grid; grid-template-columns:1fr 110px; gap:0.5rem;">
                            <label style="font-size:0.74rem; color:var(--text-secondary);">Langflow API-Key ${st.api_key_configured ? '<span style="color:#34d399;">(gespeichert &amp; verschlüsselt)</span>' : '(optional)'}
                                <input type="password" id="lf-api-key-input" class="input-text" style="width:100%; margin-top:3px; box-sizing:border-box;" placeholder="${st.api_key_configured ? '•••••••• (leer = behalten)' : 'sk-... (optional)'}">
                            </label>
                            <label style="font-size:0.74rem; color:var(--text-secondary);">Timeout (s)
                                <input type="number" id="lf-timeout-input" class="input-text" style="width:100%; margin-top:3px; box-sizing:border-box;" min="5" max="600" value="${Number(st.timeout_secs) || 120}">
                            </label>
                        </div>
                        <label style="font-size:0.74rem; color:var(--text-secondary);">Freigegebene Flows (Allowlist, kommagetrennt; leer = alle gesperrt)
                            <input type="text" id="lf-allowed-flows-input" class="input-text" style="width:100%; margin-top:3px; box-sizing:border-box; font-family:monospace;" value="${escPanelsAttr(allowedCsv)}" placeholder="z. B. my-rag-flow, invoice-extractor">
                        </label>
                        <div style="display:flex; gap:0.45rem; flex-wrap:wrap; margin-top:0.2rem;">
                            <button type="button" class="btn-send" style="font-size:0.76rem; padding:5px 12px;" data-on-click="saveLangflowConfig()">💾 Speichern</button>
                            <button type="button" class="btn-outline" style="font-size:0.76rem; padding:5px 10px;" data-on-click="testLangflowConnection()">🔌 Verbindung testen</button>
                            <button type="button" class="btn-outline" style="font-size:0.76rem; padding:5px 10px;" data-on-click="discoverLangflowFlows()">🔍 Flows laden</button>
                            ${st.api_key_configured ? `<button type="button" class="btn-outline" style="font-size:0.74rem; padding:5px 9px; color:var(--danger);" data-on-click="clearLangflowApiKey()">Key löschen</button>` : ''}
                        </div>
                        <div id="lf-status-line" style="font-size:0.74rem; color:var(--text-secondary);"></div>
                        <div style="margin-top:0.25rem;">${discoveredHtml}</div>
                    </div>

                    <div style="display:flex; flex-direction:column; gap:0.55rem; padding:0.75rem; border-radius:8px; background:var(--bg-sidebar); border:1px solid var(--border);">
                        <div style="font-weight:700; font-size:0.82rem; color:var(--text-primary);">2. Langflow → Rainbow Hermes (Inbound)</div>
                        <div style="font-size:0.75rem; color:var(--text-secondary); line-height:1.45;">
                            Nutze den geschützten Trigger-Endpunkt (Bearer-Token Pflicht) oder importiere die fertige Python Custom Component direkt in Langflow. Unterstützt <code>sync</code>, <code>async</code>, Profil-Wahl und Skills/Skill-Gruppen.
                        </div>
                        <div style="font-family:monospace; font-size:0.74rem; color:var(--accent); background:var(--bg-input); border:1px solid var(--border); padding:0.45rem 0.6rem; border-radius:6px; display:flex; justify-content:space-between; align-items:center; gap:0.5rem;">
                            <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">POST ${escapeHtml(triggerUrl)}</span>
                            <button type="button" class="btn-outline" style="font-size:0.7rem; padding:2px 8px; flex-shrink:0;" data-lf-url="${escPanelsAttr(triggerUrl)}" data-on-click="copyToClipboard(this.dataset.lfUrl)">Kopieren</button>
                        </div>
                        <div style="font-size:0.73rem; color:var(--text-secondary); font-family:monospace; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.5rem 0.6rem; white-space:pre-wrap; overflow-x:auto;">{"prompt": "Analysiere den Input...", "mode": "sync", "skill": "design-system"}</div>
                        <div style="display:flex; gap:0.45rem; flex-wrap:wrap; margin-top:auto;">
                            <button type="button" class="btn-send" style="font-size:0.76rem; padding:5px 12px;" data-on-click="downloadLangflowComponent()">⬇️ Custom Component (.py) laden</button>
                            <button type="button" class="btn-outline" style="font-size:0.76rem; padding:5px 10px;" data-on-click="copyLangflowComponent()">📋 Python-Code kopieren</button>
                        </div>
                    </div>
                </div>
            `;
        }

        function setLangflowStatusLine(text, isError) {
            const el = document.getElementById("lf-status-line");
            if (!el) return;
            el.textContent = text || '';
            el.style.color = isError ? 'var(--danger)' : '#34d399';
        }

        async function saveLangflowConfig(extraOpts) {
            const opts = extraOpts || {};
            const baseUrlEl = document.getElementById("lf-base-url-input");
            const apiKeyEl = document.getElementById("lf-api-key-input");
            const allowedEl = document.getElementById("lf-allowed-flows-input");
            const timeoutEl = document.getElementById("lf-timeout-input");
            const enabledEl = document.getElementById("lf-toolset-enabled");

            const allowedRaw = allowedEl ? allowedEl.value : (__langflowState.allowed_flows || []).join(',');
            const allowedFlows = allowedRaw.split(/[,\n;]/).map(s => s.trim()).filter(Boolean);
            const payload = {
                base_url: baseUrlEl ? baseUrlEl.value.trim() : __langflowState.base_url,
                allowed_flows: allowedFlows,
                timeout_secs: timeoutEl ? (parseInt(timeoutEl.value, 10) || 120) : __langflowState.timeout_secs,
                toolset_enabled: enabledEl ? !!enabledEl.checked : __langflowState.toolset_enabled,
            };
            if (opts.clear_api_key) {
                payload.clear_api_key = true;
            } else if (apiKeyEl && apiKeyEl.value.trim()) {
                payload.api_key = apiKeyEl.value.trim();
            }

            try {
                const res = await fetch(`${API_BASE}/api/integrations/langflow/config`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload),
                });
                const data = await res.json();
                if (!res.ok || !data.ok) {
                    const msg = data.error || `HTTP ${res.status}`;
                    setLangflowStatusLine(`⚠️ ${msg}`, true);
                    showButterbarNotice(`⚠️ Langflow: ${msg}`);
                    return false;
                }
                __langflowState = {
                    ...__langflowState,
                    base_url: data.base_url || '',
                    api_key_configured: !!data.api_key_configured,
                    allowed_flows: Array.isArray(data.allowed_flows) ? data.allowed_flows : [],
                    timeout_secs: Number(data.timeout_secs) || 120,
                    toolset_enabled: !!data.toolset_enabled,
                    trigger_url: data.trigger_url || __langflowState.trigger_url,
                };
                renderLangflowBridgePanel();
                setLangflowStatusLine('✔ Langflow-Konfiguration gespeichert.', false);
                showButterbarNotice('✔ Langflow-Bridge gespeichert.');
                return true;
            } catch (err) {
                setLangflowStatusLine(`⚠️ Fehler: ${err.message || err}`, true);
                return false;
            }
        }

        async function clearLangflowApiKey() {
            await saveLangflowConfig({ clear_api_key: true });
        }

        async function testLangflowConnection() {
            setLangflowStatusLine('Prüfe Verbindung zu Langflow…', false);
            try {
                const res = await fetch(`${API_BASE}/api/integrations/langflow/test`, { method: 'POST' });
                const data = await res.json();
                if (!res.ok || !data.ok) {
                    const msg = data.error || `HTTP ${res.status}`;
                    setLangflowStatusLine(`⚠️ ${msg}`, true);
                    showButterbarNotice(`⚠️ Langflow-Test fehlgeschlagen: ${msg}`);
                    return;
                }
                setLangflowStatusLine(`✔ ${data.message || 'Langflow erreichbar.'}`, false);
                showButterbarNotice(`✔ ${data.message || 'Langflow verbunden!'}`);
            } catch (err) {
                setLangflowStatusLine(`⚠️ Netzwerkfehler: ${err.message || err}`, true);
            }
        }

        async function discoverLangflowFlows() {
            setLangflowStatusLine('Lade Flows von Langflow…', false);
            try {
                const res = await fetch(`${API_BASE}/api/integrations/langflow/flows`, { cache: 'no-store' });
                const data = await res.json();
                if (!res.ok || !data.ok) {
                    const msg = data.error || `HTTP ${res.status}`;
                    setLangflowStatusLine(`⚠️ ${msg}`, true);
                    return;
                }
                __langflowState.discovered_flows = Array.isArray(data.flows) ? data.flows : [];
                renderLangflowBridgePanel();
                setLangflowStatusLine(`✔ ${__langflowState.discovered_flows.length} Flow(s) gefunden.`, false);
            } catch (err) {
                setLangflowStatusLine(`⚠️ Fehler beim Flow-Abruf: ${err.message || err}`, true);
            }
        }

        function toggleLangflowAllowedFlow(flowId, checked) {
            const id = String(flowId || '').trim();
            if (!id) return;
            const input = document.getElementById("lf-allowed-flows-input");
            const current = (input ? input.value.split(/[,\n;]/) : (__langflowState.allowed_flows || []))
                .map(s => s.trim())
                .filter(Boolean);
            const filtered = current.filter(x => x.toLowerCase() !== id.toLowerCase());
            if (checked) filtered.push(id);
            __langflowState.allowed_flows = filtered;
            if (input) input.value = filtered.join(', ');
            setLangflowStatusLine('Allowlist im Formular aktualisiert — klicke auf „💾 Speichern“.', false);
        }

        async function fetchLangflowComponentPayload() {
            const gw = API_BASE || (typeof window !== 'undefined' && window.location ? window.location.origin : '');
            const q = new URLSearchParams({ format: 'json' });
            if (gw && /^https?:\/\//i.test(gw)) q.set('gateway_url', gw);
            const res = await fetch(`${API_BASE}/api/integrations/langflow/component?${q.toString()}`, { cache: 'no-store' });
            const data = await res.json();
            if (!res.ok || !data.ok || !data.code) {
                throw new Error(data.error || `HTTP ${res.status}`);
            }
            return data;
        }

        async function copyLangflowComponent() {
            try {
                const data = await fetchLangflowComponentPayload();
                if (typeof copyToClipboard === 'function') {
                    await copyToClipboard(data.code);
                } else if (navigator.clipboard && navigator.clipboard.writeText) {
                    await navigator.clipboard.writeText(data.code);
                }
                showButterbarNotice('📋 rainbow_hermes_component.py in die Zwischenablage kopiert!');
            } catch (err) {
                showButterbarNotice(`⚠️ Kopieren fehlgeschlagen: ${err.message || err}`);
            }
        }

        async function downloadLangflowComponent() {
            try {
                const data = await fetchLangflowComponentPayload();
                const blob = new Blob([data.code], { type: 'text/x-python;charset=utf-8' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = data.filename || 'rainbow_hermes_component.py';
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
                showButterbarNotice('⬇️ rainbow_hermes_component.py heruntergeladen.');
            } catch (err) {
                showButterbarNotice(`⚠️ Download fehlgeschlagen: ${err.message || err}`);
            }
        }

        /* ----------------------------------------------------------------------
           MESSAGING & BOTS CONTROLLER
           ---------------------------------------------------------------------- */
        function switchMsgTab(tab) {
            document.querySelectorAll("#view-messaging .nav-item").forEach(i => i.classList.remove("active"));
            const btn = document.getElementById("msgtab-" + tab);
            if (btn) btn.classList.add("active");
            renderMessaging(tab);
        }

        async function renderMessaging(tab) {
            const body = document.getElementById("messaging-body");
            body.innerHTML = `<div style="color:var(--text-secondary); padding:1rem;">Lade Status für ${tab.toUpperCase()}...</div>`;

            try {
                const res = await fetch(`${API_BASE}/api/messaging/status`);
                const data = await res.json();
                const platforms = data.platforms || [];
                const p = platforms.find(x => x.id === tab) || {
                    id: tab,
                    name: tab.toUpperCase(),
                    enabled: false,
                    running: false,
                    token_set: false,
                    allowlist: []
                };

                const isRunning = p.running;
                const statusDot = isRunning ? '#10b981' : '#94a3b8';
                const statusText = isRunning ? 'Daemon Aktiv & Verbunden' : 'Daemon Gestoppt';
                const tokenPlaceholder = p.token_set ? '•••••••••••••••••••• (Gespeichert)' : 'Token hier eingeben...';

                let extraSection = '';
                if (tab === 'webhooks') {
                    extraSection = `
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.4rem;">🔗 REST &amp; Webhook Endpunkt</div>
                            <div style="font-family:monospace; font-size:0.8rem; color:var(--accent, #38bdf8); background:var(--bg-input, #060911); padding:0.5rem 0.75rem; border-radius:6px; margin-bottom:0.75rem; display:flex; justify-content:space-between; align-items:center;">
                                <span>POST ${escapeHtml(API_BASE || window.location.origin)}/api/chat</span>
                                <button class="btn-outline" style="font-size:0.7rem; padding:2px 8px;" data-on-click="copyToClipboard((API_BASE || window.location.origin) + '/api/chat')">Kopieren</button>
                            </div>
                            <div style="display:flex; justify-content:space-between; align-items:center;">
                                <span style="font-size:0.75rem; color:var(--text-secondary);">Testet das Senden einer Nachricht an den internen Agenten</span>
                                <button class="btn-send" style="padding:0.35rem 0.85rem; font-size:0.78rem;" data-on-click="sendWebhookTest()">🔔 Test-Payload senden</button>
                            </div>
                        </div>
                        <!-- WP-8.3a: Inbound-Routen CRUD gegen /api/webhooks/routes -->
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.35rem;">🧾 Inbound-Routen (CRUD)</div>
                            <p style="font-size:0.75rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.6rem;">
                                Eine Route empfängt signierte Deliveries unter <code>POST /api/webhooks/&lt;name&gt;</code>.
                                Secrets werden im KV-Store gehalten und von der API nicht zurückgesendet (bewusste Lücke — kein Reveal-Endpunkt).
                                Reserviert: <code>outbound</code>, <code>routes</code>.
                            </p>
                            <div id="wh-routes-list" style="margin-bottom:0.6rem;">Lade Routen...</div>
                            <div style="display:flex; gap:0.5rem; flex-wrap:wrap;">
                                <input type="text" class="input-text" id="wh-route-name-input" placeholder="Routen-Name (z. B. github-ci)" maxlength="64" style="width:180px;" data-on-keydown="if(event.key==='Enter') saveWebhookRoute()">
                                <input type="password" class="input-text" id="wh-route-secret-input" placeholder="Secret (HMAC-Schlüssel; INSECURE_NO_AUTH = ohne Prüfung)" style="flex:1; min-width:200px;" data-on-keydown="if(event.key==='Enter') saveWebhookRoute()">
                                <button class="btn-send" style="padding:0.4rem 1rem; font-size:0.78rem;" data-on-click="saveWebhookRoute()">💾 Speichern</button>
                            </div>
                        </div>
                        <!-- WP-8.3a: Event-Log (Ring-Buffer) + Outbound-Test -->
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.35rem;">
                                <span style="font-weight:700; font-size:0.85rem; color:var(--text-primary);">📜 Event-Log (letzte akzeptierte Deliveries)</span>
                                <button class="btn-outline" style="font-size:0.7rem; padding:2px 8px;" data-on-click="loadWebhookPanels()">⟳ Aktualisieren</button>
                            </div>
                            <div id="wh-events-log">Lade Events...</div>
                        </div>
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.35rem;">🚀 Outbound-Test</div>
                            <p style="font-size:0.75rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.6rem;">
                                Pusht ein Event in die Outbound-Queue (fire-and-forget). Zustellung läuft asynchron an alle registrierten Ziele, die dieses Event abonniert haben.
                            </p>
                            <div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-bottom:0.5rem;">
                                <input type="text" class="input-text" id="wh-outbound-event-input" placeholder="Event-Name (z. B. agent.turn_complete)" style="width:260px;" data-on-keydown="if(event.key==='Enter') sendOutboundTest()">
                                <button class="btn-send" style="padding:0.4rem 1rem; font-size:0.78rem;" data-on-click="sendOutboundTest()">🚀 In Queue pushen</button>
                            </div>
                            <textarea class="input-text" id="wh-outbound-payload-input" rows="2" placeholder='{"any":"json payload"}' style="width:100%; box-sizing:border-box; font-family:monospace;"></textarea>
                        </div>
                    `;
                } else if (tab === 'telegram') {
                    // WP-8.2b: QR-Onboarding — Bot-Benutzername aus Config laden, QR client-seitig generieren.
                    let tgUsername = '';
                    try {
                        const cfgRes = await fetch(`${API_BASE}/api/config`);
                        const cfg = await cfgRes.json();
                        tgUsername = cfg['telegram.bot_username'] || '';
                    } catch {}
                    extraSection = `
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.35rem;">📱 Telegram Schnelleinrichtung</div>
                            <p style="font-size:0.78rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.5rem;">
                                1. Öffne Telegram und schreibe mit <strong>@BotFather</strong>.<br>
                                2. Sende <code>/newbot</code> und folge den Anweisungen, um ein Bot-Token zu erhalten.<br>
                                3. Trage das Token oben ein und aktiviere den Daemon. Rainbow Hermes antwortet dir sofort von unterwegs!
                            </p>
                        </div>
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.35rem;">📷 Telegram QR-Onboarding</div>
                            <p style="font-size:0.78rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.6rem;">
                                Gib den Bot-Benutzernamen an (ohne @) — der QR-Code öffnet den Bot direkt in Telegram, wenn gescannt.
                            </p>
                            <div style="display:flex; gap:1rem; align-items:center; flex-wrap:wrap;">
                                <div id="telegram-qr-box" style="background:#ffffff; padding:8px; border-radius:8px; min-width:96px; min-height:96px;"></div>
                                <div style="flex:1; min-width:220px;">
                                    <div style="display:flex; gap:0.5rem; margin-bottom:0.5rem;">
                                        <input type="text" id="tg-bot-username-input" class="input-text" value="${escapeHtml(tgUsername)}" placeholder="z. B. MyHermesBot (ohne @)" style="flex:1;" data-on-keydown="if(event.key==='Enter') saveTelegramUsername()">
                                        <button class="btn-send" style="padding:0.4rem 1rem; font-size:0.78rem;" data-on-click="saveTelegramUsername()">💾 Speichern</button>
                                    </div>
                                    <div id="telegram-link-row" style="display:none;">
                                        <code id="telegram-tme-link" style="font-size:0.8rem; color:#38bdf8;"></code>
                                        <button class="btn-outline" style="font-size:0.7rem; padding:2px 8px;" data-on-click="copyToClipboard(document.getElementById('telegram-tme-link').innerText)">Kopieren</button>
                                    </div>
                                </div>
                            </div>
                        </div>
                    `;
                } else if (tab === 'slack') {
                    // Phase 3: Signing Secret for Events-API signature verification
                    let slackSecret = '';
                    try {
                        const cfgRes = await fetch(`${API_BASE}/api/config`);
                        const cfg = await cfgRes.json();
                        slackSecret = cfg['slack.signing_secret'] || '';
                    } catch {}
                    extraSection = `
                        <div class="card" style="margin-top:0.75rem;">
                            <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.35rem;">🔐 Slack Signing Secret</div>
                            <p style="font-size:0.78rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.5rem;">
                                Required for Events-API signature verification (Slack API Keys page). The Bot-Token above is used as the xoxb- token for sending messages.<br>
                                <strong>Note:</strong> For Slack to deliver events, point your app's Request URL at this gateway's <code>/api/platforms/slack/events</code> endpoint.
                            </p>
                            <div style="display:flex; gap:0.5rem;">
                                <input type="password" id="slack-signing-secret-input" class="input-text" value="${escapeHtml(slackSecret)}" placeholder="Enter Signing Secret here..." style="flex:1;">
                                <button class="btn-send" style="padding:0.4rem 1rem;" data-on-click="saveSlackSigningSecret()">💾 Save</button>
                            </div>
                        </div>
                    `;
                }

                let allowLiveSteer = true;
                try {
                    const cfgAll = window.__configCache || await (await fetch(`${API_BASE}/api/config`)).json();
                    const rawSteer = cfgAll[`messaging.${tab}.allow_live_steer`];
                    allowLiveSteer = rawSteer !== 'false' && rawSteer !== false;
                } catch {}

                body.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">${escapeHtml(p.name)} Gateway</h1>
                                <p class="page-desc">Steuere Rainbow Hermes von unterwegs direkt über ${escapeHtml(p.name)}.</p>
                            </div>
                            <span class="badge-status" style="display:flex; align-items:center; gap:0.4rem;">
                                <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:${statusDot};"></span>
                                <span>${statusText}</span>
                            </span>
                        </div>
                    </div>

                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">Hintergrund-Daemon Ausführung</div>
                                <div class="card-hint">Empfängt und beantwortet eingehende Nachrichten autonom.</div>
                            </div>
                            <label class="switch"><input type="checkbox" ${isRunning ? 'checked' : ''} data-msg-tab="${escPanelsAttr(tab)}" data-on-change="toggleMessagingDaemon(this.dataset.msgTab, this.checked)"><span class="slider"></span></label>
                        </div>
                        ${tab !== 'webhooks' ? `
                        <div class="card-row" style="margin-top:0.6rem; padding-top:0.6rem; border-top:1px solid var(--border);">
                            <div class="card-info">
                                <div class="card-label">Live-Steering (<code>/steer</code>, <code>/steer!</code>, <code>!</code>)</div>
                                <div class="card-hint">Erlaubt autorisierten Nutzern, laufende Agent-Turns über ${escapeHtml(p.name)} live umzulenken oder zu unterbrechen.</div>
                            </div>
                            <label class="switch"><input type="checkbox" ${allowLiveSteer ? 'checked' : ''} data-config-key="messaging.${escPanelsAttr(tab)}.allow_live_steer" data-on-change="saveConfigField(this.dataset.configKey, this.checked ? 'true' : 'false')"><span class="slider"></span></label>
                        </div>` : ''}
                    </div>

                    <div class="card">
                        <div style="margin-bottom:0.75rem;">
                            <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem; font-weight:600;">Bot-Token / API-Schlüssel</label>
                            <div style="display:flex; gap:0.5rem;">
                                <input type="password" id="msg-token-input" class="input-text" placeholder="${tokenPlaceholder}" style="flex:1;">
                                <button class="btn-send" style="padding:0.4rem 1rem;" data-msg-tab="${escPanelsAttr(tab)}" data-on-click="saveMessagingToken(this.dataset.msgTab)">💾 Speichern</button>
                            </div>
                        </div>
                        <div>
                            <label style="font-size:0.75rem; color:var(--text-secondary); display:block; margin-bottom:0.25rem; font-weight:600;">Zugelassene Benutzer-IDs (Allowlist, Komma-getrennt)</label>
                            <div style="display:flex; gap:0.5rem;">
                                <input type="text" id="msg-allowlist-input" class="input-text" value="${escapeHtml((p.allowlist || []).join(', '))}" placeholder="z. B. 12345678, @mein_username" style="flex:1;">
                                <button class="btn-outline" style="padding:0.4rem 1rem;" data-msg-tab="${escPanelsAttr(tab)}" data-on-click="saveMessagingAllowlist(this.dataset.msgTab)">Aktualisieren</button>
                            </div>
                        </div>
                    </div>

                    ${extraSection}

                    <!-- WP-8.2b: Pairing-Freigaben (DM-Zugang) gegen /api/pairing/* + SQLite -->
                    <div class="card" style="margin-top:0.75rem;">
                        <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.35rem;">🤝 Pairing-Freigaben (DM-Zugang)</div>
                        <p style="font-size:0.78rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.6rem;">
                            Neue Nutzer erhalten einen 6–8-stelligen Code per DM und müssen hier freigegeben werden (Gültigkeit: 15 Min. für Bot-DMs / 1 h für CLI-Codes).
                        </p>
                        <div id="pairing-pending-list" style="margin-bottom:0.6rem;">Lade Pending-Codes...</div>
                        <div style="display:flex; gap:0.5rem; flex-wrap:wrap; align-items:center;">
                            <select class="input-select" id="pairing-platform-select" style="width:auto;">
                                <option value="telegram" ${tab === 'telegram' ? 'selected' : ''}>Telegram</option>
                                <option value="discord" ${tab === 'discord' ? 'selected' : ''}>Discord</option>
                                <option value="slack" ${tab === 'slack' ? 'selected' : ''}>Slack</option>
                            </select>
                            <input type="text" class="input-text" id="pairing-code-input" placeholder="Code (6–8 Zeichen)" maxlength="8" style="width:170px; font-family:monospace;" data-on-keydown="if(event.key==='Enter') approvePairing()">
                            <button class="btn-send" style="padding:0.4rem 1rem; font-size:0.78rem;" data-on-click="approvePairing()">✔ Freigeben</button>
                        </div>
                        <div id="pairing-approved-list" style="margin-top:0.75rem;"></div>
                    </div>
                `;
                // WP-8.2b: Dynamische Nachladung (Pairing + Telegram-QR).
                loadPairingLists();
                if (tab === 'telegram') renderTelegramQr();
                // WP-8.3a: Webhooks Route-CRUD + Event-Log nachladen.
                if (tab === 'webhooks') loadWebhookPanels();
            } catch (err) {
                body.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function toggleMessagingDaemon(id, running) {
            showButterbarNotice(`Daemon ${id} wird ${running ? 'gestartet' : 'angehalten'}...`);
            try {
                await fetch(`${API_BASE}/api/messaging/toggle`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, running })
                });
                showButterbarNotice(`✔ Daemon ${id} ${running ? 'aktiviert' : 'gestoppt'}`);
                renderMessaging(id);
            } catch {
                showButterbarNotice(`Fehler beim Daemon-Status-Wechsel`);
            }
        }

        async function saveMessagingToken(id) {
            const token = document.getElementById("msg-token-input").value.trim();
            if (!token) return;
            showButterbarNotice(`Speichere Token für ${id}...`);
            try {
                await fetch(`${API_BASE}/api/messaging/save`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, token, allowlist: null })
                });
                showButterbarNotice(`✔ Token für ${id} gespeichert!`);
                renderMessaging(id);
            } catch {
                showButterbarNotice(`Fehler beim Speichern`);
            }
        }

        async function saveMessagingAllowlist(id) {
            const raw = document.getElementById("msg-allowlist-input").value.trim();
            const allowlist = raw.split(',').map(s => s.trim()).filter(Boolean);
            showButterbarNotice(`Aktualisiere Allowlist für ${id}...`);
            try {
                await fetch(`${API_BASE}/api/messaging/save`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, token: null, allowlist })
                });
                showButterbarNotice(`✔ Allowlist für ${id} aktualisiert!`);
                renderMessaging(id);
            } catch {
                showButterbarNotice(`Fehler beim Speichern`);
            }
        }

        // Phase 3: Slack Signing Secret (Events-API-Signaturverifikation) via generischer Config-Route
        async function saveSlackSigningSecret() {
            const secret = document.getElementById("slack-signing-secret-input").value.trim();
            if (!secret) return;
            showButterbarNotice(`Speichere Slack Signing Secret...`);
            try {
                await fetch(`${API_BASE}/api/config`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ key: 'slack.signing_secret', value: secret })
                });
                showButterbarNotice(`✔ Slack Signing Secret gespeichert!`);
            } catch {
                showButterbarNotice(`Fehler beim Speichern des Signing Secrets`);
            }
        }

        /* ── WP-8.2b: Pairing-Freigaben gegen /api/pairing/* ─────────────────── */
        async function loadPairingLists() {
            const pendingEl = document.getElementById("pairing-pending-list");
            const approvedEl = document.getElementById("pairing-approved-list");
            if (!pendingEl || !approvedEl) return;
            try {
                const [pRes, aRes] = await Promise.all([
                    fetch(`${API_BASE}/api/pairing/pending`),
                    fetch(`${API_BASE}/api/pairing/approved`)
                ]);
                const pData = await pRes.json();
                const aData = await aRes.json();
                const pending = (pData && pData.pending) || [];
                const approved = (aData && aData.approved) || [];

                if (pending.length === 0) {
                    pendingEl.innerHTML = `<div style="font-size:0.78rem; color:var(--text-secondary);">Keine ausstehenden Pairing-Codes.</div>`;
                } else {
                    const nowSecs = Date.now() / 1000;
                    pendingEl.innerHTML = pending.map(e => {
                        const ttlMin = Math.max(0, Math.round(((e.expires_at || 0) - nowSecs) / 60));
                        const codeStr = e.code ? String(e.code) : '';
                        const quickBtn = codeStr
                            ? `<button class="btn-send" style="padding:2px 10px; font-size:0.72rem;" data-pair-platform="${escapeHtml(e.platform || '')}" data-pair-code="${escapeHtml(codeStr)}" data-on-click="approvePairing(this.dataset.pairPlatform, this.dataset.pairCode)">✔ Freigeben (${escapeHtml(codeStr)})</button>`
                            : '';
                        return `
                            <div class="vault-card" style="padding:0.5rem;">
                                <div style="display:flex; align-items:center; gap:0.75rem; flex-wrap:wrap;">
                                    <span class="vault-kind-badge vault-kind-login">${escapeHtml(e.platform || '?')}</span>
                                    <div style="flex:1; min-width:140px;">
                                        <div style="font-weight:600; font-size:0.82rem; color:var(--text-primary);">${escapeHtml(e.user_name || 'Unbekannter Nutzer')} <code style="font-size:0.72rem; color:#94a3b8;">(${escapeHtml(String(e.user_id))})</code></div>
                                        <div style="font-size:0.72rem; color:var(--text-secondary);">Code läuft in ~${ttlMin} min ab${codeStr ? '' : ' — Code wird dem Nutzer per DM angezeigt'}.</div>
                                    </div>
                                    ${quickBtn}
                                </div>
                            </div>`;
                    }).join('');
                }

                if (approved.length === 0) {
                    approvedEl.innerHTML = `<div style="font-size:0.78rem; color:var(--text-secondary);">Noch keine freigegebenen Nutzer.</div>`;
                } else {
                    approvedEl.innerHTML = `
                        <div style="font-size:0.72rem; font-weight:700; text-transform:uppercase; color:var(--text-secondary); margin-bottom:0.35rem;">Freigegeben</div>
                        ${approved.map(e => `
                            <div class="vault-card" style="padding:0.45rem;">
                                <div style="display:flex; align-items:center; gap:0.75rem; flex-wrap:wrap;">
                                    <span class="vault-kind-badge vault-kind-address">${escapeHtml(e.platform || '?')}</span>
                                    <div style="flex:1; min-width:140px;">
                                        <div style="font-weight:600; font-size:0.82rem; color:var(--text-primary);">${escapeHtml(e.user_name || 'Unbekannter Nutzer')} <code style="font-size:0.72rem; color:#94a3b8;">(${escapeHtml(String(e.user_id))})</code></div>
                                    </div>
                                    <button class="btn-outline" style="padding:2px 8px; font-size:0.7rem; color:var(--danger);" data-revoke-platform="${escapeHtml(e.platform)}" data-revoke-user="${escapeHtml(String(e.user_id))}" data-on-click="revokePairing(this.dataset.revokePlatform, this.dataset.revokeUser)">✕ Widerrufen</button>
                                </div>
                            </div>`).join('')}
                    `;
                }
            } catch (err) {
                pendingEl.innerHTML = `<div style="font-size:0.78rem; color:var(--danger);">Pairing-Status nicht ladbar: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function approvePairing(platformOverride, codeOverride) {
            const platformSel = document.getElementById("pairing-platform-select");
            const codeInput = document.getElementById("pairing-code-input");
            const platform = String(platformOverride || (platformSel ? platformSel.value : '')).trim();
            const code = String(codeOverride || (codeInput ? codeInput.value : '')).trim().toUpperCase();
            if (code.length < 6 || code.length > 8) { showButterbarNotice("⚠ Code muss 6 bis 8 Zeichen lang sein."); return; }
            try {
                const res = await fetch(`${API_BASE}/api/pairing/approve`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ platform, code }) });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`✔ Freigegeben: ${data.user && data.user.user_name ? data.user.user_name : data.user && data.user.user_id}`);
                    if (codeInput && !codeOverride) codeInput.value = '';
                    loadPairingLists();
                } else {
                    showButterbarNotice("⚠ " + (data.error || "Freigabe fehlgeschlagen."));
                }
            } catch (err) {
                showButterbarNotice("⚠ Freigabe fehlgeschlagen: " + err.message);
            }
        }

        async function revokePairing(platform, userId) {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Nutzer ${userId} (${platform}) wirklich entziehen?`, { title: 'Freigabe entziehen', okLabel: 'Entziehen', danger: true }))) return;
            try {
                const res = await fetch(`${API_BASE}/api/pairing/revoke`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ platform, user_id: userId }) });
                const data = await res.json();
                showButterbarNotice(data.revoked ? `✔ Entzogen: ${userId}` : "⚠ Nutzer nicht in der Approved-Liste gefunden.");
                loadPairingLists();
            } catch (err) {
                showButterbarNotice("⚠ Entzug fehlgeschlagen: " + err.message);
            }
        }

        /* ── WP-8.2b: Telegram QR-Onboarding (client-seitig, qrcode-generator) ── */
        async function saveTelegramUsername() {
            const input = document.getElementById("tg-bot-username-input");
            if (!input) return;
            const username = input.value.trim().replace(/^@/, '');
            try {
                await fetch(`${API_BASE}/api/config`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: 'telegram.bot_username', value: username }) });
                showButterbarNotice(username ? `✔ Bot-Benutzername gespeichert: ${username}` : "✔ Bot-Benutzername entfernt.");
            } catch (err) {
                showButterbarNotice("⚠ Speichern fehlgeschlagen: " + err.message);
            }
            renderTelegramQr();
        }

        function renderTelegramQr() {
            const box = document.getElementById("telegram-qr-box");
            if (!box) return;
            const nameInput = document.getElementById("tg-bot-username-input");
            const username = (nameInput ? nameInput.value : '').trim().replace(/^@/, '');
            const linkRow = document.getElementById("telegram-link-row");
            const linkEl = document.getElementById("telegram-tme-link");
            if (!username || !window.qrcode) {
                box.innerHTML = `<div style="color:#64748b; font-size:0.7rem; padding:12px;">—</div>`;
                if (linkRow) linkRow.style.display = 'none';
                return;
            }
            const link = `https://t.me/${username}`;
            try {
                // qrcode-generator (Kazuhiko Arase): Version nach Datenlänge, EC-Level M.
                const len = link.length;
                const typeNumber = len <= 14 ? 1 : len <= 26 ? 2 : len <= 42 ? 3 : 4;
                const qr = window.qrcode(typeNumber, 'M');
                qr.addData(link);
                qr.make();
                box.innerHTML = qr.createImgTag(4, 8, link);
            } catch (e) {
                box.innerHTML = `<div style="color:#b91c1c; font-size:0.7rem; padding:8px;">QR-Fehler: ${escapeHtml(e.message)}</div>`;
            }
            if (linkEl) linkEl.textContent = link;
            if (linkRow) linkRow.style.display = '';
        }

        async function sendWebhookTest() {
            showButterbarNotice("Sende Webhook Test-Payload...");
            try {
                const res = await fetch(`${API_BASE}/api/chat`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        session_id: "webhook_test",
                        prompt: "Gib eine kurze 1-zeilige Bestätigung: 'Webhook-Verbindung zu Rainbow Hermes steht!'"
                    })
                });
                const data = await res.json();
                showButterbarNotice(`✔ Antwort erhalten: "${(data.response || '').trim()}"`);
            } catch (e) {
                showButterbarNotice(`Fehler beim Webhook-Test`);
            }
        }

        /* ── WP-8.3a: Webhooks Route-CRUD + Event-Log + Outbound-Test gegen /api/webhooks/* ── */
        async function loadWebhookPanels() {
            const routesBox = document.getElementById("wh-routes-list");
            const eventsBox = document.getElementById("wh-events-log");
            if (!routesBox && !eventsBox) return; // Tab gerade nicht gerendert.
            try {
                const res = await fetch(`${API_BASE}/api/webhooks/routes`);
                const data = await res.json();
                const routes = (data.ok ? data.routes : null) || [];
                if (routesBox) {
                    routesBox.innerHTML = routes.length === 0
                        ? `<div style="color:var(--text-secondary); font-size:0.75rem; padding:0.4rem;">Keine Inbound-Routen konfiguriert — unten anlegen.</div>`
                        : routes.map(r => `
                            <div class="card-row" style="border-bottom:1px solid var(--border);">
                                <div class="card-info">
                                    <div class="card-label"><code>${escapeHtml(r.name)}</code></div>
                                    <div class="card-hint">${r.insecure_no_auth ? '⚠ INSECURE_NO_AUTH (Validierung deaktiviert — nur für Tests)' : (r.has_secret ? 'Signaturprüfung aktiv' : 'Ohne Secret')}</div>
                                </div>
                                <button class="btn-outline" style="color:var(--danger); font-size:0.7rem; padding:2px 8px;" data-route-name="${escPanelsAttr(r.name)}" data-on-click="deleteWebhookRoute(this.dataset.routeName)">🗑 Löschen</button>
                            </div>`).join('');
                }
            } catch (err) {
                if (routesBox) routesBox.innerHTML = `<div style="color:var(--danger); font-size:0.75rem;">Routen laden fehlgeschlagen: ${escapeHtml(err.message)}</div>`;
            }
            try {
                const res2 = await fetch(`${API_BASE}/api/webhooks/events`);
                const data2 = await res2.json();
                const events = (data2.ok ? data2.events : null) || [];
                if (eventsBox) {
                    eventsBox.innerHTML = events.length === 0
                        ? `<div style="color:var(--text-secondary); font-size:0.75rem; padding:0.4rem;">Noch keine akzeptierten Deliveries im Ring-Buffer.</div>`
                        : [...events].reverse().slice(0, 12).map(e => {
                            const evName = e.event == null ? '' : (typeof e.event === 'string' ? e.event : JSON.stringify(e.event));
                            const pl = JSON.stringify(e.payload ?? {});
                            return `<div style="display:flex; gap:0.5rem; font-size:0.72rem; padding:3px 0; border-bottom:1px dashed var(--border); align-items:center;">
                                <code style="color:#38bdf8;">${escapeHtml(e.route)}</code>
                                <span>${escapeHtml(evName || '-')}</span>
                                <span style="color:var(--text-secondary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(pl)}">${escapeHtml(pl.slice(0, 80))}</span>
                            </div>`;
                        }).join('');
                }
            } catch (err) {
                if (eventsBox) eventsBox.innerHTML = `<div style="color:var(--danger); font-size:0.75rem;">Event-Log laden fehlgeschlagen: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function saveWebhookRoute() {
            const nameInput = document.getElementById("wh-route-name-input");
            const secretInput = document.getElementById("wh-route-secret-input");
            if (!nameInput || !secretInput) return;
            const name = nameInput.value.trim();
            const secret = secretInput.value.trim();
            if (!name || !secret) { showButterbarNotice("⚠ Route-Name und Secret sind erforderlich."); return; }
            try {
                const res = await fetch(`${API_BASE}/api/webhooks/routes`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, secret })
                });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`✔ Webhook-Route "${name}" gespeichert.`);
                    secretInput.value = '';
                    loadWebhookPanels();
                } else {
                    showButterbarNotice(`⚠ Route nicht gespeichert: ${data.error || 'unbekannter Fehler'}`);
                }
            } catch (err) {
                showButterbarNotice(`Fehler beim Speichern der Route: ${err.message}`);
            }
        }

        async function deleteWebhookRoute(name) {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Webhook-Route "${name}" wirklich löschen?`, { title: 'Webhook-Route löschen', okLabel: 'Löschen', danger: true }))) return;
            try {
                const res = await fetch(`${API_BASE}/api/webhooks/routes/${encodeURIComponent(name)}`, { method: 'DELETE' });
                const data = await res.json();
                showButterbarNotice(data.ok ? `✔ Route "${name}" gelöscht.` : `⚠ Löschen fehlgeschlagen: ${data.error || '?'}`);
                loadWebhookPanels();
            } catch (err) {
                showButterbarNotice(`Fehler beim Löschen der Route: ${err.message}`);
            }
        }

        async function sendOutboundTest() {
            const eventInput = document.getElementById("wh-outbound-event-input");
            const payloadBox = document.getElementById("wh-outbound-payload-input");
            if (!eventInput) return;
            const eventName = eventInput.value.trim();
            if (!eventName) { showButterbarNotice("⚠ Event-Name ist erforderlich."); return; }
            let payload = {};
            try { payload = JSON.parse(payloadBox ? payloadBox.value : '{}'); } catch (err) {
                showButterbarNotice(`⚠ Payload ist kein gültiges JSON: ${err.message}`); return;
            }
            try {
                const res = await fetch(`${API_BASE}/api/webhooks/outbound`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ event: eventName, ...payload })
                });
                const data = await res.json();
                showButterbarNotice(data.ok ? `✔ Event "${eventName}" in Outbound-Queue (Zustellung an abonnierte Ziele läuft asynchron).` : `⚠ Queue-Aufnahme fehlgeschlagen: ${JSON.stringify(data)}`);
            } catch (err) {
                showButterbarNotice(`Fehler beim Outbound-Test: ${err.message}`);
            }
        }

        /* ----------------------------------------------------------------------
           ARTIFACTS VIEWER & BROWSER CONTROLLER
           ---------------------------------------------------------------------- */
        let activeArtifactsList = [];
        let activeSandboxFilesList = [];
        let selectedArtifact = null;
        let selectedSandboxFile = null;

        function switchArtTab(tab) {
            document.querySelectorAll("#view-artifacts .nav-item").forEach(i => i.classList.remove("active"));
            const btn = document.getElementById("arttab-" + tab);
            if (btn) btn.classList.add("active");
            renderArtifacts(tab);
        }

        async function renderArtifacts(tab) {
            const body = document.getElementById("artifacts-body");
            const isSandboxTab = tab === 'sandbox';
            body.innerHTML = `
                <div class="page-header">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                        <div>
                            <h1 class="page-title">${isSandboxTab ? '🧪 Sandbox-Dateien (Sessions)' : '📦 Artefakte &amp; Berichte'}</h1>
                            <p class="page-desc">${isSandboxTab
                                ? 'Isolierte Arbeitsdateien aus <code>/sandbox</code> deiner Sessions. Bleiben bewusst von den dauerhaften Artefakten getrennt — per Klick prüfen, herunterladen, als Artefakt speichern oder ins Projekt übernehmen.'
                                : 'Durchsuche, öffne und verwalte vom Agenten generierte Berichte, HTML-Dashboards, Bilder und Dateien.'}</p>
                        </div>
                        <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                            <span class="badge-status" id="art-count-badge">Lade...</span>
                            <button type="button" class="btn-outline" style="font-size:0.76rem; padding:0.35rem 0.7rem;" data-on-click="reloadActiveArtifactsView()" title="Liste neu laden">↻ Aktualisieren</button>
                            ${isSandboxTab ? '' : `<button type="button" class="btn-outline" id="btn-clear-all-artifacts" style="font-size:0.76rem; padding:0.35rem 0.75rem; border-color:#ef4444; color:#f87171;" data-on-click="clearAllArtifacts()" title="Alle Artefakte und Vorschauen löschen">🗑️ Alle Artefakte löschen</button>`}
                        </div>
                    </div>
                </div>

                <div style="margin-bottom:0.75rem;">
                    <input type="text" class="input-text" id="artifacts-search-input" placeholder="${isSandboxTab ? '🔍 Sandbox-Dateien nach Name, Pfad oder Session durchsuchen...' : '🔍 Artefakte nach Name, Typ oder Session durchsuchen...'}" data-on-input="filterArtifacts(this.value)" style="width:100%;">
                </div>

                <div style="display:grid; grid-template-columns:330px 1fr; gap:1rem; height:calc(100vh - 240px); overflow:hidden;">
                    <!-- Linke Spalte: Dateiliste -->
                    <div id="artifacts-file-list" style="overflow-y:auto; background:var(--bg-sidebar); border:1px solid var(--border); border-radius:8px; padding:0.5rem; display:flex; flex-direction:column; gap:0.4rem;">
                        <div style="color:var(--text-secondary); font-size:0.8rem; padding:1rem; text-align:center;">Lade Dateien...</div>
                    </div>
                    <!-- Rechte Spalte: Live-Vorschau -->
                    <div id="artifacts-preview-pane" style="overflow-y:auto; background:var(--bg-main); border:1px solid var(--border); border-radius:8px; padding:1.25rem; display:flex; flex-direction:column;">
                        <div style="color:var(--text-secondary); font-size:0.85rem; margin:auto; text-align:center;">
                            ${isSandboxTab ? 'Wähle links eine Sandbox-Datei aus, um sie isoliert anzuzeigen oder zu übernehmen.' : 'Wähle links ein Artefakt aus, um die Vorschau anzuzeigen.'}
                        </div>
                    </div>
                </div>
            `;
            loadArtifactsData(tab);
        }

        async function loadArtifactsData(filterKind) {
            try {
                const [artRes, sbRes] = await Promise.allSettled([
                    fetch(`${API_BASE}/api/artifacts/list`, { cache: 'no-store' }).then(r => r.json()),
                    fetch(`${API_BASE}/api/artifacts/sandbox-files`, { cache: 'no-store' }).then(r => r.json()),
                ]);
                activeArtifactsList = (artRes.status === 'fulfilled' && artRes.value && Array.isArray(artRes.value.artifacts))
                    ? artRes.value.artifacts
                    : [];
                activeSandboxFilesList = (sbRes.status === 'fulfilled' && sbRes.value && Array.isArray(sbRes.value.files))
                    ? sbRes.value.files
                    : [];

                const countBadge = document.getElementById("art-count-badge");
                if (countBadge) {
                    countBadge.innerText = filterKind === 'sandbox'
                        ? `${activeSandboxFilesList.length} Sandbox-Dateien`
                        : `${activeArtifactsList.length} Artefakte gefunden`;
                }
                const clearBtn = document.getElementById("btn-clear-all-artifacts");
                if (clearBtn) {
                    clearBtn.disabled = activeArtifactsList.length === 0;
                    clearBtn.style.opacity = activeArtifactsList.length === 0 ? '0.45' : '1';
                }
                if (window.HermesArtifacts) {
                    window.HermesArtifacts.updateArtifactSidebarCounts(activeArtifactsList, activeSandboxFilesList.length);
                }

                const curSearch = document.getElementById("artifacts-search-input")?.value || '';
                renderArtifactsListItems(filterKind, curSearch);
            } catch (err) {
                const listEl = document.getElementById("artifacts-file-list");
                if (listEl) listEl.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler: ${escapeHtml(err.message)}</div>`;
            }
        }

        function renderSandboxFilesTabItems(query = '') {
            const listEl = document.getElementById("artifacts-file-list");
            if (!listEl) return;
            let filtered = activeSandboxFilesList;
            if (query) {
                const q = query.toLowerCase();
                filtered = filtered.filter(f =>
                    (f.name || '').toLowerCase().includes(q)
                    || (f.rel_path || '').toLowerCase().includes(q)
                    || (f.session_title || '').toLowerCase().includes(q)
                    || (f.session_id || '').toLowerCase().includes(q)
                );
            }
            if (filtered.length === 0) {
                listEl.innerHTML = `<div style="color:var(--text-secondary); font-size:0.78rem; padding:1.5rem; text-align:center;">Keine Sandbox-Dateien vorhanden.</div>`;
                const pane = document.getElementById("artifacts-preview-pane");
                if (pane) {
                    pane.innerHTML = `<div style="color:var(--text-secondary); font-size:0.85rem; margin:auto; text-align:center;">Aktuell liegen keine Dateien in <code>/sandbox</code> deiner Sessions. Dateien, die der Agent im Sandbox-Modus erstellt, erscheinen hier.</div>`;
                }
                return;
            }
            listEl.innerHTML = filtered.map((f, idx) => {
                const key = `${f.session_id}::${f.rel_path}`;
                const isSelected = selectedSandboxFile && `${selectedSandboxFile.session_id}::${selectedSandboxFile.rel_path}` === key;
                const sz = f.size >= 1024 ? `${Math.round(f.size / 1024)} KB` : `${f.size} B`;
                const modStr = f.mtime_ms ? new Date(f.mtime_ms).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
                const ico = ['html', 'htm'].includes(f.ext) ? '🌐' : (f.ext === 'svg' ? '🎨' : (['md', 'markdown'].includes(f.ext) ? '📝' : '🧪'));
                return `
                    <div class="card" data-sb-idx="${idx}" data-sb-sid="${escapeHtml(f.session_id)}" data-sb-rel="${escapeHtml(f.rel_path)}" style="padding:0.6rem 0.65rem; margin-bottom:0; cursor:pointer; background:${isSelected ? 'rgba(34,211,238,0.12)' : 'var(--bg-card)'}; border-color:${isSelected ? '#22d3ee' : 'var(--border)'}; transition:all 0.15s ease;" data-on-click="selectSandboxArtifactItem(this.dataset.sbSid, this.dataset.sbRel)">
                        <div style="display:flex; align-items:center; justify-content:space-between; gap:0.4rem; margin-bottom:0.2rem;">
                            <div style="display:flex; align-items:center; gap:0.4rem; min-width:0; flex:1;">
                                <span>${ico}</span>
                                <strong style="font-size:0.82rem; color:var(--text-primary); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;" title="${escapeHtml(f.virtual_path || f.rel_path)}">${escapeHtml(f.name)}</strong>
                            </div>
                            <button type="button" class="btn-outline" data-sb-sid="${escapeHtml(f.session_id)}" data-sb-rel="${escapeHtml(f.rel_path)}" style="border:none; padding:2px 5px; font-size:0.72rem; color:#94a3b8; flex-shrink:0;" data-on-click="event.stopPropagation(); deleteSandboxFileFromArtifacts(this.dataset.sbSid, this.dataset.sbRel)" title="Sandbox-Datei löschen">🗑️</button>
                        </div>
                        <div style="display:flex; justify-content:space-between; font-size:0.7rem; color:var(--text-secondary); gap:0.4rem;">
                            <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${sz} · 💬 ${escapeHtml(f.session_title || f.session_id)}</span>
                            <span style="white-space:nowrap;">${escapeHtml(modStr)}</span>
                        </div>
                    </div>
                `;
            }).join('');
            if (!selectedSandboxFile || !filtered.some(f => f.session_id === selectedSandboxFile.session_id && f.rel_path === selectedSandboxFile.rel_path)) {
                void selectSandboxArtifactItem(filtered[0].session_id, filtered[0].rel_path);
            }
        }

        async function deleteSandboxFileFromArtifacts(sessionId, relPath) {
            if (!window.HermesArtifacts || typeof window.HermesArtifacts.deleteSandboxFile !== 'function') return;
            const deleted = await window.HermesArtifacts.deleteSandboxFile(relPath, sessionId);
            if (deleted) {
                selectedSandboxFile = null;
                loadArtifactsData('sandbox');
            }
        }

        async function selectSandboxArtifactItem(sessionId, relPath) {
            const item = activeSandboxFilesList.find(f => f.session_id === sessionId && f.rel_path === relPath);
            if (!item) return;
            selectedSandboxFile = item;
            const curSearch = document.getElementById("artifacts-search-input")?.value || '';
            const listEl = document.getElementById("artifacts-file-list");
            if (listEl) {
                listEl.querySelectorAll('.card[data-sb-sid]').forEach(el => {
                    const hit = el.dataset.sbSid === sessionId && el.dataset.sbRel === relPath;
                    el.style.background = hit ? 'rgba(34,211,238,0.12)' : 'var(--bg-card)';
                    el.style.borderColor = hit ? '#22d3ee' : 'var(--border)';
                });
            }
            const pane = document.getElementById("artifacts-preview-pane");
            if (!pane) return;
            const vPath = item.virtual_path || `/sandbox/${item.rel_path}`;
            const sz = item.size >= 1024 ? `${Math.round(item.size / 1024)} KB` : `${item.size} B`;
            let bodyHtml = `<div style="color:var(--text-secondary); font-size:0.82rem;">Binärdatei (${escapeHtml(item.ext || 'bin')}, ${sz}). Über „⬇️ Herunterladen“ oder „📌 In Artefakte übernehmen“ sichern.</div>`;
            let loadedHtmlContent = null;
            if (item.previewable) {
                try {
                    const res = await fetch(`${API_BASE}/api/files/read?path=${encodeURIComponent(vPath)}&session_id=${encodeURIComponent(sessionId)}`);
                    const data = await res.json();
                    if (data && data.ok && typeof data.content === 'string') {
                        const content = data.content;
                        if (['html', 'htm'].includes(item.ext)) {
                            loadedHtmlContent = content;
                            bodyHtml = `
                                <iframe id="artifacts-sandbox-html-frame" sandbox="allow-scripts" style="width:100%; height:440px; border:1px solid var(--border); border-radius:8px; background:#ffffff; margin-bottom:0.75rem;"></iframe>
                                <details style="font-size:0.75rem; color:var(--text-secondary);">
                                    <summary style="cursor:pointer;">HTML Source anzeigen</summary>
                                    <pre style="white-space:pre-wrap; background:var(--bg-input); padding:0.75rem; border-radius:6px; border:1px solid var(--border); overflow:auto;">${escapeHtml(content)}</pre>
                                </details>
                            `;
                        } else if (item.ext === 'svg') {
                            const safeSvg = (typeof DOMPurify !== 'undefined')
                                ? DOMPurify.sanitize(content, { USE_PROFILES: { svg: true, svgFilters: true }, ALLOW_DATA_ATTR: false })
                                : '<div style="color:#ef4444;">DOMPurify fehlt — SVG blockiert.</div>';
                            bodyHtml = `<div style="text-align:center; padding:1rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">${safeSvg}</div>`;
                        } else if (['md', 'markdown'].includes(item.ext) && typeof renderMarkdown === 'function') {
                            bodyHtml = `<div class="md-content" style="line-height:1.6; font-size:0.86rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; padding:1rem;">${renderMarkdown(content)}</div>`;
                        } else {
                            let codeHtml = escapeHtml(content);
                            if (typeof hljs !== 'undefined') {
                                try { codeHtml = hljs.highlightAuto(content).value; } catch (_) {}
                            }
                            bodyHtml = `<pre style="white-space:pre-wrap; font-family:'JetBrains Mono', Consolas, monospace; font-size:0.8rem; background:var(--bg-input); padding:1rem; border-radius:6px; border:1px solid var(--border); line-height:1.45; overflow-x:auto;"><code>${codeHtml}</code></pre>`;
                        }
                    }
                } catch (_) {}
            }
            pane.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:1rem; padding-bottom:0.75rem; border-bottom:1px solid var(--border); flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <div style="font-size:1.05rem; font-weight:700; color:var(--text-primary); margin-bottom:0.2rem;">🧪 ${escapeHtml(item.name)}</div>
                        <div style="font-family:monospace; font-size:0.74rem; color:#22d3ee; word-break:break-all;">${escapeHtml(vPath)} · ${sz}</div>
                    </div>
                    <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                        <button type="button" class="btn-outline" style="font-size:0.73rem; padding:4px 8px;" data-sb-sid="${escapeHtml(sessionId)}" data-on-click="window.HermesArtifacts.jumpToSession(this.dataset.sbSid)">💬 ${escapeHtml(item.session_title || sessionId)}</button>
                        <button type="button" class="btn-send" style="font-size:0.73rem; padding:4px 10px;" data-sb-sid="${escapeHtml(sessionId)}" data-sb-rel="${escapeHtml(relPath)}" data-sb-name="${escapeHtml(item.name)}" data-on-click="window.HermesArtifacts.saveSandboxFileToArtifact(this.dataset.sbRel, this.dataset.sbName, this.dataset.sbSid)">📌 In Artefakte übernehmen</button>
                        <button type="button" class="btn-outline" style="font-size:0.73rem; padding:4px 8px; border-color:#38bdf8; color:#38bdf8;" data-sb-sid="${escapeHtml(sessionId)}" data-sb-rel="${escapeHtml(relPath)}" data-on-click="window.HermesArtifacts.promoteSandboxFile(this.dataset.sbRel, false, this.dataset.sbSid)">📂 In Projekt</button>
                        <button type="button" class="btn-outline" style="font-size:0.73rem; padding:4px 8px;" data-sb-sid="${escapeHtml(sessionId)}" data-sb-vpath="${escapeHtml(vPath)}" data-sb-name="${escapeHtml(item.name)}" data-on-click="window.HermesArtifacts.downloadSandboxFile(this.dataset.sbVpath, this.dataset.sbName, this.dataset.sbSid)">⬇️ Download</button>
                        ${item.previewable ? `<button type="button" class="btn-outline" style="font-size:0.73rem; padding:4px 8px;" data-sb-sid="${escapeHtml(sessionId)}" data-sb-vpath="${escapeHtml(vPath)}" data-sb-name="${escapeHtml(item.name)}" data-on-click="window.HermesArtifacts.openRawInSidePreview({ url: this.dataset.sbVpath, title: this.dataset.sbName, sessionId: this.dataset.sbSid })">🖥️ Side-Preview</button>` : ''}
                        <button type="button" class="btn-outline" style="font-size:0.73rem; padding:4px 8px; color:var(--danger);" data-sb-sid="${escapeHtml(sessionId)}" data-sb-rel="${escapeHtml(relPath)}" data-on-click="deleteSandboxFileFromArtifacts(this.dataset.sbSid, this.dataset.sbRel)">🗑️ Löschen</button>
                    </div>
                </div>
                ${bodyHtml}
            `;
            if (loadedHtmlContent !== null && window.HermesArtifacts && typeof window.HermesArtifacts.mountSandboxedHtmlFrame === 'function') {
                const ifr = document.getElementById('artifacts-sandbox-html-frame');
                if (ifr) void window.HermesArtifacts.mountSandboxedHtmlFrame(ifr, loadedHtmlContent);
            }
            void curSearch;
        }

        function renderArtifactsListItems(filterKind, query = '') {
            if (filterKind === 'sandbox') {
                renderSandboxFilesTabItems(query);
                return;
            }
            const listEl = document.getElementById("artifacts-file-list");
            if (!listEl) return;

            let filtered = activeArtifactsList;
            if (filterKind && filterKind !== 'all') {
                filtered = filtered.filter(a => a.kind === filterKind);
            }
            if (query) {
                const q = query.toLowerCase();
                filtered = filtered.filter(a =>
                    (a.name || '').toLowerCase().includes(q)
                    || (a.path || '').toLowerCase().includes(q)
                    || (a.session_title || '').toLowerCase().includes(q)
                );
            }

            if (filtered.length === 0) {
                listEl.innerHTML = `<div style="color:var(--text-secondary); font-size:0.78rem; padding:1.5rem; text-align:center;">Keine Artefakte vorhanden.</div>`;
                const pane = document.getElementById("artifacts-preview-pane");
                if (pane && activeArtifactsList.length === 0) {
                    pane.innerHTML = `<div style="color:var(--text-secondary); font-size:0.85rem; margin:auto; text-align:center;">Noch keine Artefakte vorhanden. Vom Agenten erstellte Berichte, HTML-Dashboards und Bilder erscheinen hier.</div>`;
                }
                return;
            }

            listEl.innerHTML = filtered.map(a => {
                const icon = a.kind === 'markdown' ? '📝' : (a.kind === 'code' ? '💻' : (a.kind === 'images' ? '🖼️' : (a.kind === 'documents' ? '📄' : (a.kind === 'links' ? '🔗' : '📁'))));
                const isSelected = selectedArtifact && (selectedArtifact.id === a.id || selectedArtifact.path === a.path);
                const srcLabel = a.session_title ? `💬 ${a.session_title}` : (a.source || '');

                return `
                    <div class="card" data-art-id="${escapeHtml(a.id)}" style="padding:0.6rem 0.65rem; margin-bottom:0; cursor:pointer; background:${isSelected ? 'rgba(56, 189, 248, 0.12)' : 'var(--bg-card)'}; border-color:${isSelected ? 'var(--accent)' : 'var(--border)'}; transition:all 0.15s ease;" data-on-click="selectArtifactById(this.dataset.artId)">
                        <div style="display:flex; align-items:center; justify-content:space-between; gap:0.4rem; margin-bottom:0.2rem;">
                            <div style="display:flex; align-items:center; gap:0.4rem; min-width:0; flex:1;">
                                <span>${icon}</span>
                                <strong style="font-size:0.82rem; color:var(--text-primary); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;" title="${escapeHtml(a.name)}">${escapeHtml(a.name)}</strong>
                            </div>
                            <button type="button" class="btn-outline" data-art-id="${escapeHtml(a.id)}" style="border:none; padding:2px 5px; font-size:0.72rem; color:#94a3b8; flex-shrink:0;" data-on-click="deleteArtifactById(this.dataset.artId, event)" title="Artefakt löschen">🗑️</button>
                        </div>
                        <div style="display:flex; justify-content:space-between; font-size:0.7rem; color:var(--text-secondary); gap:0.4rem;">
                            <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(a.size_formatted || '')}${srcLabel ? ' · ' + escapeHtml(srcLabel) : ''}</span>
                            <span style="white-space:nowrap;">${escapeHtml(a.modified || '')}</span>
                        </div>
                    </div>
                `;
            }).join('');

            // Automatisch erstes Element auswählen falls noch keins selektiert oder Selektion nicht mehr in Liste
            if ((!selectedArtifact || !filtered.some(a => a.path === selectedArtifact.path)) && filtered.length > 0) {
                selectArtifactPreview(filtered[0].path);
            }
        }

        function filterArtifacts(q) {
            const activeNav = document.querySelector("#view-artifacts .nav-item.active");
            const kind = activeNav ? activeNav.id.replace("arttab-", "") : "all";
            renderArtifactsListItems(kind, q);
        }

        function selectArtifactById(id) {
            const hit = activeArtifactsList.find(a => a.id === id);
            if (hit) selectArtifactPreview(hit.path);
        }

        function deleteArtifactById(id, ev) {
            if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
            const hit = activeArtifactsList.find(a => a.id === id);
            if (hit) deleteArtifactItem(hit.url || hit.path);
        }

        function reloadActiveArtifactsView() {
            const activeNav = document.querySelector("#view-artifacts .nav-item.active");
            const kind = activeNav ? activeNav.id.replace("arttab-", "") : "all";
            loadArtifactsData(kind);
        }

        async function selectArtifactPreview(path) {
            selectedArtifact = activeArtifactsList.find(a => a.path === path || a.id === path);
            const pane = document.getElementById("artifacts-preview-pane");
            if (!pane || !selectedArtifact) return;

            // Markierung in Liste aktualisieren (Suchbegriff beibehalten)
            const activeNav = document.querySelector("#view-artifacts .nav-item.active");
            const kind = activeNav ? activeNav.id.replace("arttab-", "") : "all";
            const curSearch = document.getElementById("artifacts-search-input")?.value || '';
            renderArtifactsListItems(kind, curSearch);
            if (window.HermesArtifacts) {
                return window.HermesArtifacts.renderSelectedArtifact(pane, selectedArtifact);
            }

            pane.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem;">Lade Vorschau für ${escapeHtml(selectedArtifact.name)}...</div>`;

            try {
                const res = await fetch(`${API_BASE}/api/artifacts/read?path=${encodeURIComponent(selectedArtifact.path)}`);
                const data = await res.json();
                const content = data.content || '';

                let previewHtml = '';
                if (selectedArtifact.kind === 'markdown') {
                    const formatted = content
                        .replace(/^### (.*$)/gim, '<h3 style="color:#38bdf8; margin:0.8rem 0 0.4rem 0;">$1</h3>')
                        .replace(/^## (.*$)/gim, '<h2 style="color:#f8fafc; margin:1rem 0 0.5rem 0; border-bottom:1px solid #1e293b; padding-bottom:0.25rem;">$1</h2>')
                        .replace(/^# (.*$)/gim, '<h1 style="color:#f8fafc; margin:1.2rem 0 0.6rem 0;">$1</h1>')
                        .replace(/\*\*(.*)\*\*/gim, '<strong>$1</strong>')
                        .replace(/\*(.*)\*/gim, '<em>$1</em>')
                        .replace(/`([^`]+)`/gim, '<code style="background:#060911; color:#38bdf8; padding:2px 5px; border-radius:4px; font-family:monospace; font-size:0.8rem;">$1</code>')
                        .replace(/\n/gim, '<br>');
                    previewHtml = `<div style="line-height:1.6; font-size:0.85rem; color:#cbd5e1;">${formatted}</div>`;
                } else if (selectedArtifact.kind === 'code') {
                    previewHtml = `
                        <pre style="white-space:pre-wrap; font-family:'JetBrains Mono', Consolas, monospace; font-size:0.8rem; color:#cbd5e1; background:#060911; padding:1rem; border-radius:6px; border:1px solid #1e293b; line-height:1.45; overflow-x:auto;">${escapeHtml(content)}</pre>
                    `;
                } else if (selectedArtifact.kind === 'images') {
                    previewHtml = `
                        <div style="text-align:center; padding:1rem;">
                            <img src="${API_BASE}/api/artifacts/read?path=${encodeURIComponent(selectedArtifact.path)}" style="max-width:100%; max-height:450px; border-radius:8px; border:1px solid var(--border);" alt="Vorschau">
                        </div>
                    `;
                } else {
                    previewHtml = `
                        <pre style="white-space:pre-wrap; font-family:monospace; font-size:0.8rem; color:#cbd5e1;">${escapeHtml(content)}</pre>
                    `;
                }

                pane.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:1rem; padding-bottom:0.75rem; border-bottom:1px solid var(--border);">
                        <div>
                            <div style="font-size:1.1rem; font-weight:700; color:#f8fafc; margin-bottom:0.2rem;">${escapeHtml(selectedArtifact.name)}</div>
                            <div style="font-family:monospace; font-size:0.75rem; color:#38bdf8;">${escapeHtml(selectedArtifact.path)}</div>
                        </div>
                        <div style="display:flex; gap:0.5rem;">
                            <button class="btn-outline" style="font-size:0.75rem; padding:4px 8px;" data-art-path="${escapeHtml(selectedArtifact.path)}" data-on-click="copyToClipboard(this.dataset.artPath)">📋 Pfad kopieren</button>
                            <button class="btn-outline" style="font-size:0.75rem; padding:4px 8px;" data-art-path="${escapeHtml(selectedArtifact.path)}" data-on-click="openArtifactExternal(this.dataset.artPath)">📂 Im Editor öffnen</button>
                            <button class="btn-outline" style="font-size:0.75rem; padding:4px 8px; color:var(--danger);" data-art-path="${escapeHtml(selectedArtifact.path)}" data-on-click="deleteArtifactItem(this.dataset.artPath)">🗑️ Löschen</button>
                        </div>
                    </div>
                    <div style="flex:1; overflow-y:auto;">
                        ${previewHtml}
                    </div>
                `;
            } catch (err) {
                pane.innerHTML = `<div style="color:var(--danger); font-size:0.85rem;">Konnte Vorschau nicht laden: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function openArtifactExternal(path) {
            try {
                await fetch(`${API_BASE}/api/artifacts/open`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ path })
                });
                showButterbarNotice(`Öffne ${path} im Windows-Standardprogramm...`);
            } catch {
                showButterbarNotice(`Fehler beim Öffnen`);
            }
        }

        async function deleteArtifactItem(path) {
            if (!path) return;
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Artefakt wirklich löschen?\n${path}`, { title: 'Artefakt löschen', okLabel: 'Löschen', danger: true }))) return;
            try {
                const res = await fetch(`${API_BASE}/api/artifacts/delete`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ path })
                });
                const data = await res.json();
                if (data.success === false && data.error) {
                    showButterbarNotice(`⚠️ ${data.error}`);
                    return;
                }
                showButterbarNotice(`✔ Artefakt gelöscht`);
                if (selectedArtifact && (selectedArtifact.path === path || selectedArtifact.url === path)) {
                    selectedArtifact = null;
                }
                reloadActiveArtifactsView();
            } catch {
                showButterbarNotice(`Fehler beim Löschen`);
            }
        }

        async function clearAllArtifacts() {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm("Möchten Sie wirklich alle gespeicherten Artefakte und Vorschauen löschen?", { title: 'Alle Artefakte löschen', okLabel: 'Alle löschen', danger: true }))) return;
            try {
                const res = await fetch(`${API_BASE}/api/artifacts/clear`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await res.json();
                if (data.success === false && data.error) {
                    showButterbarNotice(`⚠️ ${data.error}`);
                    return;
                }
                selectedArtifact = null;
                activeArtifactsList = [];
                if (window.HermesArtifacts) {
                    window.HermesArtifacts.state.registry = [];
                    window.HermesArtifacts.state.versionsByKey = {};
                    window.HermesArtifacts.state.activeId = null;
                    if (typeof window.HermesArtifacts.clearPreview === 'function') {
                        window.HermesArtifacts.clearPreview();
                    }
                }
                showButterbarNotice(`✔ Alle Artefakte gelöscht (${data.deleted ?? 0} entfernt).`);
                if (document.getElementById("artifacts-file-list")) {
                    reloadActiveArtifactsView();
                }
            } catch (e) {
                showButterbarNotice(`Fehler beim Bereinigen der Artefakte: ${e.message || e}`);
            }
        }

        /* ----------------------------------------------------------------------
           CRON AUTOMATION CONTROLLER
           ---------------------------------------------------------------------- */
        window.__activeCronTab = 'scheduled';
        window.__cronJobsById = {};
        let editingCronJobId = null;

        function switchCronTab(tab) {
            window.__activeCronTab = tab || 'scheduled';
            document.querySelectorAll("#view-cron .nav-item").forEach(i => i.classList.remove("active"));
            const btn = document.getElementById("crontab-" + window.__activeCronTab);
            if (btn) btn.classList.add("active");
            renderCron(window.__activeCronTab);
        }

        function refreshActiveArtifactsView() {
            const view = document.getElementById("view-artifacts");
            if (!view || !view.classList.contains("active")) return;
            const activeNav = document.querySelector("#view-artifacts .nav-item.active");
            const kind = activeNav ? activeNav.id.replace("arttab-", "") : "all";
            loadArtifactsData(kind);
        }

        function refreshActiveCronView() {
            const view = document.getElementById("view-cron");
            if (!view || !view.classList.contains("active")) return;
            const tab = window.__activeCronTab || 'scheduled';
            if (tab === 'history') {
                loadCronHistory();
            } else {
                loadCronJobs();
            }
        }

        window.addEventListener('focus', () => { refreshActiveCronView(); refreshActiveArtifactsView(); });
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) {
                refreshActiveCronView();
                refreshActiveArtifactsView();
            }
        });

        async function renderCron(tab) {
            const body = document.getElementById("cron-body");
            if (tab === 'scheduled') {
                body.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">⏱️ Geplante Cron-Aufgaben</h1>
                                <p class="page-desc">Autonome Hintergrund-Aufgaben und wiederkehrende Prompts für den Agenten.</p>
                            </div>
                            <div style="display:flex; align-items:center; gap:0.5rem;">
                                <button class="btn-outline" style="font-size:0.8rem; padding:0.35rem 0.85rem;" data-on-click="loadCronJobs()">🔄 Aktualisieren</button>
                                <button class="btn-send" style="padding:0.35rem 0.85rem; font-size:0.8rem; display:flex; align-items:center; gap:0.4rem;" data-on-click="openCronCreateModal()">
                                    <span>➕</span>
                                    <span>Neuer Cron-Job</span>
                                </button>
                            </div>
                        </div>
                    </div>
                    <div id="cron-jobs-list" style="display:flex; flex-direction:column; gap:0.65rem;">
                        <div style="color:var(--text-secondary); font-size:0.8rem;">Lade geplante Jobs...</div>
                    </div>
                `;
                loadCronJobs();
            } else if (tab === 'history') {
                body.innerHTML = `
                    <div class="page-header">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                            <div>
                                <h1 class="page-title">📜 Ausführungsverlauf &amp; Logs</h1>
                                <p class="page-desc">Historie der ausgeführten Hintergrund-Routinen mit Status und Dauer.</p>
                            </div>
                            <button class="btn-outline" style="font-size:0.8rem; padding:0.35rem 0.85rem;" data-on-click="renderCron('history')">🔄 Aktualisieren</button>
                        </div>
                    </div>
                    <div id="cron-history-table-container">
                        <div style="color:var(--text-secondary); font-size:0.8rem;">Lade Ausführungsverlauf...</div>
                    </div>
                `;
                loadCronHistory();
            }
        }

        async function loadCronJobs() {
            const cont = document.getElementById("cron-jobs-list");
            if (!cont) return;

            try {
                const res = await fetch(`${API_BASE}/api/cron/jobs`, { cache: 'no-store' });
                const data = await res.json();
                const jobs = data.jobs || [];
                window.__cronJobsById = {};
                jobs.forEach(j => { if (j && j.id) window.__cronJobsById[j.id] = j; });

                if (jobs.length === 0) {
                    cont.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem; padding:1.5rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">Keine Cron-Jobs konfiguriert. Erstelle einen mit "Neuer Cron-Job".</div>`;
                    return;
                }

                cont.innerHTML = jobs.map(j => {
                    const isEnabled = j.enabled;
                    const statusDot = isEnabled ? '#10b981' : '#94a3b8';
                    const statusLabel = isEnabled ? 'Aktiv' : 'Pausiert';

                    return `
                        <div class="card" style="margin-bottom:0.4rem;">
                            <div class="card-row" style="align-items:flex-start;">
                                <div class="card-info" style="flex:1;">
                                    <div style="display:flex; align-items:center; gap:0.5rem; margin-bottom:0.25rem; flex-wrap:wrap;">
                                        <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:${statusDot};"></span>
                                        <strong style="color:var(--text-primary); font-size:0.95rem;">${escapeHtml(j.title)}</strong>
                                        <span class="badge-status" style="font-size:0.7rem; padding:1px 6px;">${statusLabel}</span>
                                        <span style="font-family:monospace; font-size:0.75rem; color:var(--accent); background:var(--accent-dim); border:1px solid var(--border); padding:1px 6px; border-radius:4px;">${escapeHtml(j.schedule)}</span>
                                        <span style="font-size:0.75rem; color:var(--text-secondary); background:var(--bg-sidebar); border:1px solid var(--border); padding:1px 6px; border-radius:4px;">Kanal: ${escapeHtml(j.target_channel)}</span>
                                    </div>
                                    <div style="font-size:0.8rem; color:var(--text-primary); background:var(--bg-input); border:1px solid var(--border); padding:0.4rem 0.6rem; border-radius:6px; margin:0.4rem 0; line-height:1.4; white-space:pre-wrap; word-break:break-word;">${escapeHtml(j.prompt)}</div>
                                    <div style="display:flex; gap:1rem; font-size:0.72rem; color:var(--text-secondary);">
                                        <span>Letzter Lauf: ${escapeHtml(j.last_run || 'Noch nie')}</span>
                                        <span>Nächster Lauf: ${escapeHtml(j.next_run || 'Automatisch')}</span>
                                    </div>
                                </div>
                                <div style="display:flex; align-items:center; gap:0.55rem; margin-left:1rem; flex-shrink:0;">
                                    <button class="btn-send" style="font-size:0.75rem; padding:4px 10px; background:#10b981; color:#041019;" data-job-id="${escPanelsAttr(j.id)}" data-on-click="runCronJobNow(this.dataset.jobId)">▶️ Jetzt ausführen</button>
                                    <button class="btn-outline" style="font-size:0.75rem; padding:4px 9px;" title="Cron-Job bearbeiten" data-job-id="${escPanelsAttr(j.id)}" data-on-click="openCronEditModal(this.dataset.jobId)">✏️ Bearbeiten</button>
                                    <label class="switch"><input type="checkbox" ${isEnabled ? 'checked' : ''} data-job-id="${escPanelsAttr(j.id)}" data-on-change="toggleCronJob(this.dataset.jobId, this.checked)"><span class="slider"></span></label>
                                    <button class="btn-outline" style="font-size:0.75rem; padding:4px 8px; color:var(--danger);" data-job-id="${escPanelsAttr(j.id)}" data-on-click="deleteCronJob(this.dataset.jobId)">🗑️</button>
                                </div>
                            </div>
                        </div>
                    `;
                }).join('');
            } catch (err) {
                cont.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function loadCronHistory() {
            const cont = document.getElementById("cron-history-table-container");
            if (!cont) return;

            try {
                const res = await fetch(`${API_BASE}/api/cron/history`, { cache: 'no-store' });
                const data = await res.json();
                const history = data.history || [];

                if (history.length === 0) {
                    cont.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem; padding:1.5rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">Bisher keine Ausführungs-Logs vorhanden.</div>`;
                    return;
                }

                cont.innerHTML = `
                    <div style="overflow-x:auto; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">
                        <table style="width:100%; border-collapse:collapse; font-size:0.8rem; text-align:left;">
                            <thead>
                                <tr style="border-bottom:1px solid var(--border); color:var(--text-secondary); font-size:0.75rem; text-transform:uppercase;">
                                    <th style="padding:0.75rem 1rem;">Zeitstempel</th>
                                    <th style="padding:0.75rem 1rem;">Job-Titel</th>
                                    <th style="padding:0.75rem 1rem;">Status</th>
                                    <th style="padding:0.75rem 1rem;">Dauer</th>
                                    <th style="padding:0.75rem 1rem;">Ergebnis / Ausgabe</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${history.map(h => `
                                    <tr style="border-bottom:1px solid var(--border);">
                                        <td style="padding:0.75rem 1rem; color:var(--text-secondary); white-space:nowrap; font-family:monospace;">${escapeHtml(h.timestamp)}</td>
                                        <td style="padding:0.75rem 1rem; font-weight:600; color:#f8fafc;">${escapeHtml(h.job_title)}</td>
                                        <td style="padding:0.75rem 1rem;">
                                            <span class="badge-status" style="font-size:0.7rem; padding:2px 6px; ${h.status === 'success' ? '' : 'color:#ef4444; background:rgba(239,68,68,0.15); border-color:rgba(239,68,68,0.3);'}">
                                                ${h.status === 'success' ? '✔ Erfolg' : '⚠ Fehler'}
                                            </span>
                                        </td>
                                        <td style="padding:0.75rem 1rem; color:var(--text-secondary); font-family:monospace;">${h.duration_ms} ms</td>
                                        <td style="padding:0.75rem 1rem; color:#cbd5e1; max-width:400px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(h.output_snippet)}">${escapeHtml(h.output_snippet)}</td>
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                `;
            } catch (err) {
                cont.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler: ${escapeHtml(err.message)}</div>`;
            }
        }

        async function toggleCronJob(id, enabled) {
            showButterbarNotice(`Aktualisiere Cron-Job ${id}...`);
            try {
                await fetch(`${API_BASE}/api/cron/toggle`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, enabled })
                });
                showButterbarNotice(`✔ Cron-Job ${id} ${enabled ? 'aktiviert' : 'pausiert'}`);
                loadCronJobs();
            } catch {
                showButterbarNotice(`Fehler bei Cron-Toggle`);
            }
        }

        async function runCronJobNow(id) {
            showButterbarNotice(`Führe Cron-Job "${id}" jetzt autonom aus...`);
            try {
                const res = await fetch(`${API_BASE}/api/cron/run-now`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const data = await res.json();
                if (data.success) {
                    showButterbarNotice(`✔ Cron-Job "${id}" erfolgreich beendet (${data.duration_ms}ms)`);
                } else {
                    showButterbarNotice(`⚠ Fehler bei Ausführung von "${id}": ${data.error}`);
                }
                loadCronJobs();
            } catch {
                showButterbarNotice(`Netzwerkfehler bei Cron-Ausführung`);
            }
        }

        async function deleteCronJob(id) {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Cron-Job "${id}" wirklich löschen?`, { title: 'Cron-Job löschen', okLabel: 'Löschen', danger: true }))) return;
            try {
                await fetch(`${API_BASE}/api/cron/delete`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                showButterbarNotice(`✔ Cron-Job "${id}" gelöscht`);
                loadCronJobs();
            } catch {
                showButterbarNotice(`Fehler beim Löschen`);
            }
        }

        function openCronCreateModal() {
            editingCronJobId = null;
            const modalTitle = document.getElementById("cron-modal-title");
            const submitBtn = document.getElementById("cron-modal-submit-btn");
            if (modalTitle) modalTitle.textContent = "➕ Neuen Cron-Job anlegen";
            if (submitBtn) submitBtn.textContent = "Cron-Job aktivieren";
            document.getElementById("cron-title-input").value = "";
            document.getElementById("cron-schedule-input").value = "0 0 * * *";
            document.getElementById("cron-prompt-input").value = "";
            document.getElementById("cron-channel-input").value = "chat";
            document.getElementById("cron-enabled-input").value = "true";
            document.getElementById("modal-cron-create").classList.add("open");
        }

        function openCronEditModal(id) {
            const job = (window.__cronJobsById && window.__cronJobsById[id]) || null;
            if (!job) {
                showButterbarNotice("Cron-Job nicht gefunden.");
                return;
            }
            editingCronJobId = job.id;
            const modalTitle = document.getElementById("cron-modal-title");
            const submitBtn = document.getElementById("cron-modal-submit-btn");
            if (modalTitle) modalTitle.textContent = "✏️ Cron-Job bearbeiten";
            if (submitBtn) submitBtn.textContent = "Änderungen speichern";
            document.getElementById("cron-title-input").value = job.title || "";
            document.getElementById("cron-schedule-input").value = job.schedule || "0 0 * * *";
            document.getElementById("cron-prompt-input").value = job.prompt || "";
            document.getElementById("cron-channel-input").value = job.target_channel || "chat";
            document.getElementById("cron-enabled-input").value = job.enabled ? "true" : "false";
            document.getElementById("modal-cron-create").classList.add("open");
        }

        function closeCronCreateModal() {
            editingCronJobId = null;
            document.getElementById("modal-cron-create").classList.remove("open");
        }

        function setCronSchedulePreset(preset) {
            document.getElementById("cron-schedule-input").value = preset;
        }

        async function submitCronCreate() {
            const title = document.getElementById("cron-title-input").value.trim();
            const schedule = document.getElementById("cron-schedule-input").value.trim();
            const prompt = document.getElementById("cron-prompt-input").value.trim();
            const target_channel = document.getElementById("cron-channel-input").value;
            const enabled = document.getElementById("cron-enabled-input").value === 'true';

            if (!title || !prompt || !schedule) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice("Bitte Titel, Zeitplan und Prompt ausfüllen.", "warn");
                else showButterbarNotice("⚠ Bitte Titel, Zeitplan und Prompt ausfüllen.");
                return;
            }

            const isEdit = Boolean(editingCronJobId);
            const id = isEdit ? editingCronJobId : ("job-" + Date.now());
            showButterbarNotice(isEdit ? "Speichere Cron-Job..." : "Erstelle Cron-Job...");
            try {
                const endpoint = isEdit ? `${API_BASE}/api/cron/update` : `${API_BASE}/api/cron/create`;
                const payload = isEdit
                    ? { id, title, schedule, prompt, target_channel, model: null, enabled }
                    : {
                        id,
                        title,
                        schedule,
                        prompt,
                        target_channel,
                        model: null,
                        enabled,
                        last_run: null,
                        last_status: null,
                        last_error: null,
                        next_run: "Automatisch berechnet"
                    };
                const res = await fetch(endpoint, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json().catch(() => ({ success: res.ok }));
                if (data && data.success === false) {
                    showButterbarNotice(`⚠️ Fehler: ${data.error || 'Unbekannter Fehler'}`);
                    return;
                }
                closeCronCreateModal();
                showButterbarNotice(isEdit ? `✔ Cron-Job "${title}" aktualisiert!` : `✔ Cron-Job "${title}" erfolgreich angelegt!`);
                loadCronJobs();
            } catch {
                showButterbarNotice(isEdit ? `Fehler beim Aktualisieren des Cron-Jobs` : `Fehler beim Erstellen des Cron-Jobs`);
            }
        }

        /* ==========================================================================
           10. BUTTERBAR, STATUSBAR TICKER & OVERLAYS ACTIONS
           ========================================================================== */
        function showButterbarNotice(text, opts) {
            const bb = document.getElementById("butterbar");
            const lbl = document.getElementById("butterbar-text");
            const expBtn = document.getElementById("butterbar-open-export-btn");
            const chatEl = document.getElementById("chat-messages");
            const wasAtBottom = !!(chatEl && (chatEl.scrollHeight - chatEl.scrollTop - chatEl.clientHeight < 48));
            if (expBtn) {
                expBtn.style.display = (opts && opts.showOpenExport) ? "inline-flex" : "none";
            }
            if (bb && lbl) {
                lbl.innerText = text;
                bb.style.display = "flex";
                if (wasAtBottom && chatEl) {
                    requestAnimationFrame(() => {
                        chatEl.scrollTop = chatEl.scrollHeight;
                    });
                }
                scheduleButterbarAutoDismiss(bb, text, opts);
            }
        }

        let __butterbarAutoHideTimer = null;
        let __butterbarHideDeadline = 0;
        let __butterbarRemainingMs = 0;
        let __butterbarHoverPaused = false;
        let __butterbarListenersBound = false;

        function clearButterbarAutoDismissTimer() {
            if (__butterbarAutoHideTimer) {
                clearTimeout(__butterbarAutoHideTimer);
                __butterbarAutoHideTimer = null;
            }
        }

        function ensureButterbarHoverListeners(bb) {
            if (!bb || __butterbarListenersBound || typeof bb.addEventListener !== "function") return;
            __butterbarListenersBound = true;
            bb.addEventListener("mouseenter", () => {
                __butterbarHoverPaused = true;
                if (__butterbarAutoHideTimer) {
                    __butterbarRemainingMs = Math.max(1500, __butterbarHideDeadline - Date.now());
                    clearButterbarAutoDismissTimer();
                }
            });
            bb.addEventListener("mouseleave", () => {
                __butterbarHoverPaused = false;
                if (bb.style.display !== "none" && __butterbarRemainingMs > 0) {
                    const ms = __butterbarRemainingMs;
                    __butterbarHideDeadline = Date.now() + ms;
                    clearButterbarAutoDismissTimer();
                    __butterbarAutoHideTimer = setTimeout(() => {
                        __butterbarAutoHideTimer = null;
                        __butterbarRemainingMs = 0;
                        dismissButterbar();
                    }, ms);
                }
            });
        }

        function computeButterbarDurationMs(text, opts) {
            if (opts && opts.sticky === true) return 0;
            if (opts && Number.isFinite(opts.durationMs)) {
                return Math.max(1500, Math.min(30000, Math.round(opts.durationMs)));
            }
            if (opts && opts.showOpenExport) return 8500;
            const raw = String(text ?? "");
            if (/^\s*(?:⚠|✖|❌|🔴|⛔|Fehler|Error)/i.test(raw)) return 8000;
            return 4800;
        }

        function scheduleButterbarAutoDismiss(bb, text, opts) {
            clearButterbarAutoDismissTimer();
            __butterbarRemainingMs = 0;
            __butterbarHideDeadline = 0;
            ensureButterbarHoverListeners(bb);
            const ms = computeButterbarDurationMs(text, opts);
            if (ms <= 0) return;
            __butterbarRemainingMs = ms;
            if (__butterbarHoverPaused) return;
            __butterbarHideDeadline = Date.now() + ms;
            __butterbarAutoHideTimer = setTimeout(() => {
                __butterbarAutoHideTimer = null;
                __butterbarRemainingMs = 0;
                dismissButterbar();
            }, ms);
        }

        function dismissButterbar() {
            clearButterbarAutoDismissTimer();
            __butterbarHoverPaused = false;
            __butterbarRemainingMs = 0;
            __butterbarHideDeadline = 0;
            const bb = document.getElementById("butterbar");
            if (bb) bb.style.display = "none";
        }

        function openRecoveryModal() {
            document.getElementById("modal-recovery").classList.add("open");
        }

        function closeRecoveryModal() {
            document.getElementById("modal-recovery").classList.remove("open");
        }

        async function recoveryActionRetry() {
            showButterbarNotice("Prüfe Hintergrunddienst-Verbindung...");
            const box = document.getElementById("recovery-status-box");
            const icon = document.getElementById("recovery-status-icon");
            const msg = document.getElementById("recovery-status-msg");
            try {
                const res = await fetch(`${API_BASE}/api/status`);
                const data = await res.json();
                if (data.status === "healthy") {
                    if (box) {
                        box.style.background = "rgba(16, 185, 129, 0.1)";
                        box.style.borderColor = "rgba(16, 185, 129, 0.3)";
                        box.style.color = "#34d399";
                    }
                    if (icon) icon.innerText = "✔";
                    if (msg) msg.innerText = `Native Rust Engine aktiv auf ${API_BASE || window.location.origin} (${data.active_sessions ?? data.session_count ?? 0} Sessions in DB).`;
                    if (window.HermesConnectivity) window.HermesConnectivity.markGatewayOnline('recovery');
                    showButterbarNotice("✔ Hintergrunddienst antwortet einwandfrei!");
                    if (typeof loadSessions === "function") loadSessions();
                } else {
                    throw new Error(data.error || "Status ungesund");
                }
            } catch (e) {
                if (box) {
                    box.style.background = "rgba(239, 68, 68, 0.1)";
                    box.style.borderColor = "rgba(239, 68, 68, 0.3)";
                    box.style.color = "#f87171";
                }
                if (icon) icon.innerText = "✖";
                if (msg) msg.innerText = `Fehler bei Dienstprüfung: ${e.message}`;
                showButterbarNotice(`Dienstprüfung fehlgeschlagen: ${e.message}`);
            }
        }

        async function recoveryActionRepair() {
            showButterbarNotice("Führe SQLite Integritätsprüfung & Reparatur aus...");
            const box = document.getElementById("recovery-status-box");
            const icon = document.getElementById("recovery-status-icon");
            const msg = document.getElementById("recovery-status-msg");
            try {
                const res = await fetch(`${API_BASE}/api/system/repair`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await res.json();
                if (data.ok) {
                    if (box) {
                        box.style.background = "rgba(16, 185, 129, 0.1)";
                        box.style.borderColor = "rgba(16, 185, 129, 0.3)";
                        box.style.color = "#34d399";
                    }
                    if (icon) icon.innerText = "✔";
                    if (msg) msg.innerText = data.message || "SQLite-Datenbank validiert und repariert.";
                    showButterbarNotice("✔ Reparatur erfolgreich: SQLite Datenbank fehlerfrei!");
                } else {
                    throw new Error(data.message || "Reparatur fehlgeschlagen");
                }
            } catch (e) {
                if (box) {
                    box.style.background = "rgba(239, 68, 68, 0.1)";
                    box.style.borderColor = "rgba(239, 68, 68, 0.3)";
                    box.style.color = "#f87171";
                }
                if (icon) icon.innerText = "✖";
                if (msg) msg.innerText = `Reparaturfehler: ${e.message}`;
                showButterbarNotice(`Reparaturfehler: ${e.message}`);
            }
        }

        async function recoveryActionClearChatHistory() {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm("Möchten Sie wirklich den gesamten Chatverlauf (alle Sessions und Nachrichten) im aktiven Profil unwiderruflich löschen?\n\nIhre Einstellungen, Modelle, Skills und Plugins bleiben vollständig erhalten.", { title: 'Gesamten Chatverlauf löschen', okLabel: 'Unwiderruflich löschen', danger: true }))) {
                return;
            }
            showButterbarNotice("Lösche gesamten Chatverlauf...");
            try {
                const res = await fetch(`${API_BASE}/api/sessions/clear-all`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await res.json();
                if (!data.ok) {
                    throw new Error(data.error || "Löschen fehlgeschlagen");
                }
                const newSid = `chat_${Date.now()}`;
                chatTabs = [{
                    id: 'tab-1',
                    title: 'Neuer Chat',
                    sessionId: newSid,
                    messages: [],
                    loadedFromDb: true,
                    ephemeral: true
                }];
                activeChatTabIndex = 0;
                activeSessionId = newSid;
                window.__activeSessionId = newSid;
                if (typeof persistTabsForProfile === 'function') {
                    persistTabsForProfile(window.__activeProfileName || 'default');
                }
                if (window.HermesArtifacts) {
                    window.HermesArtifacts.state.registry = [];
                    window.HermesArtifacts.state.versionsByKey = {};
                    window.HermesArtifacts.state.activeId = null;
                }
                renderChatTabs();
                renderActiveTabMessages();
                await loadSessions();
                showButterbarNotice(`✔ Chatverlauf gelöscht (${data.deleted_sessions || 0} Sessions, ${data.deleted_messages || 0} Nachrichten entfernt).`);
            } catch (e) {
                showButterbarNotice(`Fehler beim Löschen des Chatverlaufs: ${e.message || e}`);
            }
        }

        function recoveryActionGateway() {
            closeRecoveryModal();
            if (typeof switchNav === "function") {
                switchNav('settings');
            }
            if (typeof openSettingsCategory === "function") {
                openSettingsCategory('gateway');
            }
            showButterbarNotice("Gateway-Konfiguration geöffnet.");
        }

        async function recoveryActionLogs() {
            showButterbarNotice("Lade Systemprotokolle...");
            try {
                const res = await fetch(`${API_BASE}/api/system/logs`);
                const data = await res.json();
                const logLines = (data.logs || []).join('\n');
                const body = logLines || 'Keine aktuellen Protokolle vorhanden.';
                if (typeof window.hermesConfirm === 'function') {
                    await window.hermesConfirm(body, { title: 'Hermes Systemprotokolle', okLabel: 'Schließen', hideCancel: true });
                } else if (typeof window.hermesNotice === 'function') {
                    window.hermesNotice(`Systemprotokolle: ${body.slice(0, 240)}`, 'info');
                }
            } catch (e) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice(`Fehler beim Abrufen der Protokolle: ${e.message}`, 'error');
                else showButterbarNotice(`✖ Fehler beim Abrufen der Protokolle: ${e.message}`);
            }
        }

        window.copyToClipboard = function(text) {
            if (!text) return;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(() => {
                    showButterbarNotice("✔ In die Zwischenablage kopiert!");
                }).catch(() => {
                    fallbackCopy(text);
                });
            } else {
                fallbackCopy(text);
            }
        };

        function fallbackCopy(text) {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.style.position = "fixed";
            ta.style.left = "-9999px";
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            try {
                document.execCommand("copy");
                showButterbarNotice("✔ In die Zwischenablage kopiert!");
            } catch (e) {
                console.error("Kopieren fehlgeschlagen:", e);
                if (typeof window.hermesNotice === 'function') window.hermesNotice("Kopieren nicht möglich: " + text, "warn");
                else showButterbarNotice("⚠ Kopieren nicht möglich.");
            }
            document.body.removeChild(ta);
        }

        function openSshTunnelModal() {
            document.getElementById("modal-ssh-tunnel").classList.add("open");
        }

        function closeSshTunnelModal() {
            document.getElementById("modal-ssh-tunnel").classList.remove("open");
        }

        /* ----------------------------------------------------------------------
           REMOTE SUPPORT & EINMAL-TOKEN CONTROLLER
           ---------------------------------------------------------------------- */
        let currentRemoteToken = null;
        let remotePollTimer = null;
        let seenRemoteEventIds = new Set();
        let detectedNetworkInterfaces = [];

        async function openRemoteConnectModal() {
            document.getElementById("modal-remote-connect").classList.add("open");
            await loadNetworkInterfaces();
            if (!currentRemoteToken) {
                generateNewRemoteToken();
            } else {
                updateRemoteTargetUrls();
                startRemoteSessionPolling();
            }
        }

        function closeRemoteConnectModal() {
            document.getElementById("modal-remote-connect").classList.remove("open");
            stopRemoteSessionPolling();
        }

        async function loadNetworkInterfaces() {
            try {
                const res = await fetch(`${API_BASE}/api/system/network`);
                const data = await res.json();
                const sel = document.getElementById("remote-server-select");
                if (!sel) return;
                sel.innerHTML = "";

                if (data.ok && data.interfaces && data.interfaces.length > 0) {
                    detectedNetworkInterfaces = data.interfaces;
                    data.interfaces.forEach((iface, idx) => {
                        const opt = document.createElement("option");
                        const url = `http://${iface.ip}:${data.port || 8808}`;
                        opt.value = url;
                        opt.innerText = `${url} (${iface.name})`;
                        if (iface.ip === data.recommended_ip || idx === 0) {
                            opt.selected = true;
                        }
                        sel.appendChild(opt);
                    });
                } else {
                    const opt = document.createElement("option");
                    // F-09: Fallback ist der tatsächliche Origin dieser Instanz, kein harter Port
                    opt.value = window.location.origin;
                    opt.innerText = `${window.location.origin} (Localhost)`;
                    opt.selected = true;
                    sel.appendChild(opt);
                }
            } catch {
                const sel = document.getElementById("remote-server-select");
                if (sel) {
                    // F-09: Fallback ist der tatsächliche Origin dieser Instanz, kein harter Port
                    sel.innerHTML = `<option value="${escapeHtml(window.location.origin)}">${escapeHtml(window.location.origin)} (Standard)</option>`;
                }
            }
            updateRemoteTargetUrls();
        }

        function updateRemoteTargetUrls() {
            if (!currentRemoteToken) return;
            const sel = document.getElementById("remote-server-select");
            const serverUrl = sel ? sel.value : window.location.origin;

            const cmdEl = document.getElementById("remote-quick-command");
            if (cmdEl) {
                cmdEl.value = `irm ${serverUrl}/api/remote/client.ps1 | iex; Connect-Hermes -Token '${currentRemoteToken}' -Server '${serverUrl}'`;
            }
        }

        function downloadRemoteInstaller() {
            if (!currentRemoteToken) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice("Bitte zuerst einen Einmal-Token generieren.", "warn");
                else showButterbarNotice("⚠ Bitte zuerst einen Einmal-Token generieren.");
                return;
            }
            const sel = document.getElementById("remote-server-select");
            const serverUrl = sel ? sel.value : window.location.origin;
            const downloadUrl = `${API_BASE}/api/remote/installer.cmd?token=${encodeURIComponent(currentRemoteToken)}&server=${encodeURIComponent(serverUrl)}`;
            
            const a = document.createElement("a");
            a.href = downloadUrl;
            a.download = `Hermes-RemoteSupport-${currentRemoteToken}.cmd`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            showButterbarNotice(`Minimal-Installer für ${currentRemoteToken} heruntergeladen!`);
        }

        function openRemoteTerminalSession() {
            closeRemoteConnectModal();
            // Terminal Pane anzeigen
            const pane = document.getElementById("pane-terminal");
            if (pane) pane.style.display = "flex";
            
            // In Remote Terminal Modus umschalten
            switchTermMode('remote');
            
            // Fokus auf Eingabezeile
            const inp = document.getElementById("term-input");
            if (inp) inp.focus();
            
            showButterbarNotice("🌐 Remote Terminal Session geöffnet. Befehle laufen auf dem Ziel-PC.");
        }

        async function generateNewRemoteToken() {
            const tokenValEl = document.getElementById("remote-token-value");
            const copyBtn = document.getElementById("copy-token-btn");
            const cmdWrap = document.getElementById("remote-quick-command-wrap");
            const installerRow = document.getElementById("remote-installer-row");
            const statusBadge = document.getElementById("remote-status-badge");
            const statusText = document.getElementById("remote-status-text");
            const abortBtn = document.getElementById("remote-abort-btn");
            const stream = document.getElementById("remote-activity-stream");

            tokenValEl.innerText = "GENERIERE...";
            tokenValEl.style.color = "#94a3b8";

            try {
                const res = await fetch(`${API_BASE}/api/remote/token/create`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await res.json();
                if (data.ok) {
                    currentRemoteToken = data.token;
                    tokenValEl.innerText = data.token;
                    tokenValEl.style.color = "#10b981";
                    copyBtn.style.display = "inline-block";

                    if (installerRow) installerRow.style.display = "flex";
                    if (cmdWrap) cmdWrap.style.display = "block";

                    updateRemoteTargetUrls();

                    statusBadge.style.background = "#eab308";
                    statusText.innerText = "Status: Wartet auf Verbindung des Zielrechners...";
                    abortBtn.style.display = "inline-block";

                    seenRemoteEventIds.clear();
                    stream.innerHTML = `<div style="color:#38bdf8; font-weight:600;">[Token Aktiv] ${escapeHtml(data.token)} erstellt. Gültig für 10 Minuten.</div>`;

                    startRemoteSessionPolling();
                } else {
                    tokenValEl.innerText = "FEHLER BEIM GENERIEREN";
                    tokenValEl.style.color = "#ef4444";
                }
            } catch (err) {
                tokenValEl.innerText = "NETZWERKFEHLER";
                tokenValEl.style.color = "#ef4444";
            }
        }

        function copyRemoteToken() {
            if (!currentRemoteToken) return;
            navigator.clipboard.writeText(currentRemoteToken);
            const btn = document.getElementById("copy-token-btn");
            const orig = btn.innerText;
            btn.innerText = "✔ Kopiert!";
            setTimeout(() => btn.innerText = orig, 1500);
        }

        function copyRemoteCommand() {
            const cmdEl = document.getElementById("remote-quick-command");
            if (!cmdEl) return;
            if (typeof window.copyToClipboard === 'function') {
                window.copyToClipboard(cmdEl.value);
            } else if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(cmdEl.value).catch(() => {});
            }
            if (typeof window.hermesNotice === 'function') window.hermesNotice("✔ Befehl für den Zielrechner in Zwischenablage kopiert!", "info");
            else showButterbarNotice("✔ Befehl für den Zielrechner in Zwischenablage kopiert!");
        }

        async function grantRemoteConsent(approved) {
            if (!currentRemoteToken) return;
            try {
                const res = await fetch(`${API_BASE}/api/remote/consent`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ token: currentRemoteToken, approved })
                });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(data.message || (approved ? "Verbindung freigegeben." : "Verbindung abgelehnt."));
                    pollRemoteSession();
                } else {
                    showButterbarNotice(`Fehler: ${data.error || 'Aktion fehlgeschlagen'}`);
                }
            } catch (e) {
                showButterbarNotice(`Netzwerkfehler: ${e.message}`);
            }
        }

        async function abortRemoteSessionImmediate() {
            if (!currentRemoteToken) return;
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm("Möchten Sie die Fernunterstützung wirklich SOFORT trennen? Jegliche laufende Aktion wird augenblicklich abgewürgt.", { title: 'Fernunterstützung sofort trennen', okLabel: 'Sofort trennen', danger: true }))) {
                return;
            }

            try {
                await fetch(`${API_BASE}/api/remote/abort`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ token: currentRemoteToken, reason: "Not-Aus durch Desktop-Nutzer betätigt" })
                });
                pollRemoteSession();
            } catch (err) {
                console.error("Fehler bei Not-Aus:", err);
            }
        }

        function startRemoteSessionPolling() {
            stopRemoteSessionPolling();
            pollRemoteSession();
            remotePollTimer = setInterval(() => {
                if (!document.hidden) pollRemoteSession();
            }, 1000);
        }

        function stopRemoteSessionPolling() {
            if (remotePollTimer) {
                clearInterval(remotePollTimer);
                remotePollTimer = null;
            }
        }

        async function pollRemoteSession() {
            if (!currentRemoteToken) return;
            try {
                const res = await fetch(`${API_BASE}/api/remote/session?token=${currentRemoteToken}`);
                const data = await res.json();
                if (!data.ok || !data.session) return;

                const sess = data.session;
                activeRemoteSession = sess;

                const statusBadge = document.getElementById("remote-status-badge");
                const statusText = document.getElementById("remote-status-text");
                const stream = document.getElementById("remote-activity-stream");
                const termBtn = document.getElementById("remote-open-terminal-btn");
                const tabTermRemote = document.getElementById("tab-term-remote");
                const remoteTermInd = document.getElementById("remote-term-indicator");
                const remoteTermDisc = document.getElementById("remote-term-disconnect-btn");

                const consentActions = document.getElementById("remote-consent-actions");
                if (consentActions) {
                    consentActions.style.display = (sess.status === "awaiting_consent") ? "flex" : "none";
                }

                if (sess.status === "pending") {
                    statusBadge.style.background = "#eab308";
                    statusText.innerText = "Status: Wartet auf Verbindung des Zielrechners...";
                    if (termBtn) termBtn.style.display = "none";
                    if (tabTermRemote) tabTermRemote.style.display = "none";
                    if (remoteTermInd) remoteTermInd.style.display = "none";
                    if (remoteTermDisc) remoteTermDisc.style.display = "none";
                } else if (sess.status === "awaiting_consent") {
                    statusBadge.style.background = "#38bdf8";
                    statusText.innerText = `Status: Zielrechner (${sess.target_hostname || 'Unbekannt'}) verbunden - Wartet auf Benutzerfreigabe vor Ort`;
                    if (termBtn) termBtn.style.display = "none";
                } else if (sess.status === "active") {
                    statusBadge.style.background = "#10b981";
                    statusText.innerText = `Status: AKTIV VERBUNDEN mit ${sess.target_hostname || 'Zielsystem'} (Freigabe erteilt)`;
                    if (termBtn) termBtn.style.display = "inline-block";
                    if (tabTermRemote) {
                        tabTermRemote.style.display = "block";
                        tabTermRemote.innerText = `🌐 Remote (${sess.target_hostname || 'Fremd-PC'})`;
                    }
                    if (remoteTermInd) {
                        remoteTermInd.style.display = "inline-block";
                        remoteTermInd.innerText = `🟢 Remote: ${sess.target_hostname || 'Fremd-PC'}`;
                    }
                    if (remoteTermDisc) remoteTermDisc.style.display = "inline-block";
                } else if (sess.status === "terminated") {
                    statusBadge.style.background = "#ef4444";
                    statusText.innerText = `Status: Sitzung getrennt (${sess.termination_reason || 'Beendet'})`;
                    if (termBtn) termBtn.style.display = "none";
                    if (remoteTermInd) remoteTermInd.style.display = "none";
                    if (remoteTermDisc) remoteTermDisc.style.display = "none";
                    if (currentTermMode === 'remote') {
                        switchTermMode('local');
                    }
                    stopRemoteSessionPolling();
                }

                // Aktivitäten anhängen
                if (sess.activity_log && sess.activity_log.length > 0) {
                    sess.activity_log.forEach(evt => {
                        if (!seenRemoteEventIds.has(evt.id)) {
                            seenRemoteEventIds.add(evt.id);
                            const row = document.createElement("div");
                            row.style.display = "flex";
                            row.style.flexDirection = "column";
                            row.style.gap = "2px";
                            row.style.borderBottom = "1px solid rgba(255,255,255,0.05)";
                            row.style.paddingBottom = "4px";

                            let color = "#e2e8f0";
                            if (evt.level === "exec") color = "#facc15";
                            if (evt.level === "alert") color = "#f87171";
                            if (evt.level === "warning") color = "#fbbf24";
                            if (evt.level === "info") color = "#38bdf8";

                            const timeStr = new Date(evt.timestamp).toLocaleTimeString();
                            row.innerHTML = `
                                <div style="display:flex; justify-content:space-between; align-items:center;">
                                    <span style="font-weight:600; color:${color};">${escapeHtml(evt.title)}</span>
                                    <span style="font-size:0.7rem; color:#64748b;">${timeStr}</span>
                                </div>
                                <div style="color:#94a3b8; font-size:0.73rem;">${escapeHtml(evt.details)}</div>
                            `;
                            stream.appendChild(row);
                            stream.scrollTop = stream.scrollHeight;
                        }
                    });
                }
            } catch (e) {
                console.error("Poll-Fehler Remote-Sitzung:", e);
            }
        }

        /* ── WP-8.2b: Vault-CRUD gegen /api/env (.env-Tresor, DPAPI) ─────────── */
        async function loadVaultEntries() {
            const container = document.getElementById("vault-list-container");
            if (!container) return;
            try {
                const res = await fetch(`${API_BASE}/api/env`);
                const data = await res.json();
                const entries = Object.entries(data).filter(([, v]) => v && v.is_set === true);
                if (entries.length === 0) {
                    container.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem; padding:0.5rem;">Keine gespeicherten Zugangsdaten — mit „➕ Neuer Eintrag“ eine Env-Var/ein Secret hinzufügen.</div>`;
                    return;
                }
                container.innerHTML = entries.map(([key, v]) => {
                    const catLabel = v.custom ? 'Custom' : (v.category === 'endpoint' ? 'Endpoint' : 'Provider');
                    const badgeCls = v.custom ? 'vault-kind-address' : (v.category === 'endpoint' ? 'vault-kind-payment' : 'vault-kind-login');
                    return `
                        <div class="vault-card" data-vault-key="${escPanelsAttr(key)}">
                            <div style="display:flex; align-items:center; gap:0.75rem;">
                                <span class="vault-kind-badge ${badgeCls}">${catLabel}</span>
                                <div style="flex:1; min-width:0;">
                                    <div style="font-weight:600; color:var(--text-primary); font-family:monospace; font-size:0.85rem;">${escapeHtml(key)}</div>
                                    <div style="font-size:0.72rem; color:var(--text-secondary);">${escapeHtml(v.description || '')}${v.is_password ? ' • 🔒 Secret' : ''}</div>
                                </div>
                                <code style="font-size:0.72rem; color:#94a3b8;">${escapeHtml(v.redacted_value || '')}</code>
                            </div>
                            <div style="display:flex; gap:0.5rem;">
                                <button class="btn-outline" style="padding:2px 8px; font-size:0.7rem;" data-vault-key="${escPanelsAttr(key)}" data-on-click="vaultCopy(this.dataset.vaultKey, this)">Kopieren</button>
                                <button class="btn-outline" style="padding:2px 8px; font-size:0.7rem; color:var(--danger);" data-vault-key="${escPanelsAttr(key)}" data-on-click="vaultDelete(this.dataset.vaultKey)">Löschen</button>
                            </div>
                        </div>`;
                }).join('');
            } catch (err) {
                container.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Fehler beim Laden des Tresors: ${escapeHtml(err.message)}</div>`;
            }
        }

        function vaultToggleAddForm() {
            const f = document.getElementById("vault-add-form");
            if (f) f.style.display = f.style.display === 'none' ? '' : 'none';
        }

        async function vaultSaveEntry() {
            const keyEl = document.getElementById("vault-new-key");
            const valEl = document.getElementById("vault-new-value");
            if (!keyEl || !valEl) return;
            const key = keyEl.value.trim().toUpperCase();
            const value = valEl.value;
            if (!/^[A-Z0-9_]+$/.test(key)) { showButterbarNotice("⚠ Ungültiger Key (nur A–Z, 0–9, _)."); return; }
            try {
                const res = await fetch(`${API_BASE}/api/env`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key, value: value === '' ? null : value }) });
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
                showButterbarNotice(value === '' ? `✔ Eintrag gelöscht: ${key}` : `✔ Gespeichert: ${key}`);
                keyEl.value = ''; valEl.value = '';
                const form = document.getElementById("vault-add-form");
                if (form) form.style.display = 'none';
                loadVaultEntries();
            } catch (err) { showButterbarNotice("⚠ Vault-Fehler: " + err.message); }
        }

        async function vaultCopy(key, btn) {
            try {
                const res = await fetch(`${API_BASE}/api/env/reveal?key=${encodeURIComponent(key)}`);
                if (!res.ok) throw new Error('Wert nicht verfügbar');
                const data = await res.json();
                const value = String(data.value ?? '');
                let copied = false;
                try { await navigator.clipboard.writeText(value); copied = true; } catch (e) { /* Fallback unten */ }
                if (!copied) {
                    const ta = document.createElement('textarea');
                    ta.value = value; ta.style.cssText = 'position:fixed; opacity:0;';
                    document.body.appendChild(ta); ta.select();
                    copied = document.execCommand('copy');
                    ta.remove();
                }
                if (btn) { const old = btn.innerText; btn.innerText = "✔ Kopiert!"; setTimeout(() => { btn.innerText = old; }, 1500); }
            } catch (err) { showButterbarNotice("⚠ Kopieren fehlgeschlagen: " + err.message); }
        }

        async function vaultDelete(key) {
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Env-Var '${key}' wirklich aus dem Tresor löschen?`, { title: 'Eintrag löschen', okLabel: 'Löschen', danger: true }))) return;
            try {
                const res = await fetch(`${API_BASE}/api/env`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key, value: null }) });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                showButterbarNotice(`✔ Gelöscht: ${key}`);
                loadVaultEntries();
            } catch (err) { showButterbarNotice("⚠ Löschen fehlgeschlagen: " + err.message); }
        }

        /* ── WP-8.2b: Update-Flow gegen /api/update/run (GitHub Releases & Git-Kanal) ── */
        async function loadUpdateSettings() {
            let cfg = window.__configCache || {};
            if (!Object.keys(cfg).length) {
                try {
                    const res = await fetch(`${API_BASE}/api/config`);
                    if (res.ok) cfg = await res.json();
                } catch {}
            }
            const chEl = document.getElementById("update-channel-select");
            const ghEl = document.getElementById("update-github-repo");
            const rpEl = document.getElementById("update-repo-path");
            if (chEl) chEl.value = cfg['update.channel'] || 'auto';
            if (ghEl) ghEl.value = cfg['update.github_repo'] || 'B1ackbu2n51/Rainbow-Hermes';
            if (rpEl) rpEl.value = cfg['update.repo_path'] || '';
        }

        async function saveUpdateSettings() {
            const chEl = document.getElementById("update-channel-select");
            const ghEl = document.getElementById("update-github-repo");
            const rpEl = document.getElementById("update-repo-path");
            const entries = [
                ['update.channel', chEl ? chEl.value : 'auto'],
                ['update.github_repo', ghEl ? (ghEl.value.trim() || 'B1ackbu2n51/Rainbow-Hermes') : 'B1ackbu2n51/Rainbow-Hermes'],
                ['update.repo_path', rpEl ? rpEl.value.trim() : ''],
            ];
            try {
                for (const [key, value] of entries) {
                    const res = await fetch(`${API_BASE}/api/config`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ key, value })
                    });
                    if (!res.ok) throw new Error('HTTP ' + res.status);
                    if (window.__configCache) window.__configCache[key] = value;
                }
                showButterbarNotice("✔ Update-Einstellungen gespeichert.");
            } catch (err) {
                showButterbarNotice("⚠ Speichern fehlgeschlagen: " + err.message);
            }
        }

        async function runUpdateCheck(dryRun) {
            const statusEl = document.getElementById("update-status");
            const resultEl = document.getElementById("update-result");
            const btnDry = document.getElementById("update-btn-dryrun");
            const btnRun = document.getElementById("update-btn-run");
            const btnLaunch = document.getElementById("update-btn-launch");
            const chEl = document.getElementById("update-channel-select");
            const ghEl = document.getElementById("update-github-repo");
            const rpEl = document.getElementById("update-repo-path");
            if (!statusEl || !resultEl) return;
            statusEl.textContent = dryRun ? "Prüfe Updates (Dryrun)…" : "Lade Update & prüfe Signatur/SHA-256…";
            statusEl.style.color = 'var(--text-secondary)';
            resultEl.style.display = 'none';
            if (btnLaunch) btnLaunch.style.display = 'none';
            window.__stagedUpdateInfo = null;
            const busy = (b, on) => { if (b) { b.disabled = on; b.style.opacity = on ? '0.5' : ''; } };
            busy(btnDry, true); busy(btnRun, true);
            try {
                const payload = {
                    dry_run: !!dryRun,
                    save_config: true,
                    channel: chEl ? chEl.value : 'auto',
                    github_repo: ghEl ? (ghEl.value.trim() || 'B1ackbu2n51/Rainbow-Hermes') : 'B1ackbu2n51/Rainbow-Hermes',
                    repo_path: rpEl ? rpEl.value.trim() : ''
                };
                const res = await fetch(`${API_BASE}/api/update/run`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (data.ok && data.channel === 'github') {
                    if (data.staged) {
                        const shaShort = String(data.sha256 || '').slice(0, 16);
                        const sigLabel = data.signature_verified ? 'Ed25519 ✔' : 'Signatur aus';
                        statusEl.textContent = `✔ Verifiziert & bereitgestellt: v${data.from} → v${data.to} (${data.asset_name || 'Installer'}, SHA-256 ${shaShort}…, ${sigLabel}) — bitte Start bestätigen.`;
                        statusEl.style.color = '#10b981';
                        window.__stagedUpdateInfo = data;
                        if (btnLaunch) btnLaunch.style.display = '';
                    } else if (data.updated) {
                        statusEl.textContent = `✔ Heruntergeladen: v${data.from} → v${data.to} (${data.asset_name || 'Installer'})` + (data.launched ? ' — Installer gestartet.' : '.');
                        statusEl.style.color = '#10b981';
                    } else if (data.update_available) {
                        statusEl.textContent = `⬆ Update verfügbar auf GitHub: v${data.current_version} → v${data.latest_version} (${data.tag || ''}).`;
                        statusEl.style.color = '#f59e0b';
                    } else {
                        statusEl.textContent = `✔ Aktuell (v${data.current_version} — GitHub: v${data.latest_version}).`;
                        statusEl.style.color = '#10b981';
                    }
                } else if (data.ok && !data.updated && !data.dry_run) {
                    statusEl.textContent = "✔ Aktuell — keine ausstehenden Commits.";
                    statusEl.style.color = '#10b981';
                } else if (data.ok && data.dry_run) {
                    statusEl.textContent = `⬆ ${data.would_update} Commit(s) verfügbar (${data.files_changed || 0} Dateien), von ${data.from}.`;
                    statusEl.style.color = '#f59e0b';
                } else if (data.ok && data.updated) {
                    statusEl.textContent = `✔ Aktualisiert: ${data.commits} Commit(s), ${data.from} → ${data.to}. Backup: ${data.backup_dir}`;
                    statusEl.style.color = '#10b981';
                } else {
                    statusEl.textContent = "✖ Update fehlgeschlagen: " + (data.error || "Unbekannter Fehler");
                    statusEl.style.color = '#ef4444';
                }
                resultEl.textContent = JSON.stringify(data, null, 2);
                resultEl.style.display = '';
            } catch (err) {
                statusEl.textContent = "✖ Gateway nicht erreichbar: " + err.message;
                statusEl.style.color = '#ef4444';
            } finally {
                busy(btnDry, false); busy(btnRun, false);
            }
        }

        async function launchStagedUpdate() {
            const statusEl = document.getElementById("update-status");
            const resultEl = document.getElementById("update-result");
            const btnLaunch = document.getElementById("update-btn-launch");
            const info = window.__stagedUpdateInfo || {};
            const summary = `Geprüften Installer jetzt starten?\n\nDatei: ${info.asset_name || 'Installer'}\nVersion: v${info.from || '?'} → v${info.to || '?'}\nSHA-256: ${String(info.sha256 || '').slice(0, 24)}…\nEd25519-Signatur: ${info.signature_verified ? 'verifiziert' : 'deaktiviert'}`;
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(summary, { title: 'Update-Installer starten', okLabel: 'Jetzt starten' }))) {
                return;
            }
            if (btnLaunch) { btnLaunch.disabled = true; btnLaunch.style.opacity = '0.5'; }
            try {
                const res = await fetch(`${API_BASE}/api/update/launch`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ confirm: true })
                });
                const data = await res.json();
                if (data.ok) {
                    if (statusEl) {
                        statusEl.textContent = data.launched
                            ? `▶ Installer nach erneuter SHA-256-Prüfung gestartet (${data.asset_name || 'Installer'}).`
                            : `✔ Installer erneut verifiziert (Start unterdrückt): ${data.path || ''}`;
                        statusEl.style.color = '#10b981';
                    }
                    if (btnLaunch) btnLaunch.style.display = 'none';
                    window.__stagedUpdateInfo = null;
                } else if (statusEl) {
                    statusEl.textContent = "✖ Start abgebrochen: " + (data.error || "Unbekannter Fehler");
                    statusEl.style.color = '#ef4444';
                }
                if (resultEl) {
                    resultEl.textContent = JSON.stringify(data, null, 2);
                    resultEl.style.display = '';
                }
            } catch (err) {
                if (statusEl) {
                    statusEl.textContent = "✖ Gateway nicht erreichbar: " + err.message;
                    statusEl.style.color = '#ef4444';
                }
            } finally {
                if (btnLaunch) { btnLaunch.disabled = false; btnLaunch.style.opacity = ''; }
            }
        }

        function openAddCredentialModal() {
            document.getElementById("modal-add-credential").classList.add("open");
        }

        function closeAddCredentialModal() {
            document.getElementById("modal-add-credential").classList.remove("open");
        }

        function updateCredKindFields(kind) {
            // Passt Labels an
        }

        async function saveNewCredential() {
            // WP-8.2b: Modal-Eintrag persistiert jetzt im echten .env-Tresor (/api/env).
            const label = document.getElementById("cred-label").value.trim();
            const identifier = document.getElementById("cred-identifier").value.trim();
            const secret = document.getElementById("cred-secret").value;
            if (!label && !secret) { showButterbarNotice("⚠ Leerer Eintrag — nichts zu speichern."); return; }
            // Env-Key aus der Bezeichnung ableiten (A–Z, 0–9, _).
            let key = label.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
            if (!key) key = 'CREDENTIAL_' + Date.now();
            const value = secret || identifier;
            try {
                const res = await fetch(`${API_BASE}/api/env`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key, value }) });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                closeAddCredentialModal();
                showButterbarNotice(`✔ Gespeichert im .env-Tresor: ${key}`);
                loadVaultEntries(); // Liste aktualisieren, falls Vault-View offen.
            } catch (err) {
                showButterbarNotice("⚠ Speichern fehlgeschlagen: " + err.message);
            }
        }

        async function startSshTunnelAction() {
            const host = document.getElementById("ssh-host").value.trim();
            const port = parseInt(document.getElementById("ssh-port").value, 10) || 22;
            const user = document.getElementById("ssh-user").value.trim() || "root";
            const remotePort = parseInt(document.getElementById("ssh-remote-port").value, 10) || 8808;

            const notice = document.getElementById("ssh-status-notice");
            notice.style.display = "block";
            notice.style.background = "rgba(56,189,248,0.15)";
            notice.style.color = "#38bdf8";
            notice.innerText = `Baue SSH-Tunnel auf zu ${user}@${host}:${port}...`;

            try {
                const res = await fetch(`${API_BASE}/api/gateway/ssh-tunnel`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ host, port, user, remote_port: remotePort, local_port: parseInt(window.location.port, 10) || 8808 })
                });
                const data = await res.json();
                notice.style.background = "rgba(16,185,129,0.15)";
                notice.style.color = "#10b981";
                notice.innerText = data.message || "SSH-Tunnel erfolgreich aufgebaut!";
                setTimeout(() => closeSshTunnelModal(), 1500);
            } catch (err) {
                notice.style.background = "rgba(239,68,68,0.15)";
                notice.style.color = "#ef4444";
                notice.innerText = "Fehler beim SSH-Verbindungsaufbau.";
            }
        }

        function cycleApprovalMode() {
            const cfg = window.__configCache || {};
            const current = cfg['security.approval_mode'] || cfg['permissions.approval_mode'] || cfg['approvals.mode'] || 'smart';
            const next = window.HermesStatusMetrics
                ? window.HermesStatusMetrics.cycleNextApprovalMode(current)
                : (current === 'smart' ? 'auto' : current === 'auto' ? 'manual' : 'smart');
            const synced = window.HermesStatusMetrics
                ? window.HermesStatusMetrics.syncApprovalUi(document, next)
                : { mode: next, label: next };
            showButterbarNotice(`Freigabemodus geändert zu: ${synced.label}`);
            saveConfigField('security.approval_mode', next);
        }

        function ingestServerContextMetadata(servers) {
            if (!Array.isArray(servers) || !servers.length) return;
            const merged = {};
            servers.forEach(s => {
                if (s && s.model_context_lengths && typeof s.model_context_lengths === 'object') {
                    Object.assign(merged, s.model_context_lengths);
                }
                if (Array.isArray(s.models)) {
                    s.models.forEach(m => registerDiscoveredModel(m, s.name, s.base_url, { contextInfo: (s.model_context_lengths || {})[m] || null }));
                }
            });
            if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.setModelContextMap === 'function') {
                window.HermesStatusMetrics.setModelContextMap(merged);
            }
            syncContextControlsUi();
        }

        async function triggerDiscovery() {
            showButterbarNotice("Scanne lokale Ports :1234, :11434, :8000...");
            try {
                let res = await fetch(`${API_BASE}/api/providers/local-inference/discover`);
                let data = await res.json();
                let servers = Array.isArray(data.servers) ? data.servers : (Array.isArray(data) ? data : []);
                let usedLan = false;
                if (servers.length === 0) {
                    usedLan = true;
                    showButterbarNotice("Lokal kein Server — scanne LAN & Tailscale...");
                    res = await fetch(`${API_BASE}/api/providers/local-inference/discover?lan=true`);
                    data = await res.json();
                    servers = Array.isArray(data.servers) ? data.servers : (Array.isArray(data) ? data : []);
                }
                ingestServerContextMetadata(servers);
                if (typeof registerDiscoveredModel === 'function') {
                    servers.forEach(s => {
                        const sCtx = (s.model_context_lengths && typeof s.model_context_lengths === 'object') ? s.model_context_lengths : {};
                        (s.models || []).forEach(m => {
                            registerDiscoveredModel(m, s.name, s.base_url, { contextInfo: sCtx[m] || null });
                        });
                    });
                }
                const scopeNote = usedLan && Array.isArray(data.scanned_subnets) && data.scanned_subnets.length > 0
                    ? ` (${data.scanned_subnets.join(', ')})`
                    : '';
                showButterbarNotice(`${servers.length} Endpunkt(e) erkannt${scopeNote}`);
            } catch {
                showButterbarNotice("Scan abgeschlossen (Lokal bereit)");
            }
        }

        /* ----------------------------------------------------------------------
           WORKING DIRECTORY (CWD), MULTI-WORKSPACE & PER-CHAT CWD CONTROLLER (v0.5.7)
           ---------------------------------------------------------------------- */
        window.__globalCwdState = window.__globalCwdState || { cwd: '', extra_dirs: [], all_dirs: [] };
        window.__activeSessionCwdState = window.__activeSessionCwdState || {
            session_id: null,
            session_cwd: null,
            effective_cwd: '',
            inherited: true
        };
        let __cwdModalActiveTab = 'chat';
        let __cwdModalTargetSessionId = null;
        let __cwdModalSessionState = null;
        let __activeSessionCwdReqSeq = 0;
        let __lastAppliedUiCwd = '';

        function _resolveCurrentActiveSessionId() {
            if (typeof activeSessionId !== 'undefined' && activeSessionId) return activeSessionId;
            if (window.__activeSessionId) return window.__activeSessionId;
            if (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number') {
                const cur = chatTabs[activeChatTabIndex];
                if (cur && cur.sessionId) return cur.sessionId;
            }
            return null;
        }

        function _resolveSessionDisplayName(sid) {
            if (!sid) return 'Aktiver Chat';
            if (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs)) {
                const tab = chatTabs.find(x => x && x.sessionId === sid);
                if (tab && tab.title) return tab.title;
            }
            if (typeof allDbSessions !== 'undefined' && Array.isArray(allDbSessions)) {
                const db = allDbSessions.find(x => x && x.id === sid);
                if (db && db.title) return db.title;
            }
            return sid.length > 26 ? sid.slice(0, 26) + '…' : sid;
        }

        function _isEnglishUi() {
            return typeof window.getUiLang === 'function' && window.getUiLang() === 'en';
        }

        function updateStatusbarCwdDisplay() {
            const g = window.__globalCwdState || { cwd: '', extra_dirs: [], all_dirs: [] };
            const s = window.__activeSessionCwdState || { session_cwd: null, effective_cwd: '', inherited: true };
            const isChatOverride = !!(s.session_cwd && !s.inherited);
            const effCwd = (isChatOverride ? s.session_cwd : (s.effective_cwd || g.cwd || '')).trim();
            const sbCwd = document.getElementById("sb-cwd");
            if (sbCwd && effCwd) {
                sbCwd.innerText = effCwd;
            }
            const scopeEl = document.getElementById("sb-cwd-scope");
            const extraCount = Array.isArray(g.extra_dirs) ? g.extra_dirs.length : 0;
            if (scopeEl) {
                if (isChatOverride && extraCount > 0) {
                    scopeEl.textContent = `📌 Chat · +${extraCount}`;
                    scopeEl.style.display = 'inline-flex';
                    scopeEl.style.background = 'rgba(245,158,11,0.18)';
                    scopeEl.style.color = '#fbbf24';
                } else if (isChatOverride) {
                    scopeEl.textContent = '📌 Chat';
                    scopeEl.style.display = 'inline-flex';
                    scopeEl.style.background = 'rgba(245,158,11,0.18)';
                    scopeEl.style.color = '#fbbf24';
                } else if (extraCount > 0) {
                    scopeEl.textContent = `+${extraCount}`;
                    scopeEl.style.display = 'inline-flex';
                    scopeEl.style.background = 'rgba(56,189,248,0.16)';
                    scopeEl.style.color = '#38bdf8';
                } else {
                    scopeEl.textContent = '';
                    scopeEl.style.display = 'none';
                }
            }
            const wrapEl = document.getElementById("sb-cwd-wrap");
            if (wrapEl) {
                const en = _isEnglishUi();
                const lines = [];
                if (isChatOverride) {
                    lines.push(en ? `Chat directory: ${s.session_cwd}` : `Chat-Ordner: ${s.session_cwd}`);
                    if (g.cwd) lines.push(en ? `Global default: ${g.cwd}` : `Globaler Standard: ${g.cwd}`);
                } else if (effCwd) {
                    lines.push(en ? `Working directory: ${effCwd}` : `Arbeitsverzeichnis: ${effCwd}`);
                }
                if (extraCount > 0) {
                    lines.push((en ? `Additional workspaces (${extraCount}): ` : `Weitere Arbeitsverzeichnisse (${extraCount}): `) + g.extra_dirs.join(', '));
                }
                if (lines.length > 0) wrapEl.title = lines.join('\n');
            }
            return effCwd;
        }

        function applyGlobalWorkspacePayload(data) {
            if (!data || typeof data !== 'object') return;
            const prev = window.__globalCwdState || {
                cwd: '',
                extra_dirs: [],
                all_dirs: [],
                writable_dirs: [],
                workspace_readonly_default: true,
                always_mount_dir: '',
                always_mount_mode: 'off'
            };
            const cwd = typeof data.cwd === 'string' && data.cwd.trim()
                ? data.cwd.trim()
                : (typeof data.global_cwd === 'string' && data.global_cwd.trim() ? data.global_cwd.trim() : prev.cwd);
            const extra_dirs = Array.isArray(data.extra_dirs) ? data.extra_dirs : prev.extra_dirs;
            const all_dirs = Array.isArray(data.all_dirs)
                ? data.all_dirs
                : (cwd ? [cwd, ...extra_dirs.filter(d => d.toLowerCase() !== cwd.toLowerCase())] : [...extra_dirs]);
            const writable_dirs = Array.isArray(data.writable_dirs) ? data.writable_dirs : (prev.writable_dirs || []);
            const workspace_readonly_default = typeof data.workspace_readonly_default === 'boolean'
                ? data.workspace_readonly_default
                : (prev.workspace_readonly_default !== false);
            const always_mount_dir = typeof data.always_mount_dir === 'string'
                ? data.always_mount_dir
                : (data.always_mount_dir === null ? '' : (prev.always_mount_dir || ''));
            const always_mount_mode = typeof data.always_mount_mode === 'string' && data.always_mount_mode.trim()
                ? data.always_mount_mode.trim().toLowerCase()
                : (prev.always_mount_mode || 'off');
            window.__globalCwdState = {
                cwd,
                extra_dirs,
                all_dirs,
                writable_dirs,
                workspace_readonly_default,
                always_mount_dir,
                always_mount_mode
            };
            if (window.__activeSessionCwdState && window.__activeSessionCwdState.inherited) {
                window.__activeSessionCwdState.effective_cwd = cwd;
            }
            const effCwd = updateStatusbarCwdDisplay();
            if (effCwd && effCwd !== __lastAppliedUiCwd) {
                __lastAppliedUiCwd = effCwd;
                if (typeof switchDirectory === 'function') switchDirectory(effCwd);
                if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
            }
        }

        async function loadInitialCwd() {
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`);
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    const input = document.getElementById("cwd-input-field");
                    if (input && data.cwd) input.value = data.cwd;
                }
            } catch (e) {
                try {
                    const res = await fetch(`${API_BASE}/api/system/cwd`);
                    const data = await res.json();
                    if (data && data.ok && data.cwd) {
                        applyGlobalWorkspacePayload(data);
                        const input = document.getElementById("cwd-input-field");
                        if (input) input.value = data.cwd;
                    }
                } catch (e2) {
                    console.warn("Konnte CWD nicht laden:", e2);
                }
            }
            const sid = _resolveCurrentActiveSessionId();
            if (sid) {
                await refreshActiveSessionCwd({ sessionId: sid });
            } else if (typeof refreshGitStatusBar === "function") {
                refreshGitStatusBar();
            }
        }

        async function refreshActiveSessionCwd(opts) {
            const sid = (opts && opts.sessionId) || _resolveCurrentActiveSessionId();
            const seq = ++__activeSessionCwdReqSeq;
            if (opts && opts.resetFirst) {
                const gCwd = (window.__globalCwdState && window.__globalCwdState.cwd) || '';
                window.__activeSessionCwdState = {
                    session_id: sid || null,
                    session_cwd: null,
                    effective_cwd: gCwd,
                    inherited: true
                };
                updateStatusbarCwdDisplay();
            }
            if (!sid) return;
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/cwd`);
                if (!res.ok) return;
                const data = await res.json();
                if (seq !== __activeSessionCwdReqSeq) return;
                if (!data || !data.ok) return;
                applyGlobalWorkspacePayload({
                    cwd: data.global_cwd,
                    extra_dirs: data.extra_dirs,
                    all_dirs: data.all_dirs
                });
                window.__activeSessionCwdState = {
                    session_id: sid,
                    session_cwd: data.session_cwd || null,
                    effective_cwd: data.effective_cwd || data.global_cwd || '',
                    inherited: !!data.inherited
                };
                const effCwd = updateStatusbarCwdDisplay();
                if (effCwd && effCwd !== __lastAppliedUiCwd) {
                    __lastAppliedUiCwd = effCwd;
                    if (typeof switchDirectory === 'function') switchDirectory(effCwd);
                    if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
                    const gitPane = document.getElementById('git-review-container');
                    if (gitPane && gitPane.offsetParent !== null && typeof loadGitReviewView === 'function') {
                        loadGitReviewView();
                    }
                }
            } catch (_) {
                /* offline / ephemeral fallback */
            }
        }

        function switchCwdModalTab(tab) {
            __cwdModalActiveTab = tab === 'global' ? 'global' : 'chat';
            const chatPanel = document.getElementById('cwd-panel-chat');
            const globalPanel = document.getElementById('cwd-panel-global');
            const chatBtn = document.getElementById('cwd-tab-btn-chat');
            const globalBtn = document.getElementById('cwd-tab-btn-global');
            if (chatPanel) chatPanel.style.display = __cwdModalActiveTab === 'chat' ? 'block' : 'none';
            if (globalPanel) globalPanel.style.display = __cwdModalActiveTab === 'global' ? 'block' : 'none';
            const applyTabStyle = (btn, active) => {
                if (!btn) return;
                btn.style.background = active ? 'rgba(56,189,248,0.18)' : '';
                btn.style.borderColor = active ? '#38bdf8' : '';
                btn.style.color = active ? '#38bdf8' : '';
                btn.style.fontWeight = active ? '700' : '';
            };
            applyTabStyle(chatBtn, __cwdModalActiveTab === 'chat');
            applyTabStyle(globalBtn, __cwdModalActiveTab === 'global');
        }

        function renderWorkspaceModalState(opts) {
            const g = window.__globalCwdState || { cwd: '', extra_dirs: [], all_dirs: [] };
            const s = __cwdModalSessionState || window.__activeSessionCwdState || {
                session_id: __cwdModalTargetSessionId,
                session_cwd: null,
                effective_cwd: g.cwd,
                inherited: true
            };
            const en = _isEnglishUi();
            const preserveInputs = !!(opts && opts.preserveInputs);

            // Global primary input + per-folder RO/RW Sandbox toggle
            const globalInput = document.getElementById('cwd-input-field');
            if (globalInput && (!preserveInputs || !globalInput.value.trim())) {
                globalInput.value = g.cwd || '';
            }
            const normPathKey = (p) => String(p || '').trim().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
            const writableSet = new Set((Array.isArray(g.writable_dirs) ? g.writable_dirs : []).map(normPathKey));
            const isDirWritableInSandbox = (p) => g.workspace_readonly_default === false || writableSet.has(normPathKey(p));

            const primaryRow = document.getElementById('cwd-primary-sandbox-access-row');
            if (primaryRow) {
                if (g.cwd) {
                    const pRw = isDirWritableInSandbox(g.cwd);
                    const safeP = escPanelsAttr(g.cwd);
                    primaryRow.innerHTML = `
                        <span>${en ? 'Sandbox access (without lease):' : 'Sandbox-Zugriff (ohne Lease):'}</span>
                        <button type="button" class="btn-outline" style="font-size:0.71rem; padding:2px 9px; ${pRw ? 'border-color:#22c55e; color:#4ade80;' : 'border-color:#94a3b8; color:var(--text-secondary);'}" data-dir-path="${safeP}" data-next-writable="${pRw ? 'false' : 'true'}" data-on-click="toggleWorkspaceDirWritable(this.dataset.dirPath, this.dataset.nextWritable === 'true')" title="${en ? 'Toggle write permission in Sandbox mode for this folder' : 'Schreibrecht im Sandbox-Modus für diesen Ordner umschalten'}">${pRw ? (en ? '✏️ Writable (RW)' : '✏️ Schreibbar (RW)') : (en ? '🔒 Read-Only (RO)' : '🔒 Nur Lesen (RO)')}</button>
                    `;
                } else {
                    primaryRow.innerHTML = '';
                }
            }
            const amInput = document.getElementById('cwd-always-mount-input');
            if (amInput && !preserveInputs) {
                amInput.value = g.always_mount_dir || '';
            }
            const amMode = document.getElementById('cwd-always-mount-mode');
            if (amMode && !preserveInputs) {
                amMode.value = ['off', 'ro', 'rw'].includes(g.always_mount_mode) ? g.always_mount_mode : 'off';
            }

            // Chat banner & input
            const banner = document.getElementById('cwd-chat-status-banner');
            const targetSid = __cwdModalTargetSessionId || s.session_id;
            const chatTitle = _resolveSessionDisplayName(targetSid);
            if (banner) {
                if (!targetSid) {
                    banner.innerHTML = en
                        ? '⚠️ No active chat selected. Switch to the <strong>Global Workspaces</strong> tab.'
                        : '⚠️ Kein aktiver Chat ausgewählt. Nutze den Tab <strong>Allgemeine Verzeichnisse</strong>.';
                } else if (s.session_cwd && !s.inherited) {
                    banner.innerHTML = en
                        ? `<strong>💬 ${escapeHtml(chatTitle)}</strong><br>📌 Dedicated chat directory active: <code style="color:#fbbf24;">${escapeHtml(s.session_cwd)}</code>`
                        : `<strong>💬 ${escapeHtml(chatTitle)}</strong><br>📌 Eigener Chat-Ordner aktiv: <code style="color:#fbbf24;">${escapeHtml(s.session_cwd)}</code>`;
                } else {
                    banner.innerHTML = en
                        ? `<strong>💬 ${escapeHtml(chatTitle)}</strong><br>🌐 Inheriting global default: <code>${escapeHtml(g.cwd || '—')}</code>`
                        : `<strong>💬 ${escapeHtml(chatTitle)}</strong><br>🌐 Erbt globalen Standard: <code>${escapeHtml(g.cwd || '—')}</code>`;
                }
            }
            const chatInput = document.getElementById('chat-cwd-input-field');
            if (chatInput && !preserveInputs) {
                chatInput.value = s.session_cwd || '';
            }
            const resetBtn = document.getElementById('btn-reset-chat-cwd');
            if (resetBtn) {
                resetBtn.disabled = !(s.session_cwd && !s.inherited);
                resetBtn.style.opacity = resetBtn.disabled ? '0.5' : '1';
            }

            // Chat quick-pick chips (all configured global workspaces)
            const quickChips = document.getElementById('cwd-chat-quick-chips');
            if (quickChips) {
                const dirs = Array.isArray(g.all_dirs) && g.all_dirs.length > 0
                    ? g.all_dirs
                    : (g.cwd ? [g.cwd] : []);
                if (dirs.length === 0) {
                    quickChips.innerHTML = `<span style="font-size:0.74rem; color:var(--text-secondary);">${en ? 'No global workspaces configured yet.' : 'Noch keine allgemeinen Arbeitsverzeichnisse konfiguriert.'}</span>`;
                } else {
                    quickChips.innerHTML = dirs.map((dir, idx) => {
                        const badge = idx === 0 ? '★ ' : '📁 ';
                        return `<span class="field-chip" data-dir-path="${escPanelsAttr(dir)}" data-on-click="setChatDirectoryField(this.dataset.dirPath)" title="${escPanelsAttr(dir)}">${badge}${escapeHtml(dir)}</span>`;
                    }).join('');
                }
            }

            // Extra global workspace directories list
            const extraList = document.getElementById('cwd-extra-dirs-list');
            if (extraList) {
                const extras = Array.isArray(g.extra_dirs) ? g.extra_dirs : [];
                if (extras.length === 0) {
                    extraList.innerHTML = `<div style="font-size:0.75rem; color:var(--text-secondary); padding:0.5rem 0.65rem; border:1px dashed var(--border); border-radius:8px;">${en ? 'No additional workspace directories added yet. Use "+ Add" or "📂 Pick & add" above.' : 'Noch keine weiteren Arbeitsverzeichnisse hinzugefügt. Nutze oben „+ Hinzufügen“ oder „📂 Wählen & hinzufügen“.'}</div>`;
                } else {
                    extraList.innerHTML = extras.map(dir => {
                        const safe = escPanelsAttr(dir);
                        const dRw = isDirWritableInSandbox(dir);
                        return `
                            <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem; padding:0.42rem 0.6rem; border:1px solid var(--border); border-radius:8px; background:rgba(148,163,184,0.06);">
                                <span style="font-family:monospace; font-size:0.78rem; color:var(--text-primary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${safe}">📁 ${escapeHtml(dir)}</span>
                                <div style="display:flex; align-items:center; gap:0.35rem; flex-shrink:0;">
                                    <button type="button" class="btn-outline" style="font-size:0.69rem; padding:2px 7px; ${dRw ? 'border-color:#22c55e; color:#4ade80;' : ''}" data-dir-path="${safe}" data-next-writable="${dRw ? 'false' : 'true'}" data-on-click="toggleWorkspaceDirWritable(this.dataset.dirPath, this.dataset.nextWritable === 'true')" title="${en ? 'Toggle Sandbox write access (default: RO)' : 'Schreibrecht im Sandbox-Modus umschalten (Standard: Nur Lesen)'}">${dRw ? '✏️ RW' : '🔒 RO'}</button>
                                    <button type="button" class="btn-outline" style="font-size:0.7rem; padding:2px 7px;" data-dir-path="${safe}" data-on-click="setPrimaryWorkspaceDir(this.dataset.dirPath)" title="${en ? 'Make primary default' : 'Als primären Standard setzen'}">★ ${en ? 'Default' : 'Standard'}</button>
                                    <button type="button" class="btn-outline" style="font-size:0.7rem; padding:2px 7px; color:#f87171; border-color:rgba(248,113,113,0.35);" data-dir-path="${safe}" data-on-click="removeExtraWorkspaceDir(this.dataset.dirPath)" title="${en ? 'Remove' : 'Entfernen'}">✕</button>
                                </div>
                            </div>
                        `;
                    }).join('');
                }
            }
        }

        async function openDirectoryPickerModal(opts) {
            const o = (opts && typeof opts === 'object') ? opts : {};
            __cwdModalTargetSessionId = o.sessionId || _resolveCurrentActiveSessionId();
            const preferredTab = o.tab === 'global' ? 'global' : (o.tab === 'chat' ? 'chat' : (__cwdModalTargetSessionId ? 'chat' : 'global'));
            switchCwdModalTab(preferredTab);
            const modal = document.getElementById("modal-cwd-picker");
            if (modal) modal.classList.add("open");

            __cwdModalSessionState = (__cwdModalTargetSessionId && window.__activeSessionCwdState && window.__activeSessionCwdState.session_id === __cwdModalTargetSessionId)
                ? Object.assign({}, window.__activeSessionCwdState)
                : { session_id: __cwdModalTargetSessionId, session_cwd: null, effective_cwd: window.__globalCwdState?.cwd || '', inherited: true };
            renderWorkspaceModalState();

            try {
                const wsRes = await fetch(`${API_BASE}/api/system/workspaces`);
                const wsData = await wsRes.json();
                if (wsData && wsData.ok) applyGlobalWorkspacePayload(wsData);
            } catch (_) {}

            if (__cwdModalTargetSessionId) {
                try {
                    const sRes = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(__cwdModalTargetSessionId)}/cwd`);
                    const sData = await sRes.json();
                    if (sData && sData.ok) {
                        __cwdModalSessionState = {
                            session_id: __cwdModalTargetSessionId,
                            session_cwd: sData.session_cwd || null,
                            effective_cwd: sData.effective_cwd || sData.global_cwd || '',
                            inherited: !!sData.inherited
                        };
                        if (__cwdModalTargetSessionId === _resolveCurrentActiveSessionId()) {
                            window.__activeSessionCwdState = Object.assign({}, __cwdModalSessionState);
                            updateStatusbarCwdDisplay();
                        }
                    }
                } catch (_) {}
            }
            renderWorkspaceModalState();
        }

        function openDirectoryPicker(opts) {
            openDirectoryPickerModal(opts);
        }

        function closeDirectoryPickerModal() {
            const modal = document.getElementById("modal-cwd-picker");
            if (modal) modal.classList.remove("open");
        }

        function setDirectoryField(p) {
            const input = document.getElementById("cwd-input-field");
            if (input) {
                input.value = p;
                input.focus();
            }
        }

        function setChatDirectoryField(p) {
            const input = document.getElementById("chat-cwd-input-field");
            if (input) {
                input.value = p;
                input.focus();
            }
        }

        async function _pickFolderViaGateway(initialDir) {
            showButterbarNotice(_isEnglishUi() ? 'Opening folder picker dialog…' : 'Ordner-Auswahldialog wird geöffnet…');
            try {
                const res = await fetch(`${API_BASE}/api/system/pick-folder`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ initial_dir: (initialDir && String(initialDir).trim()) || null })
                });
                const data = await res.json();
                if (data && data.ok && data.path) {
                    return data.path;
                }
                if (data && data.cancelled) {
                    return null;
                }
                if (data && data.error) {
                    showButterbarNotice(`⚠ ${data.error}`);
                }
                return null;
            } catch (e) {
                showButterbarNotice(`⚠ Ordner-Dialog fehlgeschlagen: ${e && e.message ? e.message : '?'}`);
                return null;
            }
        }

        async function pickFolderIntoInput(inputId) {
            const input = document.getElementById(inputId);
            const initial = input ? input.value.trim() : (window.__globalCwdState?.cwd || '');
            const picked = await _pickFolderViaGateway(initial);
            if (picked && input) {
                input.value = picked;
                input.focus();
                showButterbarNotice(`📁 Ausgewählt: ${picked}`);
            }
        }

        async function pickAndAddExtraWorkspaceDir() {
            const input = document.getElementById('cwd-extra-input-field');
            const initial = (input && input.value.trim()) || window.__globalCwdState?.cwd || '';
            const picked = await _pickFolderViaGateway(initial);
            if (picked) {
                await addExtraWorkspaceDir(picked);
            }
        }

        async function toggleWorkspaceDirWritable(targetPath, makeWritable) {
            if (!targetPath) return false;
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'set_writable', path: targetPath, writable: !!makeWritable })
                });
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    renderWorkspaceModalState({ preserveInputs: true });
                    showButterbarNotice(makeWritable
                        ? `✏️ Im Sandbox-Modus schreibbar: ${targetPath}`
                        : `🔒 Im Sandbox-Modus schreibgeschützt (Nur Lesen): ${targetPath}`);
                    return true;
                }
                showButterbarNotice(`⚠ ${(data && data.error) || 'Umschalten fehlgeschlagen.'}`);
            } catch (e) {
                showButterbarNotice(`⚠ Fehler: ${e && e.message ? e.message : '?'}`);
            }
            return false;
        }

        async function saveAlwaysMountFromModal() {
            const inp = document.getElementById('cwd-always-mount-input');
            const sel = document.getElementById('cwd-always-mount-mode');
            const pathVal = inp ? inp.value.trim() : '';
            const modeVal = sel ? sel.value : 'off';
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'set_always_mount', path: pathVal, mode: modeVal })
                });
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    renderWorkspaceModalState();
                    showButterbarNotice(modeVal === 'off'
                        ? '📌 Immer-Mount (/shared) deaktiviert.'
                        : `📌 Immer-Mount (/shared) aktiv (${modeVal.toUpperCase()}): ${data.always_mount_dir || pathVal}`);
                    return true;
                }
                showButterbarNotice(`⚠ ${(data && data.error) || 'Speichern fehlgeschlagen.'}`);
            } catch (e) {
                showButterbarNotice(`⚠ Fehler: ${e && e.message ? e.message : '?'}`);
            }
            return false;
        }

        async function addExtraWorkspaceDir(pathOpt) {
            const input = document.getElementById('cwd-extra-input-field');
            const targetPath = typeof pathOpt === 'string' && pathOpt.trim()
                ? pathOpt.trim()
                : (input ? input.value.trim() : '');
            if (!targetPath) {
                showButterbarNotice(_isEnglishUi() ? 'Please enter or select a directory path.' : 'Bitte gib einen gültigen Verzeichnispfad an.');
                return false;
            }
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'add', path: targetPath })
                });
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    if (input) input.value = '';
                    renderWorkspaceModalState({ preserveInputs: true });
                    showButterbarNotice(`✔ Arbeitsverzeichnis hinzugefügt: ${targetPath}`);
                    return true;
                }
                const errMsg = (data && data.error) || 'Verzeichnis konnte nicht hinzugefügt werden.';
                if (typeof window.hermesNotice === 'function') window.hermesNotice(errMsg, 'error');
                else showButterbarNotice(`✖ ${errMsg}`);
                return false;
            } catch (e) {
                showButterbarNotice(`✖ Netzwerkfehler: ${e && e.message ? e.message : '?'}`);
                return false;
            }
        }

        async function removeExtraWorkspaceDir(pathToRemove) {
            if (!pathToRemove) return false;
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'remove', path: pathToRemove })
                });
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    renderWorkspaceModalState({ preserveInputs: true });
                    showButterbarNotice(`✔ Arbeitsverzeichnis entfernt: ${pathToRemove}`);
                    return true;
                }
                showButterbarNotice(`⚠ ${(data && data.error) || 'Entfernen fehlgeschlagen.'}`);
                return false;
            } catch (e) {
                showButterbarNotice(`✖ Netzwerkfehler: ${e && e.message ? e.message : '?'}`);
                return false;
            }
        }

        async function setPrimaryWorkspaceDir(pathToPromote) {
            if (!pathToPromote) return false;
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'set_primary', path: pathToPromote })
                });
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    renderWorkspaceModalState();
                    if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
                    if (typeof loadGitReviewView === 'function') loadGitReviewView();
                    showButterbarNotice(`✔ Standard-Arbeitsverzeichnis gesetzt: ${data.cwd}`);
                    return true;
                }
                showButterbarNotice(`⚠ ${(data && data.error) || 'Umstellung fehlgeschlagen.'}`);
                return false;
            } catch (e) {
                showButterbarNotice(`✖ Netzwerkfehler: ${e && e.message ? e.message : '?'}`);
                return false;
            }
        }

        async function applySessionDirectory(customPathOpt, sessionIdOpt) {
            const sid = sessionIdOpt || __cwdModalTargetSessionId || _resolveCurrentActiveSessionId();
            if (!sid) {
                showButterbarNotice(_isEnglishUi() ? 'No active chat selected.' : 'Kein aktiver Chat ausgewählt.');
                return false;
            }
            const input = document.getElementById('chat-cwd-input-field');
            const targetPath = typeof customPathOpt === 'string'
                ? customPathOpt.trim()
                : (input ? input.value.trim() : '');
            if (!targetPath) {
                return await resetSessionDirectory(sid);
            }
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/cwd`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ cwd: targetPath })
                });
                const data = await res.json();
                if (data && data.ok) {
                    applyGlobalWorkspacePayload(data);
                    __cwdModalSessionState = {
                        session_id: sid,
                        session_cwd: data.session_cwd || null,
                        effective_cwd: data.effective_cwd || data.global_cwd || '',
                        inherited: !!data.inherited
                    };
                    if (sid === _resolveCurrentActiveSessionId()) {
                        window.__activeSessionCwdState = Object.assign({}, __cwdModalSessionState);
                        const effCwd = updateStatusbarCwdDisplay();
                        if (effCwd) {
                            __lastAppliedUiCwd = effCwd;
                            if (typeof switchDirectory === 'function') switchDirectory(effCwd);
                            if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
                            if (typeof loadGitReviewView === 'function') loadGitReviewView();
                        }
                    }
                    renderWorkspaceModalState();
                    closeDirectoryPickerModal();
                    const roSuffix = data.workspace_readonly_default === false
                        ? 'als Projektordner hinzugefügt'
                        : 'als Projektordner (Sandbox: 🔒 Nur Lesen) hinzugefügt';
                    showButterbarNotice(data.added_to_workspaces
                        ? `📌 Chat-Ordner gesetzt & ${roSuffix}: ${data.session_cwd}`
                        : `📌 Chat-Ordner gesetzt: ${data.session_cwd}`);
                    return true;
                }
                const msg = (data && data.error) || 'Chat-Ordner konnte nicht gesetzt werden.';
                if (typeof window.hermesNotice === 'function') window.hermesNotice(msg, 'error');
                else showButterbarNotice(`✖ ${msg}`);
                return false;
            } catch (e) {
                showButterbarNotice(`✖ Netzwerkfehler: ${e && e.message ? e.message : '?'}`);
                return false;
            }
        }

        async function resetSessionDirectory(sessionIdOpt) {
            const sid = sessionIdOpt || __cwdModalTargetSessionId || _resolveCurrentActiveSessionId();
            if (!sid) return false;
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/cwd`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ cwd: null })
                });
                const data = await res.json();
                if (data && data.ok) {
                    __cwdModalSessionState = {
                        session_id: sid,
                        session_cwd: null,
                        effective_cwd: data.effective_cwd || data.global_cwd || '',
                        inherited: true
                    };
                    if (sid === _resolveCurrentActiveSessionId()) {
                        window.__activeSessionCwdState = Object.assign({}, __cwdModalSessionState);
                        const effCwd = updateStatusbarCwdDisplay();
                        if (effCwd) {
                            __lastAppliedUiCwd = effCwd;
                            if (typeof switchDirectory === 'function') switchDirectory(effCwd);
                            if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
                            if (typeof loadGitReviewView === 'function') loadGitReviewView();
                        }
                    }
                    renderWorkspaceModalState();
                    closeDirectoryPickerModal();
                    showButterbarNotice(`🌐 Chat nutzt wieder den globalen Standard: ${data.effective_cwd || ''}`);
                    return true;
                }
                showButterbarNotice(`⚠ ${(data && data.error) || 'Zurücksetzen fehlgeschlagen.'}`);
                return false;
            } catch (e) {
                showButterbarNotice(`✖ Netzwerkfehler: ${e && e.message ? e.message : '?'}`);
                return false;
            }
        }

        async function applyCustomDirectory() {
            const input = document.getElementById("cwd-input-field");
            if (!input || !input.value.trim()) {
                showButterbarNotice("Bitte gib einen gültigen Pfad an!");
                return;
            }
            const targetPath = input.value.trim();
            showButterbarNotice(`Wechsle Standard-Arbeitsverzeichnis zu '${targetPath}'...`);

            try {
                const res = await fetch(`${API_BASE}/api/system/cwd`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ cwd: targetPath })
                });
                const data = await res.json();
                if (data.ok) {
                    applyGlobalWorkspacePayload(data);
                    renderWorkspaceModalState();
                    showButterbarNotice(`✔ Standard-Arbeitsverzeichnis geändert: ${data.cwd}`);
                    if (typeof refreshGitStatusBar === "function") refreshGitStatusBar();
                    if (typeof loadGitReviewView === "function") loadGitReviewView();
                } else {
                    const msg = `Fehler beim Wechseln des Verzeichnisses: ${data.error || 'Verzeichnis existiert nicht.'}`;
                    if (typeof window.hermesNotice === 'function') window.hermesNotice(msg, 'error');
                    else showButterbarNotice(`✖ ${msg}`);
                }
            } catch (e) {
                if (typeof window.hermesNotice === 'function') window.hermesNotice(`Netzwerkfehler: ${e.message}`, 'error');
                else showButterbarNotice(`✖ Netzwerkfehler: ${e.message}`);
            }
        }

        /* ----------------------------------------------------------------------
           BULK SETTINGS SAVE BUTTON (EINSTELLUNGEN SICHERN)
           ---------------------------------------------------------------------- */
        async function saveAllSettingsInCurrentView() {
            const container = document.getElementById("settings-body-pane");
            if (!container) return;

            showButterbarNotice("Speichere alle Einstellungen...");
            const inputs = container.querySelectorAll("[data-config-key], input, select, textarea");
            let count = 0;

            for (const el of inputs) {
                if (el.disabled || el.getAttribute("data-cli-only") === "true") continue;
                let key = el.getAttribute("data-config-key");
                if (!key) {
                    const oc = el.getAttribute("onchange") || el.getAttribute("data-on-change") || "";
                    const m = oc.match(/saveConfigField\s*\(\s*['"]([^'"]+)['"]/);
                    if (m) key = m[1];
                }

                if (key) {
                    let val = el.type === 'checkbox' ? (el.checked ? "true" : "false") : el.value;
                    if (key === 'toolsets') {
                        const cachedLegacy = (window.__configCache && typeof window.__configCache.toolsets === 'string')
                            ? window.__configCache.toolsets
                            : '';
                        if (String(val).trim() === String(cachedLegacy).trim()) {
                            continue;
                        }
                    }
                    try {
                        if (key === 'terminal.cwd') {
                            await saveConfigField(key, val, { silent: true });
                            count++;
                            continue;
                        }
                        const res = await fetch(`${API_BASE}/api/config`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ key, value: String(val) })
                        });
                        const respData = await res.json().catch(() => null);
                        if (!res.ok || (respData && respData.ok === false)) {
                            continue;
                        }
                        count++;
                        window.__configCache = window.__configCache || {};
                        if (key === 'toolsets' && String(val).trim() === '') {
                            delete window.__configCache['toolsets'];
                            syncFieldDef('toolsets', '');
                        } else {
                            window.__configCache[key] = String(val);
                            syncFieldDef(key, val);
                        }
                        applySettingSideEffect(key, val);
                    } catch (e) {
                        console.error("Fehler beim Speichern von " + key, e);
                    }
                }
            }

            // Desktop Pet neu initialisieren falls geändert
            if (typeof initDesktopPet === "function") {
                initDesktopPet();
            }

            let savedPersonaFile = null;
            if (document.getElementById("settings-persona-textarea") && window.__settingsPersonaDirty) {
                const savedOk = await saveSettingsPersonaFile({ quiet: true });
                if (savedOk) savedPersonaFile = window.__settingsPersonaFile || 'SOUL.md';
            }
            if (document.getElementById("persona-preset-prompt-input") && window.__personaPresetDirty) {
                await saveCurrentPersonalityPreset({ quiet: true });
            }

            const docNote = savedPersonaFile ? ` + ${savedPersonaFile} gespeichert` : '';
            showButterbarNotice(`✔ ${count} Einstellung(en)${docNote} erfolgreich in SQLite gespeichert & angewendet!`);
        }

        /* ----------------------------------------------------------------------
           DESKTOP PET (BEGLEITER) CONTROLLER
           ---------------------------------------------------------------------- */
        const PET_MASCOTS = {
            kira:  { name: "Kira", emoji: "🐈‍⬛" },
            jule:  { name: "Jule", emoji: "🐱" },
            luna:  { name: "Luna", emoji: "🐱" },
            darcy: { name: "Darcy", emoji: "🐯" }
        };

        const PET_QUOTES = [
            "Miau! Rainbow Hermes läuft 100% nativ auf Rust! 🐾",
            "Schnurrr... Alle Aufgaben werden sicher in SQLite gespeichert! 🗄️",
            "Ich passe auf deine Tools und Tasks auf! ✨",
            "Kraul mich gerne zwischendurch — Motivation garantiert! 💖",
            "Bereit für autonome Multi-Turn Tool-Ausführungen! 🚀",
            "Schnurrr... Alles läuft wie am Schnürchen!"
        ];

        let currentPetMood = "idle";
        let petSpeechTimeout = null;
        let petAutoIdleTimer = null;

        async function initDesktopPet(preloadedConfigs) {
            try {
                let configs = preloadedConfigs;
                if (!configs) {
                    const res = await fetch(`${API_BASE}/api/config`);
                    configs = await res.json();
                }
                const enabled = configs['pet.enabled'] === 'true' || configs['pet.enabled'] === true;
                const species = configs['pet.species'] || 'kira';
                const scale = parseFloat(configs['pet.scale']) || 1.0;

                const petContainer = document.getElementById("desktop-pet-container");
                const sbPetBtn = document.getElementById("sb-pet-btn");
                const sbPetStatus = document.getElementById("sb-pet-status");

                if (!petContainer) return;

                if (enabled) {
                    petContainer.style.display = "block";
                    updatePetGraphic(species);
                    if (window.HermesPetDrag) {
                        window.HermesPetDrag.init();
                        if (configs['pet.position']) {
                            window.HermesPetDrag.restoreFromConfig(configs['pet.position']);
                        }
                    }
                    petContainer.style.transform = `scale(${scale})`;
                    petContainer.style.transformOrigin = petContainer.classList.contains('pet-positioned') ? "top left" : "bottom right";
                    if (window.HermesPetDrag) window.HermesPetDrag.reclamp();
                    if (sbPetBtn) sbPetBtn.style.color = "#38bdf8";
                    if (sbPetStatus) sbPetStatus.innerText = "Pet: An";
                } else {
                    petContainer.style.display = "none";
                    if (sbPetBtn) sbPetBtn.style.color = "inherit";
                    if (sbPetStatus) sbPetStatus.innerText = "Pet: Aus";
                }
            } catch (e) {
                console.warn("Pet init:", e);
            }
        }

        function toggleDesktopPet() {
            const petContainer = document.getElementById("desktop-pet-container");
            if (!petContainer) return;
            const isVisible = petContainer.style.display !== "none";
            const newEnabled = !isVisible;

            saveConfigField('pet.enabled', newEnabled);
            initDesktopPet();
            showButterbarNotice(`Begleiter (Desktop Pet) ${newEnabled ? 'aktiviert 🐾' : 'ausgeblendet'}.`);
        }

        function closeDesktopPet() {
            const petContainer = document.getElementById("desktop-pet-container");
            if (petContainer) petContainer.style.display = "none";
            const sbPetBtn = document.getElementById("sb-pet-btn");
            const sbPetStatus = document.getElementById("sb-pet-status");
            if (sbPetBtn) sbPetBtn.style.color = "inherit";
            if (sbPetStatus) sbPetStatus.innerText = "Pet: Aus";
            if (window.__configCache) window.__configCache['pet.enabled'] = false;
            if (typeof syncFieldDef === 'function') syncFieldDef('pet.enabled', false);
            saveConfigField('pet.enabled', false);
            if (window.HermesNative && typeof window.HermesNative.closeAuxWindow === 'function' && window.HermesNative.isTauri()) {
                window.HermesNative.closeAuxWindow('pet-overlay').catch(() => {});
            }
            showButterbarNotice('Begleiter (Desktop Pet) geschlossen.');
        }

        function updatePetGraphic(speciesKey) {
            const m = PET_MASCOTS[speciesKey] || PET_MASCOTS.kira;
            const graphicEl = document.getElementById("pet-avatar-graphic");
            const labelEl = document.getElementById("pet-name-label");
            if (graphicEl) {
                if (window.HermesPetMascot && typeof window.HermesPetMascot.renderSvg === 'function') {
                    graphicEl.innerHTML = window.HermesPetMascot.renderSvg(speciesKey);
                } else {
                    graphicEl.innerText = m.emoji;
                }
            }
            if (labelEl) labelEl.innerText = m.name;
        }

        function setPetMood(mood, customText) {
            const norm = (window.HermesPetMascot && typeof window.HermesPetMascot.normalizeMood === 'function')
                ? window.HermesPetMascot.normalizeMood(mood)
                : String(mood || 'idle');
            currentPetMood = norm;
            if (petAutoIdleTimer) {
                clearTimeout(petAutoIdleTimer);
                petAutoIdleTimer = null;
            }

            const wrap = document.getElementById("pet-avatar-wrap");
            const graphic = document.getElementById("pet-avatar-graphic");
            if (wrap) wrap.style.transform = '';
            if (graphic) graphic.style.transform = '';

            const applied = (window.HermesPetMascot && typeof window.HermesPetMascot.applyToDom === 'function')
                ? window.HermesPetMascot.applyToDom(document, { mood: norm, detailText: customText })
                : { mood: norm, isRunning: false, statusText: norm };

            const sbPetBtn = document.getElementById("sb-pet-btn");
            if (sbPetBtn) sbPetBtn.title = `Begleiter Status: ${applied.statusText}`;

            const moodCfg = window.HermesPetMascot && window.HermesPetMascot.MOODS && window.HermesPetMascot.MOODS[norm];
            const allowBubble = (window.HermesPetMascot && typeof window.HermesPetMascot.shouldShowSpeechBubble === 'function')
                ? window.HermesPetMascot.shouldShowSpeechBubble(norm)
                : (norm === 'success' || norm === 'waiting');
            if (allowBubble) {
                const defaultMsg = norm === 'waiting' ? 'Rückfrage offen!' : 'Antwort bereit! ✨';
                showPetSpeech(customText || (moodCfg && moodCfg.defaultSpeech) || defaultMsg, norm === 'waiting' ? 8000 : 4500);
            } else {
                hidePetSpeech();
            }
            if (moodCfg && moodCfg.autoIdleMs > 0) {
                petAutoIdleTimer = setTimeout(() => {
                    petAutoIdleTimer = null;
                    if (typeof activeTurnSessions === 'undefined' || activeTurnSessions.size === 0) {
                        setPetMood('idle');
                    }
                }, moodCfg.autoIdleMs);
            }
        }

        let petSpeechHideTimer = null;

        function hidePetSpeech() {
            if (petSpeechTimeout) {
                clearTimeout(petSpeechTimeout);
                petSpeechTimeout = null;
            }
            if (petSpeechHideTimer) {
                clearTimeout(petSpeechHideTimer);
                petSpeechHideTimer = null;
            }
            const bubble = document.getElementById("pet-speech-bubble");
            if (bubble) {
                bubble.style.opacity = "0";
                bubble.style.display = "none";
            }
        }

        function showPetSpeech(text, durationMs = 4000) {
            const bubble = document.getElementById("pet-speech-bubble");
            const bubbleText = document.getElementById("pet-speech-text");
            if (!bubble || !bubbleText) return;

            if (petSpeechTimeout) {
                clearTimeout(petSpeechTimeout);
                petSpeechTimeout = null;
            }
            if (petSpeechHideTimer) {
                clearTimeout(petSpeechHideTimer);
                petSpeechHideTimer = null;
            }

            bubbleText.innerText = text;
            bubble.style.display = "block";
            if (window.HermesPetDrag) window.HermesPetDrag.updateBubblePlacement();
            bubble.style.opacity = "1";

            if (durationMs > 0) {
                petSpeechTimeout = setTimeout(() => {
                    petSpeechTimeout = null;
                    bubble.style.opacity = "0";
                    petSpeechHideTimer = setTimeout(() => {
                        petSpeechHideTimer = null;
                        bubble.style.display = "none";
                    }, 250);
                }, durationMs);
            }
        }

        let _hermesAudioCtx = null;
