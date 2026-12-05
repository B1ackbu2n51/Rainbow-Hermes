// ═══════════ Phase 4/5 UI Extensions (Notifications, Profiles, Chat-Suche, Context-Menü, Agents, Onboarding, HUD, i18n) ═══════════

// ── i18n DE/EN Framework (4.8) ───────────────────────────────
const I18N_STRINGS = window.HERMES_I18N || {
    de: {
        rail_chat: 'Chat', rail_center: 'Command Center', rail_skills: 'Fähigkeiten', rail_bots: 'Messaging',
        rail_artifacts: 'Artefakte', rail_cron: 'Cron', rail_agents: 'Agents',
        rail_settings: 'Einstellungen', rail_info: 'Über',
    },
    en: {
        rail_chat: 'Chat', rail_center: 'Command Center', rail_skills: 'Skills', rail_bots: 'Bots',
        rail_artifacts: 'Artifacts', rail_cron: 'Cron', rail_agents: 'Agents',
        rail_settings: 'Settings', rail_info: 'About',
    },
};
function getLang() { return localStorage.getItem('hermes_lang') || 'de'; }
function t(key) { const l = I18N_STRINGS[getLang()] || {}; return (l[key] !== undefined) ? l[key] : ((I18N_STRINGS.de && I18N_STRINGS.de[key]) || key); }
function applyLanguage() {
    const map = [
        ['#rail-chat .label', 'rail_chat'], ['#rail-command-center .label', 'rail_center'],
        ['#cc-nav-capabilities .cc-nav-label', 'rail_skills'], ['#cc-nav-messaging .cc-nav-label', 'rail_bots'],
        ['#cc-nav-artifacts .cc-nav-label', 'rail_artifacts'], ['#cc-nav-cron .cc-nav-label', 'rail_cron'],
        ['#cc-nav-agents .cc-nav-label', 'rail_agents'],
        ['#rail-settings .label', 'rail_settings'], ['#rail-about .label', 'rail_info'],
    ];
    map.forEach(([sel, key]) => { const el = document.querySelector(sel); if (el) el.textContent = t(key); });
    const ci = document.getElementById('chat-input'); if (ci) ci.placeholder = t('composer_placeholder');
    const sb = document.getElementById('btn-stop-turn'); if (sb) sb.title = t('stop_btn');
    const fb = document.getElementById('chat-fork-btn');
    if (fb) {
        fb.title = t('chat_fork_tooltip');
        const lbl = fb.querySelector('.chat-hdr-action-label');
        if (lbl) lbl.textContent = t('chat_fork_btn');
    }
    const eb = document.getElementById('chat-export-btn');
    if (eb) {
        eb.title = t('chat_export_tooltip');
        const lbl = eb.querySelector('.chat-hdr-action-label');
        if (lbl) lbl.textContent = t('chat_export_btn');
    }
    const sctxMap = [
        ['sctx-fork', '⑂ ', 'fork_session_action'],
        ['sctx-export-md', '📥 ', 'export_markdown'],
        ['sctx-export-html', '🌐 ', 'export_html'],
        ['sctx-export-json', '🧾 ', 'export_json'],
    ];
    sctxMap.forEach(([id, icon, key]) => {
        const el = document.getElementById(id);
        if (el) el.textContent = icon + t(key);
    });
    if (typeof updateForkProvenanceBanner === 'function') updateForkProvenanceBanner();
}
function cycleLang() {
    const next = getLang() === 'de' ? 'en' : 'de';
    localStorage.setItem('hermes_lang', next);
    applyLanguage();
    showButterbarNotice(next === 'de' ? '🌐 Sprache: Deutsch' : '🌐 Language: English');
}

// ── Notification Center + Toasts (4.3) ───────────────────────
function escExtrasAttr(s) {
    return String(s ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/`/g, '&#96;');
}
const NotifCenter = { items: [], unread: 0 };
function pushNotification(icon, title, body, sessionId) {
    NotifCenter.items.unshift({ icon, title, body: body || '', ts: Date.now(), sessionId });
    if (NotifCenter.items.length > 100) NotifCenter.items.pop();
    NotifCenter.unread++;
    updateNotifBadge();
    const cfg = window.__configCache || {};
    const desktopOn = cfg['notify.desktop_enabled'] !== false && cfg['notify.desktop_enabled'] !== 'false';
    if (desktopOn) {
        showToast(icon + ' ' + title);
        if (typeof Notification !== 'undefined') {
            if (Notification.permission === 'granted') {
                try { new Notification(`${icon} ${title}`, { body: body || '' }); } catch {}
            } else if (Notification.permission === 'default' && typeof Notification.requestPermission === 'function') {
                Notification.requestPermission().then(p => {
                    if (p === 'granted') {
                        try { new Notification(`${icon} ${title}`, { body: body || '' }); } catch {}
                    }
                }).catch(() => {});
            }
        }
    }
    // Unread-Zähler pro Session (für Badges in der Sessions-Liste)
    if (sessionId && typeof activeSessionId !== 'undefined' && sessionId !== activeSessionId) {
        window.sessionUnread = window.sessionUnread || {};
        window.sessionUnread[sessionId] = (window.sessionUnread[sessionId] || 0) + 1;
        renderSessionsUnreadBadges();
    }
}
function updateNotifBadge() {
    const b = document.getElementById('notif-badge'); if (!b) return;
    b.style.display = NotifCenter.unread > 0 ? 'inline-block' : 'none';
    b.textContent = NotifCenter.unread > 99 ? '99+' : String(NotifCenter.unread);
}
function toggleNotificationPanel(e) {
    if (e && e.stopPropagation) e.stopPropagation();
    if (typeof closeAllHeaderMenus === 'function') closeAllHeaderMenus("notification-panel");
    const p = document.getElementById('notification-panel'); if (!p) return;
    if (p.classList.toggle('open')) renderNotificationPanel();
}
function renderNotificationPanel() {
    const p = document.getElementById('notification-panel'); if (!p) return;
    if (NotifCenter.items.length === 0) {
        p.innerHTML = '<div style="padding:1rem; font-size:0.8rem; color:var(--text-secondary); text-align:center;">Keine Benachrichtigungen</div>';
    } else {
        p.innerHTML = '<div style="display:flex; justify-content:space-between; padding:0.35rem 0.6rem; border-bottom:1px solid var(--border); font-size:0.7rem; color:var(--text-secondary);"><span>Benachrichtigungen</span><span data-on-click="clearNotifications()" style="cursor:pointer;">Alle gelesen</span></div>' +
            NotifCenter.items.slice(0, 30).map((n, i) => '<div class="dropdown-item" style="white-space:normal; line-height:1.3;" data-notif-idx="' + Number(i) + '" data-on-click="openNotification(Number(this.dataset.notifIdx))"><strong>' + escapeHtml(n.icon) + ' ' + escapeHtml(n.title) + '</strong><br><span style="font-size:0.72rem; color:var(--text-secondary);">' + escapeHtml(n.body) + '</span></div>').join('');
    }
    NotifCenter.unread = 0; updateNotifBadge();
}
function openNotification(i) {
    const n = NotifCenter.items[i];
    document.getElementById('notification-panel').classList.remove('open');
    if (n && n.sessionId && typeof selectSession === 'function') { switchNav('chat'); selectSession(n.sessionId); }
}
function clearNotifications() { NotifCenter.unread = 0; updateNotifBadge(); renderNotificationPanel(); }
function showToast(msg) {
    let el = document.getElementById('toast-container');
    if (!el) {
        el = document.createElement('div'); el.id = 'toast-container';
        el.style.cssText = 'position:fixed; bottom:1rem; right:1rem; z-index:1001; display:flex; flex-direction:column; gap:0.4rem; max-width:340px;';
        document.body.appendChild(el);
    }
    const tEl = document.createElement('div');
    tEl.style.cssText = 'background:#1e293b; border:1px solid var(--border); border-left:3px solid var(--accent); color:var(--text); padding:0.5rem 0.8rem; border-radius:6px; font-size:0.78rem; box-shadow:0 4px 16px rgba(0,0,0,0.4);';
    tEl.textContent = msg;
    el.appendChild(tEl);
    setTimeout(() => { tEl.style.opacity = '0'; tEl.style.transition = 'opacity 0.4s'; setTimeout(() => tEl.remove(), 450); }, 5000);
}
function renderSessionsUnreadBadges() {
    document.querySelectorAll('.session-item').forEach(item => {
        const sid = item.getAttribute('data-sid') || (item.getAttribute('onclick') || '').match(/selectSession\('([^']+)'/);
        const id = sid ? (typeof sid === 'string' ? sid : sid[1]) : null;
        let badge = item.querySelector('.unread-badge');
        const count = id && window.sessionUnread ? (window.sessionUnread[id] || 0) : 0;
        if (!count) { if (badge) badge.remove(); return; }
        if (!badge) {
            badge = document.createElement('span');
            badge.className = 'unread-badge';
            badge.style.cssText = 'background:#ef4444; color:white; border-radius:8px; font-size:0.6rem; padding:0.05rem 0.35rem; margin-left:auto;';
            item.appendChild(badge);
        }
        badge.textContent = count > 99 ? '99+' : String(count);
    });
}

// ── Nutzungs-Center / LM Studio Monitor (ausgelagert nach /js/lm-monitor-panel.js) ──

// ── Profile-Verwaltung (4.1) ───────────────────────────────
async function loadProfiles() {
    try {
        const r = await fetch(API_BASE + '/api/profiles');
        const d = await r.json();
        if (!d.ok) return;
        window.__profiles = d.profiles || [];
        if (d.active) window.__activeProfileName = d.active;
        renderProfileList(d.active);
        if (document.getElementById('settings-profile-manager-list') && typeof renderSettingsProfileManager === 'function') {
            renderSettingsProfileManager();
        }
        if (document.getElementById('settings-subagent-matrix-mount') && typeof renderSubagentMatrix === 'function') {
            renderSubagentMatrix('settings-subagent-matrix-mount');
        }
        if (document.getElementById('agents-subagent-matrix-mount') && typeof renderSubagentMatrix === 'function') {
            renderSubagentMatrix('agents-subagent-matrix-mount');
        }
        if (typeof activeSettingsSection !== 'undefined' && activeSettingsSection === 'model' && activeSettingsSubpage === 'main') {
            const setBody = document.getElementById('settings-body-pane');
            if (setBody && document.getElementById('view-settings')?.classList.contains('active')) {
                renderMainModelPage(setBody);
            }
        }
    } catch (e) { /* Backend nicht erreichbar */ }
}
let __profileModalState = null;
function openProfileModal(opts) {
    __profileModalState = opts;
    const modal = document.getElementById('modal-profile-dialog');
    const titleEl = document.getElementById('profile-modal-title');
    const descEl = document.getElementById('profile-modal-desc');
    const wrapEl = document.getElementById('profile-modal-input-wrap');
    const inpEl = document.getElementById('profile-modal-input');
    const btnEl = document.getElementById('profile-modal-confirm-btn');
    if (!modal || !titleEl || !descEl || !wrapEl || !inpEl || !btnEl) return;

    titleEl.textContent = opts.title || 'Profil';
    descEl.textContent = opts.desc || '';
    wrapEl.style.display = opts.needsInput ? 'block' : 'none';
    inpEl.value = opts.initialValue || '';
    inpEl.placeholder = opts.placeholder || 'Profilname...';
    btnEl.textContent = opts.confirmLabel || 'Bestätigen';
    btnEl.style.background = opts.danger ? '#ef4444' : '#38bdf8';
    btnEl.style.color = opts.danger ? '#ffffff' : '#041019';

    modal.classList.add('open');
    if (opts.needsInput) {
        setTimeout(() => { inpEl.focus(); inpEl.select(); }, 30);
    }
}
function closeProfileModal() {
    const modal = document.getElementById('modal-profile-dialog');
    if (modal) modal.classList.remove('open');
    __profileModalState = null;
}
async function submitProfileModal() {
    if (!__profileModalState) return;
    const st = __profileModalState;
    const inpEl = document.getElementById('profile-modal-input');
    const val = inpEl ? inpEl.value.trim() : '';
    if (st.needsInput && !val) {
        showButterbarNotice('Bitte einen gültigen Profilnamen eingeben.');
        return;
    }
    closeProfileModal();
    await st.onConfirm(val);
}

function renderProfileList(activeName) {
    const box = document.getElementById('profile-list-items'); if (!box) return;
    let profiles = window.__profiles || [];
    if (!profiles.length) profiles = [{ name: 'default', is_default: true, active: !activeName || activeName === 'default' }];
    box.innerHTML = '<div style="padding:0.3rem 0.5rem; font-size:0.7rem; font-weight:bold; color:var(--text-secondary); text-transform:uppercase;">Profile (isolierte DB + SOUL.md)</div>' + profiles.map(p => {
        const safeName = escExtrasAttr(p.name);
        const actions = p.is_default ? '' : (
            '<span class="profile-row-actions">' +
            `<button type="button" class="profile-icon-btn" data-profile-name="${safeName}" data-on-click="event.stopPropagation(); renameProfile(this.dataset.profileName)" ${p.active ? 'disabled title="Aktives Profil erst wechseln zum Umbenennen"' : 'title="Umbenennen"'}>✏️</button>` +
            `<button type="button" class="profile-icon-btn" data-profile-name="${safeName}" data-on-click="event.stopPropagation(); deleteProfile(this.dataset.profileName)" ${p.active ? 'disabled title="Aktives Profil kann nicht gelöscht werden"' : 'title="Löschen"'}>🗑️</button>` +
            '</span>'
        );
        return `<div class="dropdown-item profile-row-item ${p.active ? 'is-active' : ''}" data-profile-name="${safeName}" data-on-click="switchProfile(this.dataset.profileName)" title="${p.active ? 'Aktiv' : 'Wechseln'}${p.has_soul ? ' • SOUL.md vorhanden' : ''}">` +
            `<span class="profile-row-main">${p.active ? '🟢' : '⚪'} ${escapeHtml(p.name)}${p.is_default ? ' (Standard)' : ''}${p.has_soul ? ' <span title="SOUL.md vorhanden">🧠</span>' : ''}</span>` +
            actions +
            '</div>';
    }).join('');
    const lbl = document.getElementById('active-profile-name');
    if (lbl) lbl.textContent = (!activeName || activeName === 'default') ? 'Default' : activeName;
}

function createProfilePrompt() {
    closeAllHeaderMenus();
    openProfileModal({
        title: '➕ Neues Profil anlegen',
        desc: 'Erstellt eine isolierte SQLite-Datenbank inklusive eigener SOUL.md / MEMORY.md.',
        needsInput: true,
        placeholder: 'z. B. arbeit, projekt-x, privat',
        confirmLabel: 'Anlegen',
        onConfirm: async (name) => {
            try {
                const r = await fetch(API_BASE + '/api/profiles', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name }),
                });
                const d = await r.json();
                if (d.ok) {
                    showToast('✔ Profil angelegt: ' + d.name);
                    await loadProfiles();
                } else {
                    showButterbarNotice('Fehler: ' + (d.error || '?'));
                }
            } catch (e) {
                showButterbarNotice('Fehler: ' + e.message);
            }
        },
    });
}

function renameProfile(name) {
    closeAllHeaderMenus();
    openProfileModal({
        title: '✏️ Profil umbenennen',
        desc: `Neuer Name für "${name}":`,
        needsInput: true,
        initialValue: name,
        confirmLabel: 'Umbenennen',
        onConfirm: async (newName) => {
            if (!newName || newName === name) return;
            try {
                const r = await fetch(API_BASE + '/api/profiles/rename', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, new_name: newName }),
                });
                const d = await r.json();
                if (d.ok) {
                    showToast('✔ Profil umbenannt zu: ' + d.name);
                    await loadProfiles();
                } else {
                    showButterbarNotice('Fehler: ' + (d.error || '?'));
                }
            } catch (e) {
                showButterbarNotice('Fehler: ' + e.message);
            }
        },
    });
}

function deleteProfile(name) {
    closeAllHeaderMenus();
    openProfileModal({
        title: '🗑️ Profil löschen',
        desc: `Profil "${name}" wirklich unwiderruflich löschen (inkl. aller Sessions, Chats & DB-Daten)?`,
        needsInput: false,
        confirmLabel: 'Endgültig löschen',
        danger: true,
        onConfirm: async () => {
            try {
                const r = await fetch(API_BASE + '/api/profiles/delete', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name }),
                });
                const d = await r.json();
                if (d.ok) {
                    showToast('🗑️ Profil gelöscht: ' + name);
                    await loadProfiles();
                } else {
                    showButterbarNotice('Fehler: ' + (d.error || '?'));
                }
            } catch (e) {
                showButterbarNotice('Fehler: ' + e.message);
            }
        },
    });
}

// Phase 4 / Hot-Swap: In-Place DB-Wechsel im laufenden Gateway + Reload der aktiven UI-Daten.
async function switchProfile(name) {
    const menu = document.getElementById('profile-dropdown'); if (menu) menu.classList.remove('open');
    let data = null;
    try {
        const res = await fetch(API_BASE + '/api/profiles/switch', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Hermes-Profile': String(name || 'default') }, body: JSON.stringify({ name }) });
        data = await res.json();
        if (!data.ok) { showButterbarNotice('Profil-Switch fehlgeschlagen: ' + (data.error || '?')); return; }
    } catch (e) { showButterbarNotice('Profil-Switch fehlgeschlagen: ' + e.message); return; }
    const targetName = data.switching_to || name;
    window.__activeProfileName = targetName;
    try { localStorage.setItem('hermes_client_profile', targetName); } catch (_) {}
    if (window.HermesQueue && typeof window.HermesQueue.clear === 'function') {
        window.HermesQueue.clear();
    }
    const lbl = document.getElementById('active-profile-name'); if (lbl) lbl.textContent = targetName === 'default' ? 'Default' : targetName;
    const createdNote = data && data.created ? ' — neu angelegt' + ((data.soul_attached || []).length ? ' mit ' + data.soul_attached.join(' + ') : '') : '';

    if (data.restart === false) {
        window.__reloadFp = {};
        delete window.__subagentMatrixDraft;
        await Promise.allSettled([
            typeof loadProfiles === 'function' ? loadProfiles() : Promise.resolve(),
            typeof loadSavedConfigs === 'function' ? loadSavedConfigs() : Promise.resolve(),
            typeof loadSessions === 'function' ? loadSessions() : Promise.resolve(),
            typeof loadInitialCwd === 'function' ? loadInitialCwd() : Promise.resolve(),
            window.HermesStatusMetrics ? window.HermesStatusMetrics.pollSystemMetrics() : Promise.resolve(),
        ]);
        if (typeof restoreOrInitTabsForProfile === 'function') {
            restoreOrInitTabsForProfile(targetName);
        }
        if (typeof refreshGitStatusBar === 'function') refreshGitStatusBar();
        showButterbarNotice(`✔ Profil gewechselt zu: ${targetName}${createdNote}`);
        showToast(`👤 Profil aktiv: ${targetName}`);
        return;
    }

    showButterbarNotice('⏳ Wechsle Profil zu: ' + targetName + createdNote + ' (Backend startet neu)…');
    let tries = 0;
    const timer = setInterval(async () => {
        tries++;
        try {
            const r = await fetch(API_BASE + '/api/status', { cache: 'no-store' });
            if (r.ok) {
                const s = await r.json();
                if ((s.active_profile || 'default') === targetName) { clearInterval(timer); location.reload(); return; }
            }
        } catch (e) { /* alte Instanz noch am Schließen */ }
        if (tries > 60) { clearInterval(timer); location.reload(); }
    }, 500);
}

// ── Chat-Suche Find-Bar + FTS + Session-Export (Paket 1) ───────────────────────
let _inChatSearchMatches = [];
let _inChatSearchCursor = -1;
let _activeInChatHitRowId = null;

function toggleChatExportMenu(e) {
    if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
    if (typeof closeAllHeaderMenus === 'function') closeAllHeaderMenus('chat-export-menu');
    const menu = document.getElementById('chat-export-menu');
    if (menu) menu.classList.toggle('open');
}

function closeChatExportMenu() {
    const menu = document.getElementById('chat-export-menu');
    if (menu) menu.classList.remove('open');
}

async function exportActiveSession(format, sessionIdOverride) {
    const curTab = (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number')
        ? chatTabs[activeChatTabIndex]
        : null;
    const sid = (sessionIdOverride && String(sessionIdOverride).trim()) || (curTab && curTab.sessionId);
    if (!sid) {
        if (typeof showButterbarNotice === 'function') showButterbarNotice(t('export_no_session'));
        return;
    }
    const rawFmt = String(format || 'md').trim().toLowerCase();
    const fmt = (rawFmt === 'json' || rawFmt === 'html' || rawFmt === 'md')
        ? rawFmt
        : (rawFmt === 'markdown' ? 'md' : 'md');
    try {
        const r = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/export?format=${fmt}`);
        const d = await r.json();
        if (!d.ok) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice('Export fehlgeschlagen: ' + (d.error || '?'));
            return;
        }
        const mime = fmt === 'html'
            ? 'text/html;charset=utf-8'
            : (fmt === 'json' ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8');
        const blob = new Blob([String(d.content || '')], { type: mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = d.filename || `hermes-chat.${fmt}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        if (typeof showButterbarNotice === 'function') showButterbarNotice(`📥 ${t('export_saved')}: ${a.download}`);
    } catch (e) {
        if (typeof showButterbarNotice === 'function') showButterbarNotice('Export-Fehler: ' + (e.message || e));
    }
}

async function forkActiveSession(customTitle) {
    const curTab = (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number')
        ? chatTabs[activeChatTabIndex]
        : null;
    if (!curTab || !curTab.sessionId) {
        if (typeof showButterbarNotice === 'function') showButterbarNotice(t('fork_no_session'));
        return null;
    }
    const bodyObj = {};
    if (typeof customTitle === 'string' && customTitle.trim()) {
        bodyObj.title = customTitle.trim();
    }
    try {
        const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(curTab.sessionId)}/fork`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(bodyObj)
        });
        const d = await res.json().catch(() => ({}));
        if (d && d.ok && d.session_id) {
            if (typeof loadSessions === 'function') await loadSessions();
            if (typeof selectSession === 'function') selectSession(d.session_id, null, { inNewTab: true });
            const title = d.title || bodyObj.title || d.session_id;
            showToast(`⑂ ${t('fork_toast_done')}: ${title}`);
            return d;
        }
        if (typeof showButterbarNotice === 'function') {
            showButterbarNotice('Fork fehlgeschlagen: ' + ((d && d.error) || ('HTTP ' + res.status)));
        }
        return null;
    } catch (e) {
        if (typeof showButterbarNotice === 'function') showButterbarNotice('Fork-Fehler: ' + (e.message || e));
        return null;
    }
}

async function forkFromMessageBtn(btn) {
    const bubble = btn && typeof btn.closest === 'function' ? btn.closest('.msg-bubble') : null;
    const rowId = bubble && bubble.dataset ? Number(bubble.dataset.rowId) : NaN;
    const curTab = (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number')
        ? chatTabs[activeChatTabIndex]
        : null;
    if (!curTab || !curTab.sessionId || !Number.isFinite(rowId) || rowId <= 0) {
        if (typeof showButterbarNotice === 'function') showButterbarNotice(t('fork_no_session'));
        return null;
    }
    try {
        const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(curTab.sessionId)}/fork`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ up_to_message_id: rowId })
        });
        const d = await res.json().catch(() => ({}));
        if (d && d.ok && d.session_id) {
            if (typeof loadSessions === 'function') await loadSessions();
            if (typeof selectSession === 'function') selectSession(d.session_id, null, { inNewTab: true });
            showToast(`⑂ ${t('fork_from_msg_toast')}`);
            return d;
        }
        if (typeof showButterbarNotice === 'function') {
            showButterbarNotice('Fork fehlgeschlagen: ' + ((d && d.error) || ('HTTP ' + res.status)));
        }
        return null;
    } catch (e) {
        if (typeof showButterbarNotice === 'function') showButterbarNotice('Fork-Fehler: ' + (e.message || e));
        return null;
    }
}

function toggleChatSearchBar(show) {
    const bar = document.getElementById('chat-search-bar'); if (!bar) return;
    bar.style.display = show ? 'flex' : 'none';
    const resBox = document.getElementById('chat-search-results'); if (resBox) resBox.style.display = 'none';
    if (show) {
        const inp = document.getElementById('chat-search-input');
        if (inp) { inp.focus(); inp.select && inp.select(); }
    } else {
        _inChatSearchMatches = [];
        _inChatSearchCursor = -1;
        _activeInChatHitRowId = null;
        document.querySelectorAll('#chat-messages .chat-search-hit-active').forEach(el => el.classList.remove('chat-search-hit-active'));
    }
}
function focusInChatMatch(idx) {
    if (!_inChatSearchMatches.length) return;
    _inChatSearchCursor = ((idx % _inChatSearchMatches.length) + _inChatSearchMatches.length) % _inChatSearchMatches.length;
    const hit = _inChatSearchMatches[_inChatSearchCursor];
    const curTab = chatTabs[activeChatTabIndex];
    if (!curTab || !hit) return;
    const countEl = document.getElementById('chat-search-count');
    if (countEl) countEl.textContent = `${_inChatSearchCursor + 1} / ${_inChatSearchMatches.length}`;
    const neededVisible = curTab.messages.length - hit.msgIndex;
    if ((Number(curTab.visibleCount) || CHAT_RENDER_WINDOW_SIZE) < neededVisible) {
        curTab.visibleCount = neededVisible;
        renderActiveTabMessages();
    }
    document.querySelectorAll('#chat-messages .chat-search-hit-active').forEach(el => el.classList.remove('chat-search-hit-active'));
    const container = document.getElementById('chat-messages');
    if (!container) return;
    let targetEl = hit.rowId
        ? container.querySelector(`.msg-bubble[data-row-id="${CSS.escape(String(hit.rowId))}"]`)
        : null;
    if (!targetEl) {
        const limit = Math.max(CHAT_RENDER_WINDOW_SIZE, Number(curTab.visibleCount) || CHAT_RENDER_WINDOW_SIZE);
        const startIdx = curTab.messages.length > limit ? (curTab.messages.length - limit) : 0;
        const bubbles = container.querySelectorAll('.msg-bubble');
        targetEl = bubbles[hit.msgIndex - startIdx] || null;
    }
    _activeInChatHitRowId = hit.rowId || null;
    if (targetEl) {
        targetEl.classList.add('chat-search-hit-active');
        targetEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
}
function stepInChatSearch(delta) {
    if (!_inChatSearchMatches.length) {
        runChatSearch();
        return;
    }
    focusInChatMatch(_inChatSearchCursor + (delta >= 0 ? 1 : -1));
}
async function runChatSearch() {
    const q = ((document.getElementById('chat-search-input') || {}).value || '').trim();
    const scope = (document.getElementById('chat-search-scope') || {}).value || 'current';
    const countEl = document.getElementById('chat-search-count');
    const resBox = document.getElementById('chat-search-results');
    if (!q) {
        _inChatSearchMatches = [];
        _inChatSearchCursor = -1;
        _activeInChatHitRowId = null;
        if (countEl) countEl.textContent = '';
        if (resBox) resBox.style.display = 'none';
        document.querySelectorAll('#chat-messages .chat-search-hit-active').forEach(el => el.classList.remove('chat-search-hit-active'));
        return;
    }
    if (scope === 'current') {
        if (resBox) resBox.style.display = 'none';
        const curTab = chatTabs[activeChatTabIndex];
        const qLower = q.toLowerCase();
        const hits = [];
        if (curTab && Array.isArray(curTab.messages)) {
            curTab.messages.forEach((m, idx) => {
                if (!m) return;
                const tcText = Array.isArray(m.toolCalls)
                    ? m.toolCalls.map(t => `${t.name || ''} ${t.args_summary || ''} ${t.output || ''}`).join(' ')
                    : '';
                const hay = `${m.text || ''} ${m.reasoning || ''} ${tcText}`.toLowerCase();
                if (hay.includes(qLower)) {
                    hits.push({ msgIndex: idx, rowId: m.rowId || null });
                }
            });
        }
        _inChatSearchMatches = hits;
        if (hits.length === 0) {
            _inChatSearchCursor = -1;
            _activeInChatHitRowId = null;
            document.querySelectorAll('#chat-messages .chat-search-hit-active').forEach(el => el.classList.remove('chat-search-hit-active'));
            if (countEl) countEl.textContent = '0 Treffer';
        } else {
            focusInChatMatch(hits.length - 1);
        }
        return;
    }
    try {
        const r = await fetch(API_BASE + '/api/sessions/search?q=' + encodeURIComponent(q) + '&limit=20');
        const d = await r.json();
        if (!d.ok) { countEl.textContent = 'Fehler: ' + (d.error || '?'); return; }
        const results = d.results || [];
        countEl.textContent = results.length + ' Treffer';
        resBox.innerHTML = results.map(h => '<div class="dropdown-item" style="white-space:normal;" data-mid="' + Number(h.message_id || 0) + '" data-sid="' + escapeHtml(h.session_id) + '" data-on-click="jumpToSearchResult(Number(this.dataset.mid), this.dataset.sid)"><strong>' + escapeHtml(h.session_id) + '</strong> <span style="font-size:0.7rem; color:var(--text-secondary);">[' + escapeHtml(h.role) + ']</span><br><span style="font-size:0.75rem;">' + escapeHtml(h.snippet) + '</span></div>').join('') || '<div style="padding:0.6rem; font-size:0.8rem; color:var(--text-secondary);">Keine Treffer</div>';
        resBox.style.display = 'block';
    } catch (e) { countEl.textContent = 'Fehler: ' + e.message; }
}
function jumpToSearchResult(messageId, sessionId) {
    const resBox = document.getElementById('chat-search-results'); if (resBox) resBox.style.display = 'none';
    switchNav('chat');
    if (typeof selectSession === 'function') selectSession(sessionId);
    setTimeout(() => {
        const curTab = chatTabs[activeChatTabIndex];
        let el = document.querySelector('.msg-bubble[data-row-id="' + messageId + '"]');
        if (!el && curTab && curTab.visibleCount !== curTab.messages.length) {
            curTab.visibleCount = curTab.messages.length;
            renderActiveTabMessages();
            el = document.querySelector('.msg-bubble[data-row-id="' + messageId + '"]');
        }
        if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); el.style.outline = '2px solid var(--accent)'; setTimeout(() => { el.style.outline = ''; }, 2500); }
    }, 450);
}

// ── Context-Menü für Chat-Messages (4.4, WP-8.2a: ⋯-Button + Edit & Resend) ───────────────
let ctxMenuTarget = null; // { rowId|null, sessionId, role, text, attachments, index }
function openMsgContextMenu(clientX, clientY, bubble) {
    const curTab = chatTabs[activeChatTabIndex];
    if (!curTab || !bubble) return;
    const rowIdRaw = parseInt(bubble.dataset.rowId, 10);
    const msgIdxRaw = parseInt(bubble.dataset.msgIdx, 10);
    const contentEl = bubble.querySelector('.md-content, .msg-user-text');
    const fallbackText = contentEl ? (contentEl.innerText || contentEl.textContent || '') : '';
    const resolved = (window.HermesChatStream && typeof window.HermesChatStream.resolveMessageActionPayload === 'function')
        ? window.HermesChatStream.resolveMessageActionPayload(curTab.messages, {
            rowId: Number.isFinite(rowIdRaw) ? rowIdRaw : (bubble.dataset.rowId || null),
            msgIndex: Number.isInteger(msgIdxRaw) ? msgIdxRaw : -1,
            fallbackText
        })
        : {
            role: bubble.classList.contains('user') ? 'user' : (bubble.classList.contains('assistant') ? 'assistant' : null),
            rowId: Number.isFinite(rowIdRaw) ? rowIdRaw : null,
            index: Number.isInteger(msgIdxRaw) ? msgIdxRaw : -1,
            text: fallbackText,
            attachments: []
        };
    const resolvedRowIdNum = Number(resolved.rowId);
    ctxMenuTarget = {
        rowId: Number.isFinite(resolvedRowIdNum) && resolvedRowIdNum > 0 ? resolvedRowIdNum : null,
        sessionId: curTab.sessionId,
        role: resolved.role,
        text: resolved.text,
        attachments: Array.isArray(resolved.attachments) ? resolved.attachments : [],
        index: resolved.index
    };
    const menu = document.getElementById('msg-context-menu'); if (!menu) return;
    // Rewind/Branch brauchen eine persistierte rowId → sonst ausblenden.
    ['rewind', 'branch'].forEach(a => {
        const item = menu.querySelector('[data-ctx-action="' + a + '"]');
        if (item) item.style.display = ctxMenuTarget.rowId ? '' : 'none';
    });
    menu.style.display = 'block';
    menu.style.left = Math.min(clientX, window.innerWidth - 210) + 'px';
    menu.style.top = Math.min(clientY, window.innerHeight - 200) + 'px';
}
document.addEventListener('contextmenu', (e) => {
    const sessEl = e.target.closest ? e.target.closest('.session-item[data-sid]') : null;
    if (sessEl && sessEl.dataset.sid) {
        e.preventDefault();
        e.stopPropagation();
        openSessionContextMenu(e.clientX, e.clientY, sessEl.dataset.sid, null);
        return;
    }
    const tabEl = e.target.closest ? e.target.closest('.chat-tab[data-sid]') : null;
    if (tabEl && tabEl.dataset.sid) {
        e.preventDefault();
        e.stopPropagation();
        const tidx = parseInt(tabEl.dataset.tabIdx, 10);
        openSessionContextMenu(e.clientX, e.clientY, tabEl.dataset.sid, Number.isInteger(tidx) ? tidx : null);
        return;
    }
    const bubble = e.target.closest ? e.target.closest('.msg-bubble') : null;
    if (!bubble) return;
    e.preventDefault();
    openMsgContextMenu(e.clientX, e.clientY, bubble);
});
// WP-8.2a: ⋯-Button pro Nachrichten-Zeile (Hover).
function openMsgContextMenuFromBtn(btn) {
    const bubble = btn.closest('.msg-bubble');
    if (!bubble) return;
    const r = btn.getBoundingClientRect();
    openMsgContextMenu(r.right - 180, r.bottom + 6, bubble);
}
document.addEventListener('click', () => {
    const m = document.getElementById('msg-context-menu');
    if (m && m.style.display === 'block') m.style.display = 'none';
    const sm = document.getElementById('session-context-menu');
    if (sm && sm.style.display === 'block') sm.style.display = 'none';
    closeChatExportMenu();
});
async function ctxMenuAction(action) {
    const menu = document.getElementById('msg-context-menu'); if (menu) menu.style.display = 'none';
    if (!ctxMenuTarget) return;
    const rowId = ctxMenuTarget.rowId, sessionId = ctxMenuTarget.sessionId;
    try {
        if (action === 'copy') { await navigator.clipboard.writeText(ctxMenuTarget.text || ''); showToast('📋 In Zwischenablage kopiert'); return; }
        if (action === 'edit') {
            // WP-8.2a: Original-Text & Anhänge in den Composer legen → Enter sendet sauber neu.
            const inp = document.getElementById('chat-input');
            if (inp) { inp.value = ctxMenuTarget.text || ''; resizeComposerInput(); inp.focus(); }
            const atts = Array.isArray(ctxMenuTarget.attachments) ? ctxMenuTarget.attachments : [];
            if (atts.length > 0) {
                pendingAttachments = atts.map(a => Object.assign({}, a));
                renderAttachmentPills();
                showToast('✏️ Text & Anhänge im Composer — Enter zum Neu-Senden');
            } else {
                showToast('✏️ Text im Composer — Enter zum Neu-Senden');
            }
            return;
        }
        if (action === 'rewind') {
            // turns_back = Anzahl der User-Messages NACH dem Ziel in der geladenen History
            const curTab = chatTabs[activeChatTabIndex];
            let turnsBack = 1;
            if (curTab) {
                const idx = curTab.messages.findIndex(m => m.rowId === rowId);
                if (idx >= 0) turnsBack = Math.max(1, curTab.messages.slice(idx + 1).filter(m => m.role === 'user').length || 1);
            }
            const res = await fetch(API_BASE + '/api/sessions/' + encodeURIComponent(sessionId) + '/rewind', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ turns_back: turnsBack }) });
            const d = await res.json();
            if (d.ok) { showToast('⏪ Rewind erfolgreich (' + (d.deactivated || 0) + ' Nachrichten)'); reloadActiveTabMessages(sessionId); }
            else showButterbarNotice('Rewind fehlgeschlagen: ' + (d.error || '?'));
            return;
        }
        if (action === 'branch') {
            const res = await fetch(API_BASE + '/api/sessions/' + encodeURIComponent(sessionId) + '/branch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ message_id: rowId }) });
            const d = await res.json();
            if (d.ok && d.session_id) {
                if (typeof loadSessions === 'function') await loadSessions();
                if (typeof switchNav === 'function') switchNav('chat');
                if (typeof selectSession === 'function') selectSession(d.session_id, null, { inNewTab: true });
                showToast('🌿 Branch erstellt: ' + (d.title || d.session_id));
            }
            else showButterbarNotice('Branch fehlgeschlagen: ' + (d.error || '?'));
            return;
        }
        if (action === 'delete') {
            const curTab = chatTabs[activeChatTabIndex];
            if (rowId) {
                // Persistierte Nachricht → DELETE via Gateway.
                const res = await fetch(API_BASE + '/api/sessions/' + encodeURIComponent(sessionId) + '/messages/' + rowId, { method: 'DELETE' });
                const d = await res.json();
                if (d.ok) { showToast('🗑️ Message gelöscht'); reloadActiveTabMessages(sessionId); }
                else showButterbarNotice('Löschen fehlgeschlagen: ' + (d.error || '?'));
            } else if (curTab && ctxMenuTarget.index >= 0) {
                // WP-8.2a: Lokale Nachricht (noch nicht persistiert, z.B. während des Streamings).
                curTab.messages.splice(ctxMenuTarget.index, 1);
                renderActiveTabMessages();
                showToast('🗑️ Message gelöscht');
            }
        }
    } catch (e) { showButterbarNotice('Fehler: ' + e.message); }
}
function reloadActiveTabMessages(sessionId, opts) {
    const forceReload = !!(opts && opts.force);
    fetch(API_BASE + '/api/sessions/' + encodeURIComponent(sessionId) + '/messages').then(r => r.json()).then(d => {
        if (!d.ok || !Array.isArray(d.messages)) return;
        if (d.usage && window.HermesStatusMetrics) {
            window.HermesStatusMetrics.setSessionUsage(sessionId, d.usage);
        }
        const curTab = chatTabs.find(t => t.sessionId === sessionId) || chatTabs[activeChatTabIndex];
        if (curTab && curTab.sessionId === sessionId) {
            let msgs = window.HermesChatStream
                ? window.HermesChatStream.normalizeSessionMessages(d.messages)
                : d.messages;
            if (window.HermesChatStream && typeof window.HermesChatStream.mergePreservedTurnMeta === 'function') {
                msgs = window.HermesChatStream.mergePreservedTurnMeta(msgs, curTab.messages, loadTurnMetaCache(), sessionId);
            }
            syncTabTurnMetaCache(sessionId, msgs);
            const key = window.HermesChatStream
                ? window.HermesChatStream.computeReloadFingerprint(msgs)
                : String(msgs.length);
            if (!window.__reloadFp) window.__reloadFp = {};
            const prev = window.__reloadFp[sessionId];
            if (!forceReload && prev && prev.key === key && Date.now() - prev.t < 2000) return;
            const container = document.getElementById('chat-messages');
            const domCount = container ? container.querySelectorAll('.msg-bubble').length : 0;
            const prevLast = Array.isArray(curTab.messages) && curTab.messages.length ? curTab.messages[curTab.messages.length - 1] : null;
            const nextLast = msgs.length ? msgs[msgs.length - 1] : null;
            const sameTurnMeta = Boolean(prevLast && nextLast && !!prevLast.turnUsage === !!nextLast.turnUsage && prevLast.timestamp === nextLast.timestamp);
            const skipDomRebuild = !forceReload && prev && prev.key === key && curTab.loadedFromDb && domCount === msgs.length && sameTurnMeta;
            window.__reloadFp[sessionId] = { key, t: Date.now() };
            curTab.messages = msgs;
            curTab.loadedFromDb = true;
            if (chatTabs[activeChatTabIndex] === curTab) {
                if (!skipDomRebuild) renderActiveTabMessages();
            } else {
                renderSplitView();
            }
        }
    }).catch(() => undefined);
}

// ── Subagenten-Matrix (Aufgaben/Rollen -> Profile & Toolset/Modell) ───────────
const DEFAULT_SUBAGENT_MATRIX = [
    {
        id: 'lesen',
        task: 'Lesen & Recherche',
        keywords: 'lesen,suche,doku,readme,zusammenfassung',
        profile: '',
        model: '',
        toolset: 'readonly',
        instructions: 'Lies relevante Dateien/Doku und liefere kompakte Fakten ohne Dateien zu verändern.',
    },
    {
        id: 'analyse',
        task: 'Analyse & Architektur',
        keywords: 'analyse,architektur,ursache,debug,fehler',
        profile: '',
        model: '',
        toolset: 'readonly',
        instructions: 'Untersuche die Ursache systematisch und benenne exakte Dateien, Zeilen und Zusammenhänge.',
    },
    {
        id: 'coding',
        task: 'Coding & Umsetzung',
        keywords: 'code,implement,fix,patch,edit,refactor',
        profile: '',
        model: '',
        toolset: 'coding',
        instructions: 'Setze Änderungen sauber und minimal-invasiv um und prüfe sie per Test/Build.',
    },
    {
        id: 'review',
        task: 'Review & Tests',
        keywords: 'review,test,check,audit,verify',
        profile: '',
        model: '',
        toolset: 'readonly',
        instructions: 'Prüfe Änderungen kritisch auf Bugs, Edge-Cases und fehlende Tests.',
    },
];

function getSubagentMatrixRows() {
    const raw = window.__configCache && window.__configCache['delegation.matrix'];
    if (raw) {
        try {
            const arr = typeof raw === 'string' ? JSON.parse(raw) : raw;
            if (Array.isArray(arr) && arr.length > 0) {
                return arr.map((r, idx) => ({
                    id: String(r && r.id || `role_${idx + 1}`),
                    task: String(r && r.task || ''),
                    keywords: String(r && r.keywords || ''),
                    profile: String(r && r.profile || ''),
                    model: String(r && r.model || ''),
                    toolset: String(r && r.toolset || ''),
                    instructions: String(r && r.instructions || ''),
                }));
            }
        } catch (_) { /* Fallback auf Defaults */ }
    }
    return DEFAULT_SUBAGENT_MATRIX.map(r => Object.assign({}, r));
}

async function saveSubagentMatrixRows(rows, opts) {
    window.__subagentMatrixDraft = rows;
    await saveConfigField('delegation.matrix', JSON.stringify(rows), { silent: !!(opts && opts.quiet) });
    if (!(opts && opts.quiet)) {
        showButterbarNotice(`✔ Subagenten-Matrix (${rows.length} Regeln) gespeichert!`);
    }
}

function collectSubagentMatrixFromDom(mountId) {
    const mount = document.getElementById(mountId);
    if (!mount) return getSubagentMatrixRows();
    const rowEls = mount.querySelectorAll('.subagent-matrix-row');
    const out = [];
    rowEls.forEach((el, idx) => {
        const getVal = (field) => {
            const inp = el.querySelector(`[data-matrix-field="${field}"]`);
            return inp ? String(inp.value || '').trim() : '';
        };
        const task = getVal('task');
        const rawId = getVal('id') || task.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || `role_${idx + 1}`;
        out.push({
            id: rawId,
            task: task || rawId,
            keywords: getVal('keywords'),
            profile: getVal('profile'),
            model: getVal('model'),
            toolset: getVal('toolset'),
            instructions: getVal('instructions'),
        });
    });
    return out;
}

function addSubagentMatrixRow(mountId) {
    const rows = collectSubagentMatrixFromDom(mountId);
    rows.push({
        id: `aufgabe_${rows.length + 1}`,
        task: `Neue Aufgabe ${rows.length + 1}`,
        keywords: '',
        profile: '',
        model: '',
        toolset: 'readonly',
        instructions: '',
    });
    window.__subagentMatrixDraft = rows;
    renderSubagentMatrix(mountId);
}

function deleteSubagentMatrixRow(mountId, idx) {
    const rows = collectSubagentMatrixFromDom(mountId);
    rows.splice(idx, 1);
    window.__subagentMatrixDraft = rows;
    renderSubagentMatrix(mountId);
}

async function resetSubagentMatrixDefault(mountId) {
    const defaults = DEFAULT_SUBAGENT_MATRIX.map(r => Object.assign({}, r));
    window.__subagentMatrixDraft = defaults;
    await saveSubagentMatrixRows(defaults);
    renderSubagentMatrix(mountId);
}

async function saveSubagentMatrixFromMount(mountId) {
    const rows = collectSubagentMatrixFromDom(mountId);
    await saveSubagentMatrixRows(rows);
    renderSubagentMatrix(mountId);
}

function renderSubagentMatrix(mountId) {
    const mount = document.getElementById(mountId);
    if (!mount) return;
    const rows = Array.isArray(window.__subagentMatrixDraft) ? window.__subagentMatrixDraft : getSubagentMatrixRows();
    const profiles = (Array.isArray(window.__profiles) && window.__profiles.length > 0)
        ? window.__profiles
        : [{ name: 'default', is_default: true }];
    const toolsetOpts = [
        ['', 'Standard'],
        ['readonly', 'Nur Lesen (readonly)'],
        ['web', 'Web + Lesen (web)'],
        ['coding', 'Coding (coding)'],
    ];

    const rowsHtml = rows.map((r, idx) => {
        const profOptions = `<option value="">Aktuelles Profil (kein Wechsel)</option>` + profiles.map(p =>
            `<option value="${escapeHtml(p.name)}" ${r.profile === p.name ? 'selected' : ''}>${escapeHtml(p.is_default ? 'default (Standard)' : p.name)}</option>`
        ).join('');
        const tsOptions = toolsetOpts.map(([val, lbl]) =>
            `<option value="${escapeHtml(val)}" ${r.toolset === val ? 'selected' : ''}>${escapeHtml(lbl)}</option>`
        ).join('');
        return `
            <div class="subagent-matrix-row" data-matrix-idx="${idx}">
                <input type="hidden" data-matrix-field="id" value="${escapeHtml(r.id || '')}">
                <input type="text" class="input-text" data-matrix-field="task" value="${escapeHtml(r.task || '')}" placeholder="Aufgabe / Rolle">
                <input type="text" class="input-text" data-matrix-field="keywords" value="${escapeHtml(r.keywords || '')}" placeholder="Keywords (kommagetrennt)">
                <select class="input-select" data-matrix-field="profile">${profOptions}</select>
                <input type="text" class="input-text" data-matrix-field="model" value="${escapeHtml(r.model || '')}" placeholder="Modell (leer = Profil)">
                <select class="input-select" data-matrix-field="toolset">${tsOptions}</select>
                <button type="button" class="btn-outline" style="padding:0.28rem 0.5rem;" data-mount-id="${escExtrasAttr(mountId)}" data-matrix-idx="${Number(idx)}" data-on-click="deleteSubagentMatrixRow(this.dataset.mountId, Number(this.dataset.matrixIdx))" title="Regel entfernen">🗑️</button>
                <input type="text" class="input-text subagent-matrix-row-inst" data-matrix-field="instructions" value="${escExtrasAttr(r.instructions || '')}" placeholder="Optionale Rollen-Anweisung für den Subagenten (z. B. Fokus, Ausgabeformat)...">
            </div>
        `;
    }).join('');

    mount.innerHTML = `
        <div class="card">
            <div class="card-row" style="margin-bottom:0.75rem; flex-wrap:wrap; gap:0.55rem;">
                <div class="card-info">
                    <div class="card-label">🕸️ Subagenten-Matrix (Aufgaben → Profile, Modell &amp; Toolset)</div>
                    <div class="card-hint">Verknüpft Aufgaben-Typen (z. B. Lesen, Analyse, Coding, Review) mit einem Profil (inkl. dessen <code>SOUL.md</code>/Modell) und Toolset. Der Master-Agent nutzt passende Rollen automatisch via <code>delegate_task</code>.</div>
                </div>
                <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
                    <button type="button" class="btn-outline" data-mount-id="${escExtrasAttr(mountId)}" data-on-click="addSubagentMatrixRow(this.dataset.mountId)">➕ Regel</button>
                    <button type="button" class="btn-outline" data-mount-id="${escExtrasAttr(mountId)}" data-on-click="resetSubagentMatrixDefault(this.dataset.mountId)">↺ Standard</button>
                    <button type="button" class="btn-send" style="padding:0.35rem 0.85rem; font-size:0.78rem;" data-mount-id="${escExtrasAttr(mountId)}" data-on-click="saveSubagentMatrixFromMount(this.dataset.mountId)">💾 Matrix speichern</button>
                </div>
            </div>
            <div class="subagent-matrix-table">
                ${rowsHtml || '<div style="font-size:0.78rem; color:var(--text-secondary);">Keine Regeln konfiguriert — klicke auf „➕ Regel“ oder „↺ Standard“.</div>'}
            </div>
        </div>
    `;
}

// ── Agents-Panel (4.6) + Autonome Ziele (Goals) & Session-Inbox (v0.2.5) ───────
async function renderAgentsPanel() {
    if (typeof renderSubagentMatrix === 'function') {
        renderSubagentMatrix('agents-subagent-matrix-mount');
    }
    if (typeof renderGoalsPanel === 'function') {
        renderGoalsPanel();
    }
    if (typeof renderSessionInboxPanel === 'function') {
        renderSessionInboxPanel();
    }
    const tree = document.getElementById('agents-tree'); if (!tree) return;
    // Session-Auswahl füllen (einmalig)
    try {
        const sr = await fetch(API_BASE + '/api/sessions');
        const sd = await sr.json();
        const sessions = sd.sessions || [];
        const sel = document.getElementById('agents-session-select');
        if (sel && !window.__agentsSelInit) {
            sel.innerHTML = '<option value="">— Alle Sessions —</option>' + sessions.map(s => '<option value="' + escapeHtml(s.id) + '">' + escapeHtml(s.title || s.id) + '</option>').join('');
            window.__agentsSelInit = true;
        }
    } catch (e) { /* ignore */ }
    const selVal = document.getElementById('agents-session-select') ? document.getElementById('agents-session-select').value : '';
    tree.innerHTML = 'Lade Delegationen...';
    try {
        const url = API_BASE + '/api/delegations' + (selVal ? '?session_id=' + encodeURIComponent(selVal) : '');
        const r = await fetch(url);
        const d = await r.json();
        const list = (d && d.delegations) || [];
        if (!list.length) { tree.innerHTML = '<div style="color:var(--text-secondary); font-size:0.85rem;">Keine Delegationen gefunden.</div>'; return; }
        const groups = {};
        list.forEach(it => { (groups[it.parent_session_id || '?'] = groups[it.parent_session_id || '?'] || []).push(it); });
        tree.innerHTML = Object.entries(groups).map(([pid, items]) => '<div style="border:1px solid var(--border); border-radius:8px; padding:0.6rem;">' +
            '<div style="font-weight:bold; font-size:0.85rem; margin-bottom:0.4rem;">📌 Parent-Session: ' + escapeHtml(pid) + '</div>' +
            items.map(it => '<div class="dropdown-item" style="white-space:normal;" data-sid="' + escExtrasAttr(it.child_session_id || '') + '" data-on-click="openAgentSession(this.dataset.sid)">' +
                '<strong>' + agentStatusIcon(it.status) + ' ' + escapeHtml(String(it.goal || String(it.id || '').slice(0, 12)).slice(0, 90)) + '</strong><br>' +
                '<span style="font-size:0.7rem; color:var(--text-secondary);">→ ' + escapeHtml(it.child_session_id || '?') + ' (' + escapeHtml(it.status || 'unknown') + ')</span></div>').join('') +
            '</div>').join('');
    } catch (e) { tree.innerHTML = '<div style="color:#ef4444;">Fehler: ' + escapeHtml(e.message) + '</div>'; }
}
function agentStatusIcon(s) { return s === 'running' ? '🔄' : ((s === 'completed' || s === 'success') ? '✅' : ((s === 'failed' || s === 'error') ? '❌' : '⏳')); }
function openAgentSession(sid) { if (!sid) return; switchNav('chat'); selectSession(sid); }

// ── Autonome Ziele (Goals) Panel im Agents-View (v0.2.5) ───────────────────
function goalStatusBadge(status) {
    const st = String(status || 'active').toLowerCase();
    const map = {
        active: { icon: '🎯', cls: 'diag-pill-ok', label: 'Aktiv' },
        achieved: { icon: '✅', cls: 'diag-pill-ok', label: 'Erreicht' },
        paused: { icon: '⏸️', cls: 'diag-pill-warn', label: 'Pausiert' },
        paused_budget: { icon: '💰', cls: 'diag-pill-warn', label: 'Budget-Pause' },
        blocked: { icon: '⛔', cls: 'diag-pill-err', label: 'Blockiert' },
        cancelled: { icon: '🚫', cls: 'diag-pill-err', label: 'Abgebrochen' },
        failed: { icon: '❌', cls: 'diag-pill-err', label: 'Fehlgeschlagen' },
    };
    const m = map[st] || { icon: '•', cls: 'diag-pill-warn', label: st };
    return `<span class="${m.cls}">${m.icon} ${escapeHtml(m.label)}</span>`;
}

async function renderGoalsPanel() {
    const mount = document.getElementById('agents-goals-mount');
    if (!mount) return;
    try {
        const res = await fetch(`${API_BASE}/api/goals`);
        const d = await res.json();
        const goals = Array.isArray(d && d.goals) ? d.goals : [];
        const rowsHtml = goals.length === 0
            ? `<div style="color:var(--text-secondary); font-size:0.8rem;">Noch keine autonomen Ziele angelegt.</div>`
            : goals.map(g => {
                const stepsPct = g.max_steps > 0 ? Math.min(100, Math.round((g.steps_used / g.max_steps) * 100)) : 0;
                const verif = g.last_verification ? `<div style="font-size:0.72rem; color:var(--text-secondary); margin-top:0.25rem; white-space:pre-wrap;">🧪 ${escapeHtml(String(g.last_verification).slice(0, 220))}</div>` : '';
                const vcmd = g.verify_command ? `<div style="font-size:0.7rem; color:var(--accent); font-family:monospace; margin-top:0.2rem;">$ ${escapeHtml(g.verify_command)}</div>` : '';
                const isDone = ['achieved', 'cancelled', 'failed'].includes(g.status);
                const isPaused = g.status === 'paused' || g.status === 'paused_budget';
                return `
                    <div class="card" style="padding:0.7rem 0.85rem; margin-bottom:0.5rem;">
                        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem; flex-wrap:wrap;">
                            <div style="flex:1; min-width:200px;">
                                <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                                    <strong style="font-size:0.88rem; color:var(--text-primary);">${escapeHtml(g.title || g.id)}</strong>
                                    ${goalStatusBadge(g.status)}
                                    <code style="font-size:0.68rem; color:var(--text-secondary);">${escapeHtml(g.id)}</code>
                                </div>
                                <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:0.25rem;">${escapeHtml(g.objective || '')}</div>
                                <div style="font-size:0.72rem; color:var(--text-secondary); margin-top:0.3rem;">
                                    Schritte: <strong>${g.steps_used || 0}/${g.max_steps || 25}</strong> (${stepsPct}%) · Tokens: <strong>${(g.tokens_used || 0).toLocaleString('de-DE')}/${(g.max_tokens || 500000).toLocaleString('de-DE')}</strong>
                                </div>
                                ${vcmd}
                                ${verif}
                            </div>
                            <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                                ${!isDone ? `<button class="btn-send" style="padding:2px 8px; font-size:0.72rem;" data-gid="${escapeHtml(g.id)}" data-on-click="goalAction(this.dataset.gid, 'step')">▶ Schritt</button>` : ''}
                                ${!isDone ? `<button class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-gid="${escapeHtml(g.id)}" data-on-click="goalAction(this.dataset.gid, 'complete')">✅ Abschließen</button>` : ''}
                                ${!isDone && !isPaused ? `<button class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-gid="${escapeHtml(g.id)}" data-on-click="goalAction(this.dataset.gid, 'pause')">⏸ Pause</button>` : ''}
                                ${isPaused ? `<button class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-gid="${escapeHtml(g.id)}" data-on-click="goalAction(this.dataset.gid, 'resume')">▶ Fortsetzen</button>` : ''}
                                <button class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-gsid="${escapeHtml(g.session_id || '')}" data-on-click="openAgentSession(this.dataset.gsid)">↗ Session</button>
                                <button class="btn-outline" style="padding:2px 8px; font-size:0.72rem; color:var(--danger);" data-gid="${escapeHtml(g.id)}" data-on-click="goalAction(this.dataset.gid, 'delete')">🗑️</button>
                            </div>
                        </div>
                    </div>`;
            }).join('');

        mount.innerHTML = `
            <div style="border-top:1px solid var(--border); padding-top:1rem;">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; margin-bottom:0.65rem;">
                    <div>
                        <h3 style="margin:0; font-size:1rem;">🎯 Autonome Ziele (Goals)</h3>
                        <p style="margin:0.15rem 0 0; font-size:0.76rem; color:var(--text-secondary);">Langzeit-Ziele mit Budget-Grenzen, optionalem Verifikationsbefehl und automatischem Wakeup.</p>
                    </div>
                    <button class="btn-outline" style="font-size:0.74rem; padding:3px 9px;" data-on-click="refreshGoalsPanel()">🔄 Ziele aktualisieren</button>
                </div>
                <div class="card" style="padding:0.75rem; margin-bottom:0.75rem;">
                    <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.5rem; margin-bottom:0.5rem;">
                        <input type="text" id="goal-new-title" class="input-text" placeholder="Titel (z. B. Tests reparieren)">
                        <input type="text" id="goal-new-verify" class="input-text" placeholder="Optional: Verify-Command (z. B. cargo test)">
                    </div>
                    <div style="display:flex; gap:0.5rem; flex-wrap:wrap; align-items:center;">
                        <input type="text" id="goal-new-objective" class="input-text" placeholder="Konkrete Zielsetzung / Definition of Done" style="flex:1; min-width:220px;" data-on-keydown="if(event.key==='Enter') createGoalFromPanel()">
                        <input type="number" id="goal-new-steps" class="input-text" value="10" min="1" max="500" style="width:76px;" title="Max. Schritte">
                        <button class="btn-send" style="padding:0.4rem 0.9rem; font-size:0.78rem;" data-on-click="createGoalFromPanel()">➕ Ziel anlegen</button>
                    </div>
                </div>
                <div id="agents-goals-list">${rowsHtml}</div>
            </div>`;
    } catch (e) {
        mount.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Ziele nicht ladbar: ${escapeHtml(String(e.message || e))}</div>`;
    }
}
window.refreshGoalsPanel = renderGoalsPanel;

async function createGoalFromPanel() {
    const titleEl = document.getElementById('goal-new-title');
    const objEl = document.getElementById('goal-new-objective');
    const verEl = document.getElementById('goal-new-verify');
    const stepsEl = document.getElementById('goal-new-steps');
    const title = titleEl ? titleEl.value.trim() : '';
    const objective = objEl ? objEl.value.trim() : '';
    if (!title || !objective) {
        showButterbarNotice('⚠ Bitte Titel und Zielsetzung ausfüllen.');
        return;
    }
    const verify_command = verEl && verEl.value.trim() ? verEl.value.trim() : null;
    const max_steps = stepsEl ? Math.max(1, Math.min(500, parseInt(stepsEl.value, 10) || 10)) : 10;
    try {
        const res = await fetch(`${API_BASE}/api/goals`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title, objective, verify_command, max_steps })
        });
        const d = await res.json();
        if (d && d.ok) {
            if (titleEl) titleEl.value = '';
            if (objEl) objEl.value = '';
            if (verEl) verEl.value = '';
            showButterbarNotice(`✔ Ziel '${title}' angelegt.`);
            renderGoalsPanel();
        } else {
            showButterbarNotice(`⚠ ${(d && d.error) || 'Ziel konnte nicht angelegt werden.'}`);
        }
    } catch (e) {
        showButterbarNotice(`⚠ Fehler: ${e.message || e}`);
    }
}
window.createGoalFromPanel = createGoalFromPanel;

async function goalAction(goalId, action) {
    if (!goalId) return;
    if (action === 'delete' && (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Ziel '${goalId}' wirklich löschen?`, { title: 'Ziel löschen', okLabel: 'Löschen', danger: true })))) return;
    try {
        const isDelete = action === 'delete';
        const url = isDelete
            ? `${API_BASE}/api/goals/${encodeURIComponent(goalId)}`
            : `${API_BASE}/api/goals/${encodeURIComponent(goalId)}/${encodeURIComponent(action)}`;
        showButterbarNotice(action === 'step' ? `🎯 Führe Ziel-Schritt für ${goalId} aus…` : `🎯 Aktualisiere Ziel ${goalId}…`);
        const res = await fetch(url, { method: isDelete ? 'DELETE' : 'POST' });
        const d = await res.json();
        if (d && d.ok) {
            showButterbarNotice(`✔ Ziel-Aktion '${action}' erfolgreich.`);
            renderGoalsPanel();
        } else {
            showButterbarNotice(`⚠ ${(d && d.error) || 'Aktion fehlgeschlagen.'}`);
        }
    } catch (e) {
        showButterbarNotice(`⚠ Fehler: ${e.message || e}`);
    }
}
window.goalAction = goalAction;

// ── Session-Inbox Panel (Inter-Agent-DMs, v0.2.5) ──────────────────────────
async function renderSessionInboxPanel() {
    const mount = document.getElementById('agents-inbox-mount');
    if (!mount) return;
    const sel = document.getElementById('agents-session-select');
    const activeTabSid = (typeof chatTabs !== 'undefined' && typeof activeChatTabIndex !== 'undefined' && chatTabs[activeChatTabIndex])
        ? chatTabs[activeChatTabIndex].sessionId
        : '';
    const targetSid = (sel && sel.value) || activeTabSid || 'default_session';
    try {
        const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(targetSid)}/inbox`);
        const d = await res.json();
        const msgs = Array.isArray(d && d.messages) ? d.messages : [];
        const listHtml = msgs.length === 0
            ? `<div style="color:var(--text-secondary); font-size:0.78rem;">Keine Inbox-Nachrichten für Session <code>${escapeHtml(targetSid)}</code>.</div>`
            : msgs.slice(0, 15).map(m => `
                <div class="vault-card" style="padding:0.45rem 0.65rem; margin-bottom:0.35rem;">
                    <div style="display:flex; justify-content:space-between; font-size:0.72rem; color:var(--text-secondary);">
                        <span>Von: <code>${escapeHtml(m.from_session_id || 'UI/System')}</code></span>
                        <span>${m.status === 'unread' ? '🟡 Ungelesen' : '✅ Zugestellt'}</span>
                    </div>
                    <div style="font-size:0.8rem; color:var(--text-primary); margin-top:0.2rem; white-space:pre-wrap;">${escapeHtml(m.content || '')}</div>
                </div>`).join('');
        mount.innerHTML = `
            <div style="border-top:1px solid var(--border); padding-top:1rem;">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; margin-bottom:0.55rem;">
                    <div>
                        <h3 style="margin:0; font-size:1rem;">📨 Session-Inbox &amp; Inter-Agent-DM</h3>
                        <p style="margin:0.15rem 0 0; font-size:0.76rem; color:var(--text-secondary);">Nachrichten an laufende Sessions werden live eingespeist; sonst persistent in die Inbox zugestellt.</p>
                    </div>
                    <button class="btn-outline" style="font-size:0.74rem; padding:3px 9px;" data-on-click="refreshSessionInbox()">🔄 Aktualisieren</button>
                </div>
                <div class="card" style="padding:0.7rem; margin-bottom:0.65rem;">
                    <div style="display:flex; gap:0.5rem; flex-wrap:wrap; align-items:center;">
                        <input type="text" id="inbox-target-sid" class="input-text" value="${escapeHtml(targetSid)}" placeholder="Ziel-Session-ID" style="width:190px; font-family:monospace;">
                        <input type="text" id="inbox-msg-input" class="input-text" placeholder="Nachricht / Hinweis an Ziel-Session…" style="flex:1; min-width:200px;" data-on-keydown="if(event.key==='Enter') sendSessionInboxFromPanel()">
                        <label style="font-size:0.74rem; color:var(--text-secondary); display:flex; align-items:center; gap:0.25rem; cursor:pointer;">
                            <input type="checkbox" id="inbox-interrupt-chk"> ⚡ Interrupt
                        </label>
                        <button class="btn-send" style="padding:0.4rem 0.9rem; font-size:0.78rem;" data-on-click="sendSessionInboxFromPanel()">📨 Senden</button>
                    </div>
                </div>
                <div id="agents-inbox-list">${listHtml}</div>
            </div>`;
    } catch (e) {
        mount.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Session-Inbox nicht ladbar: ${escapeHtml(String(e.message || e))}</div>`;
    }
}
window.refreshSessionInbox = renderSessionInboxPanel;

async function sendSessionInboxFromPanel() {
    const sidEl = document.getElementById('inbox-target-sid');
    const msgEl = document.getElementById('inbox-msg-input');
    const intEl = document.getElementById('inbox-interrupt-chk');
    const target = sidEl ? sidEl.value.trim() : '';
    const content = msgEl ? msgEl.value.trim() : '';
    const interrupt = !!(intEl && intEl.checked);
    if (!target || !content) {
        showButterbarNotice('⚠ Ziel-Session und Nachricht erforderlich.');
        return;
    }
    try {
        const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(target)}/inbox`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content, interrupt })
        });
        const d = await res.json();
        if (d && d.ok) {
            if (msgEl) msgEl.value = '';
            showButterbarNotice(d.delivered_live ? `⚡ Live an '${target}' zugestellt.` : `📨 In Inbox von '${target}' eingereiht.`);
            renderSessionInboxPanel();
        } else {
            showButterbarNotice(`⚠ ${(d && d.error) || 'Zustellung fehlgeschlagen.'}`);
        }
    } catch (e) {
        showButterbarNotice(`⚠ Fehler: ${e.message || e}`);
    }
}
window.sendSessionInboxFromPanel = sendSessionInboxFromPanel;

// ── Onboarding / Tips (4.5) ───────────────────────
const ONBOARDING_STEPS = [
    { title: '👋 Willkommen bei Rainbow Hermes', text: 'Dies ist dein Agent-Desktop: Chat, Sessions, Skills, Bots und Automation in einer nativen Rust-Anwendung.' },
    { title: '💬 Chat & Sessions', text: 'Links siehst du deine Sessions. Oben kannst du Modell, Profil und Layout wechseln. Mit Ctrl+K öffnest du die Command Palette.' },
    { title: '🤖 Agents', text: 'Das Agents-Panel zeigt Subagenten (Delegation) live pro Session.' },
    { title: '🔐 Freigabemodus & Sandbox-Isolation', text: 'Smart Approval fragt bei riskanten Befehlen nach und erklärt dir vorab verständlich, was der Befehl tut. Unter Windows schützt der RH-001 Manual-Floor unisolierte Shell-Aufrufe — für stärkere Isolation nutze WSL2 Bubblewrap (wsl_bwrap) oder Docker per CLI.' },
    { title: '🛡️ Prompt Guard 2 & Stage-2 Shield', text: 'Externe Web-, E-Mail-, Browser- und MCP-Daten werden lokal in Rust durch Stage-2 Shield und Llama Prompt Guard 2 geprüft. Im Profil "strict" greift automatisches Fail-Closed.' },
    { title: '📊 Effektive Sicherheitslage & Live-Sync', text: 'Unter Einstellungen → Sicherheit → „Effektive Sicherheitslage“ sowie im Command Center siehst du jederzeit alle aktiven Schutzgrenzen, Toolsets, Build-/Skript-Freigaben und Session-Patterns synchron auf einen Blick.' },
    { title: '⚡ Quick Entry & Suche', text: 'Ctrl+Shift+Space öffnet den Quick Entry für schnelle Prompts. 🔎 durchsucht alle Chat-Nachrichten (FTS5). Rechtsklick auf eine Message bietet Copy / Rewind / Branch / Delete.' },
];
let onboardingStep = 0;
function showOnboarding() { onboardingStep = 0; renderOnboardingStep(); const ov = document.getElementById('onboarding-overlay'); if (ov) ov.style.display = 'block'; }
function renderOnboardingStep() {
    const s = ONBOARDING_STEPS[onboardingStep]; if (!s) return;
    document.getElementById('onboarding-title').textContent = s.title;
    document.getElementById('onboarding-text').textContent = s.text;
    document.getElementById('onboarding-next-btn').textContent = onboardingStep === ONBOARDING_STEPS.length - 1 ? 'Fertig ✔' : 'Weiter →';
}
function nextOnboardingStep() { if (onboardingStep < ONBOARDING_STEPS.length - 1) { onboardingStep++; renderOnboardingStep(); } else closeOnboarding(); }
function closeOnboarding() { const ov = document.getElementById('onboarding-overlay'); if (ov) ov.style.display = 'none'; localStorage.setItem('hermes_onboarded', '1'); }

// ── HUD Quick Entry (4.10) + WP-8.3a: Floating-HUD-Upgrades ───────────────────────
function toggleHudQuickEntry() {
    const hud = document.getElementById('hud-quick-entry'); if (!hud) return;
    const show = hud.style.display === 'none';
    hud.style.display = show ? 'block' : 'none';
    if (show) {
        const inp = document.getElementById('hud-quick-input'); if (inp) { inp.value = ''; setTimeout(() => inp.focus(), 50); }
        loadHudTranscript(); // WP-8.3a: Transcript-Band beim Öffnen aktualisieren
    }
}
function closeHudQuickEntry() {
    const hud = document.getElementById('hud-quick-entry');
    if (hud) hud.style.display = 'none';
}
function hudSendPrompt(text) {
    const hud = document.getElementById('hud-quick-entry'); if (hud) hud.style.display = 'none';
    const inputEl = document.getElementById('chat-input');
    if (!inputEl || typeof sendChatMessage !== 'function') return;
    // WP-8.3a: Zielfernwähler — "new" legt zuerst eine Session an, dann identischer Sendepfad.
    // (Default/undefined = 'current' → exakt das alte Verhalten.)
    if (window.__hudTarget === 'new' && typeof createNewChatTab === 'function') {
        createNewChatTab();
        setTimeout(() => { inputEl.value = text; sendChatMessage(); }, 200);
        return;
    }
    inputEl.value = text;
    sendChatMessage();
}
function toggleHudTarget() {
    window.__hudTarget = (window.__hudTarget === 'new') ? 'current' : 'new';
    const btn = document.getElementById('hud-target-toggle');
    if (btn) btn.textContent = window.__hudTarget === 'new' ? '➕ Neue Session' : '→ Aktive Session';
    loadHudTranscript();
}
// WP-8.3a: Transcript-Band — letzte 3 Messages der aktiven Session (/api/sessions/{id}/messages).
async function loadHudTranscript() {
    const band = document.getElementById('hud-transcript-band'); if (!band) return;
    let sid = '';
    try { sid = (typeof activeSessionId !== 'undefined' && activeSessionId) ? String(activeSessionId) : ''; } catch {}
    if (!sid) { band.innerHTML = '<span style="color:var(--text-secondary);">Keine aktive Session</span>'; return; }
    try {
        const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/messages`);
        const d = await res.json();
        if (!d.ok || !Array.isArray(d.messages)) { band.innerHTML = '<span style="color:var(--text-secondary);">Keine Nachrichten.</span>'; return; }
        const msgs = d.messages.filter(m => m.role === 'user' || m.role === 'assistant').slice(-3);
        if (!msgs.length) { band.innerHTML = '<span style="color:var(--text-secondary);">Noch keine Nachrichten.</span>'; return; }
        band.innerHTML = msgs.map(m => {
            const hudTs = (typeof formatChatTimestamp === 'function')
                ? formatChatTimestamp(m.timestamp, { fallbackNow: true })
                : null;
            const hudTsHtml = hudTs
                ? `<span class="msg-timestamp hud-msg-timestamp" title="${escapeHtml(hudTs.full)}">🕒 ${escapeHtml(hudTs.label)}</span>`
                : '';
            const rawContent = String(m.text ?? m.content ?? '');
            return `
            <div style="display:flex; align-items:center; gap:0.4rem; padding:2px 0;">
                <span>${m.role === 'user' ? '🧑' : '🤖'}</span>
                ${hudTsHtml}
                <span style="color:var(--text-secondary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; flex:1;" title="${escapeHtml(rawContent)}">${escapeHtml(rawContent.slice(0, 120))}</span>
            </div>`;
        }).join('');
    } catch { band.innerHTML = '<span style="color:var(--danger);">Transcript laden fehlgeschlagen</span>'; }
}
// WP-8.3a: Drag & Drop der HUD-Surface (Pointer-Events, Position in localStorage).
function initHudDrag() {
    const hud = document.getElementById('hud-quick-entry'); if (!hud || hud.dataset.hudBound) return;
    hud.dataset.hudBound = '1';
    const handle = document.getElementById('hud-drag-handle'); if (!handle) return;
    try {
        const p = JSON.parse(localStorage.getItem('hermes_hud_pos') || 'null');
        if (p && typeof p.x === 'number' && typeof p.y === 'number') { hud.style.left = p.x + 'px'; hud.style.top = p.y + 'px'; hud.style.transform = 'none'; }
    } catch {}
    let sx, sy, ox, oy, dragging = false, activePointerId = null;
    handle.addEventListener('pointerdown', e => {
        if (e.target && e.target.closest && e.target.closest('button, a, input, textarea, select')) return;
        dragging = true; activePointerId = e.pointerId; sx = e.clientX; sy = e.clientY;
        const r = hud.getBoundingClientRect(); ox = r.left; oy = r.top;
        hud.style.transform = 'none';
        try { handle.setPointerCapture(e.pointerId); } catch {}
        e.preventDefault();
    });
    handle.addEventListener('pointermove', e => {
        if (!dragging) return;
        const nx = Math.max(0, Math.min(window.innerWidth - 120, ox + (e.clientX - sx)));
        const ny = Math.max(0, Math.min(window.innerHeight - 60, oy + (e.clientY - sy)));
        hud.style.left = nx + 'px'; hud.style.top = ny + 'px';
    });
    const finishHudDrag = () => {
        if (!dragging) return;
        dragging = false;
        const pid = activePointerId;
        activePointerId = null;
        if (pid !== null && typeof handle.releasePointerCapture === 'function') {
            try { handle.releasePointerCapture(pid); } catch {}
        }
        try { localStorage.setItem('hermes_hud_pos', JSON.stringify({ x: parseFloat(hud.style.left) || 0, y: parseFloat(hud.style.top) || 0 })); } catch {}
    };
    handle.addEventListener('pointerup', finishHudDrag);
    handle.addEventListener('pointercancel', finishHudDrag);
    handle.addEventListener('lostpointercapture', finishHudDrag);
}

// ── WP-8.3a: Wake-Indicator (in-Fenster-Badge auf turn_started; ehrliche Seam: kein OS-Overlay — das ist WP-8.3b) ──
function showWakeBadge(sessionId) {
    const badge = document.getElementById('wake-badge'); if (!badge) return;
    const short = String(sessionId).length > 14 ? String(sessionId).slice(0, 14) + '…' : String(sessionId);
    badge.innerHTML = `⚡ Agent wach${short ? ' — <code>' + escapeHtml(short) + '</code>' : ''} · Klick fokussiert Chat`;
    badge.style.display = 'block';
    clearTimeout(window.__wakeBadgeTimer);
    window.__wakeBadgeTimer = setTimeout(() => { badge.style.display = 'none'; }, 4000);
}
function wakeBadgeClick() {
    const badge = document.getElementById('wake-badge'); if (!badge) return;
    badge.style.display = 'none'; clearTimeout(window.__wakeBadgeTimer);
    if (typeof switchNav === 'function') switchNav('chat');
}

// ── WP-8.3a: Floating Session-Picker + Switcher (Strg+K) ───────────────────────
let pickerSessions = [];
async function openSessionPicker() {
    const ov = document.getElementById('session-picker-overlay'); if (!ov) return;
    try {
        const res = await fetch(`${API_BASE}/api/sessions`);
        const d = await res.json();
        pickerSessions = (d && d.sessions) || [];
    } catch (e) { showButterbarNotice('⚠ Sessions laden fehlgeschlagen: ' + e.message); return; }
    ov.style.display = 'block';
    renderPickerList('');
    const inp = document.getElementById('session-picker-search'); if (inp) setTimeout(() => inp.focus(), 30);
}
function closeSessionPicker() { const ov = document.getElementById('session-picker-overlay'); if (ov) ov.style.display = 'none'; }
function renderPickerList(filter) {
    const list = document.getElementById('session-picker-list'); if (!list) return;
    const f = (filter || '').trim().toLowerCase();
    window.__pickerIndex = 0;
    const items = pickerSessions.filter(s => !f || ((s.title || '') + ' ' + s.id).toLowerCase().includes(f));
    if (!items.length) { list.innerHTML = '<div style="color:var(--text-secondary); font-size:0.78rem; padding:0.5rem;">Keine Session gefunden.</div>'; return; }
    list.innerHTML = items.map((s, i) => `
        <div class="session-item ${i === 0 ? 'active' : ''}" data-pidx="${i}" data-session-id="${escExtrasAttr(s.id)}" data-on-click="pickerSelect(this.dataset.sessionId)" style="cursor:pointer;">
            <div class="session-item-title">${escapeHtml(s.title || s.id)}</div>
            <span class="session-count-badge" style="${s.message_count ? '' : 'display:none'}">${s.message_count}</span>
        </div>`).join('');
}
function pickerKeyNav(e) {
    const list = document.getElementById('session-picker-list'); if (!list) return;
    const els = [...list.querySelectorAll('[data-pidx]')];
    if (e.key === 'Escape') { closeSessionPicker(); return; }
    if (!els.length) return;
    let idx = window.__pickerIndex || 0;
    if (e.key === 'ArrowDown') e.preventDefault(), idx = Math.min(els.length - 1, idx + 1);
    else if (e.key === 'ArrowUp') e.preventDefault(), idx = Math.max(0, idx - 1);
    else if (e.key === 'Enter') { e.preventDefault(); els[idx].click(); return; }
    else return;
    window.__pickerIndex = idx;
    els.forEach((el, i) => el.classList.toggle('active', i === idx));
    if (els[idx]) els[idx].scrollIntoView({ block: 'nearest' });
}
function pickerSelect(id) {
    closeSessionPicker();
    // Gleiche Switch-Funktion wie die Sidebar — keine Duplizierung der Logik.
    if (typeof selectSession === 'function') selectSession(id);
}

// ── Command Center: Maintenance-Karte (4.9) ───────────────────────
async function ccAppendMaintenanceCard(pane) {
    const card = document.createElement('div');
    card.className = 'cc-rank-card';
    card.style.marginTop = '1rem';
    card.innerHTML = '<div class="cc-rank-title">🔧 WARTUNG & IMPORT (Phase 4)</div>' +
        '<div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-bottom:0.6rem;">' +
        '<button class="btn-outline" data-on-click="ccReindexFts()">🔄 FTS-Index neu aufbauen</button>' +
        '<button class="btn-outline" data-on-click="ccShowIntegrity()">🩺 Integritätsbericht</button>' +
        '<button class="btn-outline" data-on-click="runMaintenanceBackup(\'cc-maint-output\')">💾 Backup erstellen</button>' +
        '<button class="btn-outline" data-on-click="runMaintenanceOptimize(\'cc-maint-output\')">🧹 DB optimieren</button></div>' +
        '<div style="display:flex; gap:0.5rem; align-items:center;">' +
        '<input type="text" id="cc-import-path" class="input-text" placeholder="Pfad zu state.db (Import)" style="flex:1; font-size:0.75rem;">' +
        '<button class="btn-outline" data-on-click="ccImportStateDb()">📥 Sessions importieren</button></div>' +
        '<pre id="cc-maint-output" style="margin-top:0.6rem; font-size:0.7rem; color:var(--text-secondary); white-space:pre-wrap; max-height:180px; overflow-y:auto;"></pre>';
    pane.appendChild(card);
}
async function ccReindexFts() {
    const out = document.getElementById('cc-maint-output'); if (!out) return;
    out.textContent = 'Baue FTS5-Index neu auf...';
    try { const r = await fetch(API_BASE + '/api/maintenance/reindex', { method: 'POST' }); const d = await r.json(); out.textContent = d.ok ? '✔ FTS-Index erfolgreich neu aufgebaut.' : 'Fehler: ' + (d.error || '?'); } catch (e) { out.textContent = 'Fehler: ' + e.message; }
}
async function ccShowIntegrity() {
    const out = document.getElementById('cc-maint-output'); if (!out) return;
    out.textContent = 'Lade Integritätsbericht...';
    try { const r = await fetch(API_BASE + '/api/maintenance/status'); const d = await r.json(); out.textContent = (d.ok ? '' : 'Fehler: ') + (d.report || JSON.stringify(d)); } catch (e) { out.textContent = 'Fehler: ' + e.message; }
}
async function ccImportStateDb() {
    const pathEl = document.getElementById('cc-import-path'); const out = document.getElementById('cc-maint-output');
    if (!pathEl || !out) return;
    const p = pathEl.value.trim(); if (!p) { out.textContent = 'Bitte Pfad angeben.'; return; }
    try { const r = await fetch(API_BASE + '/api/sessions/import', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path: p }) }); const d = await r.json(); out.textContent = d.ok ? '✔ Importiert: ' + d.imported_sessions + ' Sessions.' : 'Fehler: ' + (d.error || '?'); if (d.ok) loadSessions(); } catch (e) { out.textContent = 'Fehler: ' + e.message; }
}

function toggleShortcutsHelpModal(forceState) {
    const m = document.getElementById('modal-shortcuts-help');
    if (!m) return;
    const open = forceState === undefined ? !m.classList.contains('open') : !!forceState;
    m.classList.toggle('open', open);
}

async function loadSystemDiagnostics() {
    const grid = document.getElementById('about-diagnostics-grid');
    if (!grid) return;
    try {
        const res = await fetch(`${API_BASE}/api/maintenance/diagnostics`);
        const d = await res.json();
        if (!d || !d.ok) {
            grid.innerHTML = `<div class="diag-tile"><span class="diag-tile-label">Fehler</span><span class="diag-pill-err">${escapeHtml((d && d.error) || 'Unbekannt')}</span></div>`;
            return;
        }
        const db = d.db || {};
        const sec = d.secrets || {};
        const tools = d.tools || {};
        const providers = Array.isArray(d.providers_health) ? d.providers_health : [];
        const dbKb = Math.round(((db.db_size_bytes || 0) + (db.wal_size_bytes || 0)) / 1024);
        const toolBadges = Object.entries(tools).map(([k, info]) => {
            const avail = !!(info && info.available);
            const ver = info && info.version ? ` (${String(info.version).slice(0, 32)})` : '';
            return `<span class="${avail ? 'diag-pill-ok' : 'diag-pill-warn'}" title="${escapeHtml(k + ver)}">${avail ? '✔' : '–'} ${escapeHtml(k)}</span>`;
        }).join(' ');
        const phOpen = providers.filter(p => p.state === 'open').length;
        const phBadge = phOpen > 0
            ? `<span class="diag-pill-warn">${phOpen} Cooldown(s) aktiv</span>`
            : `<span class="diag-pill-ok">${providers.length === 0 ? 'Alle bereit' : `${providers.length} gesund`}</span>`;
        const secBackend = sec.backend === 'chacha20-poly1305-aead' ? 'AEAD' : 'DPAPI';
        const secEncTotal = (sec.encrypted_config_keys || 0) + (sec.encrypted_vault_items || 0);
        const secPlainTotal = (sec.plaintext_sensitive_keys || 0) + (sec.plaintext_vault_items || 0);
        const needsEncryptBtn = !sec.enabled || secPlainTotal > 0;
        grid.innerHTML = `
            <div class="diag-tile">
                <span class="diag-tile-label">SQLite Integrität</span>
                <span class="${db.integrity === 'ok' ? 'diag-pill-ok' : 'diag-pill-err'}">${escapeHtml(String(db.integrity || '?'))}</span>
                <span class="diag-tile-val">${db.session_count || 0} Sessions · ${db.message_count || 0} Msgs</span>
            </div>
            <div class="diag-tile">
                <span class="diag-tile-label">DB &amp; WAL Größe</span>
                <span class="diag-tile-val">${dbKb} KB</span>
                <span style="font-size:0.7rem;color:var(--text-secondary);">Audit: ${db.audit_count || 0} · Patterns: ${db.approved_pattern_count || 0}</span>
            </div>
            <div class="diag-tile">
                <span class="diag-tile-label">At-Rest Secrets</span>
                <span class="${sec.enabled && secPlainTotal === 0 ? 'diag-pill-ok' : 'diag-pill-warn'}">${sec.enabled ? `🔐 Aktiv (${secBackend})` : '🔓 Klartext'}</span>
                <span style="font-size:0.7rem;color:var(--text-secondary);">Verschl.: ${secEncTotal} · Klartext: ${secPlainTotal}</span>
                ${needsEncryptBtn ? `<button class="btn-outline" style="margin-top:0.25rem; font-size:0.7rem; padding:2px 8px;" data-on-click="encryptSecretsNow()">🔒 Jetzt verschlüsseln</button>` : ''}
            </div>
            <div class="diag-tile">
                <span class="diag-tile-label">Provider Health</span>
                ${phBadge}
                <span style="font-size:0.7rem;color:var(--text-secondary);">Log: ${Math.round((d.log_size_bytes || 0) / 1024)} KB</span>
            </div>
            <div class="diag-tile" style="grid-column: 1 / -1;">
                <span class="diag-tile-label">System-Tools</span>
                <div style="display:flex; gap:0.35rem; flex-wrap:wrap; margin-top:0.15rem;">${toolBadges || 'Keine Daten'}</div>
            </div>
        `;
    } catch (e) {
        grid.innerHTML = `<div class="diag-tile"><span class="diag-tile-label">Diagnose-Fehler</span><span class="diag-pill-err">${escapeHtml(String(e.message || e))}</span></div>`;
    }
}

async function encryptSecretsNow() {
    showButterbarNotice('🔐 Verschlüssele gespeicherte API-Keys & Vault-Einträge...');
    try {
        const res = await fetch(`${API_BASE}/api/security/secrets/migrate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ encrypt: true })
        });
        const d = await res.json();
        if (d && d.ok) {
            const backend = d.backend === 'chacha20-poly1305-aead' ? 'AEAD' : 'DPAPI';
            showButterbarNotice(`✔ At-Rest-Verschlüsselung (${backend}) aktiv — ${d.migrated || 0} Eintrag/Einträge migriert.`);
            if (window.__configCache) window.__configCache['security.encrypt_secrets'] = 'true';
            await loadSystemDiagnostics();
        } else {
            showButterbarNotice(`⚠ Verschlüsselung fehlgeschlagen: ${(d && d.error) || 'Unbekannter Fehler'}`);
        }
    } catch (e) {
        showButterbarNotice(`⚠ Verschlüsselung fehlgeschlagen: ${e.message || e}`);
    }
}
window.encryptSecretsNow = encryptSecretsNow;

async function runMaintenanceBackup(outputId) {
    const outEl = document.getElementById(outputId || 'about-diagnostics-output');
    if (outEl) { outEl.style.display = 'block'; outEl.textContent = '💾 Erstelle konsistentes SQLite-Online-Backup...'; }
    showButterbarNotice('💾 Erstelle SQLite-Backup...');
    try {
        const res = await fetch(`${API_BASE}/api/maintenance/backup`, { method: 'POST' });
        const d = await res.json();
        const msg = d && d.ok
            ? `✔ Backup gespeichert (${Math.round((d.size_bytes || 0) / 1024)} KB): ${d.path || ''}`
            : `Fehler: ${(d && d.error) || 'Backup fehlgeschlagen'}`;
        if (outEl) { outEl.style.display = 'block'; outEl.textContent = msg; }
        showButterbarNotice(msg);
    } catch (e) {
        const msg = `Fehler beim Backup: ${e.message || e}`;
        if (outEl) { outEl.style.display = 'block'; outEl.textContent = msg; }
        showButterbarNotice(msg);
    }
}

async function runMaintenanceOptimize(outputId) {
    const outEl = document.getElementById(outputId || 'about-diagnostics-output');
    if (outEl) { outEl.style.display = 'block'; outEl.textContent = '🧹 Führe WAL-Checkpoint, VACUUM & FTS5-Rebuild aus...'; }
    showButterbarNotice('🧹 Optimiere SQLite & FTS5...');
    try {
        const res = await fetch(`${API_BASE}/api/maintenance/optimize`, { method: 'POST' });
        const d = await res.json();
        const msg = d && d.ok
            ? `✔ ${d.report || 'SQLite optimiert'}`
            : `Fehler: ${(d && d.error) || 'Optimierung fehlgeschlagen'}`;
        if (outEl) { outEl.style.display = 'block'; outEl.textContent = msg; }
        showButterbarNotice(msg);
        loadSystemDiagnostics();
    } catch (e) {
        const msg = `Fehler bei Optimierung: ${e.message || e}`;
        if (outEl) { outEl.style.display = 'block'; outEl.textContent = msg; }
        showButterbarNotice(msg);
    }
}

async function resetProviderHealth() {
    showButterbarNotice('⚡ Setze Provider-Cooldowns zurück...');
    try {
        const res = await fetch(`${API_BASE}/api/providers/health/reset`, { method: 'POST' });
        const d = await res.json();
        const msg = `✔ Provider-Circuit-Breaker zurückgesetzt (${(d && d.cleared) || 0} Einträge)`;
        const outEl = document.getElementById('about-diagnostics-output');
        if (outEl) { outEl.style.display = 'block'; outEl.textContent = msg; }
        showButterbarNotice(msg);
        loadSystemDiagnostics();
    } catch (e) {
        showButterbarNotice(`Fehler: ${e.message || e}`);
    }
}

// ── Initialisierung Phase 4/5 ───────────────────────
(function initPhase45() {
    if (window.__HERMES_AUX_WIN) return;
    const ready = () => {
        initComposerResizer();
        const chatMsgs = document.getElementById('chat-messages');
        if (chatMsgs && !chatMsgs.dataset.detailsTrack) {
            chatMsgs.dataset.detailsTrack = '1';
            chatMsgs.addEventListener('toggle', e => {
                if (e.target && e.target.matches && e.target.matches('details.reasoning-block, details.tool-calls-group, details.tool-card-details, details.todo-tool-card')) {
                    e.target.dataset.userToggled = e.target.open ? 'open' : 'closed';
                }
            }, true);
            const markPointerActive = e => {
                if (e.target && e.target.closest && e.target.closest('button, summary, a, input, select, textarea, [onclick], [data-on-click], [role="button"]')) {
                    window.__chatPointerActiveUntil = Date.now() + 550;
                }
            };
            const clearPointerActive = () => {
                if (!window.__chatPointerActiveUntil) return;
                window.__chatPointerActiveUntil = 0;
                if (typeof window.__deferredStreamUpdate === 'function') {
                    const fn = window.__deferredStreamUpdate;
                    window.__deferredStreamUpdate = null;
                    setTimeout(fn, 24);
                }
            };
            chatMsgs.addEventListener('pointerdown', markPointerActive, true);
            chatMsgs.addEventListener('mousedown', markPointerActive, true);
            window.addEventListener('pointerup', clearPointerActive, true);
            window.addEventListener('mouseup', clearPointerActive, true);
            window.addEventListener('pointercancel', clearPointerActive, true);
        }
        applyLanguage();
        loadProfiles();
        restorePaneSizes(); // gespeicherte Pane-Größen (Sessions/Side-Tools/Terminal) wiederherstellen
        if (typeof updateHeaderResponsiveLayout === 'function') {
            updateHeaderResponsiveLayout();
            const hdr = document.getElementById('top-header-bar') || document.querySelector('.top-header');
            if (hdr && typeof ResizeObserver === 'function') {
                new ResizeObserver(() => updateHeaderResponsiveLayout()).observe(hdr);
            } else {
                window.addEventListener('resize', updateHeaderResponsiveLayout);
            }
        }
        if (typeof updateChatResponsiveLayout === 'function') {
            updateChatResponsiveLayout();
            const chatCenter = document.getElementById('pane-chat-center');
            if (chatCenter && typeof ResizeObserver === 'function') {
                new ResizeObserver(() => updateChatResponsiveLayout()).observe(chatCenter);
            }
            window.addEventListener('resize', updateChatResponsiveLayout);
        }
        // First-Run-Onboarding (einmalig)
        if (!localStorage.getItem('hermes_onboarded')) setTimeout(showOnboarding, 900);
        document.addEventListener('click', e => {
            if (!e.target.closest('#profile-dropdown, .profile-picker-trigger, #popover-params, #btn-params-trigger, #layout-presets-dropdown, #btn-layout-trigger, #notification-panel, #btn-notif-trigger, #composer-reasoning-menu, #composer-reasoning-btn, #header-more-dropdown, #btn-header-more')) {
                if (typeof closeAllHeaderMenus === 'function') closeAllHeaderMenus();
            }
            if (!e.target.closest('#session-context-menu')) {
                const sm = document.getElementById('session-context-menu');
                if (sm) sm.style.display = 'none';
            }
        });
        // HUD Quick Entry Hotkey: konfigurierbar über keybind.hud_modifier (Alt/Control/Meta + Space) + Ctrl+Shift+Space; Strg+K Session-Picker.
        document.addEventListener('keydown', e => {
            if (e.key === 'Escape') {
                if (typeof closeAllHeaderMenus === 'function') closeAllHeaderMenus();
                const pm = document.getElementById('modal-profile-dialog');
                if (pm && pm.classList.contains('open')) closeProfileModal();
            }
            const hudMod = ((window.__configCache && window.__configCache['keybind.hud_modifier']) || 'Alt').toLowerCase();
            const hudModPressed = (hudMod === 'alt' && e.altKey && !e.ctrlKey && !e.metaKey)
                || (hudMod === 'control' && e.ctrlKey && !e.altKey && !e.metaKey)
                || (hudMod === 'meta' && e.metaKey && !e.altKey && !e.ctrlKey);
            if ((e.ctrlKey && e.shiftKey && e.code === 'Space') || (hudModPressed && e.code === 'Space')) {
                e.preventDefault(); toggleHudQuickEntry(); return;
            }
            if ((e.ctrlKey || e.metaKey) && (e.key.toLowerCase() === 'p' || (e.shiftKey && e.key.toLowerCase() === 'k'))) { e.preventDefault(); openSessionPicker(); return; }
            const hud = document.getElementById('hud-quick-entry');
            if (hud && hud.style.display !== 'none' && e.key === 'Escape') closeHudQuickEntry();
        });
        // WP-8.3a: Drag-Bindung der Floating-HUD-Surface (einmalig).
        initHudDrag();
        // HUD-Eingabe: Enter sendet, Shift+Enter neue Zeile, Esc schließt
        const inp = document.getElementById('hud-quick-input');
        if (inp) inp.addEventListener('keydown', e => {
            if (e.key === 'Escape') { e.preventDefault(); closeHudQuickEntry(); return; }
            if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); const text = inp.value.trim(); if (text) hudSendPrompt(text); }
        });
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready); else ready();
})();
