        function escComposerAttr(s) {
            return String(s ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;')
                .replace(/`/g, '&#96;');
        }

        function triggerAttachClick() {
            document.getElementById("file-attachment-input").click();
        }

        function handleFileAttachment(e) {
            const files = e && e.target && e.target.files ? Array.from(e.target.files) : [];
            if (files.length > 0) processAttachedFiles(files);
            if (e && e.target) e.target.value = '';
        }

        function addAttachment(att) {
            pendingAttachments.push(att);
            renderAttachmentPills();
        }

        function removeAttachment(idx) {
            pendingAttachments.splice(idx, 1);
            renderAttachmentPills();
        }

        function renderAttachmentPills() {
            const bar = document.getElementById("composer-attachments");
            if (pendingAttachments.length === 0) {
                bar.style.display = "none";
                bar.innerHTML = "";
                return;
            }
            bar.style.display = "flex";
            let html = '';
            pendingAttachments.forEach((att, idx) => {
                const rawUrl = String((att && (att.dataUrl || att.data_url || att.url)) || '').trim();
                const isImg = rawUrl.toLowerCase().startsWith('data:image/') || String(att.mime || '').toLowerCase().startsWith('image/');
                const thumbHtml = isImg && rawUrl
                    ? `<img src="${escapeHtml(rawUrl)}" class="attachment-thumb">`
                    : `<span style="font-size:1rem; line-height:1;">${attachmentFileIcon(att)}</span>`;
                const sizeHint = typeof att.size === 'number'
                    ? `<small style="color:var(--text-secondary); font-size:0.68rem;">(${formatAttachmentBytes(att.size)})</small>`
                    : '';
                const sandboxBadge = `<span class="att-sandbox-badge" title="Wird pro Session isoliert &amp; schreibgeschützt in der Sandbox unter /attachments bereitgestellt" style="font-size:0.65rem; padding:1px 5px; border-radius:4px; background:var(--accent-dim); color:var(--accent); border:1px solid var(--accent); opacity:0.9;">📦 /attachments</span>`;
                html += `
                    <div class="attachment-pill">
                        ${thumbHtml}
                        <span>${escapeHtml(att.name || 'Anhang')}</span>
                        ${sizeHint}
                        ${sandboxBadge}
                        <span style="cursor:pointer; color:var(--text-secondary);" data-att-idx="${Number(idx)}" data-on-click="removeAttachment(Number(this.dataset.attIdx))">✕</span>
                    </div>
                `;
            });
            bar.innerHTML = html;
        }

        /* ==========================================================================
           CHAT SUGGESTIONS & SLASH COMMANDS ENGINE (WP-8.2a: Upstream-Skala)
           ========================================================================== */
        const SLASH_COMMANDS = [
            // Session-Betrieb
            { cmd: '/new', label: 'Neue Session starten', icon: '➕' },
            { cmd: '/rewind', label: 'Zurückspulen (/rewind 2 · /rewind cp <id>)', icon: '⏪' },
            { cmd: '/checkpoints', label: 'Checkpoint-Liste der Session anzeigen', icon: '📍' },
            { cmd: '/compact', label: 'Session-Kontext komprimieren (Summary)', icon: '🗜️' },
            { cmd: '/fork', label: 'Aktiven Chat forken (/fork [Titel])', icon: '⑂' },
            { cmd: '/export', label: 'Chat exportieren (/export · /export md · /export html · /export json)', icon: '📥' },
            { cmd: '/clear', label: 'Chat-Verlauf dieser Session leeren', icon: '🧹' },
            { cmd: '/abort', label: 'Aktuellen Turn abbrechen', icon: '⏹️' },
            { cmd: '/steer', label: 'Laufenden Turn sanft umlenken (/steer <hinweis>)', icon: '🧭' },
            { cmd: '/steer!', label: 'Laufendes Streaming sofort unterbrechen & umlenken (/steer! <hinweis>)', icon: '⚡' },
            { cmd: '/goal', label: 'Autonomes Ziel öffnen oder anlegen (/goal <titel> | <ziel>)', icon: '🎯' },
            // Modell & Parameter
            { cmd: '/model', label: 'Inferenz-Modell auswählen', icon: '⚡' },
            { cmd: '/params', label: 'Inferenz-Parameter anpassen', icon: '🎛️' },
            // View-Navigation (Rail)
            { cmd: '/chat', label: 'Zur Chat-Ansicht springen', icon: '💬' },
            { cmd: '/center', label: 'Command Center öffnen (Nutzung & Metriken)', icon: '📊' },
            { cmd: '/capabilities', label: 'Fähigkeiten öffnen (Skills, MCP, Plugins)', icon: '🧩' },
            { cmd: '/messaging', label: 'Bots & Gateways öffnen (Telegram, Discord…)', icon: '📨' },
            { cmd: '/artifacts', label: 'Artefakte öffnen (Dokumente & Code)', icon: '📄' },
            { cmd: '/cron', label: 'Cron-Automation öffnen', icon: '⏰' },
            { cmd: '/agents', label: 'Subagenten-Baum & Live-Status öffnen', icon: '🌳' },
            { cmd: '/about', label: 'Über & Version öffnen', icon: 'ℹ️' },
            // Einstellungen (optional mit Sektion: /settings model)
            { cmd: '/settings', label: 'Einstellungen öffnen (19 Bereiche)', icon: '⚙️' },
            // Info & System
            { cmd: '/status', label: 'System- & Gateway-Status anzeigen', icon: '●' },
            { cmd: '/skills', label: 'Installierte & aktive Skills auflisten', icon: '🧩' },
            { cmd: '/skill', label: 'Skill gezielt im Chat aktivieren (/skill <name> [aufgabe])', icon: '🧩' },
            { cmd: '/soul', label: 'SOUL.md Identität & Werte anzeigen', icon: '🧠' },
            { cmd: '/git', label: 'Git-Branch, Status & Diff prüfen', icon: '🌿' },
            { cmd: '/cwd', label: 'Arbeitsverzeichnis dieses Chats setzen (/cwd · /cwd <pfad> · /cwd reset)', icon: '📁' },
            { cmd: '/terminal', label: 'Terminal-Deck umschalten', icon: '💻' },
            { cmd: '/live', label: 'Live-PC-Modus steuern (/live · /live 30 · /live 4h · /live 12h · /live off)', icon: '⚡' },
            { cmd: '/help', label: 'Rainbow Hermes Befehlsübersicht & Hilfe', icon: 'ℹ️' }
        ];

        // WP-8.2a: Slash-Befehl → Rail-View (switchNav-Ziel)
        const SLASH_NAV_VIEWS = {
            '/chat': 'chat',
            '/center': 'command-center',
            '/capabilities': 'capabilities',
            '/messaging': 'messaging',
            '/artifacts': 'artifacts',
            '/cron': 'cron',
            '/agents': 'agents',
            '/about': 'about'
        };

        let slashSuggestionsIndex = 0;
        let activeSlashSuggestions = [];

        const COMPOSER_HEIGHT_STORAGE_KEY = 'hermes_composer_manual_height';
        const COMPOSER_MIN_HEIGHT_PX = 28;
        const COMPOSER_MAX_MANUAL_HEIGHT_PX = 520;
        const COMPOSER_SLIM_THRESHOLD_PX = 52;

        function loadPersistedComposerHeight() {
            try {
                const raw = localStorage.getItem(COMPOSER_HEIGHT_STORAGE_KEY);
                if (!raw) return 0;
                const parsed = parseFloat(raw);
                if (Number.isFinite(parsed) && parsed >= COMPOSER_MIN_HEIGHT_PX && parsed <= COMPOSER_MAX_MANUAL_HEIGHT_PX) {
                    return Math.round(parsed);
                }
            } catch {}
            return 0;
        }

        function savePersistedComposerHeight(px) {
            try {
                if (px >= COMPOSER_MIN_HEIGHT_PX && px <= COMPOSER_MAX_MANUAL_HEIGHT_PX) {
                    localStorage.setItem(COMPOSER_HEIGHT_STORAGE_KEY, String(Math.round(px)));
                } else {
                    localStorage.removeItem(COMPOSER_HEIGHT_STORAGE_KEY);
                }
            } catch {}
        }

        function resizeComposerInput(opts) {
            const inp = document.getElementById('chat-input');
            if (!inp || !inp.style) return;
            const o = opts || {};
            if (o.resetManual) {
                delete inp.dataset.manualHeight;
                savePersistedComposerHeight(0);
            } else if (!inp.dataset.manualHeight) {
                const persisted = loadPersistedComposerHeight();
                if (persisted >= COMPOSER_MIN_HEIGHT_PX) {
                    inp.dataset.manualHeight = String(persisted);
                }
            }
            const center = document.getElementById('pane-chat-center');
            const paneH = (center && center.clientHeight) || window.innerHeight || 800;
            const minH = COMPOSER_MIN_HEIGHT_PX;
            const responsiveFloor = Math.max(44, Math.min(84, Math.round(paneH * 0.06)));
            const autoMaxH = Math.max(220, Math.min(520, Math.round(paneH * 0.42)));
            const manualMaxH = Math.max(360, Math.min(COMPOSER_MAX_MANUAL_HEIGHT_PX, Math.round(paneH * 0.62)));
            const manualH = parseFloat(inp.dataset.manualHeight || '0') || 0;
            const baseFloor = manualH >= minH ? Math.min(manualMaxH, manualH) : responsiveFloor;

            const chatMsgs = document.getElementById('chat-messages');
            const compactMode = !!(chatMsgs && chatMsgs.classList && chatMsgs.classList.contains('compact-chat'));
            const isSlim = compactMode || baseFloor <= COMPOSER_SLIM_THRESHOLD_PX;
            const box = document.getElementById('composer-box');
            const area = box ? box.closest('.chat-composer-area') : null;
            if (box && box.classList) box.classList.toggle('is-slim', isSlim);
            if (area && area.classList) area.classList.toggle('is-slim', isSlim);

            inp.style.height = baseFloor + 'px';
            const scrollH = Number(inp.scrollHeight) || baseFloor;
            const maxCeiling = Math.max(autoMaxH, baseFloor);
            const targetH = Math.max(baseFloor, Math.min(maxCeiling, scrollH));
            inp.style.height = targetH + 'px';
            inp.style.overflowY = scrollH > maxCeiling ? 'auto' : 'hidden';
        }
        window.syncComposerLayout = function () { resizeComposerInput(); };

        function initComposerResizer() {
            const handle = document.getElementById('composer-resize-handle');
            const box = document.getElementById('composer-box');
            const inp = document.getElementById('chat-input');
            if (!handle || !box || !inp || handle.dataset.bound) return;
            handle.dataset.bound = '1';
            const persisted = loadPersistedComposerHeight();
            if (persisted >= COMPOSER_MIN_HEIGHT_PX && !inp.dataset.manualHeight) {
                inp.dataset.manualHeight = String(persisted);
                resizeComposerInput();
            }
            let dragging = false, activePointerId = null, startY = 0, startH = 48;
            handle.addEventListener('pointerdown', e => {
                dragging = true;
                activePointerId = e.pointerId;
                startY = e.clientY;
                startH = inp.getBoundingClientRect().height || 48;
                box.classList.add('resizing');
                try { handle.setPointerCapture(e.pointerId); } catch {}
                e.preventDefault();
            });
            handle.addEventListener('pointermove', e => {
                if (!dragging) return;
                const delta = startY - e.clientY;
                const nextH = Math.max(COMPOSER_MIN_HEIGHT_PX, Math.min(COMPOSER_MAX_MANUAL_HEIGHT_PX, Math.round(startH + delta)));
                inp.dataset.manualHeight = String(nextH);
                resizeComposerInput();
            });
            const stopDrag = () => {
                if (!dragging) return;
                dragging = false;
                const pid = activePointerId;
                activePointerId = null;
                box.classList.remove('resizing');
                const saved = parseFloat(inp.dataset.manualHeight || '0') || 0;
                if (saved >= COMPOSER_MIN_HEIGHT_PX) {
                    savePersistedComposerHeight(saved);
                }
                if (pid !== null && typeof handle.releasePointerCapture === 'function') {
                    try { handle.releasePointerCapture(pid); } catch {}
                }
            };
            handle.addEventListener('pointerup', stopDrag);
            handle.addEventListener('pointercancel', stopDrag);
            handle.addEventListener('lostpointercapture', stopDrag);
            handle.addEventListener('dblclick', () => resizeComposerInput({ resetManual: true }));
        }

        const CONTEXT_MENTION_PRESETS = [
            { cmd: '@file:', label: 'Datei aus Projekt anhängen (@file:pfad)', icon: '📄', isMention: true, insertOnly: true },
            { cmd: '@git:status', label: 'Aktueller Git-Status & Branch', icon: '🌿', isMention: true, insertOnly: true },
            { cmd: '@git:diff', label: 'Aktueller Git-Diff im Arbeitsverzeichnis', icon: '📝', isMention: true, insertOnly: true },
        ];
        let mentionWorkspaceFiles = null;
        let mentionFilesFetching = false;
        let activeMentionRange = null;

        async function ensureMentionWorkspaceFiles() {
            if (Array.isArray(mentionWorkspaceFiles) || mentionFilesFetching) return;
            mentionFilesFetching = true;
            try {
                const res = await fetch(`${API_BASE}/api/files/list?path=.`);
                const data = await res.json();
                const entries = Array.isArray(data.entries)
                    ? data.entries
                    : (Array.isArray(data.files) ? data.files : (Array.isArray(data.items) ? data.items : []));
                mentionWorkspaceFiles = entries
                    .map(e => typeof e === 'string' ? e : (e && (e.name || e.path)))
                    .filter(Boolean)
                    .slice(0, 60);
            } catch {
                mentionWorkspaceFiles = [];
            } finally {
                mentionFilesFetching = false;
                const inp = document.getElementById("chat-input");
                if (inp && /(?:^|[\s(\[])@[a-zA-Z0-9_.:\/\\-]*$/.test(inp.value || '')) {
                    handleChatInput(inp.value);
                }
            }
        }

        async function triggerQuickCompact() {
            if (window.__compactInFlight) return;
            const targetTab = chatTabs[activeChatTabIndex];
            const targetSid = targetTab && targetTab.sessionId ? targetTab.sessionId : '';
            if (!targetTab || !targetSid) {
                showButterbarNotice("Noch keine aktive Session zum Komprimieren.");
                return;
            }
            if (typeof isSessionTurnRunning === 'function' && isSessionTurnRunning(targetSid)) {
                showButterbarNotice("⏳ Während eines laufenden Turns kann nicht komprimiert werden — bitte kurz warten oder Turn stoppen.");
                return;
            }
            const isTargetActiveTab = () => {
                const active = chatTabs[activeChatTabIndex];
                return Boolean(active && active.sessionId === targetSid);
            };
            window.__compactInFlight = true;
            const btn = document.getElementById('sb-compact-btn');
            const origText = btn ? btn.textContent : '🗜️ Compact';
            if (btn) {
                btn.disabled = true;
                btn.textContent = '⏳ Compact…';
                btn.style.opacity = '0.7';
            }
            showButterbarNotice("🗜️ Komprimiere Session-Kontext...");
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(targetSid)}/compress`, { method: 'POST' });
                const data = await res.json();
                if (data && data.ok) {
                    if (window.HermesStatusMetrics) {
                        const prevUsage = (typeof window.HermesStatusMetrics.getSessionUsage === 'function'
                            ? window.HermesStatusMetrics.getSessionUsage(targetSid)
                            : null) || {};
                        window.HermesStatusMetrics.setSessionUsage(targetSid, {
                            ...prevUsage,
                            last_prompt_tokens: Number(data.new_active_tokens || 0)
                        });
                        if (isTargetActiveTab()) {
                            window.HermesStatusMetrics.refreshContextMeter(null, targetTab.messages, targetSid, document);
                        }
                    }
                    await reloadActiveTabMessages(targetSid, { force: true });
                    if (window.HermesStatusMetrics && isTargetActiveTab()) {
                        window.HermesStatusMetrics.refreshContextMeter(null, targetTab.messages, targetSid, document);
                    }
                    const savedHint = Number(data.saved_tokens || 0) > 0 && typeof formatCompactTok === 'function'
                        ? ` · ~${formatCompactTok(data.saved_tokens)} Tokens frei`
                        : '';
                    const fbHint = data.used_fallback ? ' · lokaler Checkpoint' : '';
                    showButterbarNotice(`✔ Kontext komprimiert (${data.deactivated_messages || 0} Nachrichten zusammengefasst${savedHint}${fbHint})`);
                } else {
                    showButterbarNotice(`ℹ️ ${(data && (data.error || data.reason)) || 'Kontext liegt noch unterhalb der Komprimierungsschwelle.'}`);
                }
            } catch (e) {
                showButterbarNotice(`⚠️ Fehler beim Komprimieren: ${e.message || e}`);
            } finally {
                window.__compactInFlight = false;
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = origText;
                    btn.style.opacity = '';
                }
                const activeNow = chatTabs[activeChatTabIndex];
                if (window.HermesStatusMetrics && activeNow && activeNow.sessionId) {
                    window.HermesStatusMetrics.refreshContextMeter(null, activeNow.messages, activeNow.sessionId, document);
                }
            }
        }

        // v0.5.24: Automatische Ordnerpfad-Erkennung im Chat-Eingabefeld (Sandbox: strikt Nur Lesen / RO)
        let __detectedFolderCandidates = [];
        const __dismissedAutoFolders = new Set();
        const __dismissedAutoFolderRawPaths = new Set();
        let __folderDetectTimer = null;
        let __folderDetectSeq = 0;

        function normalizeFolderMatchKey(p) {
            return String(p || '').trim().replace(/\\/g, '/').replace(/\/{2,}/g, '/').replace(/\/+$/, '').toLowerCase();
        }

        const __rawToCanonFolderMap = new Map();

        function isFolderCoveredByKnownWorkspaces(candidatePath) {
            const c = normalizeFolderMatchKey(candidatePath);
            if (!c) return true;
            const roots = [];
            if (window.__globalCwdState && Array.isArray(window.__globalCwdState.all_dirs)) {
                roots.push(...window.__globalCwdState.all_dirs);
            } else if (window.__globalCwdState && window.__globalCwdState.cwd) {
                roots.push(window.__globalCwdState.cwd);
            }
            if (window.__activeSessionCwdState && window.__activeSessionCwdState.effective_cwd) {
                roots.push(window.__activeSessionCwdState.effective_cwd);
            }
            return roots.some(r => {
                const rn = normalizeFolderMatchKey(r);
                return rn && (c === rn || c.startsWith(rn + '/'));
            });
        }

        function isFolderDismissed(candidatePath) {
            const rawKey = normalizeFolderMatchKey(candidatePath);
            if (!rawKey) return false;
            if (__dismissedAutoFolders.has(rawKey)) return true;
            const mappedCanon = __rawToCanonFolderMap.get(rawKey);
            return Boolean(mappedCanon && __dismissedAutoFolders.has(mappedCanon));
        }

        function extractLocalFolderCandidatesFromText(rawText) {
            const text = String(rawText || '');
            if (!text.trim()) return [];
            const found = [];
            const seen = new Set();
            const stripUnbalancedRight = (s, openCh, closeCh) => {
                while (s.endsWith(closeCh)) {
                    const opens = (s.split(openCh).length - 1);
                    const closes = (s.split(closeCh).length - 1);
                    if (closes > opens) s = s.slice(0, -1);
                    else break;
                }
                return s;
            };
            const pushCand = (raw, wasQuoted) => {
                if (!raw) return;
                let cleaned = String(raw).trim();
                if (!wasQuoted) {
                    cleaned = cleaned.replace(/^['"`(\[<]+/, '');
                    cleaned = cleaned.replace(/['"`.,;!?]+$/, '');
                    cleaned = stripUnbalancedRight(cleaned, '(', ')');
                    cleaned = stripUnbalancedRight(cleaned, '[', ']');
                    cleaned = stripUnbalancedRight(cleaned, '<', '>');
                }
                // Trailing colon nur entfernen, wenn es kein Laufwerksbuchstabe (C:) ist
                if (cleaned.endsWith(':') && !/^[A-Za-z]:$/.test(cleaned)) {
                    cleaned = cleaned.slice(0, -1);
                }
                cleaned = cleaned.replace(/[\\/]+$/, '');
                if (!cleaned) return;
                // Laufwerks-Root allein (C:, C:\, /) ignorieren
                if (/^[A-Za-z]:$/.test(cleaned) || cleaned === '/') return;
                // Virtuelle Sandbox-Pfade & URLs ignorieren
                const low = cleaned.toLowerCase();
                if (/^(?:https?|ftp|file):/i.test(low)) return;
                if (low === '/sandbox' || low.startsWith('/sandbox/') || low === '/workspace' || low === '/attachments' || low.startsWith('/attachments/') || low === '/shared' || low.startsWith('/shared/')) return;
                const key = normalizeFolderMatchKey(cleaned);
                if (!key || seen.has(key)) return;
                seen.add(key);
                found.push(cleaned);
            };

            // Pass 1: Quotierte Windows- & POSIX-Pfade (erlaubt Leerzeichen & Backslash/Slash) —
            // Treffer werden im Arbeitsstring ausmaskiert, damit Pass 2 sie nicht abgeschnitten erneut trifft.
            let unquotedText = text;
            const quotedRe = /(["'])((?:[A-Za-z]:[\\/]|\/(?:home|Users|mnt|opt|srv|projects|data|tmp)\/)[^"'\r\n<>|*?\u0000]+)\1/g;
            unquotedText = unquotedText.replace(quotedRe, (full, _q, inner) => {
                if (found.length < 6) pushCand(inner, true);
                return ' '.repeat(full.length);
            });
            if (found.length >= 6) return found;

            // Pass 2: Unquotierte Windows-Pfade (D:\Projekte\App oder C:/Projekte/Demo)
            const winBareRe = /(?:^|[\s(\[`])([A-Za-z]:[\\/][^\s"'<>|*?\u0000]+)/g;
            let m;
            while ((m = winBareRe.exec(unquotedText)) !== null) {
                pushCand(m[1], false);
                if (found.length >= 6) return found;
            }
            // Pass 3: Unquotierte POSIX-Projektpfade (ohne virtuelle Sandbox-Roots)
            const posixRe = /(?:^|[\s(\[`])(\/(?:home|Users|mnt|opt|srv|projects|data|tmp)\/[^\s"'<>|*?\u0000]+)/g;
            while ((m = posixRe.exec(unquotedText)) !== null) {
                pushCand(m[1], false);
                if (found.length >= 6) return found;
            }
            return found;
        }

        function clearDetectedFoldersBar() {
            if (__folderDetectTimer) {
                clearTimeout(__folderDetectTimer);
                __folderDetectTimer = null;
            }
            __folderDetectSeq++;
            __detectedFolderCandidates = [];
            const bar = document.getElementById('hermes-folder-detect-bar');
            if (bar) {
                bar.style.display = 'none';
                bar.innerHTML = '';
            }
        }

        function renderDetectedFoldersBar() {
            const bar = document.getElementById('hermes-folder-detect-bar');
            if (!bar) return;
            const visible = __detectedFolderCandidates.filter(p =>
                !isFolderDismissed(p) && !isFolderCoveredByKnownWorkspaces(p)
            );
            __detectedFolderCandidates = visible;
            if (visible.length === 0) {
                bar.style.display = 'none';
                bar.innerHTML = '';
                return;
            }
            const tr = (k, fb) => (typeof t === 'function' ? t(k, fb) : fb);
            const lblDetected = tr('folder_detect_label', '📁 Erkannter Ordner:');
            const lblRoBadge = tr('folder_detect_ro_badge', '(Sandbox: 🔒 Nur Lesen)');
            const lblAddBtn = tr('folder_detect_add_btn', '+ Als Projektordner (RO)');
            const lblAddTip = tr('folder_detect_add_tip', 'Ordner sofort als Nur-Lesen-Projektordner hinzufügen');
            const lblIgnoreBtn = tr('folder_detect_ignore_btn', '✕ Ignorieren');
            const lblIgnoreTip = tr('folder_detect_ignore_tip', 'Diesen Ordner nicht automatisch hinzufügen');
            const lblHint = tr('folder_detect_hint', 'Wird beim Absenden automatisch als 🔒 Nur Lesen (RO)-Projektordner übernommen (falls nicht ignoriert).');
            const rowsHtml = visible.map(dir => {
                const safeDir = escComposerAttr(dir);
                return `
                    <div class="h-folder-detect-item">
                        <span>${escapeHtml(lblDetected)}</span>
                        <span class="h-folder-detect-path">${escapeHtml(dir)}</span>
                        <span style="font-size:0.69rem; color:var(--text-secondary);">${escapeHtml(lblRoBadge)}</span>
                        <button type="button" class="btn-outline" style="font-size:0.69rem; padding:1px 7px; border-color:#38bdf8; color:#38bdf8;" data-folder-path="${safeDir}" data-on-click="addDetectedFolderReadOnly(this.dataset.folderPath)" title="${escComposerAttr(lblAddTip)}">${escapeHtml(lblAddBtn)}</button>
                        <button type="button" class="btn-outline" style="font-size:0.69rem; padding:1px 6px;" data-folder-path="${safeDir}" data-on-click="dismissDetectedFolder(this.dataset.folderPath)" title="${escComposerAttr(lblIgnoreTip)}">${escapeHtml(lblIgnoreBtn)}</button>
                    </div>
                `;
            }).join('');
            bar.innerHTML = `
                <div style="display:flex; flex-direction:column; gap:0.25rem; flex:1; min-width:0;">
                    ${rowsHtml}
                    <div style="font-size:0.67rem; color:var(--text-secondary);">${escapeHtml(lblHint)}</div>
                </div>
            `;
            bar.style.display = 'flex';
        }

        async function addDetectedFolderReadOnly(folderPath) {
            const target = String(folderPath || '').trim();
            if (!target) return false;
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'add_readonly_auto', paths: [target] })
                });
                const data = await res.json();
                if (data && data.ok) {
                    if (typeof applyGlobalWorkspacePayload === 'function') applyGlobalWorkspacePayload(data);
                    if (typeof renderWorkspaceModalState === 'function') renderWorkspaceModalState({ preserveInputs: true });
                    __detectedFolderCandidates = __detectedFolderCandidates.filter(
                        p => normalizeFolderMatchKey(p) !== normalizeFolderMatchKey(target)
                    );
                    renderDetectedFoldersBar();
                    if (Array.isArray(data.added) && data.added.length > 0 && typeof showButterbarNotice === 'function') {
                        showButterbarNotice(`📁 Projektordner (Sandbox: 🔒 Nur Lesen) hinzugefügt: ${data.added.join(', ')}`);
                    }
                    return true;
                }
            } catch (_) {}
            return false;
        }

        function dismissDetectedFolder(folderPath) {
            const rawTrimmed = String(folderPath || '').trim();
            if (rawTrimmed) __dismissedAutoFolderRawPaths.add(rawTrimmed);
            const key = normalizeFolderMatchKey(folderPath);
            if (key) {
                __dismissedAutoFolders.add(key);
                // Auch zugeordnete Roh-Pfade blockieren (verhindert Canonical-vs-Raw-Bypass)
                for (const [rawKey, canonKey] of __rawToCanonFolderMap.entries()) {
                    if (canonKey === key || rawKey === key) {
                        __dismissedAutoFolders.add(rawKey);
                        __dismissedAutoFolders.add(canonKey);
                    }
                }
            }
            __detectedFolderCandidates = __detectedFolderCandidates.filter(
                p => normalizeFolderMatchKey(p) !== key
            );
            renderDetectedFoldersBar();
        }

        function scheduleChatFolderDetection(val) {
            if (__folderDetectTimer) {
                clearTimeout(__folderDetectTimer);
                __folderDetectTimer = null;
            }
            const raw = String(val || '');
            if (!raw.trim() || raw.trim().startsWith('/')) {
                clearDetectedFoldersBar();
                return;
            }
            const candidates = extractLocalFolderCandidatesFromText(raw).filter(
                p => !isFolderDismissed(p) && !isFolderCoveredByKnownWorkspaces(p)
            );
            if (candidates.length === 0) {
                clearDetectedFoldersBar();
                return;
            }
            const reqSeq = ++__folderDetectSeq;
            __folderDetectTimer = setTimeout(async () => {
                __folderDetectTimer = null;
                try {
                    const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            action: 'check_dirs',
                            paths: candidates,
                            session_id: (typeof currentSessionId === 'string' ? currentSessionId : '')
                        })
                    });
                    if (!res.ok) return;
                    const data = await res.json();
                    if (reqSeq !== __folderDetectSeq) return;
                    if (data && data.ok && Array.isArray(data.candidates)) {
                        if (Array.isArray(data.pairs)) {
                            data.pairs.forEach(pair => {
                                if (pair && pair.raw && pair.canonical) {
                                    __rawToCanonFolderMap.set(
                                        normalizeFolderMatchKey(pair.raw),
                                        normalizeFolderMatchKey(pair.canonical)
                                    );
                                }
                            });
                        }
                        __detectedFolderCandidates = data.candidates.filter(p => !isFolderDismissed(p));
                        renderDetectedFoldersBar();
                    }
                } catch (_) {
                    /* offline: kein Fehlerbanner beim Tippen */
                }
            }, 280);
        }

        async function autoRegisterPromptFoldersReadOnly(text) {
            const candidates = extractLocalFolderCandidatesFromText(text).filter(
                p => !isFolderDismissed(p) && !isFolderCoveredByKnownWorkspaces(p)
            );
            clearDetectedFoldersBar();
            if (candidates.length === 0) return [];
            try {
                const res = await fetch(`${API_BASE}/api/system/workspaces`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        action: 'add_readonly_auto',
                        paths: candidates,
                        session_id: (typeof currentSessionId === 'string' ? currentSessionId : ''),
                        dismissed_paths: Array.from(new Set([
                            ...Array.from(__dismissedAutoFolderRawPaths),
                            ...Array.from(__dismissedAutoFolders)
                        ]))
                    })
                });
                if (!res.ok) return [];
                const data = await res.json();
                if (data && data.ok) {
                    if (typeof applyGlobalWorkspacePayload === 'function') applyGlobalWorkspacePayload(data);
                    if (Array.isArray(data.added) && data.added.length > 0) {
                        if (typeof showButterbarNotice === 'function') {
                            showButterbarNotice(`📁 Projektordner (Sandbox: 🔒 Nur Lesen) hinzugefügt: ${data.added.join(', ')}`);
                        }
                        return data.added;
                    }
                }
            } catch (_) {}
            return [];
        }

        function handleChatInput(val) {
            resizeComposerInput();
            scheduleChatFolderDetection(val);
            const wrap = document.getElementById("chat-slash-suggestions");
            if (val.startsWith('/')) {
                activeMentionRange = null;
                const q = val.toLowerCase();
                activeSlashSuggestions = SLASH_COMMANDS.filter(s => s.cmd.toLowerCase().startsWith(q) || s.label.toLowerCase().includes(q.slice(1)));
                if (activeSlashSuggestions.length === 0) {
                    wrap.style.display = 'none';
                    return;
                }
                slashSuggestionsIndex = 0;
                renderSlashSuggestions();
                wrap.style.display = 'flex';
                wrap.scrollTop = 0;
                return;
            }

            const mentionMatch = val.match(/(?:^|[\s(\[])(@[a-zA-Z0-9_.:\/\\-]*)$/);
            if (!mentionMatch) {
                activeMentionRange = null;
                wrap.style.display = 'none';
                return;
            }
            const tok = mentionMatch[1];
            activeMentionRange = { start: val.length - tok.length, end: val.length };
            const q = tok.toLowerCase();
            if (!Array.isArray(mentionWorkspaceFiles)) {
                ensureMentionWorkspaceFiles();
            }
            const items = CONTEXT_MENTION_PRESETS.filter(
                p => p.cmd.toLowerCase().startsWith(q) || p.label.toLowerCase().includes(q.slice(1))
            );
            if (q === '@' || q.startsWith('@file:')) {
                const fileQuery = q.startsWith('@file:') ? q.slice(6) : q.slice(1);
                const files = (mentionWorkspaceFiles || [])
                    .filter(f => !fileQuery || String(f).toLowerCase().includes(fileQuery))
                    .slice(0, 8)
                    .map(f => ({
                        cmd: `@file:${String(f).includes(' ') ? `"${f}"` : f}`,
                        label: 'Projektdatei als Kontext anhängen',
                        icon: '📄',
                        isMention: true,
                        insertOnly: true,
                    }));
                for (const fi of files) {
                    items.push(fi);
                }
            }
            activeSlashSuggestions = items;
            if (activeSlashSuggestions.length === 0) {
                wrap.style.display = 'none';
                return;
            }
            slashSuggestionsIndex = 0;
            renderSlashSuggestions();
            wrap.style.display = 'flex';
            wrap.scrollTop = 0;
        }

        function scrollActiveSlashSuggestionIntoView(wrap) {
            if (!wrap) return;
            const sel = wrap.querySelector('.slash-item.selected');
            if (!sel) return;
            if (typeof sel.scrollIntoView === 'function') {
                try { sel.scrollIntoView({ block: 'nearest' }); } catch (_) {}
            }
            if (typeof sel.offsetTop === 'number' && typeof sel.offsetHeight === 'number' && typeof wrap.clientHeight === 'number' && wrap.clientHeight > 0) {
                const itemTop = sel.offsetTop;
                const itemBottom = itemTop + sel.offsetHeight;
                if (itemTop < wrap.scrollTop) {
                    wrap.scrollTop = itemTop;
                } else if (itemBottom > wrap.scrollTop + wrap.clientHeight) {
                    wrap.scrollTop = itemBottom - wrap.clientHeight;
                }
            }
        }

        function updateSlashSelectionHighlight() {
            const wrap = document.getElementById("chat-slash-suggestions");
            if (!wrap) return;
            const items = wrap.querySelectorAll('.slash-item');
            if (items.length !== activeSlashSuggestions.length) {
                renderSlashSuggestions();
                return;
            }
            items.forEach((el, idx) => {
                el.classList.toggle('selected', idx === slashSuggestionsIndex);
            });
            scrollActiveSlashSuggestionIntoView(wrap);
        }

        function renderSlashSuggestions() {
            const wrap = document.getElementById("chat-slash-suggestions");
            const prevScrollTop = wrap ? (wrap.scrollTop || 0) : 0;
            let html = '';
            activeSlashSuggestions.forEach((s, idx) => {
                const isSel = idx === slashSuggestionsIndex;
                html += `
                    <div class="slash-item ${isSel ? 'selected' : ''}" data-suggest-cmd="${escapeHtml(String(s.cmd || ''))}" data-insert-only="${s.insertOnly ? '1' : '0'}" data-on-click="selectSlashCommand(this.dataset.suggestCmd, this.dataset.insertOnly === '1')">
                        <div class="slash-item-left">
                            <span>${s.icon}</span>
                            <span class="slash-cmd-badge">${escapeHtml(String(s.cmd || ''))}</span>
                            <span class="slash-cmd-desc">${escapeHtml(String(s.label || ''))}</span>
                        </div>
                        <span class="kbd-badge" style="font-size:0.65rem;">Tab / Enter</span>
                    </div>
                `;
            });
            wrap.innerHTML = html;
            wrap.scrollTop = prevScrollTop;
            scrollActiveSlashSuggestionIntoView(wrap);
        }

        function selectSlashCommand(cmd, insertOnly) {
            const inp = document.getElementById("chat-input");
            const matched = activeSlashSuggestions.find(s => s.cmd === cmd);
            const isMention = !!(insertOnly || (matched && (matched.insertOnly || matched.isMention)));
            if (isMention && activeMentionRange) {
                const cur = inp.value || '';
                const before = cur.slice(0, activeMentionRange.start);
                const after = cur.slice(activeMentionRange.end);
                const suffix = cmd.endsWith(':') ? '' : ' ';
                inp.value = before + cmd + suffix + after;
                activeMentionRange = null;
                resizeComposerInput();
                document.getElementById("chat-slash-suggestions").style.display = 'none';
                inp.focus();
                if (cmd.endsWith(':')) {
                    handleChatInput(inp.value);
                }
                return;
            }
            inp.value = cmd;
            resizeComposerInput();
            document.getElementById("chat-slash-suggestions").style.display = 'none';
            inp.focus();
            sendChatMessage();
        }

        function handleChatKeydown(e) {
            const slashWrap = document.getElementById("chat-slash-suggestions");
            const isSlashOpen = slashWrap && slashWrap.style.display !== 'none' && activeSlashSuggestions.length > 0;

            if (isSlashOpen) {
                if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    slashSuggestionsIndex = (slashSuggestionsIndex + 1) % activeSlashSuggestions.length;
                    updateSlashSelectionHighlight();
                    return;
                } else if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    slashSuggestionsIndex = (slashSuggestionsIndex - 1 + activeSlashSuggestions.length) % activeSlashSuggestions.length;
                    updateSlashSelectionHighlight();
                    return;
                } else if (e.key === 'PageDown') {
                    e.preventDefault();
                    slashSuggestionsIndex = Math.min(activeSlashSuggestions.length - 1, slashSuggestionsIndex + 5);
                    updateSlashSelectionHighlight();
                    return;
                } else if (e.key === 'PageUp') {
                    e.preventDefault();
                    slashSuggestionsIndex = Math.max(0, slashSuggestionsIndex - 5);
                    updateSlashSelectionHighlight();
                    return;
                } else if (e.key === 'Home') {
                    e.preventDefault();
                    slashSuggestionsIndex = 0;
                    updateSlashSelectionHighlight();
                    return;
                } else if (e.key === 'End') {
                    e.preventDefault();
                    slashSuggestionsIndex = activeSlashSuggestions.length - 1;
                    updateSlashSelectionHighlight();
                    return;
                } else if (e.key === 'Tab' || (e.key === 'Enter' && !e.shiftKey)) {
                    e.preventDefault();
                    const sel = activeSlashSuggestions[slashSuggestionsIndex];
                    if (sel) {
                        selectSlashCommand(sel.cmd);
                        return;
                    }
                } else if (e.key === 'Escape') {
                    e.preventDefault();
                    slashWrap.style.display = 'none';
                    return;
                }
            }

            if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                sendChatMessage();
            }
        }

        let __lastComposerSendSig = '';
        let __lastComposerSendAt = 0;

        async function sendChatMessage(overrideText, opts) {
            const inp = document.getElementById("chat-input");
            const isFromQueue = !!(opts && opts.fromQueue);
            const isFromSplit = !!(opts && opts.fromSplitPane);
            let text = (typeof overrideText === 'string' && (isFromQueue || isFromSplit))
                ? overrideText.trim()
                : (inp ? inp.value.trim() : '');
            const slashWrap = document.getElementById("chat-slash-suggestions");
            if (slashWrap) slashWrap.style.display = 'none';

            const attachmentsForSend = isFromQueue
                ? (Array.isArray(opts && opts.attachments) ? opts.attachments : [])
                : (isFromSplit ? [] : [...pendingAttachments]);
            if (!text && attachmentsForSend.length === 0) return;

            if (!isFromQueue && !isFromSplit) {
                const nowMs = Date.now();
                const sendSig = `${text}|${attachmentsForSend.length}`;
                if (sendSig === __lastComposerSendSig && (nowMs - __lastComposerSendAt) < 700) {
                    return;
                }
                __lastComposerSendSig = sendSig;
                __lastComposerSendAt = nowMs;
            }

            const activeTab = chatTabs[activeChatTabIndex] || (createNewChatTab(), chatTabs[activeChatTabIndex]);
            const requestedSid = opts && opts.targetSessionId ? opts.targetSessionId : null;
            let curTab = requestedSid ? chatTabs.find(t => t.sessionId === requestedSid) : activeTab;

            if (!curTab && requestedSid) {
                // Ziel-Session aus der Warteschlange wurde inzwischen geschlossen → sauber in eigenem Tab wiederherstellen
                const restored = {
                    id: 'tab-' + requestedSid,
                    title: getSessionDisplayTitle(requestedSid),
                    sessionId: requestedSid,
                    messages: [],
                    ephemeral: false,
                    loadedFromDb: false
                };
                chatTabs.push(restored);
                curTab = restored;
                if (!isSessionTurnRunning(activeTab.sessionId)) {
                    switchChatTab(chatTabs.length - 1);
                } else {
                    renderChatTabs();
                }
                await hydrateTabMessages(curTab);
            }
            if (!curTab) curTab = activeTab;

            // v0.2.5: Live-Steering direkt über /steer, /steer! oder !<text> (auch mit Anhängen)
            const lowerText = text.toLowerCase();
            if (!isFromQueue && (lowerText.startsWith('/steer!') || lowerText.startsWith('/steer ') || (text.startsWith('!') && text.length > 1 && !text.startsWith('!=')))) {
                const isInterrupt = lowerText.startsWith('/steer!') || text.startsWith('!');
                const steerBody = lowerText.startsWith('/steer!')
                    ? text.slice(7).trim()
                    : (lowerText.startsWith('/steer ') ? text.slice(6).trim() : text.slice(1).trim());
                if (isSessionTurnRunning(curTab.sessionId)) {
                    await sendLiveSteer(isInterrupt, steerBody, attachmentsForSend);
                    if (!isFromSplit && inp) { inp.value = ""; resizeComposerInput(); clearDetectedFoldersBar(); }
                    if (!isFromSplit) { pendingAttachments = []; renderAttachmentPills(); }
                    return;
                }
            }

            if (!isFromQueue && isSessionTurnRunning(curTab.sessionId) && (text || attachmentsForSend.length > 0) && !text.startsWith('/') && window.HermesQueue) {
                if (!isFromSplit) void autoRegisterPromptFoldersReadOnly(text);
                window.HermesQueue.enqueue(text, curTab.sessionId, { attachments: attachmentsForSend });
                if (!isFromSplit && inp) { inp.value = ""; resizeComposerInput(); }
                if (!isFromSplit) {
                    pendingAttachments = [];
                    renderAttachmentPills();
                }
                showButterbarNotice("⏳ Nachricht (inkl. Anhängen) in Warteschlange eingereiht (kann jederzeit direkt gesendet oder bearbeitet werden).");
                return;
            }

            if (isFromQueue && isSessionTurnRunning(curTab.sessionId) && window.HermesQueue) {
                window.HermesQueue.enqueue(text, curTab.sessionId, { reason: 'busy', attachments: attachmentsForSend });
                return;
            }

            curTab.ephemeral = false;
            curTab.loadedFromDb = true;
            curTab._loadSeq = (curTab._loadSeq || 0) + 1;
            const userMsg = {
                role: 'user',
                text: text,
                attachments: attachmentsForSend,
                timestamp: new Date().toISOString()
            };
            curTab.messages.push(userMsg);
            if (!isFromQueue && !isFromSplit && inp) {
                inp.value = "";
                resizeComposerInput();
                pendingAttachments = [];
                renderAttachmentPills();
            }
            if (chatTabs[activeChatTabIndex] === curTab) renderActiveTabMessages({ forceBottom: true });
            else refreshSplitPaneMessages(curTab);

            // Behandle Slash-Befehle direkt & nativ
            if (text.startsWith('/')) {
                const parts = text.split(' ');
                const command = parts[0].toLowerCase();

                if (command === '/clear') {
                    curTab.messages = [];
                    renderActiveTabMessages();
                    showButterbarNotice("Chat-Verlauf geleert.");
                    return;
                } else if (command === '/rewind') {
                    // Phase 2.3: /rewind [N] → N User-Turns zurück · /rewind cp <id> → zu Checkpoint
                    let payload;
                    if (parts[1] === 'cp' && parts[2]) {
                        const cpId = parseInt(parts[2], 10);
                        if (!Number.isFinite(cpId)) { showButterbarNotice("Verwendung: /rewind cp <checkpoint-id>"); return; }
                        payload = { checkpoint_id: cpId };
                    } else {
                        const n = Math.max(1, parseInt(parts[1] || '1', 10) || 1);
                        payload = { turns_back: n };
                    }
                    await performRewind(curTab.sessionId, payload);
                    return;
                } else if (command === '/checkpoints') {
                    // Phase 2.3: Checkpoint-Liste der aktuellen Session
                    try {
                        const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(curTab.sessionId)}/checkpoints`);
                        const data = await res.json();
                        const list = (data.checkpoints || []).slice(0, 10);
                        curTab.messages.push({
                            role: 'assistant',
                            text: list.length === 0
                                ? 'Keine Checkpoints für diese Session.'
                                : `**Checkpoints (${list.length}):**\n` + list.map(c => `- #${c.id} ${c.label || ''} — ${new Date(c.created_at * 1000).toLocaleString()} (${c.message_count} msgs) → \`${'/rewind cp ' + c.id}\``).join('\n')
                        });
                        renderActiveTabMessages();
                    } catch {
                        showButterbarNotice('Checkpoints konnten nicht geladen werden (Gateway offline?).');
                    }
                    return;
                } else if (command === '/goal') {
                    const argStr = text.slice(5).trim();
                    if (!argStr) {
                        if (typeof switchNav === 'function') switchNav('agents');
                        if (typeof renderGoalsPanel === 'function') renderGoalsPanel();
                        return;
                    }
                    const [rawTitle, ...restObj] = argStr.split('|');
                    const title = rawTitle.trim();
                    const objective = (restObj.join('|').trim()) || title;
                    try {
                        const res = await fetch(`${API_BASE}/api/goals`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ title, objective, session_id: curTab.sessionId })
                        });
                        const data = await res.json();
                        if (data && data.ok && data.goal) {
                            curTab.messages.push({ role: 'assistant', text: `🎯 **Autonomes Ziel angelegt:** ${data.goal.title} (\`${data.goal.id}\`)\nVerwaltung unter **Command Center → Agents → Autonome Ziele**.` });
                            renderActiveTabMessages();
                            if (typeof refreshGoalsPanel === 'function') refreshGoalsPanel();
                            showButterbarNotice(`🎯 Ziel '${data.goal.title}' angelegt.`);
                        } else {
                            showButterbarNotice(`⚠ ${(data && data.error) || 'Ziel konnte nicht angelegt werden.'}`);
                        }
                    } catch (e) {
                        showButterbarNotice(`⚠ Ziel-Fehler: ${e.message || e}`);
                    }
                    return;
                } else if (command === '/model') {
                    openModelPickerModal();
                    return;
                } else if (command === '/terminal') {
                    toggleTerminalDeck();
                    return;
                } else if (command === '/live') {
                    const subArg = (rest || '').trim().toLowerCase();
                    if (subArg === 'off' || subArg === 'stop' || subArg === '0') {
                        if (typeof revokeSessionLiveLease === 'function') await revokeSessionLiveLease();
                    } else if (subArg === '1shot' || subArg === 'requests') {
                        if (typeof toggleSessionLiveRequests === 'function') await toggleSessionLiveRequests();
                    } else {
                        const isFull = /^full(?:_host)?(?:\s|$)/.test(subArg);
                        const durPart = isFull
                            ? subArg.replace(/^full(?:_host)?\s*/, '')
                            : subArg.replace(/^workspace\s*/, '');
                        const hrMatch = durPart.match(/^(\d+(?:[.,]\d+)?)\s*h(?:ours?|r|std)?$/i);
                        const parsedMins = hrMatch
                            ? Math.round(parseFloat(hrMatch[1].replace(',', '.')) * 60)
                            : parseInt(durPart, 10);
                        if (typeof startSessionLiveLease === 'function') {
                            await startSessionLiveLease(
                                Number.isFinite(parsedMins) && parsedMins > 0 ? parsedMins : 15,
                                isFull ? 'full_host' : 'workspace'
                            );
                        }
                    }
                    return;
                } else if (command === '/settings') {
                    // WP-8.2a: Optionaler Sektions-Sprung (/settings model)
                    switchNav('settings');
                    const secArg = parts[1];
                    if (secArg && typeof SETTINGS_SECTIONS !== 'undefined') {
                        const sec = SETTINGS_SECTIONS.find(s => s.id.toLowerCase() === secArg.toLowerCase());
                        if (sec) selectSettingsSection(sec.id);
                        else showButterbarNotice('Unbekannte Einstellungen-Sektion: ' + secArg);
                    }
                    return;
                } else if (command === '/params') {
                    toggleParamsPopover();
                    return;
                } else if (command === '/status') {
                    curTab.messages.push({
                        role: 'assistant',
                        text: await (async () => { try { const [stR, verR] = await Promise.allSettled([fetch(`${API_BASE}/api/status`).then(r => r.json()), fetch(`${API_BASE}/api/version`).then(r => r.json())]); const st = stR.status === 'fulfilled' ? stR.value : {}; const ver = verR.status === 'fulfilled' ? verR.value : {}; const model = st.model || document.getElementById('active-model-name')?.textContent || '—'; const cwd = st.cwd || document.getElementById('sb-cwd')?.textContent || '—'; const skills = st.skills_count ?? st.skills ?? '—'; const vStr = ver.version ? `v${ver.version}${ver.git_sha ? ' (' + ver.git_sha.slice(0, 7) + ')' : ''}` : (st.version ? `v${st.version}` : 'v—'); return `📊 **Rainbow Hermes Status & Gateway Health**\n\n• **Gateway:** Online auf \`${API_BASE || window.location.origin}\` (Native Axum REST Engine)\n• **Arbeitsbereich:** \`${cwd}\`\n• **Aktives Modell:** \`${model}\`\n• **Skills:** ${skills} geladene Skills\n• **Version:** ${vStr}`; } catch (e) { return `⚠️ **Status-Abfrage fehlgeschlagen:** ${e.message || e}`; } })(),
                        reasoning: "Systemabfrage über Slash-Befehl /status ausgeführt."
                    });
                    renderActiveTabMessages();
                    return;
                } else if (command === '/soul') {
                    try {
                        const res = await fetch(`${API_BASE}/api/memory/get?file=SOUL.md`);
                        const data = await res.json();
                        curTab.messages.push({
                            role: 'assistant',
                            text: `🧠 **SOUL.md Identität & Operational Directives**\n\n\`\`\`markdown\n${data.content || "Kein Inhalt geladen"}\n\`\`\``,
                            reasoning: "Auslesen von SOUL.md über /api/memory/get."
                        });
                    } catch {
                        curTab.messages.push({
                            role: 'assistant',
                            text: `🧠 **SOUL.md**: Hermes — Autonomer AI Coding Agent in 100% nativem Rust.`
                        });
                    }
                    renderActiveTabMessages();
                    return;
                } else if (command === '/skills') {
                    try {
                        const res = await fetch(`${API_BASE}/api/skills/list`);
                        const data = await res.json();
                        const skillList = (data.skills || []).slice(0, 15).map(s => `• **${s.name}**: ${s.description}`).join('\n');
                        curTab.messages.push({
                            role: 'assistant',
                            text: `🧩 **Installierte Fähigkeiten & Skills (${data.count || 50} gesamt)**\n\n${skillList}\n\n*(Nutze \`/skill <name> [aufgabe]\` zum gezielten Aktivieren im Chat oder den Fähigkeiten-Tab für alle Skills)*`,
                            reasoning: "Abfrage des nativen Skills-Katalogs."
                        });
                    } catch {
                        curTab.messages.push({
                            role: 'assistant',
                            text: `🧩 **Skills**: 50 geladene Skills im lokalen Verzeichnis bereit.`
                        });
                    }
                    renderActiveTabMessages();
                    return;
                } else if (command === '/skill') {
                    const skillName = (parts[1] || '').trim();
                    const restPrompt = parts.slice(2).join(' ').trim();
                    if (!skillName) {
                        curTab.messages.push({
                            role: 'assistant',
                            text: '🧩 **Verwendung:** `/skill <name> [aufgabe]` — z. B. `/skill skill-creator Erstelle einen neuen Skill`. Mit `/skills` kannst du verfügbare Skills auflisten.'
                        });
                        renderActiveTabMessages();
                        return;
                    }
                    try {
                        const detRes = await fetch(`${API_BASE}/api/skills/details?name=${encodeURIComponent(skillName)}`);
                        const det = detRes.ok ? await detRes.json() : null;
                        if (!det || det.ok === false) {
                            curTab.messages.push({
                                role: 'assistant',
                                text: `⚠️ Skill \`${skillName}\` wurde nicht gefunden. Nutze \`/skills\`, um verfügbare Namen anzuzeigen.`
                            });
                            renderActiveTabMessages();
                            return;
                        }
                        if (!restPrompt) {
                            const contentPreview = String(det.content || '').slice(0, 1200);
                            curTab.messages.push({
                                role: 'assistant',
                                loadedSkills: [{ name: det.name || skillName, path: det.path || null, source: 'slash' }],
                                text: `🧩 **Skill geladen: \`${det.name || skillName}\`**\n\nNutze \`/skill ${det.name || skillName} <deine Aufgabe>\`, um ihn direkt im Chat anzuwenden.\n\n\`\`\`markdown\n${contentPreview}\n\`\`\``
                            });
                            renderActiveTabMessages();
                            return;
                        }
                        const resolvedName = det.name || skillName;
                        text = `Nutze für diese Anfrage den Skill "${resolvedName}" (lade ihn zuerst via skill_view(name="${resolvedName}")).\n\n${restPrompt}`;
                        curTab._pendingPreloadedSkill = { name: resolvedName, path: det.path || null, source: 'slash' };
                    } catch (err) {
                        curTab.messages.push({
                            role: 'assistant',
                            text: `⚠️ Skill \`${skillName}\` konnte nicht geprüft werden: ${err && err.message ? err.message : '?'}`
                        });
                        renderActiveTabMessages();
                        return;
                    }
                } else if (command === '/git') {
                    const cwd = (document.getElementById("sb-cwd")?.innerText || "").trim() || ".";
                    try {
                        const stRes = await fetch(`${API_BASE}/api/git/status?path=${encodeURIComponent(cwd)}`);
                        const st = stRes.ok ? await stRes.json() : null;
                        if (st && st.branch !== undefined) {
                            const branchName = st.detached ? 'detached HEAD' : (st.branch || 'HEAD');
                            const filesPreview = Array.isArray(st.files) && st.files.length > 0
                                ? st.files.slice(0, 20).map(f => `${f.status || 'M'} ${f.path}`).join('\n')
                                : 'Working tree clean';
                            curTab.messages.push({
                                role: 'assistant',
                                text: `🌿 **Git-Status (\`${cwd}\`)**\n\nBranch: \`${branchName}\` • Geändert: **${st.changed || 0}** (+${st.added || 0}/-${st.removed || 0})\n\n\`\`\`text\n${filesPreview}\n\`\`\``,
                                toolCalls: [{ name: "git_status", output: filesPreview }]
                            });
                        } else {
                            curTab.messages.push({
                                role: 'assistant',
                                text: `🌿 **Git**: Verzeichnis \`${cwd}\` ist kein aktives Git-Repository.`
                            });
                        }
                    } catch (err) {
                        curTab.messages.push({
                            role: 'assistant',
                            text: `⚠️ **Git-Status konnte nicht abgerufen werden:** ${escapeHtml(err && err.message ? err.message : 'Gateway offline')}`
                        });
                    }
                    renderActiveTabMessages();
                    return;
                } else if (command === '/cwd') {
                    const arg = parts.slice(1).join(' ').trim();
                    if (!arg) {
                        if (typeof openDirectoryPickerModal === 'function') {
                            openDirectoryPickerModal({ tab: 'chat', sessionId: curTab.sessionId });
                        }
                    } else if (/^(reset|default|clear|standard|-)$/i.test(arg)) {
                        if (typeof resetSessionDirectory === 'function') {
                            await resetSessionDirectory(curTab.sessionId);
                        }
                    } else if (typeof applySessionDirectory === 'function') {
                        await applySessionDirectory(arg, curTab.sessionId);
                    }
                    return;
                } else if (command === '/help') {
                    // WP-8.2a: Hilfe dynamisch aus dem Slash-Katalog generieren.
                    curTab.messages.push({
                        role: 'assistant',
                        text: `ℹ️ **Rainbow Hermes Befehle & Shortcuts**\n\n` +
                              SLASH_COMMANDS.map(s => `• \`${s.cmd}\` — ${s.label}`).join('\n') + '\n\n' +
                              `**Tastenkombinationen:**\n` +
                              `• \`Ctrl + K\`: Command Palette mit Vorschlägen\n` +
                              `• \`Ctrl + T\`: Neuer Chat-Tab\n` +
                              `• \`Ctrl + W\`: Aktiven Tab schließen\n` +
                              `• \`Ctrl + \`\`: Terminal Deck umschalten`
                    });
                    renderActiveTabMessages();
                    return;
                } else if (command === '/new') {
                    createNewChatTab();
                    return;
                } else if (command === '/fork') {
                    const customTitle = parts.slice(1).join(' ').trim();
                    if (typeof forkActiveSession === 'function') {
                        await forkActiveSession(customTitle || undefined);
                    }
                    return;
                } else if (command === '/export') {
                    const rawFmt = (parts[1] || 'md').trim().toLowerCase();
                    const fmt = (rawFmt === 'json' || rawFmt === 'html' || rawFmt === 'md')
                        ? rawFmt
                        : (rawFmt === 'markdown' ? 'md' : 'md');
                    await exportActiveSession(fmt);
                    return;
                } else if (command === '/abort') {
                    await stopCurrentTurn();
                    return;
                } else if (command === '/compact') {
                    // WP-8.2a: Einheitlicher Kompaktions-Flow über triggerQuickCompact()
                    if (curTab.messages[curTab.messages.length - 1] === userMsg) {
                        curTab.messages.pop();
                        renderActiveTabMessages();
                    }
                    await triggerQuickCompact();
                    return;
                } else if (SLASH_NAV_VIEWS[command]) {
                    // WP-8.2a: View-Navigation (/chat /center /capabilities /messaging /artifacts /cron /agents /about)
                    switchNav(SLASH_NAV_VIEWS[command]);
                    return;
                }
            }

            // Offline-Prüfung vor dem Senden (inkl. angehängter Dateien in Warteschlange)
            if (window.HermesConnectivity && !window.HermesConnectivity.isGatewayOnline() && (text || attachmentsForSend.length > 0) && !text.startsWith('/') && window.HermesQueue) {
                if (curTab.messages[curTab.messages.length - 1] === userMsg) curTab.messages.pop();
                window.HermesQueue.enqueue(text, curTab.sessionId, { reason: 'offline', attachments: attachmentsForSend });
                renderActiveTabMessages();
                showButterbarNotice("⏳ Gateway offline — Nachricht in Warteschlange gespeichert (wird bei Reconnect gesendet).");
                window.HermesConnectivity.checkNow();
                return;
            }

            // Neue/aktive Session direkt nach dem Absenden in der Seitenleiste (HEUTE) sichtbar machen
            const firstAtt = attachmentsForSend[0];
            const firstAttIcon = firstAtt && (String(firstAtt.dataUrl || '').startsWith('data:image/') || String(firstAtt.mime || '').startsWith('image/')) ? '🖼️ ' : '📎 ';
            const autoTitle = deriveLocalSessionTitle(text) || (firstAtt ? (firstAttIcon + (firstAtt.name || 'Dateianhang')) : '');
            const curIsGenericTitle = !curTab.title || /^Chat(?:\s+\d+(?:-\d+)?)?$|^Neuer?(?:\s+Chat)?$|^default/i.test(String(curTab.title).trim());
            if (!curTab.customTitle && autoTitle && curIsGenericTitle) {
                curTab.title = autoTitle;
            }
            upsertLocalDbSession(curTab.sessionId, {
                title: (curTab.title && !/^Chat(?:\s+\d+(?:-\d+)?)?$/i.test(curTab.title.trim())) ? curTab.title : (autoTitle || null),
                model: (typeof currentSelectedModel === 'string' && currentSelectedModel) ? currentSelectedModel : null,
                message_count: curTab.messages.length,
                last_activity: Date.now() / 1000,
                source: 'chat',
                bringToTop: true
            });
            persistOpenTabs();
            renderChatTabs();
            if (splitMode && chatTabs[activeChatTabIndex] !== curTab) refreshSplitPaneMessages(curTab);

            // v0.5.24: Direkt vom Nutzer im Haupt-Composer eingegebene lokale Ordnerpfade vor dem Turn als Nur-Lesen-Projektordner aufnehmen
            if (!isFromQueue && !isFromSplit && text && !text.startsWith('/')) {
                await autoRegisterPromptFoldersReadOnly(text);
            } else if (!isFromSplit) {
                clearDetectedFoldersBar();
            }

            // Sende an Axum Gateway — WP-8.2a: inkrementelles SSE-Streaming mit Fallback auf Blocking-POST
            if (typeof setPetMood === "function") setPetMood('thinking', 'Ich überlege... 💭');
            setTurnRunning(true, curTab.sessionId);
            const streamed = await tryStreamChat(curTab, text, attachmentsForSend);
            if (!streamed) {
                // Fallback: Blocking-POST /api/chat (Streaming fehlgeschlagen vor dem ersten Delta).
                try {
                    const selectedModel = getActiveChatModel();
                    const res = await fetch(`${API_BASE}/api/chat`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            session_id: curTab.sessionId,
                            prompt: text,
                            attachments: attachmentsForSend,
                            model: selectedModel || undefined
                        })
                    });
                    if (window.HermesConnectivity) window.HermesConnectivity.markGatewayOnline('chat');
                    const data = await res.json();
                    if (data.ok) {
                        const toolList = (data.tool_calls || []).map(tc => ({
                            name: tc.name,
                            output: tc.output || tc.input
                        }));
                        const pt = Number(data.prompt_tokens || 0);
                        const ct = Number(data.completion_tokens || 0);
                        const tt = Number(data.total_tokens || (pt + ct));
                        const turnUsage = (pt > 0 || ct > 0 || tt > 0 || Number(data.tps || 0) > 0 || data.model) ? {
                            prompt_tokens: pt,
                            completion_tokens: ct,
                            total_tokens: tt,
                            last_prompt_tokens: Number(data.last_prompt_tokens || 0),
                            api_calls: Number(data.api_calls || 0),
                            tps: Number(data.tps || 0),
                            duration_secs: Number(data.duration_secs || 0),
                            model: data.model || selectedModel || null
                        } : null;
                        const tsIso = data.timestamp || new Date().toISOString();
                        const assistantMsg = {
                            role: 'assistant',
                            text: data.response || "Task abgeschlossen.",
                            reasoning: data.reasoning || null,
                            toolCalls: toolList,
                            timestamp: tsIso,
                            turnUsage
                        };
                        curTab.messages.push(assistantMsg);
                        const assistantIdx = curTab.messages.filter(x => x && x.role === 'assistant').length - 1;
                        saveTurnMetaEntry(curTab.sessionId, assistantIdx, null, turnUsage, tsIso);
                        if (window.HermesStatusMetrics) {
                            window.HermesStatusMetrics.onTurnComplete(curTab.sessionId, data, document);
                        }
                        if (typeof setPetMood === "function") setPetMood('success', 'Antwort bereit! ✨');
                    } else {
                        curTab.messages.push({
                            role: 'assistant',
                            text: `⚠️ Fehler: ${data.error || 'Gateway-Antwort fehlgeschlagen'}`,
                            timestamp: new Date().toISOString()
                        });
                        if (typeof setPetMood === "function") setPetMood('error', 'Fehler!');
                    }
                } catch (err) {
                    if (window.HermesConnectivity) window.HermesConnectivity.markGatewayOffline(err && err.message);
                    if ((text || attachmentsForSend.length > 0) && !text.startsWith('/') && window.HermesQueue) {
                        if (curTab.messages[curTab.messages.length - 1] === userMsg) curTab.messages.pop();
                        window.HermesQueue.enqueue(text, curTab.sessionId, { reason: 'offline', attachments: attachmentsForSend });
                        showButterbarNotice("⏳ Verbindung zum Gateway verloren — Nachricht für Auto-Send bei Reconnect eingereiht.");
                    } else {
                        curTab.messages.push({
                            role: 'assistant',
                            text: `⚠️ **Gateway nicht erreichbar:** ${escapeHtml(err && err.message ? err.message : 'Verbindungsfehler')}. Bitte „↻ Neu verbinden“ im Composer nutzen.`
                        });
                    }
                    if (typeof setPetMood === "function") setPetMood('error', 'Verbindungsfehler!');
                } finally {
                    // Phase 2.4: Turn abgeschlossen → Stop-Button & Queue-Drain sauber für diese Session
                    setTurnRunning(false, curTab.sessionId);
                    if (typeof loadSessions === 'function') loadSessions();
                }
            }
            // Vor-WP-8.4 (Flackern): Tail-Full-Render nur für die Fallback-Pfade — dort wurde eine
            // Bubble gepusht, aber noch nicht gerendert. Bei erfolgreichem Stream hat der turn_complete-Frame
            // bereits In-Place finalisiert und das Reload ist in Flug; ein weiterer Full-Rebuild hier wäre
            // doppeltes Flackern am Turn-Ende (2x Rebuild + 2x Scroll-Sprung).
            if (!streamed && chatTabs[activeChatTabIndex] === curTab) renderActiveTabMessages();
        }

        /* ── Phase 7: Tab-isoliertes SSE-Streaming via HermesChatStream ── */
        function computeStreamStructureSig(m) {
            if (!m) return '';
            const tcs = Array.isArray(m.toolCalls) ? m.toolCalls : [];
            const tcSig = tcs.map(t => {
                if (!t) return '';
                const done = t.output !== null && t.output !== undefined ? '1' : '0';
                const outLen = done ? String(t.output).length : 0;
                const argLen = t.args_summary ? String(t.args_summary).length : 0;
                const prog = t.progress ? `${t.progress.status || ''}:${t.progress.percent ?? ''}` : '';
                return `${t.name || ''}:${done}:${outLen}:${argLen}:${prog}`;
            }).join('|');
            const tl = Array.isArray(m.timeline) ? m.timeline : [];
            const tlSig = tl.map(s => {
                if (!s) return '';
                if (s.type === 'tools') return `T${Array.isArray(s.toolCalls) ? s.toolCalls.length : 0}`;
                return s.type === 'reasoning' ? 'R' : (s.type === 'interim' ? 'I' : '');
            }).join(',');
            const hasTimelineInterim = tl.some(s => s && s.type === 'interim' && s.text && String(s.text).trim());
            const answerStr = tl.length > 0
                ? ((typeof m.finalText === 'string' && m.finalText.trim().length > 0) ? m.finalText : (hasTimelineInterim ? '' : (m.text || '')))
                : ((Array.isArray(m.interimParts) && m.interimParts.length > 0 && typeof m.finalText === 'string' && m.finalText.trim().length > 0) ? m.finalText : (m.text || ''));
            const hasAnswer = answerStr.trim().length > 0 ? 'A1' : 'A0';
            const tu = m.turnUsage ? `${m.turnUsage.total_tokens || 0}:${m.turnUsage.tps || 0}` : '';
            const ipCount = Array.isArray(m.interimParts) ? m.interimParts.length : 0;
            const hasSep = (ipCount > 0 && typeof m.finalText === 'string' && m.finalText.trim().length > 0) ? 'F1' : 'F0';
            return `${m.reasoning ? 'R1' : 'R0'}#${m.streaming ? 'S1' : 'S0'}#${hasAnswer}#${tlSig}#${ipCount}#${hasSep}#${m.providerWait || ''}#${tu}#${tcSig}`;
        }

        function updateStreamingBubble(targetTab, targetPlaceholder) {
            const container = document.getElementById("chat-messages");
            const activeTab = chatTabs[activeChatTabIndex];
            const streamTab = targetTab || activeTab;
            if (splitMode && streamTab && activeTab !== streamTab) {
                refreshSplitPaneMessages(streamTab);
                return;
            }
            if (!container || !activeTab || activeTab !== streamTab) return;
            if (window.__chatPointerActiveUntil && Date.now() < window.__chatPointerActiveUntil) {
                window.__deferredStreamUpdate = () => updateStreamingBubble(targetTab, targetPlaceholder);
                // Fallback-Timer, falls pointerup durch Kontextmenü/Export-Klick oder Fensterwechsel verloren geht.
                if (!window.__deferredStreamTimer) {
                    const waitMs = Math.max(40, (window.__chatPointerActiveUntil - Date.now()) + 24);
                    window.__deferredStreamTimer = setTimeout(() => {
                        window.__deferredStreamTimer = null;
                        if (window.__chatPointerActiveUntil && Date.now() >= window.__chatPointerActiveUntil) {
                            window.__chatPointerActiveUntil = 0;
                        }
                        if (typeof window.__deferredStreamUpdate === 'function') {
                            const fn = window.__deferredStreamUpdate;
                            window.__deferredStreamUpdate = null;
                            fn();
                        }
                    }, waitMs);
                }
                return;
            }
            const m = targetPlaceholder || streamTab.messages[streamTab.messages.length - 1];
            if (!m || m.role !== 'assistant') { renderActiveTabMessages(); return; }
            if (targetPlaceholder && Array.isArray(streamTab.messages) && !streamTab.messages.includes(targetPlaceholder) && targetPlaceholder.streaming) {
                streamTab.messages.push(targetPlaceholder);
            }
            let bubble = null;
            if (m.rowId) {
                bubble = Array.from(container.querySelectorAll('.msg-bubble')).find(el => el.dataset.rowId === String(m.rowId)) || null;
            } else {
                const last = container.lastElementChild;
                if (last && last.classList.contains('msg-bubble') && !last.dataset.rowId) bubble = last;
            }
            if (!bubble) { renderActiveTabMessages(); return; }
            const stickBottom = container.scrollHeight - container.scrollTop - container.clientHeight < 48;
            const savedTop = container.scrollTop;
            const nextStructSig = computeStreamStructureSig(m);

            // Chirurgisches In-Place-Update bei reinen Text-/Reasoning-Deltas: erhält alle
            // <details>/<summary>-Knoten und Buttons im DOM, damit Klicks während eines Streams nie verloren gehen.
            if (bubble.dataset.streamStructSig === nextStructSig) {
                const useTimeline = Array.isArray(m.timeline) && m.timeline.length > 0;
                const hasTimelineInterim = useTimeline && m.timeline.some(s => s && s.type === 'interim' && s.text && String(s.text).trim());
                const hasSep = Array.isArray(m.interimParts) && m.interimParts.length > 0 && typeof m.finalText === 'string' && m.finalText.trim().length > 0;
                const answerText = useTimeline
                    ? ((typeof m.finalText === 'string' && m.finalText.trim().length > 0) ? m.finalText : (hasTimelineInterim ? '' : (m.text || '')))
                    : (hasSep ? m.finalText : (m.text || ''));
                const mdEl = bubble.querySelector('.md-content');
                if (mdEl) {
                    mdEl.className = 'md-content' + (m.streaming ? ' streaming-cursor' : '');
                    mdEl.innerHTML = renderMarkdown(answerText);
                    decorateCodeBlocks(mdEl, { streaming: Boolean(m.streaming) });
                }
                if (m.reasoning) {
                    const rSegs = useTimeline ? m.timeline.filter(s => s && s.type === 'reasoning' && s.text) : [];
                    const activeReasoningText = rSegs.length > 0 ? rSegs[rSegs.length - 1].text : m.reasoning;
                    const rBlocks = bubble.querySelectorAll('details.reasoning-block');
                    const activeRBlock = rBlocks.length ? rBlocks[rBlocks.length - 1] : null;
                    if (activeRBlock) {
                        const rContent = activeRBlock.querySelector('.reasoning-block-content');
                        if (rContent) rContent.textContent = activeReasoningText;
                        const rTokens = Math.max(1, Math.round(String(activeReasoningText).length / 4));
                        const rSum = activeRBlock.querySelector(':scope > summary');
                        if (rSum) {
                            const spans = rSum.querySelectorAll('span');
                            if (spans.length >= 2) {
                                spans[spans.length - 1].textContent = `~${formatCompactTok(rTokens)} tok`;
                            }
                        }
                    }
                }
                if (m.rowId) {
                    window.__ttsTexts = window.__ttsTexts || {};
                    window.__ttsTexts[m.rowId] = answerText || m.text || '';
                }
                container.scrollTop = stickBottom ? container.scrollHeight : Math.min(savedTop, Math.max(0, container.scrollHeight - container.clientHeight));
                return;
            }

            const prevReasoningStates = {};
            bubble.querySelectorAll('details.reasoning-block').forEach((r, idx) => {
                const key = (r.dataset && r.dataset.rIdx) ? r.dataset.rIdx : String(idx);
                if (r.dataset && r.dataset.userToggled) prevReasoningStates[key] = r.dataset.userToggled;
            });
            const prevGroupStates = {};
            bubble.querySelectorAll('details.tool-calls-group').forEach((g, idx) => {
                const key = (g.dataset && g.dataset.tgIdx) ? g.dataset.tgIdx : String(idx);
                if (g.dataset && g.dataset.userToggled) prevGroupStates[key] = g.dataset.userToggled;
            });
            const prevTodo = bubble.querySelector('details.todo-tool-card[data-todo-card]');
            const prevCardStates = {};
            bubble.querySelectorAll('details.tool-card-details[data-tc-idx]').forEach(c => {
                if (c.dataset.userToggled) prevCardStates[c.dataset.tcIdx] = c.dataset.userToggled;
            });
            let lastAssistantMsg = null;
            for (let i = streamTab.messages.length - 1; i >= 0; i--) {
                if (streamTab.messages[i] && streamTab.messages[i].role === 'assistant') {
                    lastAssistantMsg = streamTab.messages[i];
                    break;
                }
            }
            const fresh = document.createElement('div');
            fresh.innerHTML = buildMessageHtml(m, {
                isLastAssistant: m === lastAssistantMsg,
                sessionId: streamTab.sessionId,
                msgIndex: streamTab.messages.indexOf(m)
            });
            const newBubble = fresh.firstElementChild;
            if (!newBubble) { renderActiveTabMessages(); return; }
            newBubble.dataset.streamStructSig = nextStructSig;
            newBubble.querySelectorAll('details.reasoning-block').forEach((r, idx) => {
                const key = (r.dataset && r.dataset.rIdx) ? r.dataset.rIdx : String(idx);
                const toggled = prevReasoningStates[key];
                if (toggled) {
                    r.open = toggled === 'open';
                    r.dataset.userToggled = toggled;
                }
            });
            newBubble.querySelectorAll('details.tool-calls-group').forEach((g, idx) => {
                const key = (g.dataset && g.dataset.tgIdx) ? g.dataset.tgIdx : String(idx);
                const toggled = prevGroupStates[key];
                if (toggled) {
                    g.open = toggled === 'open';
                    g.dataset.userToggled = toggled;
                }
            });
            const nextTodo = newBubble.querySelector('details.todo-tool-card[data-todo-card]');
            if (prevTodo && nextTodo && prevTodo.dataset.userToggled) {
                nextTodo.open = prevTodo.dataset.userToggled === 'open';
                nextTodo.dataset.userToggled = prevTodo.dataset.userToggled;
            }
            newBubble.querySelectorAll('details.tool-card-details[data-tc-idx]').forEach(c => {
                const toggled = prevCardStates[c.dataset.tcIdx];
                if (toggled) {
                    c.open = toggled === 'open';
                    c.dataset.userToggled = toggled;
                }
            });
            bubble.replaceWith(newBubble);
            newBubble.style.animation = 'none';
            decorateCodeBlocks(newBubble, { streaming: Boolean(m.streaming) });
            if (window.HermesSubagents && typeof window.HermesSubagents.syncTodosFromMessages === 'function') {
                window.HermesSubagents.syncTodosFromMessages(streamTab.sessionId, streamTab.messages);
            }
            container.scrollTop = stickBottom ? container.scrollHeight : Math.min(savedTop, Math.max(0, container.scrollHeight - container.clientHeight));
        }

        async function tryStreamChat(curTab, prompt, attachments = []) {
            const activeModelForTurn = getActiveChatModel();
            const preloadedSkill = curTab && curTab._pendingPreloadedSkill ? curTab._pendingPreloadedSkill : null;
            if (curTab && curTab._pendingPreloadedSkill) delete curTab._pendingPreloadedSkill;
            const placeholder = {
                role: 'assistant',
                text: '',
                streaming: true,
                toolCalls: [],
                loadedSkills: preloadedSkill ? [preloadedSkill] : [],
                reasoning: null,
                providerWait: null,
                timestamp: new Date().toISOString(),
                model: activeModelForTurn || null
            };
            curTab._loadSeq = (curTab._loadSeq || 0) + 1;
            curTab.messages.push(placeholder);
            if (chatTabs[activeChatTabIndex] === curTab) renderActiveTabMessages({ forceBottom: true });

            const controller = new AbortController();
            if (window.HermesChatStream) window.HermesChatStream.registerStream(curTab.sessionId, controller);
            let sawTurnStarted = false;
            let gotDelta = false;
            let finalized = false;

            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(curTab.sessionId)}/chat/stream`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        message: prompt,
                        attachments: Array.isArray(attachments) ? attachments : [],
                        model: activeModelForTurn || undefined
                    }),
                    signal: controller.signal
                });
                if (!res.ok || !res.body) throw new Error('HTTP ' + res.status);
                await window.HermesChatStream.consumeSseReader(
                    res.body.getReader(),
                    (frameText) => {
                        handleStreamFrame(frameText, placeholder, curTab, (evName, data) => {
                            if (evName === 'turn_started' || evName === 'message.start') sawTurnStarted = true;
                            if ((evName === 'assistant_delta' || evName === 'message.delta' || evName === 'reasoning_delta' || evName === 'reasoning.delta') && (typeof data.delta === 'string' || typeof data.text === 'string')) {
                                gotDelta = true;
                            }
                            if (evName === 'turn_complete' || evName === 'message.complete' || evName === 'error' || evName === 'turn_error') {
                                finalized = true;
                            }
                        });
                    },
                    controller.signal
                );
                if (window.HermesChatStream) window.HermesChatStream.clearRenderTimer();
                if (!finalized) {
                    placeholder.streaming = false;
                    placeholder.providerWait = null;
                    setTurnRunning(false, curTab.sessionId, { aborted: abortRequestedForSessionId === curTab.sessionId });
                    if (typeof loadSessions === 'function') loadSessions();
                    if (chatTabs[activeChatTabIndex] === curTab) renderActiveTabMessages();
                }
                return true;
            } catch (err) {
                if (window.HermesChatStream) window.HermesChatStream.clearRenderTimer();
                if (controller.signal.aborted || (err && err.name === 'AbortError')) {
                    placeholder.streaming = false;
                    placeholder.providerWait = null;
                    if (!placeholder.text) placeholder.text = '⏹ Stream abgebrochen.';
                    setTurnRunning(false, curTab.sessionId, { aborted: true });
                    if (typeof loadSessions === 'function') loadSessions();
                    if (chatTabs[activeChatTabIndex] === curTab) updateStreamingBubble(curTab, placeholder);
                    return true;
                }
                console.warn('[Phase7] SSE-Stream fehlgeschlagen:', err);
                if (!gotDelta && !sawTurnStarted) {
                    const idx = curTab.messages.indexOf(placeholder);
                    if (idx !== -1) curTab.messages.splice(idx, 1);
                    if (chatTabs[activeChatTabIndex] === curTab) renderActiveTabMessages();
                    return false;
                }
                placeholder.streaming = false;
                placeholder.providerWait = null;
                if (!placeholder.text) placeholder.text = '⚠️ Stream unterbrochen — Antwort wird nachgeladen…';
                setTurnRunning(false, curTab.sessionId);
                if (typeof loadSessions === 'function') loadSessions();
                if (chatTabs[activeChatTabIndex] === curTab) renderActiveTabMessages();
                return true;
            } finally {
                if (window.HermesChatStream) window.HermesChatStream.unregisterStream(curTab.sessionId, controller);
            }
        }

        function handleStreamFrame(frameText, placeholder, targetTabOrSid, onEvent) {
            const streamTab = (targetTabOrSid && typeof targetTabOrSid === 'object') ? targetTabOrSid : null;
            const sessionId = streamTab ? streamTab.sessionId : targetTabOrSid;
            if (!window.HermesChatStream) return;
            window.HermesChatStream.applyStreamFrame(frameText, placeholder, sessionId, {
                onUpdate: () => updateStreamingBubble(streamTab, placeholder),
                onFinalize: () => {
                    const assistantIdx = streamTab && Array.isArray(streamTab.messages)
                        ? streamTab.messages.filter(x => x && x.role === 'assistant').indexOf(placeholder)
                        : -1;
                    saveTurnMetaEntry(sessionId, assistantIdx, placeholder.rowId || null, placeholder.turnUsage || null, placeholder.timestamp || null);
                    updateStreamingBubble(streamTab, placeholder);
                    reloadActiveTabMessages(sessionId, { afterTurnComplete: true });
                    if (typeof loadSessions === 'function') loadSessions();
                },
                onError: () => {
                    if (!streamTab || chatTabs[activeChatTabIndex] === streamTab) renderActiveTabMessages();
                },
                onRealtimeEvent: (ev) => handleRealtimeEvent(ev),
                onPetMood: (mood, text) => {
                    if (typeof setPetMood === 'function') setPetMood(mood, text);
                },
                setTurnRunning: (r, turnOpts) => setTurnRunning(r, sessionId, turnOpts),
                onEvent
            });
        }

        // Phase 2.4 / Phase 7: Per-Session Busy Tracking + Queue Dispatch Helpers
        const activeTurnSessions = new Set();
        let activeTurnSessionId = null;
        let abortRequestedForSessionId = null;

        function isSessionTurnRunning(sid) {
            return !!(sid && activeTurnSessions.has(sid));
        }
        window.__isSessionTurnRunning = isSessionTurnRunning;

        function updateTurnUiForActiveTab() {
            const btn = document.getElementById("btn-stop-turn");
            const steerBtn = document.getElementById("btn-steer-turn");
            const intBtn = document.getElementById("btn-interrupt-steer");
            const curSid = chatTabs[activeChatTabIndex]?.sessionId || null;
            const curBusy = isSessionTurnRunning(curSid);
            if (curBusy) {
                activeTurnSessionId = curSid;
                window.__activeTurnSessionId = curSid;
            } else if (activeTurnSessions.size > 0) {
                const firstBusy = Array.from(activeTurnSessions)[0];
                activeTurnSessionId = firstBusy;
                window.__activeTurnSessionId = firstBusy;
            } else {
                activeTurnSessionId = null;
                window.__activeTurnSessionId = null;
            }
            if (btn) btn.style.display = curBusy ? "" : "none";
            if (steerBtn) steerBtn.style.display = curBusy ? "" : "none";
            if (intBtn) intBtn.style.display = curBusy ? "" : "none";
        }

        async function sendLiveSteer(interrupt, overrideMessage, overrideAttachments) {
            const inp = document.getElementById("chat-input");
            const curTab = chatTabs[activeChatTabIndex];
            const sid = (curTab && curTab.sessionId) || activeTurnSessionId;
            if (!sid || !isSessionTurnRunning(sid)) {
                showButterbarNotice("ℹ️ Derzeit läuft kein aktiver Turn zum Umlenken.");
                return false;
            }
            const message = typeof overrideMessage === 'string'
                ? overrideMessage.trim()
                : (inp ? inp.value.trim() : '');
            const attachments = Array.isArray(overrideAttachments)
                ? overrideAttachments
                : [...pendingAttachments];
            if (!message && attachments.length === 0) {
                showButterbarNotice("⚠ Bitte einen Hinweis oder Anhang für das Live-Steering eingeben.");
                return false;
            }
            try {
                const res = await fetch(`${API_BASE}/api/chat/steer`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        session_id: sid,
                        message,
                        attachments,
                        interrupt: !!interrupt
                    })
                });
                const data = await res.json().catch(() => ({}));
                if (res.ok && data && data.queued) {
                    if (typeof overrideMessage !== 'string' && inp) {
                        inp.value = "";
                        resizeComposerInput();
                    }
                    if (!Array.isArray(overrideAttachments)) {
                        pendingAttachments = [];
                        renderAttachmentPills();
                    }
                    if (typeof window.appendQueuedSteerMessage === 'function') {
                        window.appendQueuedSteerMessage(
                            sid,
                            message || `[${attachments.length} Anhang/Anhänge]`,
                            !!interrupt
                        );
                    }
                    showButterbarNotice(interrupt ? "⚡ Interrupt-Steuerung gesendet — Streaming wird umgelenkt." : "🧭 Kurskorrektur in laufenden Turn eingespeist.");
                    return true;
                }
                showButterbarNotice(`⚠ Live-Steering fehlgeschlagen: ${(data && data.error) || ('HTTP ' + res.status)}`);
                return false;
            } catch (e) {
                showButterbarNotice(`⚠ Live-Steering fehlgeschlagen: ${e.message || e}`);
                return false;
            }
        }
        window.sendLiveSteer = sendLiveSteer;

        function setTurnRunning(running, sessionId, opts) {
            const targetSid = sessionId || activeTurnSessionId;
            const wasAborted = !!(opts && opts.aborted);
            if (running && targetSid) {
                activeTurnSessions.add(targetSid);
                abortRequestedForSessionId = null;
                updateTurnUiForActiveTab();
                renderChatTabs();
                if (typeof setPetMood === 'function' && !['thinking', 'streaming', 'working', 'waiting'].includes(currentPetMood)) {
                    setPetMood('thinking', 'Ich überlege… 💭');
                }
                if (window.HermesQueue && typeof window.HermesQueue.rerender === 'function') {
                    window.HermesQueue.rerender();
                }
            } else {
                if (targetSid) activeTurnSessions.delete(targetSid);
                else activeTurnSessions.clear();
                abortRequestedForSessionId = null;
                updateTurnUiForActiveTab();
                renderChatTabs();
                if (activeTurnSessions.size === 0 && typeof setPetMood === 'function' && ['thinking', 'streaming', 'working'].includes(currentPetMood)) {
                    setPetMood('idle');
                }
                if (wasAborted && window.HermesQueue && typeof window.HermesQueue.size === 'function' && window.HermesQueue.size() > 0 && typeof window.HermesQueue.park === 'function') {
                    window.HermesQueue.park();
                } else if (window.HermesQueue && typeof window.HermesQueue.rerender === 'function') {
                    window.HermesQueue.rerender();
                }
                if (!wasAborted && window.HermesQueue && (!targetSid || !activeTurnSessions.has(targetSid))) {
                    if (typeof window.HermesQueue.drainIfReady === 'function') window.HermesQueue.drainIfReady(targetSid);
                    else window.HermesQueue.drainNext(targetSid);
                }
            }
            if (splitMode) syncSplitPaneStatuses();
        }

        window.sendQueuedMessageNow = function (item) {
            if (!item) return;
            const atts = Array.isArray(item.attachments) ? item.attachments : [];
            if (!item.text && atts.length === 0) return;
            sendChatMessage(item.text || '', {
                targetSessionId: item.sessionId || chatTabs[activeChatTabIndex]?.sessionId || null,
                fromQueue: true,
                attachments: atts
            });
        };

        window.restoreQueuedAttachments = function (atts) {
            if (!Array.isArray(atts) || atts.length === 0) return;
            pendingAttachments = [...pendingAttachments, ...atts];
            renderAttachmentPills();
        };

        window.appendQueuedSteerMessage = function (sid, text, interrupt) {
            const tab = chatTabs.find(t => t.sessionId === sid);
            if (!tab || !text) return;
            const prefix = interrupt ? '⚡ ' : '🧭 ';
            tab.messages.push({ role: 'user', text: prefix + text, attachments: [] });
            if (chatTabs[activeChatTabIndex] === tab) renderActiveTabMessages();
            else renderSplitView();
        };

        async function stopCurrentTurn(explicitSessionId) {
            const tabSid = chatTabs[activeChatTabIndex]?.sessionId;
            const sid = explicitSessionId || (isSessionTurnRunning(tabSid) ? tabSid : activeTurnSessionId);
            if (!sid) return;
            if (window.HermesQueue && typeof window.HermesQueue.size === 'function' && window.HermesQueue.size() > 0 && typeof window.HermesQueue.park === 'function') {
                window.HermesQueue.park();
            }
            if (abortRequestedForSessionId === sid && window.HermesChatStream) {
                fetch(`${API_BASE}/api/chat/abort`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ session_id: sid }),
                    keepalive: true
                }).catch(() => {});
                window.HermesChatStream.abortStream(sid);
                showButterbarNotice("⏹ Stream sofort getrennt.");
                return;
            }
            abortRequestedForSessionId = sid;
            try {
                await fetch(`${API_BASE}/api/chat/abort`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ session_id: sid })
                });
                showButterbarNotice("⏹ Stop angefordert — Turn wird beendet (erneut klicken für Sofort-Trennung).");
            } catch {
                if (window.HermesChatStream) window.HermesChatStream.abortStream(sid);
                showButterbarNotice("Stop konnte nicht gesendet werden (Gateway offline).");
            }
        }

        // Phase 2.3: Rewind — Nachrichten nach dem Ziel weich deaktivieren + History vom Server neu laden
        async function performRewind(sessionId, payload) {
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sessionId)}/rewind`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (!data.ok) {
                    showButterbarNotice(`Rewind fehlgeschlagen: ${data.error || 'unbekannter Fehler'}`);
                    return;
                }
                // Aktive History vom Server in den Tab laden
                const mres = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sessionId)}/messages`);
                const mData = await mres.json();
                if (mData.ok && Array.isArray(mData.messages)) {
                    const curTab = chatTabs[activeChatTabIndex];
                    if (curTab && curTab.sessionId === sessionId) {
                        curTab.messages = window.HermesChatStream
                            ? window.HermesChatStream.normalizeSessionMessages(mData.messages)
                            : mData.messages;
                        renderActiveTabMessages();
                    }
                }
                showButterbarNotice(`⏪ Rewind erfolgreich (${data.deactivated || 0} Nachrichten zurückgesetzt).`);
            } catch (e) {
                showButterbarNotice('Rewind fehlgeschlagen: ' + e.message);
            }
        }

        // Phase 2.3: ⏪-Button im Composer — ein User-Turn zurück
        async function performRewindFromButton() {
            const curTab = chatTabs[activeChatTabIndex];
            if (!curTab) return;
            await performRewind(curTab.sessionId, { turns_back: 1 });
        }

        let isRecording = false;
        let audioStream = null;
        let audioStartTime = 0;
        /* ── WP-8.2b: Echte Voice-STT — Live-WS-Streaming (/api/audio/transcribe-stream)
           mit MediaRecorder-Fallback (POST /api/audio/transcribe). Ehrliche Fehlerzustände,
           kein Fake-"transkribiert" ohne Backend. ─────────────────────────────── */
        let audioRecorder = null;
        let recChunks = [];
        let sttWs = null;
        let sttCtx = null;
        let sttProc = null;
        let sttFinalText = null;
        let voiceBaseLen = 0;

        function setComposerVoicePreview(text) {
            const input = document.getElementById("chat-input");
            if (!input) return;
            input.value = input.value.slice(0, voiceBaseLen) + (text ? ` [🎙️ ${text}]` : "");
        }

        let voiceMaxTimer = null;
        async function toggleAudioRecording() {
            const btn = document.getElementById("btn-mic");
            if (!btn) return;
            if (isRecording) {
                if (voiceMaxTimer) { clearTimeout(voiceMaxTimer); voiceMaxTimer = null; }
                stopVoiceCapture();
                isRecording = false;
                if (btn.classList) btn.classList.remove("is-recording");
                btn.style.color = "";
                btn.style.borderColor = "";
                showButterbarNotice("🎙️ Transkribiere Aufnahme…");
            } else {
                const started = await startVoiceCapture();
                if (!started) return; // kein Mikrofon → Zustand nicht umschalten
                isRecording = true;
                audioStartTime = Date.now();
                voiceBaseLen = (document.getElementById("chat-input")?.value || "").length;
                if (btn.classList) btn.classList.add("is-recording");
                btn.style.color = "";
                btn.style.borderColor = "";
                const maxSec = Math.max(5, parseInt((window.__configCache && window.__configCache['voice.max_recording_seconds']) || '60', 10) || 60);
                if (voiceMaxTimer) clearTimeout(voiceMaxTimer);
                voiceMaxTimer = setTimeout(() => {
                    voiceMaxTimer = null;
                    if (isRecording) {
                        toggleAudioRecording();
                        showButterbarNotice(`⏱ Maximale Aufnahmedauer (${maxSec}s) erreicht.`);
                    }
                }, maxSec * 1000);
                showButterbarNotice(`🎙️ Aufnahme aktiv (max. ${maxSec}s)…`);
            }
        }

        async function startVoiceCapture() {
            try {
                audioStream = await navigator.mediaDevices.getUserMedia({ audio: true });
            } catch (err) {
                showButterbarNotice("⚠ Mikrofon nicht verfügbar: " + err.message);
                return false;
            }
            recChunks = [];
            sttFinalText = null;
            // Fallback-Pfad: MediaRecorder (WebM) für POST /api/audio/transcribe.
            try {
                audioRecorder = new MediaRecorder(audioStream);
                audioRecorder.ondataavailable = (e) => { if (e.data && e.data.size > 0) recChunks.push(e.data); };
                audioRecorder.start(250);
            } catch (err) { /* WS-Pfad allein reicht auch */ }
            // Live-Pfad: 16 kHz mono s16le PCM → /api/audio/transcribe-stream.
            try {
                sttCtx = new AudioContext({ sampleRate: 16000 });
                const src = sttCtx.createMediaStreamSource(audioStream);
                sttProc = sttCtx.createScriptProcessor(4096, 1, 1);
                const sink = sttCtx.createGain();
                sink.gain.value = 0; // kein Feedback in die Lautsprecher
                src.connect(sttProc);
                sttProc.connect(sink);
                sink.connect(sttCtx.destination);
                let wsReady = false;
                sttWs = new WebSocket(API_BASE.replace(/^http/, 'ws') + '/api/audio/transcribe-stream');
                sttWs.onopen = () => {
                    wsReady = true;
                    try { sttWs.send(JSON.stringify({ sample_rate: 16000 })); } catch (e) {}
                };
                sttProc.onaudioprocess = (e) => {
                    if (!wsReady || !sttWs || sttWs.readyState !== WebSocket.OPEN) return;
                    const f = e.inputBuffer.getChannelData(0);
                    const i16 = new Int16Array(f.length);
                    for (let i = 0; i < f.length; i++) {
                        const s = Math.max(-1, Math.min(1, f[i]));
                        i16[i] = s < 0 ? s * 0x8000 : s * 0x7FFF;
                    }
                    try { sttWs.send(i16.buffer); } catch (err) {}
                };
                sttWs.onmessage = (ev) => {
                    if (typeof ev.data !== 'string') return;
                    let v; try { v = JSON.parse(ev.data); } catch (e) { return; }
                    if (v.type === 'partial' && v.text) setComposerVoicePreview(v.text);
                    else if (v.type === 'final') sttFinalText = v.transcript || '';
                    // type==='error' → kein Live-STT verfügbar: Fallback-POST übernimmt.
                };
            } catch (err) { /* AudioContext/WS nicht verfügbar → reiner MediaRecorder-Fallback */ }
            return true;
        }

        function stopVoiceCapture() {
            if (sttProc) { try { sttProc.onaudioprocess = null; sttProc.disconnect(); } catch (e) {} sttProc = null; }
            if (sttCtx) { try { sttCtx.close(); } catch (e) {} sttCtx = null; }
            let blobPromise = Promise.resolve(null);
            if (audioRecorder && audioRecorder.state !== 'inactive') {
                const mime = audioRecorder.mimeType || 'audio/webm';
                blobPromise = new Promise((resolve) => {
                    audioRecorder.onstop = () => resolve(new Blob(recChunks, { type: mime }));
                    try { audioRecorder.stop(); } catch (e) { resolve(null); }
                });
            }
            if (audioStream) { audioStream.getTracks().forEach(t => t.stop()); audioStream = null; }
            audioRecorder = null;
            const ws = sttWs; sttWs = null;
            const finalText = sttFinalText; sttFinalText = null;
            if (ws && ws.readyState === WebSocket.OPEN) {
                try { ws.send(JSON.stringify({ eos: true })); } catch (e) {}
                // Kurzes Fenster für den finalen Frame, dann Fallback prüfen.
                setTimeout(() => finalizeVoiceTranscript(finalText, blobPromise), 1500);
            } else {
                finalizeVoiceTranscript(finalText, blobPromise);
            }
        }

        async function finalizeVoiceTranscript(wsFinal, blobPromise) {
            const input = document.getElementById("chat-input");
            if (wsFinal && wsFinal.trim()) {
                setComposerVoicePreview('');
                if (input) input.value = input.value.slice(0, voiceBaseLen) + wsFinal.trim() + ' ';
                showButterbarNotice("✔ Transkription eingefügt.");
                return;
            }
            // Fallback: aufgenommene WebM-Datei an /api/audio/transcribe senden.
            const blob = await blobPromise;
            if (!blob || blob.size === 0) {
                setComposerVoicePreview('');
                if (input) input.value += ` [🎙️ Sprachaufnahme – Transkription nicht verfügbar (kein STT-Backend)]`;
                showButterbarNotice("⚠ Kein STT-Backend erreichbar — Aufnahme als Marker eingefügt.");
                return;
            }
            try {
                const dataUrl = await new Promise((resolve, reject) => {
                    const fr = new FileReader();
                    fr.onload = () => resolve(fr.result);
                    fr.onerror = () => reject(new Error("FileReader fehlgeschlagen"));
                    fr.readAsDataURL(blob);
                });
                const res = await fetch(`${API_BASE}/api/audio/transcribe`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ data_url: dataUrl, mime_type: blob.type || 'audio/webm' }) });
                const data = await res.json();
                if (res.ok && data.ok) {
                    setComposerVoicePreview('');
                    if (input) { input.value = input.value.slice(0, voiceBaseLen) + ((data.transcript || '').trim() ? (data.transcript || '').trim() + ' ' : ''); input.dispatchEvent(new Event('input', { bubbles: true })); }
                    showButterbarNotice("✔ Transkription eingefügt.");
                } else {
                    setComposerVoicePreview('');
                    if (input) input.value += ` [🎙️ Sprachaufnahme – Transkription fehlgeschlagen: ${data.error || 'unbekannter Fehler'}]`;
                    showButterbarNotice("⚠ " + (data.error || "Transkription fehlgeschlagen."));
                }
            } catch (err) {
                setComposerVoicePreview('');
                if (input) input.value += ` [🎙️ Sprachaufnahme – Transkription nicht verfügbar: ${err.message}]`;
                showButterbarNotice("⚠ STT-Backend nicht erreichbar: " + err.message);
            }
        }

        /* ── WP-8.2b: TTS pro Assistant-Nachricht (POST /api/audio/speak + WebSpeech Fallback) ─ */
        let ttsAudioEl = null;
        let ttsActiveBtn = null;
        function resetTtsBtn(btn) {
            if (!btn) return;
            btn.disabled = false;
            btn.textContent = '🔊';
            btn.title = 'Als Sprache abspielen (TTS)';
        }
        function stopTtsPlayback() {
            if (ttsAudioEl) {
                try { ttsAudioEl.pause(); ttsAudioEl.src = ''; } catch (e) {}
                ttsAudioEl = null;
            }
            if (window.speechSynthesis) {
                try { window.speechSynthesis.cancel(); } catch (e) {}
            }
            if (ttsActiveBtn) {
                resetTtsBtn(ttsActiveBtn);
                ttsActiveBtn = null;
            }
        }
        function cleanTextForSpeechFallback(raw) {
            return String(raw || '')
                .replace(/<think[\s>][\s\S]*?<\/think>/gi, ' ')
                .replace(/```[\s\S]*?```/g, ' ')
                .replace(/::(?:preview|artifact|mermaid)\{[^}]*\}/g, ' ')
                .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
                .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
                .replace(/https?:\/\/\S+/g, '')
                .replace(/MEDIA:\S+/g, '')
                .replace(/[`*_~#>]+/g, ' ')
                .replace(/\s+/g, ' ')
                .trim();
        }
        function speakWithWebSpeechFallback(rawText, btn) {
            if (!window.speechSynthesis || typeof SpeechSynthesisUtterance === 'undefined') return false;
            const cleaned = cleanTextForSpeechFallback(rawText);
            if (!cleaned) return false;
            const isGerman = /[äöüßÄÖÜ]|\b(der|die|das|und|ist|nicht|für|mit|ich|ein|eine|hallo)\b/i.test(cleaned);
            const utter = new SpeechSynthesisUtterance(cleaned);
            utter.lang = isGerman ? 'de-DE' : 'en-US';
            const voices = window.speechSynthesis.getVoices ? window.speechSynthesis.getVoices() : [];
            const match = voices.find((v) => v.lang && v.lang.toLowerCase().startsWith(isGerman ? 'de' : 'en'));
            if (match) utter.voice = match;
            ttsActiveBtn = btn;
            btn.disabled = false;
            btn.textContent = '⏹';
            btn.title = 'Sprachausgabe stoppen';
            utter.onend = () => { if (ttsActiveBtn === btn) stopTtsPlayback(); else resetTtsBtn(btn); };
            utter.onerror = () => { if (ttsActiveBtn === btn) stopTtsPlayback(); else resetTtsBtn(btn); };
            window.speechSynthesis.speak(utter);
            return true;
        }
        async function speakAssistantMessage(btn) {
            if (ttsActiveBtn === btn) {
                stopTtsPlayback();
                return;
            }
            const bubble = btn.closest(".msg-bubble");
            if (!bubble) return;
            const curTab = chatTabs[activeChatTabIndex];
            const rowId = bubble.dataset.rowId;
            const msgIdxRaw = parseInt(bubble.dataset.msgIdx, 10);
            const resolved = (curTab && window.HermesChatStream && typeof window.HermesChatStream.resolveMessageActionPayload === 'function')
                ? window.HermesChatStream.resolveMessageActionPayload(curTab.messages, {
                    rowId: rowId || null,
                    msgIndex: Number.isInteger(msgIdxRaw) ? msgIdxRaw : -1,
                    fallbackText: ''
                })
                : null;
            const mdEl = bubble.querySelector('.md-content');
            const text = (window.__ttsTexts && rowId && window.__ttsTexts[rowId])
                || (resolved && resolved.text)
                || (mdEl && (mdEl.innerText || mdEl.textContent))
                || "";
            if (!text.trim()) { showButterbarNotice("⚠ Keine Text-Nachricht zum Abspielen."); return; }
            stopTtsPlayback();
            ttsActiveBtn = btn;
            btn.disabled = true;
            btn.textContent = '⏳';
            btn.title = 'Sprachausgabe wird erzeugt…';
            try {
                const res = await fetch(`${API_BASE}/api/audio/speak`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ text })
                });
                const data = await res.json();
                if (!res.ok || !data.ok || !data.data_url) throw new Error((data && data.error) || ('HTTP ' + res.status));
                if (ttsActiveBtn !== btn) { resetTtsBtn(btn); return; }
                const audio = new Audio(data.data_url);
                ttsAudioEl = audio;
                btn.disabled = false;
                btn.textContent = '⏹';
                btn.title = 'Sprachausgabe stoppen';
                audio.onended = () => { if (ttsActiveBtn === btn) stopTtsPlayback(); else resetTtsBtn(btn); };
                audio.onerror = () => { if (ttsActiveBtn === btn) stopTtsPlayback(); else resetTtsBtn(btn); };
                await audio.play();
            } catch (err) {
                if (speakWithWebSpeechFallback(text, btn)) return;
                if (ttsActiveBtn === btn) ttsActiveBtn = null;
                resetTtsBtn(btn);
                showButterbarNotice("⚠ TTS nicht verfügbar: " + err.message);
            }
        }

        /* ==========================================================================
           4. TERMINAL RUNNER & CONPTY INTERFACE
           WP-8.2b: Lokal-Modus = echte ConPTY-Sessions (WebSocket /api/pty/ws + xterm.js,
           Tabs pro Session, Scrollback-Replay). Remote-Modus = eingebetteter Befehlsrunner
           (unverändert).
           ========================================================================== */
        let currentTermMode = 'local'; // 'local' | 'agent' | 'remote'
        let activeRemoteSession = null;

        /* ── WP-8.2b: PTY-Session-Manager (xterm.js + WS) ─────────────────────── */
        const ptySessions = new Map(); // sessionId -> { term, fit, ws, el, profile, alive, cwd, chatSessionId }
        let ptyActiveId = null;
        let ptyResizeTimer = null;
        let ptyRestorePromise = null;
        let ptyMetaLoaded = false;
        let ptyPlatformMeta = { os: 'windows', backend: 'ConPTY', pipe_mode: true, default_profile: 'powershell', profiles: null, sandbox_available: false, sandbox_backend: 'os' };

        function ptyGetActiveChatSessionId() {
            if (typeof _resolveCurrentActiveSessionId === 'function') {
                return _resolveCurrentActiveSessionId();
            }
            if (typeof activeSessionId !== 'undefined' && activeSessionId) return activeSessionId;
            if (window.__activeSessionId) return window.__activeSessionId;
            if (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number' && chatTabs[activeChatTabIndex]) {
                return chatTabs[activeChatTabIndex].sessionId || null;
            }
            return null;
        }

        function ptyGetActiveChatCwd() {
            const activeSid = ptyGetActiveChatSessionId();
            const sessState = window.__activeSessionCwdState;
            if (sessState && (!activeSid || !sessState.session_id || sessState.session_id === activeSid)) {
                const isOverride = !!(sessState.session_cwd && !sessState.inherited);
                const eff = (isOverride ? sessState.session_cwd : (sessState.effective_cwd || '')).trim();
                if (eff) return eff;
            }
            const globState = window.__globalCwdState;
            if (globState && typeof globState.cwd === 'string' && globState.cwd.trim()) {
                return globState.cwd.trim();
            }
            const cfgCwd = window.__configCache && window.__configCache['terminal.cwd'];
            return typeof cfgCwd === 'string' ? cfgCwd.trim() : '';
        }

        function ptyApplyPlatformMeta(data) {
            if (!data || typeof data !== 'object') return;
            ptyMetaLoaded = true;
            if (data.os) ptyPlatformMeta.os = String(data.os);
            if (data.backend) ptyPlatformMeta.backend = String(data.backend);
            if (typeof data.pipe_mode === 'boolean') ptyPlatformMeta.pipe_mode = data.pipe_mode;
            if (data.default_profile) ptyPlatformMeta.default_profile = String(data.default_profile);
            if (typeof data.sandbox_available === 'boolean') ptyPlatformMeta.sandbox_available = data.sandbox_available;
            if (data.sandbox_backend) ptyPlatformMeta.sandbox_backend = String(data.sandbox_backend);
            if (Array.isArray(data.profiles) && data.profiles.length > 0) {
                ptyPlatformMeta.profiles = data.profiles;
                const sel = document.getElementById("pty-profile-select");
                if (sel) {
                    const prev = sel.value;
                    sel.innerHTML = "";
                    for (const p of data.profiles) {
                        const opt = document.createElement("option");
                        opt.value = p.id;
                        opt.textContent = p.label || p.id;
                        sel.appendChild(opt);
                    }
                    const validIds = data.profiles.map(p => p.id);
                    if (validIds.includes(prev)) {
                        sel.value = prev;
                    } else if (validIds.includes(ptyPlatformMeta.default_profile)) {
                        sel.value = ptyPlatformMeta.default_profile;
                    }
                }
            }
            const isEn = typeof window.getUiLang === 'function' && window.getUiLang() === 'en';
            const sbBtn = document.getElementById("btn-pty-sandbox-shell");
            if (sbBtn) {
                sbBtn.title = ptyPlatformMeta.sandbox_available
                    ? (isEn
                        ? `Interactive Sandbox Shell (${ptyPlatformMeta.sandbox_backend}) with this chat's mounts (/sandbox, /workspace:ro, --network=none)`
                        : `Interaktive Sandbox-Shell (${ptyPlatformMeta.sandbox_backend}) mit den Mounts dieses Chats (/sandbox, /workspace:ro, --network=none)`)
                    : (isEn
                        ? `Sandbox Shell requires Docker/Podman or WSL2 bwrap (current: ${ptyPlatformMeta.sandbox_backend})`
                        : `Sandbox-Shell erfordert Docker/Podman oder WSL2-bwrap (aktuell: ${ptyPlatformMeta.sandbox_backend})`);
            }
            const tabLocal = document.getElementById("tab-term-local");
            if (tabLocal) {
                tabLocal.textContent = isEn
                    ? `💻 Local (${ptyPlatformMeta.backend || 'PTY'})`
                    : `💻 Lokal (${ptyPlatformMeta.backend || 'PTY'})`;
            }
            const promptLabel = document.getElementById("term-prompt-label");
            if (promptLabel && currentTermMode === 'local') {
                promptLabel.innerText = ptyPlatformMeta.os === 'windows' ? "PS >" : "$ ";
            }
        }

        async function ptyEnsureMetaLoaded() {
            if (ptyRestorePromise) {
                try { await ptyRestorePromise; } catch (e) {}
                if (ptyMetaLoaded) return;
            }
            if (ptyMetaLoaded) return;
            try {
                const res = await fetch(`${API_BASE}/api/pty/sessions`);
                if (!res.ok) return;
                const data = await res.json();
                ptyApplyPlatformMeta(data);
            } catch (e) {}
        }

        function ptyEnsureLocalSession() {
            if (currentTermMode === 'local') {
                switchTermMode('local');
            }
        }

        function ptyWsUrl(profile, sessionId, opts) {
            const base = API_BASE.replace(/^http/, 'ws');
            const fallback = ptyPlatformMeta.default_profile || 'powershell';
            const effProfile = profile || fallback;
            let url = `${base}/api/pty/ws?profile=${encodeURIComponent(effProfile)}`;
            if (sessionId) {
                url += `&session_id=${encodeURIComponent(sessionId)}`;
            } else {
                const chatSid = (opts && opts.chatSessionId) || ptyGetActiveChatSessionId();
                if (chatSid) url += `&chat_session_id=${encodeURIComponent(chatSid)}`;
                if (opts && opts.cwd && effProfile !== 'sandbox') {
                    url += `&cwd=${encodeURIComponent(opts.cwd)}`;
                }
            }
            return url;
        }

        function ptyRenderTabs() {
            const strip = document.getElementById("pty-session-tabs");
            if (!strip) return;
            strip.innerHTML = "";
            let idx = 0;
            for (const [id, s] of ptySessions) {
                idx++;
                const tab = document.createElement("button");
                tab.className = "btn-outline";
                const isSandbox = s.profile === 'sandbox';
                const activeCss = id === ptyActiveId
                    ? (isSandbox ? 'border-color:#22d3ee; color:#22d3ee;' : 'border-color:var(--accent); color:var(--accent);')
                    : (isSandbox ? 'border-color:rgba(34,211,238,0.45);' : '');
                tab.style.cssText = `padding:2px 8px; font-size:0.7rem; ${activeCss}`;
                const icons = { powershell: '🟢', cmd: '⚫', pwsh: '🔵', bash: '🐧', zsh: '⚡', sh: '🐚', sandbox: '🐳' };
                const labelName = isSandbox ? 'sandbox' : s.profile;
                tab.innerHTML = `${icons[s.profile] || '💻'} ${escapeHtml(labelName)} #${idx}${s.alive ? '' : ' (beendet)'}`;
                const metaParts = [`PTY-Session ${id} (${s.profile})`];
                if (isSandbox) metaParts.push('Isolierter Container (/sandbox, --network=none)');
                if (s.cwd) metaParts.push(`Ordner: ${s.cwd}`);
                if (s.chatSessionId) metaParts.push(`Chat: ${s.chatSessionId}`);
                tab.title = metaParts.join(' · ');
                tab.onclick = () => {
                    if (currentTermMode !== 'local') switchTermMode('local');
                    ptyActivate(id);
                };
                strip.appendChild(tab);
                const x = document.createElement("span");
                x.style.cssText = "cursor:pointer; color:var(--text-secondary); margin-left:4px;";
                x.innerHTML = "✕";
                x.title = "Session beenden (DELETE /api/pty/sessions)";
                x.onclick = (e) => { e.stopPropagation(); ptyCloseSession(id); };
                tab.appendChild(x);
            }
        }

        function ptyActivate(id) {
            const s = ptySessions.get(id);
            if (!s) return;
            ptyActiveId = id;
            for (const [sid, sess] of ptySessions) {
                sess.el.style.display = sid === id ? "block" : "none";
            }
            requestAnimationFrame(() => { try { s.fit.fit(); s.term.focus(); } catch (e) {} });
            ptyRenderTabs();
        }

        function ptyCloseSession(id) {
            const s = ptySessions.get(id);
            if (!s) return;
            try { if (s.ws && s.ws.readyState === WebSocket.OPEN) s.ws.send(JSON.stringify({ type: "close" })); } catch (e) {}
            try { s.ws.close(); } catch (e) {}
            fetch(`${API_BASE}/api/pty/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }).catch(() => {});
            ptyRemoveSessionDom(s, id);
            if (ptyActiveId === id) {
                const next = [...ptySessions.keys()][0] || null;
                ptyActiveId = next;
                if (next) ptyActivate(next); else requestAnimationFrame(ptyFitActive);
            }
            ptyRenderTabs();
        }

        function ptyRemoveSessionDom(s, id) {
            try { s.term.dispose(); } catch (e) {}
            if (s.el && s.el.parentNode) s.el.remove();
            ptySessions.delete(id);
        }

        async function ptyNewSession(profile, sessionId, opts) {
            const container = document.getElementById("pty-container");
            if (!container || !window.Terminal) return null;
            // Audit Round-2 Finding 3 + Round-3 Issue #1: Plattform-Metadaten (Standard-Profil
            // bash vs powershell) vor dem ersten Host-Spawn sicherstellen — niemals rekursiv
            // aus `ptyRestoreFromServer()` selbst heraus auf sich selbst warten.
            if (!profile && !sessionId && !ptyMetaLoaded && !(opts && opts.skipMetaWait)) {
                await ptyEnsureMetaLoaded();
            }
            profile = profile || (document.getElementById("pty-profile-select") ? document.getElementById("pty-profile-select").value : (ptyPlatformMeta.default_profile || "powershell"));
            if (currentTermMode !== 'local') switchTermMode('local', { skipAutoCreate: true });

            const term = new Terminal({
                cursorBlink: true,
                convertEol: true,
                fontSize: 12.5,
                fontFamily: "'JetBrains Mono', Consolas, 'Cascadia Code', monospace",
                scrollback: 5000,
                theme: { background: "#0a0e1a", foreground: "#d7e0ee", cursor: profile === 'sandbox' ? "#22d3ee" : "#38bdf8" }
            });
            const fit = (window.FitAddon && window.FitAddon.FitAddon) ? new window.FitAddon.FitAddon() : null;
            if (fit) term.loadAddon(fit);

            const el = document.createElement("div");
            el.style.cssText = "position:absolute; inset:0; display:none;";
            container.appendChild(el);
            term.open(el);
            if (profile === 'sandbox') {
                term.write("\x1b[36m🐳 Starte isolierte Sandbox-Shell (/sandbox · /workspace:ro · --network=none)…\x1b[0m\r\n");
            }

            const ws = new WebSocket(ptyWsUrl(profile, sessionId, opts));
            ws.binaryType = "arraybuffer";
            const sess = {
                term,
                fit,
                ws,
                el,
                profile,
                alive: false,
                cwd: (opts && opts.cwd) || null,
                chatSessionId: (opts && opts.chatSessionId) || ptyGetActiveChatSessionId(),
            };
            let tempId = `tmp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
            sess.id = tempId;
            ptySessions.set(tempId, sess);

            // xterm → Server: Tastatureingabe als JSON-Input (Text-Frames).
            term.onData(data => {
                if (ws.readyState === WebSocket.OPEN && data) {
                    ws.send(JSON.stringify({ type: "input", data }));
                }
            });

            ws.onopen = () => { try { fit && fit.fit(); } catch (e) {} };
            ws.onmessage = (ev) => {
                if (typeof ev.data === "string") {
                    let v; try { v = JSON.parse(ev.data); } catch (e) { return; }
                    if (v.type === "ready" && v.session_id) {
                        const wasActive = (ptyActiveId === tempId);
                        // Temp-ID durch echte Session-ID ersetzen (Registry-Key).
                        ptySessions.delete(tempId);
                        sess.alive = true;
                        sess.id = v.session_id;
                        if (v.cwd) sess.cwd = v.cwd;
                        if (v.chat_session_id) sess.chatSessionId = v.chat_session_id;
                        if (typeof v.pipe_mode === 'boolean') ptyPlatformMeta.pipe_mode = v.pipe_mode;
                        tempId = v.session_id;
                        ptySessions.set(v.session_id, sess);
                        if (wasActive || !ptyActiveId || !ptySessions.has(ptyActiveId)) ptyActivate(v.session_id); else ptyRenderTabs();
                    } else if (v.type === "exit") {
                        sess.alive = false;
                        term.write("\r\n\x1b[90m[Session beendet — Exit-Code " + (v.code ?? "?") + "]\x1b[0m\r\n");
                        ptyRenderTabs();
                    } else if (v.type === "error") {
                        sess.alive = false;
                        const safeMsg = String(v.message || "").replace(/[\x00-\x1f\x7f]/g, ' ');
                        term.write("\r\n\x1b[31mFehler: " + safeMsg + "\x1b[0m\r\n");
                        ptyRenderTabs();
                    }
                } else if (ev.data instanceof ArrayBuffer) {
                    // Binary = rohe PTY-Ausgabe → xterm.
                    term.write(new Uint8Array(ev.data));
                }
            };
            ws.onerror = () => { sess.alive = false; ptyRenderTabs(); };
            ws.onclose = () => {
                if (sess.alive) {
                    // Server-Seite lebt weiter (Registry) — Tab bleibt anhängbar.
                    term.write("\r\n\x1b[90m[Verbindung getrennt — Session läuft im Gateway weiter]\x1b[0m\r\n");
                }
                sess.alive = false;
                ptyRenderTabs();
            };

            // Pane-Größe → xterm fit + Resize-Nachricht an die Pseudoconsole (gedrosselt).
            const doFit = () => {
                if (!ptySessions.has(tempId)) return;
                try {
                    if (fit) fit.fit();
                    if (ws.readyState === WebSocket.OPEN && term.cols > 0 && term.rows > 0) {
                        ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
                    }
                } catch (e) {}
            };
            sess._doFit = doFit;
            if (!ptyResizeObserverGlobal) {
                ptyResizeObserverGlobal = new ResizeObserver(() => {
                    clearTimeout(ptyResizeTimer);
                    ptyResizeTimer = setTimeout(() => { const s = ptySessions.get(ptyActiveId); if (s && s._doFit) s._doFit(); }, 120);
                });
                ptyResizeObserverGlobal.observe(container);
            }

            requestAnimationFrame(() => { doFit(); term.focus(); });
            if (opts && opts.activate) {
                ptyActivate(tempId);
            } else if (!ptyActiveId || !ptySessions.has(ptyActiveId)) {
                ptyActivate(tempId);
            } else {
                ptyRenderTabs();
            }
            return sess;
        }

        let ptyResizeObserverGlobal = null;

        function ptyFitActive() {
            const s = ptySessions.get(ptyActiveId);
            if (s && s._doFit) s._doFit();
        }

        function ensureTerminalPaneVisible() {
            const term = document.getElementById("pane-terminal");
            if (term && term.style.display === "none") {
                term.style.display = "flex";
            }
            const tr = document.getElementById("resizer-terminal");
            if (tr && term && term.style.display !== "none") tr.style.display = "block";
        }

        async function ptyOpenSandboxShell() {
            ensureTerminalPaneVisible();
            switchTermMode('local', { skipAutoCreate: true });
            await ptyEnsureMetaLoaded();
            await ptyNewSession('sandbox', null, { activate: true, chatSessionId: ptyGetActiveChatSessionId() });
        }

        async function ptySyncToChatCwd() {
            const cwd = ptyGetActiveChatCwd();
            if (!cwd) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice('⚠ Kein Chat-Arbeitsverzeichnis gesetzt.');
                return;
            }
            // Audit HIGH-1: Alle C0/C1-Steuerzeichen sowie Unicode-Zeilenumbrüche strikt ablehnen.
            if (/[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(cwd)) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice('⚠ Ungültige Steuerzeichen im Verzeichnispfad.');
                return;
            }
            ensureTerminalPaneVisible();
            switchTermMode('local', { skipAutoCreate: true });
            await ptyEnsureMetaLoaded();

            // Audit HIGH-1: Bei Anführungszeichen (inkl. PowerShell Unicode Smart-Quotes \u2018-\u201b)
            // oder Shell-Metazeichen niemals via stdin `cd`/`Set-Location` injizieren, sondern eine
            // frische Host-PTY direkt mit `lpCurrentDirectory`/`current_dir` (0 Shell-Parsing) öffnen.
            const hasShellMetaOrQuotes = /['"\u2018\u2019\u201a\u201b%&|^<>!;`$()]/.test(cwd);
            const active = ptySessions.get(ptyActiveId);
            if (!hasShellMetaOrQuotes && active && active.alive && active.profile !== 'sandbox' && active.ws && active.ws.readyState === WebSocket.OPEN) {
                if (active.profile === 'powershell' || active.profile === 'pwsh') {
                    const escaped = cwd.replace(/['\u2018\u2019\u201a\u201b]/g, '$&$&');
                    active.ws.send(JSON.stringify({ type: "input", data: `Set-Location -LiteralPath '${escaped}'\r` }));
                } else if (active.profile === 'cmd') {
                    active.ws.send(JSON.stringify({ type: "input", data: `cd /d "${cwd}"\r\n` }));
                } else {
                    const escaped = cwd.replace(/'/g, "'\\''");
                    active.ws.send(JSON.stringify({ type: "input", data: `cd -- '${escaped}'\n` }));
                }
                active.cwd = cwd;
                ptyRenderTabs();
                try { active.term.focus(); } catch (e) {}
                if (typeof showButterbarNotice === 'function') showButterbarNotice(`📂 Terminal gewechselt nach: ${cwd}`);
                return;
            }
            const hostProfile = (active && active.profile && active.profile !== 'sandbox')
                ? active.profile
                : (ptyPlatformMeta.default_profile || 'powershell');
            await ptyNewSession(hostProfile, null, { activate: true, cwd });
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`📂 Lokales Terminal gestartet in: ${cwd}`);
        }

        function ptyReadRecentBufferText(term, maxLines) {
            if (!term) return '';
            try {
                const sel = typeof term.getSelection === 'function' ? String(term.getSelection() || '').trim() : '';
                if (sel) return sel;
                const buf = term.buffer && term.buffer.active;
                if (!buf) return '';
                const total = buf.length || 0;
                const lines = [];
                for (let i = total - 1; i >= 0 && lines.length < (maxLines || 55); i--) {
                    const line = buf.getLine(i);
                    if (!line) continue;
                    const txt = line.translateToString(true);
                    if (lines.length === 0 && !txt.trim()) continue;
                    lines.push(txt);
                }
                return lines.reverse().join('\n').trim();
            } catch (e) {
                return '';
            }
        }

        function ptyComputeMarkdownFence(text) {
            const matches = String(text || '').match(/`+/g);
            let maxRun = 2;
            if (matches) {
                for (const m of matches) {
                    if (m.length > maxRun) maxRun = m.length;
                }
            }
            return '`'.repeat(maxRun + 1);
        }

        function ptySendOutputToChat() {
            let text = '';
            let label = 'terminal';
            if (currentTermMode === 'agent') {
                text = (window.HermesAgentLiveTerm && typeof window.HermesAgentLiveTerm.getText === 'function')
                    ? window.HermesAgentLiveTerm.getText()
                    : '';
                label = 'agent-terminal';
            } else if (currentTermMode === 'remote') {
                const out = document.getElementById("term-output");
                text = out ? String(out.innerText || '').trim() : '';
                label = 'remote-terminal';
            } else {
                const s = ptySessions.get(ptyActiveId);
                if (s && s.term) {
                    text = ptyReadRecentBufferText(s.term, 55);
                    label = s.profile === 'sandbox' ? 'sandbox-shell' : `terminal (${s.profile})`;
                }
            }
            if (!text) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice('ℹ Keine Terminal-Ausgabe zum Einfügen vorhanden.');
                return;
            }
            const MAX_CHARS = 6000;
            if (text.length > MAX_CHARS) {
                text = '… [gekürzt]\n' + text.slice(text.length - MAX_CHARS);
            }
            const lineCount = text.split('\n').length;
            const input = document.getElementById("chat-input");
            if (!input) return;
            if (typeof switchNav === 'function') switchNav('chat');
            const fence = ptyComputeMarkdownFence(text);
            const snippet = `${fence}${label}\n${text}\n${fence}`;
            const cur = String(input.value || '');
            input.value = cur.trim() ? `${cur.trimEnd()}\n\n${snippet}\n` : `${snippet}\n`;
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.focus();
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`📎 Terminal-Ausgabe (${lineCount} Zeilen) in den Chat eingefügt`);
            }
        }

        // Audit HIGH-4 + Round-2 Finding 5: Striktes Zero-Trust-Sanitizing & Allowlist-Check:
        // Entfernt C0, DEL, C1 (\u0080-\u009f), Unicode-Line-Separators & BiDi Overrides (inkl. \u061c),
        // erlaubt ausschließlich `rusty_hermes ...` ohne Shell-Verkettung/Redirection/Subshells/Env-Expansion/Quotes.
        function sanitizeStagedCliCommand(rawCmd) {
            const stripped = String(rawCmd || '')
                .replace(/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, ' ')
                .replace(/\s+/g, ' ')
                .trim();
            if (!stripped) return { ok: false, error: 'Leerer CLI-Befehl.' };
            if (!/^rusty_hermes\s+/.test(stripped)) {
                return { ok: false, error: 'Nur rusty_hermes-CLI-Befehle dürfen ins Terminal übergeben werden.' };
            }
            if (/[;&|`$<>()%^'"\u2018-\u201e]/.test(stripped)) {
                return { ok: false, error: 'CLI-Befehl enthält blockierte Shell-Metazeichen.' };
            }
            return { ok: true, cmd: stripped };
        }

        // Zero-Trust-sichere CLI-Übergabe: zeigt den bereinigten `rusty_hermes`-Befehl sichtbar
        // in der Prüf-Leiste oberhalb des lokalen Terminals an (kein blindes Pipe-Tippen, niemals
        // automatische Ausführung — erst ein bewusster Klick/Enter des Nutzers führt ihn aus).
        async function ptyStageCliCommand(rawCmd) {
            const checked = sanitizeStagedCliCommand(rawCmd);
            if (!checked.ok) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ ${checked.error}`);
                return;
            }
            if (typeof switchNav === 'function') switchNav('chat');
            ensureTerminalPaneVisible();
            switchTermMode('local', { skipAutoCreate: true });
            await ptyEnsureMetaLoaded();

            const bar = document.getElementById("pty-cli-stage-bar");
            const inp = document.getElementById("pty-cli-stage-input");
            if (bar && inp) {
                inp.value = checked.cmd;
                bar.style.display = "flex";
                inp.focus();
                inp.setSelectionRange(inp.value.length, inp.value.length);
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice('🔒 CLI-Befehl im Terminal vorbereitet — bitte prüfen und mit „▶ Ausführen“ oder Enter bestätigen.');
                }
                return;
            }
            if (typeof copyToClipboard === 'function') copyToClipboard(checked.cmd);
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice('📋 CLI-Befehl kopiert.');
            }
        }

        function ptyDismissCliStageBar() {
            const bar = document.getElementById("pty-cli-stage-bar");
            const inp = document.getElementById("pty-cli-stage-input");
            if (inp) inp.value = "";
            if (bar) bar.style.display = "none";
        }

        function ptyCopyStagedCli() {
            const inp = document.getElementById("pty-cli-stage-input");
            const val = inp ? String(inp.value || '').trim() : '';
            if (!val) return;
            if (typeof copyToClipboard === 'function') copyToClipboard(val);
            else if (navigator && navigator.clipboard) navigator.clipboard.writeText(val).catch(() => {});
            if (typeof showButterbarNotice === 'function') showButterbarNotice('📋 CLI-Befehl kopiert');
        }

        async function ptyExecuteStagedCli() {
            const inp = document.getElementById("pty-cli-stage-input");
            const raw = inp ? inp.value : '';
            const checked = sanitizeStagedCliCommand(raw);
            if (!checked.ok) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ ${checked.error}`);
                return;
            }
            ensureTerminalPaneVisible();
            switchTermMode('local', { skipAutoCreate: true });
            await ptyEnsureMetaLoaded();

            let target = null;
            const active = ptySessions.get(ptyActiveId);
            if (active && active.alive && active.profile !== 'sandbox' && active.ws && active.ws.readyState === WebSocket.OPEN) {
                target = active;
            } else {
                for (const s of ptySessions.values()) {
                    if (s.alive && s.profile !== 'sandbox' && s.ws && s.ws.readyState === WebSocket.OPEN) {
                        target = s;
                        break;
                    }
                }
            }
            if (!target) {
                const hostProfile = ptyPlatformMeta.default_profile || 'powershell';
                target = await ptyNewSession(hostProfile, null, { activate: true });
                if (target) {
                    const deadline = Date.now() + 2500;
                    while (Date.now() < deadline && !(target.alive && target.ws && target.ws.readyState === WebSocket.OPEN)) {
                        await new Promise(r => setTimeout(r, 50));
                    }
                }
            }
            if (!target || !target.alive || !target.ws || target.ws.readyState !== WebSocket.OPEN) {
                if (typeof copyToClipboard === 'function') copyToClipboard(checked.cmd);
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice('📋 Terminal noch nicht bereit — CLI-Befehl stattdessen kopiert.');
                }
                return;
            }
            if (target.id && ptySessions.has(target.id)) ptyActivate(target.id);
            const eol = target.profile === 'cmd' ? '\r\n' : (ptyPlatformMeta.os === 'windows' ? '\r' : '\n');
            target.ws.send(JSON.stringify({ type: "input", data: checked.cmd + eol }));
            ptyDismissCliStageBar();
            try { target.term.focus(); } catch (e) {}
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`▶ Ausgeführt im lokalen Terminal: ${checked.cmd}`);
            }
        }
        window.ptyStageCliCommand = ptyStageCliCommand;
        window.ptyExecuteStagedCli = ptyExecuteStagedCli;
        window.ptyCopyStagedCli = ptyCopyStagedCli;
        window.ptyDismissCliStageBar = ptyDismissCliStageBar;

        /* ── Option E: Read-Only Agent-Live-Output (nur lesend, 0 Schreibzugriff auf Host-PTY) ── */
        const agentLiveEntries = [];
        let agentLiveUnread = 0;

        function extractAgentLiveCommand(name, argsSummary) {
            const raw = String(argsSummary || '').trim();
            if (!raw) return name || 'terminal_exec';
            if (raw.startsWith('{')) {
                try {
                    const obj = JSON.parse(raw);
                    if (name === 'terminal_exec') {
                        const c = obj.cmd || obj.command;
                        if (typeof c === 'string' && c.trim()) return c.trim().slice(0, 500);
                    } else if (name === 'execute_code') {
                        const code = obj.code || obj.script;
                        if (typeof code === 'string' && code.trim()) {
                            const firstLine = code.trim().split('\n')[0];
                            return `[python] ${firstLine.slice(0, 300)}`;
                        }
                    }
                } catch (e) {}
            }
            return raw.slice(0, 500);
        }

        function updateAgentLiveBadge() {
            const badge = document.getElementById("term-agent-badge");
            if (!badge) return;
            if (agentLiveUnread > 0 && currentTermMode !== 'agent') {
                badge.textContent = agentLiveUnread > 99 ? '99+' : String(agentLiveUnread);
                badge.style.display = 'inline-block';
            } else {
                badge.style.display = 'none';
            }
        }

        function renderAgentLiveTerminal() {
            const box = document.getElementById("term-agent-output");
            if (!box) return;
            const isEn = typeof window.getUiLang === 'function' && window.getUiLang() === 'en';
            if (agentLiveEntries.length === 0) {
                box.innerHTML = isEn
                    ? `<div style="color:#94a3b8;">[Agent Live · Read-Only] Shows commands &amp; output executed by the agent/subagent via <code>terminal_exec</code> or <code>execute_code</code>. Completely isolated from your local host shell.</div>`
                    : `<div style="color:#94a3b8;">[Agent-Live · Nur Lesen] Zeigt Befehle &amp; Ausgaben an, die der Agent/Subagent über <code>terminal_exec</code> oder <code>execute_code</code> ausführt. Komplett getrennt von deiner lokalen Host-Shell.</div>`;
                return;
            }
            const html = agentLiveEntries.map((e) => {
                const statusBadge = e.done
                    ? `<span style="color:#22c55e;">✔</span>`
                    : `<span style="color:#38bdf8;">⏳</span>`;
                const sessTag = e.sessionId ? `<span style="color:#64748b; font-size:0.7rem;">[${escapeHtml(String(e.sessionId).slice(0, 14))}]</span> ` : '';
                const outBlock = e.output
                    ? `<pre style="margin:0.2rem 0 0; white-space:pre-wrap; word-break:break-word; color:#e2e8f0; font-family:inherit; font-size:0.76rem;">${escapeHtml(e.output)}</pre>`
                    : (!e.done ? `<div style="color:#94a3b8; font-size:0.72rem; font-style:italic;">${isEn ? 'Running…' : 'Läuft…'}</div>` : '');
                return `<div style="padding:0.4rem 0; border-bottom:1px dashed rgba(148,163,184,0.2);">`
                    + `<div>${statusBadge} <span style="color:#94a3b8; font-size:0.7rem;">${escapeHtml(e.ts)}</span> ${sessTag}<span style="color:#38bdf8; font-weight:600;">${escapeHtml(e.name)}</span> <code style="color:#f8fafc;">${escapeHtml(e.cmd)}</code></div>`
                    + outBlock
                    + `</div>`;
            }).join('');
            box.innerHTML = html;
            box.scrollTop = box.scrollHeight;
        }

        window.HermesAgentLiveTerm = {
            appendStart(meta) {
                if (!meta) return;
                const cmd = extractAgentLiveCommand(meta.name, meta.argsSummary);
                // Audit LOW-1: Doppelte Start-Events (tool_call + tool.start) per callId deduplizieren.
                if (meta.callId) {
                    for (let i = agentLiveEntries.length - 1; i >= 0; i--) {
                        if (agentLiveEntries[i].callId === meta.callId && !agentLiveEntries[i].done) {
                            if (cmd && cmd !== (meta.name || 'terminal_exec')) agentLiveEntries[i].cmd = cmd;
                            renderAgentLiveTerminal();
                            return;
                        }
                    }
                }
                const ts = new Date().toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                const entry = {
                    callId: meta.callId || null,
                    ts,
                    sessionId: meta.sessionId || null,
                    name: meta.name || 'terminal_exec',
                    cmd,
                    output: '',
                    done: false,
                };
                agentLiveEntries.push(entry);
                if (agentLiveEntries.length > 80) agentLiveEntries.splice(0, agentLiveEntries.length - 80);
                if (currentTermMode !== 'agent') agentLiveUnread++;
                updateAgentLiveBadge();
                renderAgentLiveTerminal();
            },
            appendResult(meta) {
                if (!meta) return;
                const rawOut = String(meta.output ?? '');
                const clipped = rawOut.length > 4000 ? rawOut.slice(0, 4000) + '\n… [gekürzt]' : rawOut;
                let target = null;
                if (meta.callId) {
                    for (let i = agentLiveEntries.length - 1; i >= 0; i--) {
                        if (agentLiveEntries[i].callId === meta.callId) {
                            target = agentLiveEntries[i];
                            break;
                        }
                    }
                } else {
                    // Audit LOW-1: Fallback bei fehlender callId — jüngsten offenen Eintrag mit gleichem Tool matchen.
                    for (let i = agentLiveEntries.length - 1; i >= 0; i--) {
                        const e = agentLiveEntries[i];
                        if (!e.done && e.name === (meta.name || 'terminal_exec') && (!meta.sessionId || e.sessionId === meta.sessionId)) {
                            target = e;
                            break;
                        }
                    }
                }
                if (!target) {
                    const ts = new Date().toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                    target = {
                        callId: meta.callId || null,
                        ts,
                        sessionId: meta.sessionId || null,
                        name: meta.name || 'terminal_exec',
                        cmd: meta.name || 'terminal_exec',
                        output: clipped,
                        done: true,
                    };
                    agentLiveEntries.push(target);
                    if (agentLiveEntries.length > 80) agentLiveEntries.splice(0, agentLiveEntries.length - 80);
                } else {
                    target.output = clipped;
                    target.done = true;
                }
                if (currentTermMode !== 'agent') agentLiveUnread++;
                updateAgentLiveBadge();
                renderAgentLiveTerminal();
            },
            clear() {
                agentLiveEntries.length = 0;
                agentLiveUnread = 0;
                updateAgentLiveBadge();
                renderAgentLiveTerminal();
            },
            getText() {
                return agentLiveEntries.slice(-10).map(e => {
                    const hdr = `[${e.ts}] ${e.name}: ${e.cmd}`;
                    return e.output ? `${hdr}\n${e.output}` : hdr;
                }).join('\n\n').trim();
            },
        };

        /* WP-8.2b + Audit Round-3 Issue #1: Nach SPA-Reload an laufende Gateway-Sessions anhängen
         * (Registry überlebt); `ptyRestorePromise` kapselt ausschließlich Fetch + Attach (kein
         * selbst-rekursives `ptyNewSession()` mit `ptyEnsureMetaLoaded()` -> kein Deadlock),
         * respektiert `opts.skipAutoCreate` (keine Doppel-Tabs beim Kaltstart) und setzt bei
         * Netzwerkfehler `__ptyRestoreTried` zurück. */
        async function ptyRestoreFromServer(opts) {
            const skipAuto = !!(opts && opts.skipAutoCreate);
            if (!ptyRestorePromise) {
                ptyRestorePromise = (async () => {
                    try {
                        const res = await fetch(`${API_BASE}/api/pty/sessions`);
                        if (!res.ok) throw new Error(`HTTP ${res.status}`);
                        const data = await res.json();
                        ptyApplyPlatformMeta(data);
                        for (const s of (data.sessions || [])) {
                            if (!s.exited) await ptyNewSession(s.profile, s.id, { skipMetaWait: true });
                        }
                    } catch (e) {
                        // Gateway noch nicht bereit → späteren Restore erlauben.
                        window.__ptyRestoreTried = false;
                    }
                })();
                try {
                    await ptyRestorePromise;
                } finally {
                    ptyRestorePromise = null;
                }
            } else {
                try { await ptyRestorePromise; } catch (e) {}
            }
            if (!skipAuto && ptySessions.size === 0) {
                await ptyNewSession(null, null, { skipMetaWait: true });
            }
        }

        function clearTerminal() {
            if (currentTermMode === 'agent') {
                if (window.HermesAgentLiveTerm) window.HermesAgentLiveTerm.clear();
                return;
            }
            if (currentTermMode === 'local') {
                const s = ptySessions.get(ptyActiveId);
                if (s) { try { s.term.clear(); } catch (e) {} return; }
            }
            document.getElementById("term-output").innerHTML = "[Terminal bereinigt]";
        }

        function switchTermMode(mode, opts) {
            currentTermMode = mode;
            const tabLocal = document.getElementById("tab-term-local");
            const tabAgent = document.getElementById("tab-term-agent");
            const tabRemote = document.getElementById("tab-term-remote");
            const promptLabel = document.getElementById("term-prompt-label");
            const out = document.getElementById("term-output");
            const agentOut = document.getElementById("term-agent-output");
            const ptyContainer = document.getElementById("pty-container");
            const promptRow = document.querySelector("#pane-terminal .terminal-prompt-row");

            tabLocal?.classList.toggle("active", mode === 'local');
            tabAgent?.classList.toggle("active", mode === 'agent');
            tabRemote?.classList.toggle("active", mode === 'remote');

            if (mode === 'remote') {
                if (ptyContainer) ptyContainer.style.display = "none";
                if (agentOut) agentOut.style.display = "none";
                if (out) out.style.display = "";
                if (promptRow) promptRow.style.display = "";
                const hostName = (activeRemoteSession && activeRemoteSession.target_hostname) ? activeRemoteSession.target_hostname : 'Fremd-PC';
                if (promptLabel) {
                    promptLabel.innerText = `REMOTE (${hostName}) >`;
                    promptLabel.style.color = "#10b981";
                }
                if (out) {
                    out.innerHTML += `<div style="color:#10b981; font-weight:600; margin-top:0.5rem; border-top:1px dashed #334155; padding-top:0.4rem;">🌐 Remote Terminal aktiv: Verbunden mit ${escapeHtml(hostName)}. Befehle werden direkt auf dem Ziel-PC ausgeführt.</div>`;
                    out.scrollTop = out.scrollHeight;
                }
            } else if (mode === 'agent') {
                if (ptyContainer) ptyContainer.style.display = "none";
                if (out) out.style.display = "none";
                if (promptRow) promptRow.style.display = "none";
                if (agentOut) agentOut.style.display = "";
                agentLiveUnread = 0;
                updateAgentLiveBadge();
                renderAgentLiveTerminal();
            } else {
                if (out) out.style.display = "none";
                if (agentOut) agentOut.style.display = "none";
                if (promptRow) promptRow.style.display = "none";
                if (ptyContainer) ptyContainer.style.display = "";
                if (promptLabel) {
                    promptLabel.innerText = ptyPlatformMeta.os === 'windows' ? "PS >" : "$ ";
                    promptLabel.style.color = "var(--accent)";
                }
                // WP-8.2b + Audit Round-2 Finding 3 + Round-3 Issue #1: Laufende Gateway-Sessions
                // wiederherstellen, `opts` durchreichen (kein Doppel-Tab bei `skipAutoCreate`) und
                // niemals während einer laufenden Restore-Abfrage doppelt spawnen.
                if (ptySessions.size === 0 && !window.__ptyRestoreTried && !ptyRestorePromise) {
                    window.__ptyRestoreTried = true;
                    ptyRestoreFromServer(opts).then(() => requestAnimationFrame(ptyFitActive));
                } else if (ptySessions.size === 0 && !ptyRestorePromise && !(opts && opts.skipAutoCreate)) {
                    ptyNewSession();
                } else {
                    requestAnimationFrame(ptyFitActive);
                }
            }
        }

        async function handleTermKeydown(e) {
            if (e.key === 'Enter') {
                const inp = document.getElementById("term-input");
                const cmd = inp.value.trim();
                if (!cmd) return;
                inp.value = "";

                const out = document.getElementById("term-output");

                if (currentTermMode === 'remote') {
                    const hostName = (activeRemoteSession && activeRemoteSession.target_hostname) ? activeRemoteSession.target_hostname : 'Remote';
                    out.innerHTML += `<div style="color:#10b981; margin-top:0.35rem;">REMOTE (${escapeHtml(hostName)}) &gt; ${escapeHtml(cmd)}</div>`;
                    const waitId = `wait-${Date.now()}`;
                    out.innerHTML += `<div id="${waitId}" style="color:#94a3b8; font-style:italic; font-size:0.75rem;">⏳ Führe Befehl auf Zielrechner aus...</div>`;
                    out.scrollTop = out.scrollHeight;

                    try {
                        const res = await fetch(`${API_BASE}/api/remote/exec`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ token: currentRemoteToken, cmd: cmd })
                        });
                        const data = await res.json();
                        const waitEl = document.getElementById(waitId);
                        if (waitEl) waitEl.remove();

                        if (data.ok) {
                            out.innerHTML += `<div style="color:#f8fafc; white-space:pre-wrap; font-family:monospace;">${escapeHtml(data.output || "[Befehl ohne Textausgabe beendet]")}</div>`;
                        } else {
                            out.innerHTML += `<div style="color:#ef4444; white-space:pre-wrap; font-family:monospace;">Fehler (Code ${data.code || 1}): ${escapeHtml(data.output || data.error || "Ausführung fehlgeschlagen")}</div>`;
                        }
                    } catch (err) {
                        const waitEl = document.getElementById(waitId);
                        if (waitEl) waitEl.remove();
                        out.innerHTML += `<div style="color:var(--danger);">Verbindungsfehler zum Gateway / Zielrechner: ${escapeHtml(err.message)}</div>`;
                    }
                } else {
                    out.innerHTML += `<div style="color:var(--accent); margin-top:0.35rem;">PS &gt; ${escapeHtml(cmd)}</div>`;
                    try {
                        const res = await fetch(`${API_BASE}/api/terminal/exec`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ cmd: cmd })
                        });
                        const data = await res.json();
                        out.innerHTML += `<div style="color:#f8fafc; white-space:pre-wrap;">${escapeHtml(data.output || "[Keine Ausgabe]")}</div>`;
                    } catch {
                        out.innerHTML += `<div style="color:var(--danger);">Fehler bei der Verbindung zum Terminal-Dienst.</div>`;
                    }
                }
                out.scrollTop = out.scrollHeight;
            }
        }

        /* ==========================================================================
           5. COMMAND PALETTE & MODALS
           ========================================================================== */
        const COMMANDS = [
            { id: 'view-chat', title: 'Gehe zu Chat', desc: 'Hauptkonversation und Assistent', icon: '💬', action: () => switchNav('chat') },
            { id: 'act-tab-new', title: 'Neuen Chat-Tab öffnen', desc: 'Parallele Konversation starten (Ctrl+T)', icon: '➕', action: () => createNewChatTab() },
            { id: 'act-remote', title: 'Fernunterstützung (Einmal-Token)', desc: 'Sichere Verbindung zu anderem Rechner mit Live-Audit & Not-Aus', icon: '🤝', action: () => openRemoteConnectModal() },
            { id: 'act-ssh', title: 'SSH Tunnel zu Remote Gateway', desc: 'Sichere Verbindung zu externem GPU-Server einrichten', icon: '🔒', action: () => openSshTunnelModal() },
            { id: 'act-params', title: 'Inferenz-Parameter anpassen', desc: 'Temperature, Top-P, Context Window', icon: '🎛️', action: (e) => toggleParamsPopover(e || window.event) },
            { id: 'view-cap', title: 'Gehe zu Fähigkeiten (Skills & MCP)', desc: 'Katalog installierter Werkzeuge', icon: '🧩', action: () => switchNav('capabilities') },
            { id: 'view-cap-mem', title: 'Gehe zu Gedächtnis (SOUL & MEMORY)', desc: 'Langzeitwissen und Persona bearbeiten', icon: '🧠', action: () => { switchNav('capabilities'); switchCapTab('memory'); } },
            { id: 'view-msg', title: 'Gehe zu Messaging (Bots)', desc: 'Telegram, Discord, Slack Daemons', icon: '📱', action: () => switchNav('messaging') },
            { id: 'view-art', title: 'Gehe zu Artefakte', desc: 'Generierte Berichte, Dokumente und Code', icon: '📦', action: () => switchNav('artifacts') },
            { id: 'view-cron', title: 'Gehe zu Cron-Aufgaben', desc: 'Geplante autonome Ausführungen', icon: '⏱️', action: () => switchNav('cron') },
            { id: 'view-set', title: 'Gehe zu Einstellungen', desc: 'Vollständige Konfiguration (19 Bereiche & 42 Subpages)', icon: '⚙️', action: () => switchNav('settings') },
            { id: 'layout-def', title: 'Layout: Default', desc: 'Standardansicht mit Sessions und Chat', icon: '🔲', action: () => applyPreset('default') },
            { id: 'layout-term', title: 'Layout: Terminal Deck', desc: 'Sessions + Chat + Shell Runner darunter', icon: '💻', action: () => applyPreset('terminal-deck') },
            { id: 'layout-quad', title: 'Layout: Quad Split', desc: 'Chat + Terminal + Explorer + Review', icon: '🪟', action: () => applyPreset('quad') },
            { id: 'act-scan', title: 'Lokale Inferenz-Server scannen', desc: 'Erkennt LM Studio (:1234) & Ollama (:11434)', icon: '⚡', action: () => triggerDiscovery() },
            { id: 'act-new-sess', title: 'Neue Chat-Session erstellen', desc: 'Startet eine frische Konversation', icon: '➕', action: () => createNewSession() },
            { id: 'act-fork-session', title: 'Aktiven Chat forken (verzweigen)', desc: 'Erstellt eine eigenständige Kopie der laufenden Session (/fork)', icon: '⑂', action: () => forkActiveSession() },
            { id: 'act-export-md', title: 'Aktiven Chat exportieren (Markdown)', desc: 'Speichert Verlauf inkl. Reasoning & Token-Metadaten (/export md)', icon: '📥', action: () => exportActiveSession('md') },
            { id: 'act-export-html', title: 'Aktiven Chat exportieren (HTML)', desc: 'Speichert Verlauf als eigenständige HTML-Datei (/export html)', icon: '🌐', action: () => exportActiveSession('html') },
            { id: 'act-export-json', title: 'Aktiven Chat exportieren (JSON)', desc: 'Speichert strukturierte Nachrichten & Metadaten (/export json)', icon: '🧾', action: () => exportActiveSession('json') },
            { id: 'act-compact', title: 'Session-Kontext komprimieren', desc: 'Verdichtet ältere Nachrichten (/compact)', icon: '🗜️', action: () => triggerQuickCompact() },
            { id: 'act-sec-audit', title: 'Sicherheits-Audit & Freigaben öffnen', desc: 'Persistente Patterns, DPAPI-Status & Guardrail-Logs', icon: '🛡️', action: () => { switchNav('capabilities'); switchCapTab('toolsets'); } },
            { id: 'act-db-backup', title: 'SQLite-Backup erstellen', desc: 'Konsistenter Online-Snapshot via VACUUM INTO', icon: '💾', action: () => runMaintenanceBackup() },
            { id: 'act-diag', title: 'System-Diagnose & Wartung öffnen', desc: 'DB-Metriken, CLI-Tool-Probes & Provider-Health', icon: '🩺', action: () => { switchNav('about'); loadSystemDiagnostics(); } },
            { id: 'act-reset-ph', title: 'Provider-Cooldowns zurücksetzen', desc: 'Entsperrt geöffnete Circuit-Breaker sofort', icon: '⚡', action: () => resetProviderHealth() },
            { id: 'act-shortcuts', title: 'Tastaturkürzel anzeigen', desc: 'Übersicht aller Shortcuts, Slash- & @-Befehle (Ctrl+/)', icon: '⌨️', action: () => toggleShortcutsHelpModal(true) }
        ];

        function openCommandPalette() {
            const m = document.getElementById("modal-cmd-palette");
            m.classList.add("open");
            const inp = document.getElementById("cmd-palette-search");
            inp.value = "";
            inp.focus();
            filterPalette("");
        }

        function closeCommandPalette() {
            document.getElementById("modal-cmd-palette").classList.remove("open");
        }

        function filterPalette(query) {
            const list = document.getElementById("cmd-palette-results");
            const q = query.toLowerCase().trim();

            if (!q) {
                // Zeige vorgeschlagene Schnellaktionen & häufig genutzte Einstellungen
                let html = `
                    <div style="font-size:0.68rem; font-weight:700; color:var(--accent); text-transform:uppercase; padding:0.35rem 0.6rem; letter-spacing:0.04em;">
                        💡 Vorgeschlagene Aktionen &amp; Einstellungen
                    </div>
                `;
                COMMANDS.slice(0, 8).forEach((c, idx) => {
                    html += `
                        <div class="palette-item ${idx===0 ? 'selected' : ''}" data-cmd-id="${escComposerAttr(c.id)}" data-on-click="executeCommand(this.dataset.cmdId)">
                            <div style="display:flex; align-items:center; gap:0.75rem;">
                                <span>${c.icon}</span>
                                <div>
                                    <div style="font-weight:600; color:var(--text-primary);">${c.title}</div>
                                    <div style="font-size:0.75rem; color:var(--text-secondary);">${c.desc}</div>
                                </div>
                            </div>
                            <span class="kbd-badge">Enter</span>
                        </div>
                    `;
                });
                list.innerHTML = html;
                return;
            }

            const matched = COMMANDS.filter(c => c.title.toLowerCase().includes(q) || c.desc.toLowerCase().includes(q));
            let html = "";
            matched.forEach((c, idx) => {
                html += `
                    <div class="palette-item ${idx===0 ? 'selected' : ''}" data-cmd-id="${escComposerAttr(c.id)}" data-on-click="executeCommand(this.dataset.cmdId)">
                        <div style="display:flex; align-items:center; gap:0.75rem;">
                            <span>${c.icon}</span>
                            <div>
                                <div style="font-weight:600; color:var(--text-primary);">${c.title}</div>
                                <div style="font-size:0.75rem; color:var(--text-secondary);">${c.desc}</div>
                            </div>
                        </div>
                        <span class="kbd-badge">Enter</span>
                    </div>
                `;
            });

            // Suche auch in Settings-Sektionen & Subpages
            let settingsMatches = [];
            SETTINGS_SECTIONS.forEach(sec => {
                if (sec.subpages) {
                    sec.subpages.forEach(sub => {
                        if (sec.title.toLowerCase().includes(q) || sub.title.toLowerCase().includes(q)) {
                            settingsMatches.push({ secId: sec.id, secTitle: sec.title, secIcon: sec.icon, subId: sub.id, subTitle: sub.title });
                        }
                    });
                }
            });

            if (settingsMatches.length > 0) {
                html += `
                    <div style="font-size:0.68rem; font-weight:700; color:var(--accent); text-transform:uppercase; padding:0.5rem 0.6rem 0.25rem 0.6rem; letter-spacing:0.04em; border-top:1px solid var(--border); margin-top:0.4rem;">
                        ⚙️ Passende Einstellungen (${settingsMatches.length})
                    </div>
                `;
                settingsMatches.slice(0, 5).forEach(sm => {
                    html += `
                        <div class="palette-item" data-sec-id="${escComposerAttr(sm.secId)}" data-sub-id="${escComposerAttr(sm.subId)}" data-on-click="closeCommandPalette(); switchNav('settings'); jumpToSetting(this.dataset.secId, this.dataset.subId);">
                            <div style="display:flex; align-items:center; gap:0.75rem;">
                                <span>${sm.secIcon}</span>
                                <div>
                                    <div style="font-weight:600; color:var(--text-primary);">${sm.secTitle} → ${sm.subTitle}</div>
                                    <div style="font-size:0.75rem; color:var(--text-secondary);">Einstellung öffnen</div>
                                </div>
                            </div>
                            <span class="kbd-badge">Gehe zu</span>
                        </div>
                    `;
                });
            }

            list.innerHTML = html || `<div style="padding:1rem; color:var(--text-secondary); text-align:center;">Keine passenden Befehle oder Einstellungen gefunden</div>`;
        }

        function handlePaletteKeydown(e) {
            if (e.key === 'Escape') closeCommandPalette();
            if (e.key === 'Enter') {
                const first = document.querySelector(".palette-item.selected");
                if (first) first.click();
            }
        }

        function executeCommand(id) {
            closeCommandPalette();
            const cmd = COMMANDS.find(c => c.id === id);
            if (cmd && cmd.action) cmd.action();
        }

        function matchesShortcutSpec(e, spec) {
            const parts = String(spec || '').toLowerCase().split('+').map(s => s.trim()).filter(Boolean);
            if (!parts.length) return false;
            const key = parts[parts.length - 1];
            const mods = new Set(parts.slice(0, -1));
            const needCtrl = mods.has('ctrl') || mods.has('control');
            const needShift = mods.has('shift');
            const needAlt = mods.has('alt');
            const needMeta = mods.has('meta') || mods.has('cmd') || mods.has('win');
            return !!e.ctrlKey === needCtrl && !!e.shiftKey === needShift && !!e.altKey === needAlt && !!e.metaKey === needMeta && String(e.key || '').toLowerCase() === key;
        }

        async function captureScreenToComposer() {
            if (!navigator.mediaDevices || typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
                showButterbarNotice('📷 Bildschirmaufnahme wird von dieser WebView-Umgebung nicht unterstützt.');
                return;
            }
            try {
                const stream = await navigator.mediaDevices.getDisplayMedia({ video: true });
                const track = stream.getVideoTracks()[0];
                const video = document.createElement('video');
                video.srcObject = stream;
                await video.play();
                const canvas = document.createElement('canvas');
                canvas.width = video.videoWidth || 1280;
                canvas.height = video.videoHeight || 720;
                canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);
                track.stop();
                const dataUrl = canvas.toDataURL('image/png');
                pendingAttachments.push({ name: `screenshot-${Date.now()}.png`, mime: 'image/png', dataUrl, size: dataUrl.length });
                renderAttachmentPills();
                showButterbarNotice('📸 Screenshot an den Composer angehängt.');
            } catch (err) {
                showButterbarNotice('📸 Bildschirmaufnahme abgebrochen: ' + (err && err.message ? err.message : ''));
            }
        }

        // Global Keybindings: Ctrl+K, Ctrl+T, Ctrl+W, Ctrl+`, Screenshot (keybind.screenshot)
        window.addEventListener('keydown', (e) => {
            const shotSpec = (window.__configCache && window.__configCache['keybind.screenshot']) || 'Ctrl+Shift+S';
            if (matchesShortcutSpec(e, shotSpec)) {
                e.preventDefault();
                if (window.HermesScreenLearn && typeof window.HermesScreenLearn.isOpen === 'function' && window.HermesScreenLearn.isOpen()) {
                    window.HermesScreenLearn.capturePhotoOrSnap();
                } else {
                    captureScreenToComposer();
                }
                return;
            }
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                openCommandPalette();
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
                const chatActive = document.getElementById('view-chat')?.classList.contains('active');
                if (chatActive) {
                    e.preventDefault();
                    toggleChatSearchBar(true);
                }
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 't') {
                e.preventDefault();
                createNewChatTab();
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'w') {
                e.preventDefault();
                closeChatTab(activeChatTabIndex);
            } else if ((e.ctrlKey || e.metaKey) && e.key === '`') {
                e.preventDefault();
                toggleTerminalDeck();
            } else if ((e.ctrlKey || e.metaKey) && (e.key === '/' || e.key === '?')) {
                e.preventDefault();
                toggleShortcutsHelpModal();
            } else if (e.key === 'Escape') {
                const sm = document.getElementById('modal-shortcuts-help');
                if (sm && sm.classList.contains('open')) {
                    sm.classList.remove('open');
                }
            }
        });

        /* ==========================================================================
           6. MODEL PICKER & INFERENCE PARAMS
           ========================================================================== */
        let activeProfile = 'default';
        let currentSelectedModel = '';

        let AVAILABLE_MODELS = [];

        // Cloud-Modelle werden NUR eingeblendet, wenn der zugehörige API-Schlüssel eingerichtet ist.
        const CLOUD_PROVIDER_MODELS_CATALOG = {
            DEEPSEEK_API_KEY: [
                { id: 'deepseek-chat', name: 'DeepSeek-V3 (671B MoE)', provider: 'DeepSeek AI', icon: '🐋' },
                { id: 'deepseek-reasoner', name: 'DeepSeek-R1 (CoT Reasoning)', provider: 'DeepSeek AI', icon: '🧠' }
            ],
            ANTHROPIC_API_KEY: [
                { id: 'claude-sonnet-4-20250514', name: 'Claude Sonnet 4', provider: 'Anthropic', icon: '🎭' },
                { id: 'claude-3-7-sonnet-20250219', name: 'Claude 3.7 Sonnet (Hybrid Reasoning)', provider: 'Anthropic', icon: '🎭' },
                { id: 'claude-3-5-sonnet-latest', name: 'Claude 3.5 Sonnet', provider: 'Anthropic', icon: '🎭' },
                { id: 'claude-3-5-haiku-latest', name: 'Claude 3.5 Haiku (Fast)', provider: 'Anthropic', icon: '⚡' }
            ],
            OPENAI_API_KEY: [
                { id: 'gpt-4.1', name: 'GPT-4.1 (Flagship)', provider: 'OpenAI', icon: '🟢' },
                { id: 'gpt-4o', name: 'GPT-4o (Omni)', provider: 'OpenAI', icon: '🟢' },
                { id: 'gpt-4o-mini', name: 'GPT-4o Mini', provider: 'OpenAI', icon: '🟢' },
                { id: 'o3-mini', name: 'o3-mini (Reasoning)', provider: 'OpenAI', icon: '🧠' },
                { id: 'o1', name: 'o1 High Reasoning', provider: 'OpenAI', icon: '🧠' }
            ],
            GEMINI_API_KEY: [
                { id: 'gemini-2.5-pro', name: 'Gemini 2.5 Pro', provider: 'Google Gemini', icon: '✨' },
                { id: 'gemini-2.5-flash', name: 'Gemini 2.5 Flash', provider: 'Google Gemini', icon: '✨' },
                { id: 'gemini-2.0-flash', name: 'Gemini 2.0 Flash (Multimodal)', provider: 'Google Gemini', icon: '✨' },
                { id: 'gemini-1.5-pro', name: 'Gemini 1.5 Pro (2M Context)', provider: 'Google Gemini', icon: '✨' }
            ],
            OPENROUTER_API_KEY: [
                { id: 'anthropic/claude-sonnet-4', name: 'Claude Sonnet 4 (OpenRouter)', provider: 'OpenRouter', icon: '🌐' },
                { id: 'openai/gpt-4.1', name: 'GPT-4.1 (OpenRouter)', provider: 'OpenRouter', icon: '🌐' },
                { id: 'deepseek/deepseek-r1', name: 'DeepSeek R1 (OpenRouter)', provider: 'OpenRouter', icon: '🌐' },
                { id: 'google/gemini-2.5-pro', name: 'Gemini 2.5 Pro (OpenRouter)', provider: 'OpenRouter', icon: '🌐' }
            ],
            GROQ_API_KEY: [
                { id: 'llama-3.3-70b-versatile', name: 'Llama 3.3 70B (Groq 300+ t/s)', provider: 'Groq', icon: '🚀' },
                { id: 'deepseek-r1-distill-llama-70b', name: 'DeepSeek R1 Distill 70B (Groq)', provider: 'Groq', icon: '🚀' }
            ],
            MISTRAL_API_KEY: [
                { id: 'mistral-large-latest', name: 'Mistral Large 2', provider: 'Mistral AI', icon: '🌪️' },
                { id: 'codestral-latest', name: 'Codestral 2501 (Code Engine)', provider: 'Mistral AI', icon: '💻' }
            ],
            TOGETHER_API_KEY: [
                { id: 'meta-llama/Llama-3.3-70B-Instruct-Turbo', name: 'Llama 3.3 70B Turbo (Together AI)', provider: 'Together AI', icon: '🤝' },
                { id: 'deepseek-ai/DeepSeek-R1', name: 'DeepSeek R1 (Together AI)', provider: 'Together AI', icon: '🤝' }
            ],
            XAI_API_KEY: [
                { id: 'grok-3-latest', name: 'Grok 3', provider: 'xAI', icon: '✖️' },
                { id: 'grok-2-latest', name: 'Grok 2', provider: 'xAI', icon: '✖️' }
            ]
        };

        function syncConfiguredApiModels(configs) {
            const cfg = (configs && typeof configs === 'object') ? configs : (window.__configCache || {});
            // Vorherige Katalog-Einträge entfernen, sodass deaktivierte APIs sofort verschwinden
            AVAILABLE_MODELS = AVAILABLE_MODELS.filter(m => !m.isCloudCatalog);
            for (const [keyName, models] of Object.entries(CLOUD_PROVIDER_MODELS_CATALOG)) {
                const rawVal = String(cfg[keyName] || '').trim();
                if (!rawVal) continue;
                models.forEach(entry => {
                    if (!AVAILABLE_MODELS.some(m => m.id === entry.id)) {
                        AVAILABLE_MODELS.push(Object.assign({}, entry, {
                            isCloudCatalog: true,
                            apiKeyName: keyName
                        }));
                    }
                });
            }
        }

        // Laufende vs. lokal verfügbare Modelle — live aus /api/lm-monitor & Discover
        let RUNNING_MODEL_IDS = new Set();
        let LOADED_MODEL_IDS = new Set();
        async function refreshLoadedModels() {
            try {
                const res = await fetch(`${API_BASE}/api/lm-monitor`);
                const data = await res.json();
                const mon = data.monitor || {};
                const baseUrl = mon.base_url || 'http://127.0.0.1:1234';
                const running = Array.isArray(mon.running_models)
                    ? mon.running_models.filter(x => typeof x === 'string')
                    : (Array.isArray(mon.models) ? mon.models.filter(x => typeof x === 'string') : []);
                const available = Array.isArray(mon.available_models)
                    ? mon.available_models.filter(x => typeof x === 'string')
                    : (Array.isArray(mon.models) ? mon.models.filter(x => typeof x === 'string') : []);
                const ctxMap = (mon.model_context_lengths && typeof mon.model_context_lengths === 'object')
                    ? mon.model_context_lengths
                    : {};
                if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.setModelContextMap === 'function') {
                    window.HermesStatusMetrics.setModelContextMap(ctxMap);
                }
                RUNNING_MODEL_IDS = new Set(running);
                LOADED_MODEL_IDS = new Set([...running, ...available]);
                const monitorEndpoint = `${baseUrl.replace(/\/v1$/, '')}/v1`;
                const prevIdsKey = AVAILABLE_MODELS.map(m => m.id).join('|');
                // Stale lokale Modelle dieses Monitors entfernen, falls sie nicht mehr verfügbar sind
                if (mon.online !== false && (LOADED_MODEL_IDS.size > 0 || mon.status === 'offline')) {
                    AVAILABLE_MODELS = AVAILABLE_MODELS.filter(m =>
                        m.isCloudCatalog || m.isLiveProvider || LOADED_MODEL_IDS.has(m.id) || (m.endpointUrl && m.endpointUrl !== monitorEndpoint)
                    );
                }
                // Neu geladene Modelle direkt in AVAILABLE_MODELS aufnehmen (inkl. erkannter Kontext-Kapazität)
                [...running, ...available].forEach((mId) => {
                    const prev = AVAILABLE_MODELS.find(m => m.id === mId);
                    if (!prev) {
                        registerDiscoveredModel(mId, 'Lokale Inferenz', monitorEndpoint, {
                            append: true,
                            contextInfo: ctxMap[mId] || null,
                        });
                    } else if (ctxMap[mId]) {
                        prev.contextInfo = Object.assign({}, prev.contextInfo || {}, ctxMap[mId]);
                    }
                });
                const nextIdsKey = AVAILABLE_MODELS.map(m => m.id).join('|');
                autoSyncContextToInferenceLimit(currentSelectedModel);
                syncContextControlsUi();
                if (prevIdsKey !== nextIdsKey) {
                    refreshModelUiViews();
                }
                // Picker live aktualisieren, falls offen
                if (document.getElementById("modal-model-picker")?.classList.contains("open")) {
                    filterModelPicker(document.getElementById("model-picker-search")?.value || "");
                }
            } catch (e) { /* Backend offline */ }
        }

        function setModelRefreshButtonsBusy(busy) {
            ['btn-refresh-models-settings', 'btn-refresh-models-picker'].forEach(id => {
                const btn = document.getElementById(id);
                if (!btn) return;
                btn.disabled = Boolean(busy);
                btn.textContent = busy ? '⏳ Lädt...' : '↻ Aktualisieren';
            });
        }

        async function refreshAllModels(opts) {
            const o = (opts && typeof opts === 'object') ? opts : {};
            setModelRefreshButtonsBusy(true);
            try {
                const [_, discoverRes, liveRes] = await Promise.allSettled([
                    refreshLoadedModels(),
                    fetch(`${API_BASE}/api/providers/local-inference/discover`).then(r => r.json()),
                    fetch(`${API_BASE}/api/providers/models/live`).then(r => r.json()),
                    typeof loadSavedCustomEndpoints === 'function' ? loadSavedCustomEndpoints() : Promise.resolve()
                ]);

                if (discoverRes.status === 'fulfilled' && discoverRes.value && Array.isArray(discoverRes.value.servers)) {
                    const mergedDiscoverCtx = {};
                    discoverRes.value.servers.forEach(srv => {
                        const srvName = srv.name || srv.server || 'Lokale Inferenz';
                        const srvUrl = srv.base_url || '';
                        const ctxMap = (srv.model_context_lengths && typeof srv.model_context_lengths === 'object') ? srv.model_context_lengths : {};
                        Object.assign(mergedDiscoverCtx, ctxMap);
                        (Array.isArray(srv.models) ? srv.models : []).forEach(mId => {
                            if (typeof mId === 'string' && mId.trim()) {
                                registerDiscoveredModel(mId.trim(), srvName, srvUrl, {
                                    append: true,
                                    contextInfo: ctxMap[mId] || null
                                });
                            }
                        });
                    });
                    if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.setModelContextMap === 'function') {
                        window.HermesStatusMetrics.setModelContextMap(mergedDiscoverCtx);
                    }
                    autoSyncContextToInferenceLimit(currentSelectedModel);
                    syncContextControlsUi();
                }

                // Vorherige Live-Cloud-/Endpoint-Einträge bereinigen und durch frische API-Listen ersetzen
                AVAILABLE_MODELS = AVAILABLE_MODELS.filter(m => !m.isLiveProvider);
                if (liveRes.status === 'fulfilled' && liveRes.value && Array.isArray(liveRes.value.models)) {
                    liveRes.value.models.forEach(item => {
                        const mId = String(item?.id || '').trim();
                        if (!mId) return;
                        if (!AVAILABLE_MODELS.some(m => m.id === mId)) {
                            AVAILABLE_MODELS.push({
                                id: mId,
                                name: mId,
                                provider: item.provider_label || item.provider || 'API',
                                icon: '☁️',
                                endpointUrl: item.base_url || '',
                                providerId: item.provider || '',
                                isLiveProvider: true
                            });
                        }
                    });
                }

                syncConfiguredApiModels(window.__configCache);
                syncContextControlsUi();
                refreshModelUiViews();
                if (document.getElementById("modal-model-picker")?.classList.contains("open")) {
                    filterModelPicker(document.getElementById("model-picker-search")?.value || "");
                }
                if (o.notify && typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`✓ Modellliste aktualisiert (${AVAILABLE_MODELS.length} Modelle verfügbar)`);
                }
            } catch (e) {
                if (o.notify && typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`✕ Modell-Aktualisierung fehlgeschlagen: ${e && e.message ? e.message : 'Fehler'}`);
                }
            } finally {
                setModelRefreshButtonsBusy(false);
            }
        }

        function registerDiscoveredModel(modelId, providerName, endpointUrl, opts) {
            if (!modelId) return;
            const prev = AVAILABLE_MODELS.find(m => m.id === modelId);
            const mergedCtx = (opts && opts.contextInfo) || (prev && prev.contextInfo) || null;
            const entry = {
                id: modelId,
                name: modelId,
                provider: `${providerName} (${endpointUrl || 'Lokal'})`,
                icon: (window.HermesModelPicker && window.HermesModelPicker.isEmbeddingModelId(modelId)) ? '🧩' : '⚡',
                endpointUrl: endpointUrl || (prev && prev.endpointUrl) || '',
                contextInfo: mergedCtx,
                isDiscovered: true
            };
            AVAILABLE_MODELS = AVAILABLE_MODELS.filter(m => m.id !== modelId);
            if (opts && opts.append) {
                AVAILABLE_MODELS.push(entry);
            } else {
                AVAILABLE_MODELS.unshift(entry);
            }
        }

        function openModelPickerModal() {
            document.getElementById("modal-model-picker").classList.add("open");
            filterModelPicker("");
            refreshAllModels();
        }

        function closeModelPickerModal() {
            document.getElementById("modal-model-picker").classList.remove("open");
        }

        let modelPickerQuery = "";
        let modelPickerFilterMode = "all"; // 'all' | 'fav' | 'blocked'
        function setModelPickerFilterMode(mode) {
            modelPickerFilterMode = mode || "all";
            filterModelPicker(modelPickerQuery);
        }
        function filterModelPicker(query) {
            const list = document.getElementById("model-picker-results");
            if (!list) return;
            modelPickerQuery = query || "";
            const activeModelText = (document.getElementById("active-model-name")?.innerText || currentSelectedModel || "").trim();
            const onlyLoaded = !!document.getElementById("model-picker-only-loaded")?.checked;
            const favSet = new Set(getFavoriteModelIds());
            const blockedSet = new Set(getBlockedModelIds());
            let matched = (window.HermesModelPicker && typeof window.HermesModelPicker.filterAndSortModels === 'function')
                ? window.HermesModelPicker.filterAndSortModels(AVAILABLE_MODELS, {
                    query: modelPickerQuery,
                    onlyLoaded,
                    runningIds: RUNNING_MODEL_IDS,
                    loadedIds: LOADED_MODEL_IDS,
                    activeModelId: activeModelText,
                })
                : [...AVAILABLE_MODELS];

            if (modelPickerFilterMode === 'blocked') {
                const byId = new Map(AVAILABLE_MODELS.map(m => [m.id, m]));
                const qLow = modelPickerQuery.trim().toLowerCase();
                matched = Array.from(blockedSet)
                    .map(id => byId.get(id) || { id, name: id, provider: 'Gesperrt', icon: '🔒' })
                    .filter(m => !qLow || m.id.toLowerCase().includes(qLow) || String(m.name || '').toLowerCase().includes(qLow));
            } else {
                matched = matched.filter(m => !blockedSet.has(m.id));
                if (modelPickerFilterMode === 'fav') {
                    matched = matched.filter(m => favSet.has(m.id));
                }
            }
            matched.sort((a, b) => {
                const af = favSet.has(a.id) ? 0 : 1;
                const bf = favSet.has(b.id) ? 0 : 1;
                if (af !== bf) return af - bf;
                return 0;
            });

            let html = `
                <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:0.5rem; padding:0.6rem 1rem; border-bottom:1px solid var(--border); font-size:0.78rem; color:var(--text-secondary);">
                    <label style="display:flex; align-items:center; gap:0.45rem; cursor:pointer;">
                        <input type="checkbox" id="model-picker-only-loaded" ${onlyLoaded ? 'checked' : ''} data-on-change="filterModelPicker(modelPickerQuery)">
                        Nur verfügbare (aktuell geladene)
                    </label>
                    <div style="display:flex; gap:0.35rem;">
                        <button type="button" class="model-sugg-tab ${modelPickerFilterMode === 'all' ? 'active' : ''}" data-on-click="setModelPickerFilterMode('all')">Alle</button>
                        <button type="button" class="model-sugg-tab ${modelPickerFilterMode === 'fav' ? 'active' : ''}" data-on-click="setModelPickerFilterMode('fav')">⭐ Favoriten (${favSet.size})</button>
                        <button type="button" class="model-sugg-tab ${modelPickerFilterMode === 'blocked' ? 'active' : ''}" data-on-click="setModelPickerFilterMode('blocked')">🔒 Gesperrt (${blockedSet.size})</button>
                    </div>
                </div>
            `;
            matched.forEach(m => {
                const isActive = m.id === activeModelText || m.name === activeModelText;
                const isRunning = RUNNING_MODEL_IDS.has(m.id);
                const isLocal = LOADED_MODEL_IDS.has(m.id) || !!m.isDiscovered;
                const isEmb = window.HermesModelPicker ? window.HermesModelPicker.isEmbeddingModelId(m.id) : /embed|rerank/i.test(m.id);
                const isFav = favSet.has(m.id);
                const isBlocked = blockedSet.has(m.id);
                const ctxInfo = getDetectedModelContextInfo(m.id);
                const capMeta = [];
                if (ctxInfo && ctxInfo.loaded_context_length) capMeta.push(`Geladen: ${formatCtxBadge(ctxInfo.loaded_context_length)}`);
                if (ctxInfo && ctxInfo.max_context_length) capMeta.push(`Max: ${formatCtxBadge(ctxInfo.max_context_length)}`);
                const capSuffix = capMeta.length ? ` · ${capMeta.join(' / ')}` : '';
                const safeModelId = escComposerAttr(m.id);
                const safeModelName = escComposerAttr(m.name);
                html += `
                    <div class="palette-item ${isActive ? 'selected' : ''}" data-model-id="${safeModelId}" data-model-name="${safeModelName}" data-on-click="selectModel(this.dataset.modelId, this.dataset.modelName)">
                        <div style="display:flex; align-items:center; gap:0.75rem;">
                            <span>${m.icon}</span>
                            <div>
                                <div style="font-weight:600; color:var(--text-primary); display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">
                                    <span>${isFav ? '⭐ ' : ''}${escapeHtml(m.name)}</span>
                                    ${isRunning ? '<span style="font-size:0.62rem; color:#10b981; background:rgba(16,185,129,0.18); border:1px solid rgba(16,185,129,0.45); padding:1px 6px; border-radius:3px; font-weight:700;">🟢 Läuft</span>' : ''}
                                    ${!isRunning && isLocal ? `<span style="font-size:0.62rem; color:${isEmb ? '#94a3b8' : '#38bdf8'}; background:rgba(56,189,248,0.12); border:1px solid rgba(56,189,248,0.28); padding:1px 5px; border-radius:3px;">${isEmb ? '🧩 Embedding' : '⚡ Lokal bereit'}</span>` : ''}
                                    ${isBlocked ? '<span style="font-size:0.62rem; color:#f87171; background:rgba(239,68,68,0.12); border:1px solid rgba(239,68,68,0.35); padding:1px 5px; border-radius:3px;">🔒 Gesperrt</span>' : ''}
                                </div>
                                <div style="font-size:0.75rem; color:var(--text-secondary);">${escapeHtml(m.provider + capSuffix)}</div>
                            </div>
                        </div>
                        <div style="display:flex; align-items:center; gap:0.35rem;">
                            <button type="button" class="model-picker-act-btn ${isFav ? 'fav-on' : ''}" title="${isFav ? 'Aus Favoriten entfernen' : 'Als Favorit markieren'}" data-model-id="${safeModelId}" data-on-click="event.stopPropagation(); toggleFavoriteModel(this.dataset.modelId)">${isFav ? '⭐' : '☆'}</button>
                            <button type="button" class="model-picker-act-btn ${isBlocked ? 'lock-on' : ''}" title="${isBlocked ? 'Modell wieder freigeben' : 'Modell sperren'}" data-model-id="${safeModelId}" data-on-click="event.stopPropagation(); toggleBlockedModel(this.dataset.modelId)">${isBlocked ? '🔓' : '🔒'}</button>
                            <span class="badge-status" style="font-size:0.7rem; ${isActive ? 'background:#10b981; color:#041019; font-weight:700;' : ''}">
                                ${isActive ? '✓ Aktiv' : 'Wählen'}
                            </span>
                        </div>
                    </div>
                `;
            });
            if (matched.length === 0) {
                html += `<div style="padding:1rem; color:var(--text-secondary); text-align:center;">Keine passenden Modelle gefunden</div>`;
            }
            list.innerHTML = html;
        }

        function selectModel(id, name) {
            currentSelectedModel = id;
            delete window.__composerModelBaseLabel;
            window.__configCache = window.__configCache || {};
            window.__configCache['model'] = id;
            window.__configCache['model.default'] = id;
            const curTab = typeof chatTabs !== 'undefined' ? chatTabs[activeChatTabIndex] : null;
            if (curTab) {
                curTab.model = id;
                if (curTab.sessionId) {
                    fetch(`${API_BASE}/api/sessions/${encodeURIComponent(curTab.sessionId)}/model`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ model: id })
                    }).catch(() => {});
                }
            }
            const activeModelEl = document.getElementById("active-model-name");
            if (activeModelEl) activeModelEl.innerText = name;
            const compModelEl = document.getElementById("composer-model-pill-name");
            if (compModelEl) {
                compModelEl.innerText = name.length > 25 ? name.slice(0, 25) + '...' : name;
                compModelEl.title = name;
            }
            closeModelPickerModal();
            saveConfigField('model', id);
            autoSyncContextToInferenceLimit(id);
            syncContextControlsUi();
            if (typeof updateHeaderResponsiveLayout === 'function') updateHeaderResponsiveLayout();

            const found = AVAILABLE_MODELS.find(m => m.id === id);
            if (found && found.endpointUrl) {
                saveConfigField('custom.endpoint.url', found.endpointUrl);
                showButterbarNotice(`✔ Modell gewechselt zu: ${name} (${found.provider})`);
            } else {
                showButterbarNotice(`✔ Modell gewechselt zu: ${name}`);
            }
        }

        function toggleParamsPopover(e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            closeAllHeaderMenus("popover-params");
            const el = document.getElementById("popover-params");
            if (el) {
                syncContextControlsUi();
                el.classList.toggle("open");
            }
        }

        function toggleReasoningMenu(e) {
            if (e) e.stopPropagation();
            closeAllHeaderMenus("composer-reasoning-menu");
            const menu = document.getElementById("composer-reasoning-menu");
            if (menu) menu.classList.toggle("open");
        }

        function selectReasoningEffort(level) {
            const menu = document.getElementById("composer-reasoning-menu");
            if (menu) menu.classList.remove("open");
            updateParam('reasoning', level);
        }

        function formatCtxBadge(tokens) {
            const n = Math.max(0, Math.round(Number(tokens) || 0));
            if (n <= 0) return '—';
            if (n >= 1048576) {
                return (n / 1048576).toFixed(2).replace(/\.?0+$/, '') + 'M';
            }
            return Math.round(n / 1024) + 'k';
        }

        function getDetectedModelContextInfo(modelId) {
            const id = String(modelId || currentSelectedModel || '').trim();
            if (!id) return null;
            if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.getModelContextInfo === 'function') {
                const live = window.HermesStatusMetrics.getModelContextInfo(id);
                if (live && (live.max_context_length || live.loaded_context_length)) return live;
            }
            const m = (typeof AVAILABLE_MODELS !== 'undefined') ? AVAILABLE_MODELS.find(x => x.id === id) : null;
            return (m && m.contextInfo) ? m.contextInfo : null;
        }

        let __lastAutoSyncedCtxKey = '';

        const MAX_REPORTED_CTX_TOKENS = 16777216;
        function normalizeReportedCtx(raw) {
            const n = Math.round(Number(raw || 0));
            if (!Number.isFinite(n) || n < 256 || n > MAX_REPORTED_CTX_TOKENS) return 0;
            return n;
        }

        function getEffectiveInferenceContextLimits(modelId) {
            const info = getDetectedModelContextInfo(modelId);
            const loadedMax = info ? normalizeReportedCtx(info.loaded_context_length) : 0;
            const modelMax = info ? normalizeReportedCtx(info.max_context_length) : 0;
            // v0.5.18: Das aktuell von der Inferenz geladene Limit (z. B. LM Studio / Ollama / llama.cpp / vLLM)
            // hat stets Vorrang vor dem theoretischen Trainings-Maximum, um VRAM-Überläufe zu vermeiden.
            const effectiveMax = loadedMax > 0 ? loadedMax : modelMax;
            return { loadedMax, modelMax, effectiveMax };
        }

        function isAutoContextWindowEnabled(cfg) {
            const c = cfg || window.__configCache || {};
            const raw = c['model.auto_context_window'];
            return raw === undefined ? true : (raw !== 'false' && raw !== false && raw !== '0');
        }

        function autoSyncContextToInferenceLimit(modelId, opts) {
            const cfg = window.__configCache || {};
            const o = (opts && typeof opts === 'object') ? opts : {};
            const id = String(modelId || currentSelectedModel || '').trim();
            if (!id) return false;
            const { effectiveMax } = getEffectiveInferenceContextLimits(id);
            if (effectiveMax <= 0) return false;

            const autoOn = isAutoContextWindowEnabled(cfg);
            const targetCtx = Math.max(256, effectiveMax);
            const curCfgCtx = Math.round(Number(cfg['model_context_length'] || cfg['compression.context_length'] || cfg['agent.ctx'] || 0));
            const syncKey = `${id}@${targetCtx}`;
            const needsClamp = curCfgCtx > targetCtx;
            const needsAutoAlign = autoOn && (o.force || __lastAutoSyncedCtxKey !== syncKey) && curCfgCtx !== targetCtx;
            if (!needsClamp && !needsAutoAlign) {
                __lastAutoSyncedCtxKey = syncKey;
                return false;
            }
            __lastAutoSyncedCtxKey = syncKey;
            const syncRaw = cfg['agent.max_tokens_sync_context'];
            const isMaxSynced = syncRaw === undefined ? true : (syncRaw !== 'false' && syncRaw !== false && syncRaw !== '0');
            cfg['compression.context_length'] = String(targetCtx);
            cfg['model_context_length'] = String(targetCtx);
            cfg['agent.ctx'] = String(targetCtx);
            if (isMaxSynced) cfg['agent.max_tokens'] = String(targetCtx);
            if (typeof saveConfigField === 'function') {
                saveConfigField('compression.context_length', String(targetCtx), { silent: true });
                saveConfigField('model_context_length', String(targetCtx), { silent: true });
                saveConfigField('agent.ctx', String(targetCtx), { silent: true });
                if (isMaxSynced) {
                    saveConfigField('agent.max_tokens', String(targetCtx), { silent: true });
                }
            }
            return true;
        }

        function syncContextControlsUi(explicitCtxVal) {
            const cfg = window.__configCache || {};
            const { loadedMax, modelMax, effectiveMax } = getEffectiveInferenceContextLimits(currentSelectedModel);
            const fallbackCtx = effectiveMax || 32768;
            const rawCfgCtx = Number(cfg['model_context_length'] ?? cfg['compression.context_length'] ?? cfg['agent.ctx'] ?? 0);
            let ctxVal = Math.max(1024, Math.round(Number(explicitCtxVal || (rawCfgCtx > 0 ? rawCfgCtx : fallbackCtx))));
            if (effectiveMax > 0 && ctxVal > effectiveMax) {
                ctxVal = effectiveMax;
            }

            const cEl = document.getElementById('param-input-ctx');
            const cNum = document.getElementById('param-number-ctx');
            const cLbl = document.getElementById('lbl-ctx');
            const mLbl = document.getElementById('lbl-ctx-model-max');
            const maxBtn = document.getElementById('btn-ctx-model-max');

            // v0.5.18: Slider- & Input-Maximum dynamisch an das echte Inferenz-Limit binden (kein 1M-Zwang).
            const sliderMax = effectiveMax > 0 ? effectiveMax : Math.max(1048576, ctxVal);
            const numMax = effectiveMax > 0 ? effectiveMax : Math.max(2097152, sliderMax);
            const sliderMin = Math.min(4096, sliderMax);
            if (cEl) {
                cEl.min = String(sliderMin);
                cEl.max = String(sliderMax);
                cEl.value = String(Math.min(ctxVal, sliderMax));
            }
            if (cNum) {
                cNum.max = String(numMax);
                cNum.value = String(ctxVal);
            }
            if (cLbl) cLbl.innerText = formatCtxBadge(ctxVal);
            if (mLbl) {
                if (effectiveMax > 0) {
                    mLbl.innerText = (loadedMax > 0 && modelMax > 0 && loadedMax !== modelMax)
                        ? `(Inferenz-Limit: ${formatCtxBadge(loadedMax)} · Modell-Max: ${formatCtxBadge(modelMax)})`
                        : (loadedMax > 0
                            ? `(Inferenz-Limit: ${formatCtxBadge(loadedMax)})`
                            : `(Modell-Max: ${formatCtxBadge(modelMax)})`);
                } else {
                    mLbl.innerText = '';
                }
            }
            if (maxBtn) {
                maxBtn.innerText = effectiveMax > 0 ? `⚡ Limit: ${formatCtxBadge(effectiveMax)}` : '⚡ Modell-Max';
                maxBtn.title = effectiveMax > 0
                    ? `Auf aktives Inferenz-Maximum (${effectiveMax.toLocaleString()} Tokens) setzen`
                    : 'Maximales Context Window des aktiven Modells übernehmen';
            }
            // Preset-Buttons oberhalb des aktiven Inferenz-Limits sauber ausblenden (und 8k/16k bei kleinem Limit einblenden)
            const ctxPresetsWrap = document.getElementById('param-ctx-presets');
            if (ctxPresetsWrap) {
                ctxPresetsWrap.querySelectorAll('button[data-ctx-preset]').forEach(btn => {
                    const pVal = Number(btn.dataset.ctxPreset || 0);
                    if (effectiveMax > 0) {
                        const showSmall = (pVal < 32768) ? (effectiveMax < 65536 && pVal <= effectiveMax) : (pVal <= effectiveMax);
                        btn.style.display = showSmall ? '' : 'none';
                    } else {
                        btn.style.display = pVal >= 32768 ? '' : 'none';
                    }
                });
            }
            const syncRaw = cfg['agent.max_tokens_sync_context'];
            const isMaxSynced = syncRaw === undefined ? true : (syncRaw !== 'false' && syncRaw !== false && syncRaw !== '0');
            const rawExplicitMax = Number(cfg['agent.max_tokens'] || 0);
            let maxTokensVal = isMaxSynced
                ? ctxVal
                : (rawExplicitMax >= 256 ? Math.round(rawExplicitMax) : ctxVal);
            if (effectiveMax > 0 && maxTokensVal > effectiveMax) {
                maxTokensVal = effectiveMax;
            }
            const mtSlider = document.getElementById('param-input-max-tokens');
            const mtNum = document.getElementById('param-number-max-tokens');
            const mtLbl = document.getElementById('lbl-max-tokens');
            const mtSyncChk = document.getElementById('param-sync-max-tokens');
            const mtSliderMax = effectiveMax > 0 ? effectiveMax : Math.max(sliderMax, maxTokensVal);
            const mtNumMax = effectiveMax > 0 ? effectiveMax : Math.max(2097152, mtSliderMax);
            if (mtSyncChk) mtSyncChk.checked = isMaxSynced;
            if (mtSlider) {
                mtSlider.max = String(mtSliderMax);
                mtSlider.value = String(Math.min(maxTokensVal, mtSliderMax));
            }
            if (mtNum) {
                mtNum.max = String(mtNumMax);
                mtNum.value = String(maxTokensVal);
            }
            if (mtLbl) mtLbl.innerText = formatCtxBadge(maxTokensVal);
            syncMaxActiveControlsUi(undefined, sliderMax);

            // Offene Settings-Inputs synchron auf das aktive Inferenz-Limit deckeln (bzw. bei unbekanntem Limit zurücksetzen)
            ['compression.context_length', 'model_context_length', 'agent.max_tokens', 'compression.max_active_tokens'].forEach(key => {
                const inp = document.querySelector(`input[data-config-key="${key}"]`);
                if (inp) inp.max = String(effectiveMax > 0 ? effectiveMax : 2097152);
            });

            const curTab = typeof chatTabs !== 'undefined' ? chatTabs[activeChatTabIndex] : null;
            if (window.HermesStatusMetrics) {
                window.HermesStatusMetrics.refreshContextMeter(ctxVal, curTab ? curTab.messages : [], curTab ? curTab.sessionId : null, document);
            }
        }

        function toggleMaxTokensContextSync(checked) {
            const syncOn = !!checked;
            saveConfigField('agent.max_tokens_sync_context', syncOn ? 'true' : 'false', { silent: true });
            if (syncOn) {
                const cNum = document.getElementById('param-number-ctx');
                const ctxVal = Math.max(1024, Math.round(Number(cNum?.value || (window.__configCache && window.__configCache['compression.context_length']) || 32768)));
                saveConfigField('agent.max_tokens', String(ctxVal), { silent: true });
                showButterbarNotice(`🔗 max_tokens an Kontextlänge gekoppelt (${formatCtxBadge(ctxVal)})`);
            } else {
                showButterbarNotice('🔓 max_tokens manuell parametrisierbar');
            }
            syncContextControlsUi();
        }

        function syncMaxActiveControlsUi(explicitVal, minSliderMax) {
            const cfg = window.__configCache || {};
            const { effectiveMax } = getEffectiveInferenceContextLimits(currentSelectedModel);
            const rawVal = explicitVal !== undefined ? explicitVal : (cfg['compression.max_active_tokens'] ?? 0);
            let ma = Math.max(0, Math.round(Number(rawVal) || 0));
            const maSliderMax = effectiveMax > 0
                ? effectiveMax
                : Math.max(1048576, Number(minSliderMax || 0), ma);
            if (effectiveMax > 0 && ma > effectiveMax) {
                ma = effectiveMax;
            }
            const sliderEl = document.getElementById('param-input-max-active');
            const numEl = document.getElementById('param-number-max-active');
            const lblEl = document.getElementById('lbl-max-active');
            if (sliderEl) {
                sliderEl.max = String(maSliderMax);
                sliderEl.value = String(ma);
            }
            if (numEl) {
                numEl.max = String(effectiveMax > 0 ? effectiveMax : Math.max(2097152, maSliderMax));
                numEl.value = String(ma);
            }
            if (lblEl) {
                lblEl.innerText = ma > 0 ? formatCtxBadge(ma) : 'Aus';
            }
            const maPresetsWrap = document.getElementById('param-max-active-presets');
            if (maPresetsWrap) {
                maPresetsWrap.querySelectorAll('button[data-ma-preset]').forEach(btn => {
                    const pVal = Number(btn.dataset.maPreset || 0);
                    if (pVal === 0) {
                        btn.style.display = '';
                    } else if (effectiveMax > 0) {
                        const show = (pVal === 32768) ? (effectiveMax <= 65536 && pVal <= effectiveMax) : (pVal <= effectiveMax);
                        btn.style.display = show ? '' : 'none';
                    } else {
                        btn.style.display = pVal >= 65536 ? '' : 'none';
                    }
                });
            }
        }

        function applyActiveModelMaxContext() {
            const { loadedMax, modelMax, effectiveMax } = getEffectiveInferenceContextLimits(currentSelectedModel);
            if (effectiveMax > 0) {
                updateParam('ctx', effectiveMax);
                const extra = (loadedMax > 0 && modelMax > 0 && loadedMax !== modelMax)
                    ? ` (geladenes Inferenz-Limit; Modell-Max: ${formatCtxBadge(modelMax)})`
                    : '';
                showButterbarNotice(`✔ Context Window auf Inferenz-Limit gesetzt: ${formatCtxBadge(effectiveMax)} (${effectiveMax.toLocaleString()} Tokens)${extra}`);
            } else {
                const sliderMax = Number(document.getElementById('param-input-ctx')?.max || 1048576);
                updateParam('ctx', sliderMax);
                showButterbarNotice(`⚡ Kein explizites Inferenz-Limit gemeldet — auf ${formatCtxBadge(sliderMax)} gesetzt`);
            }
        }

        function syncParamPopoverFromConfig(cfg) {
            const c = cfg || {};
            const tempVal = Number(c['agent.temperature'] ?? c['agent.temp'] ?? 0.20);
            const toppVal = Number(c['agent.top_p'] ?? c['agent.topp'] ?? 0.95);
            const ctxVal = Number(c['model_context_length'] ?? c['compression.context_length'] ?? c['agent.ctx'] ?? 0);
            const reasVal = String(c['agent.reasoning_effort'] ?? c['agent.reasoning'] ?? 'medium').toLowerCase();

            const tEl = document.getElementById('param-input-temp');
            const tLbl = document.getElementById('lbl-temp');
            if (!Number.isNaN(tempVal)) {
                if (tEl) tEl.value = String(tempVal);
                if (tLbl) tLbl.innerText = tempVal.toFixed(2);
            }
            const pEl = document.getElementById('param-input-topp');
            const pLbl = document.getElementById('lbl-topp');
            if (!Number.isNaN(toppVal)) {
                if (pEl) pEl.value = String(toppVal);
                if (pLbl) pLbl.innerText = toppVal.toFixed(2);
            }
            const grpRaw = c['display.group_tool_calls'];
            const grpTools = grpRaw === undefined ? true : (grpRaw === true || grpRaw === 'true');
            syncToolGroupToggle(grpTools);
            syncContextControlsUi(ctxVal > 0 ? ctxVal : undefined);
            syncReasoningPill(reasVal);

            // KV-Cache & Prompt-Caching Controls im Parameter-Popover synchronisieren
            const ma = Math.max(0, Number(c['compression.max_active_tokens'] ?? 0) || 0);
            syncMaxActiveControlsUi(ma);
            const kvSlotsEl = document.getElementById('param-number-kv-slots');
            if (kvSlotsEl) {
                const sl = Math.max(1, Math.min(16, Number(c['agent.kv_slots'] ?? 1) || 1));
                kvSlotsEl.value = String(sl);
            }
            const echoEl = document.getElementById('param-select-reasoning-echo');
            if (echoEl) {
                const ev = String(c['agent.reasoning_echo'] ?? 'auto').trim().toLowerCase();
                echoEl.value = (ev === 'true' || ev === '1') ? 'true' : ((ev === 'false' || ev === '0') ? 'false' : 'auto');
            }
            const freezeEl = document.getElementById('param-toggle-freeze-prompt');
            if (freezeEl) {
                const fv = c['agent.freeze_session_system_prompt'];
                freezeEl.checked = fv === undefined ? true : (fv !== 'false' && fv !== false && fv !== '0');
            }
        }

        function syncToolGroupToggle(val) {
            const enabled = val === undefined ? true : (val === true || val === 'true');
            const chk = document.getElementById('param-toggle-tool-group');
            if (chk) chk.checked = enabled;
        }

        function updateParam(param, val) {
            const keyMap = {
                temp: 'agent.temperature',
                topp: 'agent.top_p',
                ctx: 'compression.context_length',
                max_tokens: 'agent.max_tokens',
                reasoning: 'agent.reasoning_effort',
                group_tool_calls: 'display.group_tool_calls',
                max_active_tokens: 'compression.max_active_tokens',
                kv_slots: 'agent.kv_slots',
                reasoning_echo: 'agent.reasoning_echo',
                freeze_prompt: 'agent.freeze_session_system_prompt',
            };
            const targetKey = keyMap[param] || `agent.${param}`;
            if (param === 'temp') {
                const lbl = document.getElementById("lbl-temp");
                if (lbl) lbl.innerText = Number(val).toFixed(2);
                saveConfigField(targetKey, String(val));
            } else if (param === 'topp') {
                const lbl = document.getElementById("lbl-topp");
                if (lbl) lbl.innerText = Number(val).toFixed(2);
                saveConfigField(targetKey, String(val));
            } else if (param === 'ctx') {
                const { effectiveMax } = getEffectiveInferenceContextLimits(currentSelectedModel);
                let parsed = Math.max(1024, Math.round(Number(val) || 32768));
                if (effectiveMax > 0 && parsed > effectiveMax) {
                    parsed = effectiveMax;
                }
                const cfg = window.__configCache || {};
                const syncRaw = cfg['agent.max_tokens_sync_context'];
                const isMaxSynced = syncRaw === undefined ? true : (syncRaw !== 'false' && syncRaw !== false && syncRaw !== '0');
                saveConfigField('compression.context_length', String(parsed));
                saveConfigField('model_context_length', String(parsed), { silent: true });
                saveConfigField('agent.ctx', String(parsed), { silent: true });
                if (isMaxSynced) {
                    saveConfigField('agent.max_tokens', String(parsed), { silent: true });
                }
                syncContextControlsUi(parsed);
            } else if (param === 'max_tokens') {
                const { effectiveMax } = getEffectiveInferenceContextLimits(currentSelectedModel);
                let parsed = Math.max(256, Math.round(Number(val) || 32768));
                if (effectiveMax > 0 && parsed > effectiveMax) {
                    parsed = effectiveMax;
                }
                saveConfigField('agent.max_tokens_sync_context', 'false', { silent: true });
                saveConfigField('agent.max_tokens', String(parsed));
                syncContextControlsUi();
            } else if (param === 'group_tool_calls') {
                const boolVal = val === true || val === 'true';
                saveConfigField('display.group_tool_calls', boolVal);
            } else if (param === 'max_active_tokens') {
                const { effectiveMax } = getEffectiveInferenceContextLimits(currentSelectedModel);
                let parsed = Math.max(0, Math.round(Number(val) || 0));
                if (effectiveMax > 0 && parsed > effectiveMax) {
                    parsed = effectiveMax;
                }
                syncMaxActiveControlsUi(parsed);
                saveConfigField('compression.max_active_tokens', String(parsed));
            } else if (param === 'kv_slots') {
                const parsed = Math.max(1, Math.min(16, Math.round(Number(val) || 1)));
                const inp = document.getElementById('param-number-kv-slots');
                if (inp) inp.value = String(parsed);
                saveConfigField('agent.kv_slots', String(parsed));
            } else if (param === 'freeze_prompt') {
                const boolVal = val === true || val === 'true';
                saveConfigField('agent.freeze_session_system_prompt', boolVal ? 'true' : 'false');
            } else if (param === 'reasoning_echo') {
                const clean = ['auto', 'true', 'false'].includes(String(val)) ? String(val) : 'auto';
                saveConfigField('agent.reasoning_echo', clean);
            } else {
                saveConfigField(targetKey, String(val));
            }
        }

        async function applyKvCacheOptimalPreset() {
            const cfg = window.__configCache || {};
            const curCap = Number(cfg['compression.max_active_tokens'] ?? 0);
            const hasExplicitCap = Number.isFinite(curCap) && curCap > 0;
            const nextCap = hasExplicitCap ? String(Math.round(curCap)) : '0';
            const capLabel = hasExplicitCap
                ? `${formatCtxBadge(curCap)} VRAM-Deckel beibehalten`
                : 'VRAM-Deckel Aus (Standard)';
            const updates = [
                ['agent.freeze_session_system_prompt', 'true'],
                ['agent.kv_cache_affinity', 'true'],
                ['agent.reasoning_echo', 'auto'],
                ['compression.enabled', 'true'],
                ['compression.mode', 'fazit'],
                ['compression.max_active_tokens', nextCap],
            ];
            for (const [k, v] of updates) {
                await saveConfigField(k, v, { silent: true });
            }
            syncParamPopoverFromConfig(window.__configCache || {});
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`⚡ KV-Cache Optimal aktiviert: System-Freeze, Affinität, Reasoning-Echo (auto), Fazit-Compaction & ${capLabel}.`);
            }
        }
        window.applyKvCacheOptimalPreset = applyKvCacheOptimalPreset;

        /* ==========================================================================
           7. THEMES ENGINE (22 PRESETS: 8 HELL / 14 DUNKEL & DARK/LIGHT/SYSTEM)
           ========================================================================== */
        const THEMES = {
            light: {
                mode: 'light',
                name: 'Clean Slate Light (Hell)',
                desc: 'Heller, augenfreundlicher Arbeitsmodus mit klaren Kontrasten.',
                vars: { '--bg-main': '#f8fafc', '--bg-sidebar': '#f1f5f9', '--bg-card': '#ffffff', '--bg-input': '#ffffff', '--bg-rail': '#e2e8f0', '--border': '#cbd5e1', '--accent': '#0284c7', '--accent-hover': '#0369a1', '--accent-dim': 'rgba(2, 132, 199, 0.12)', '--text-primary': '#0f172a', '--text-secondary': '#475569' }
            },
            paper: {
                mode: 'light',
                name: 'Warm Paper (Papier)',
                desc: 'Sanftes, augenfreundliches Buchpapier mit warmem Bernstein-Akzent.',
                vars: { '--bg-main': '#faf8f5', '--bg-sidebar': '#f3efe8', '--bg-card': '#ffffff', '--bg-input': '#ffffff', '--bg-rail': '#e9e3d8', '--border': '#d6cfc2', '--accent': '#b45309', '--accent-hover': '#92400e', '--accent-dim': 'rgba(180, 83, 9, 0.12)', '--text-primary': '#292524', '--text-secondary': '#57534e' }
            },
            'github-light': {
                mode: 'light',
                name: 'GitHub Light',
                desc: 'Kristallklares Entwickler-Hell mit klassischem GitHub-Blau.',
                vars: { '--bg-main': '#ffffff', '--bg-sidebar': '#f6f8fa', '--bg-card': '#ffffff', '--bg-input': '#f6f8fa', '--bg-rail': '#eaeef2', '--border': '#d0d7de', '--accent': '#0969da', '--accent-hover': '#0550ae', '--accent-dim': 'rgba(9, 105, 218, 0.12)', '--text-primary': '#1f2328', '--text-secondary': '#59636e' }
            },
            'solarized-light': {
                mode: 'light',
                name: 'Solarized Light',
                desc: 'Klassisches Creme-Farbschema mit ruhigem Petrol-Cyan.',
                vars: { '--bg-main': '#fdf6e3', '--bg-sidebar': '#eee8d5', '--bg-card': '#fffdf7', '--bg-input': '#fffdf7', '--bg-rail': '#e4dec9', '--border': '#d3cbb7', '--accent': '#2aa198', '--accent-hover': '#268bd2', '--accent-dim': 'rgba(42, 161, 152, 0.14)', '--text-primary': '#073642', '--text-secondary': '#586e75' }
            },
            'catppuccin-latte': {
                mode: 'light',
                name: 'Catppuccin Latte',
                desc: 'Sanfte Pastell-Helligkeit mit elegantem Lavendel-Akzent.',
                vars: { '--bg-main': '#eff1f5', '--bg-sidebar': '#e6e9ef', '--bg-card': '#ffffff', '--bg-input': '#ffffff', '--bg-rail': '#dce0e8', '--border': '#ccd0da', '--accent': '#8839ef', '--accent-hover': '#7287fd', '--accent-dim': 'rgba(136, 57, 239, 0.12)', '--text-primary': '#4c4f69', '--text-secondary': '#6c6f85' }
            },
            'nord-light': {
                mode: 'light',
                name: 'Nord Snow Storm',
                desc: 'Skandinavisches Polarweiß mit kühlem Frostblau.',
                vars: { '--bg-main': '#eceff4', '--bg-sidebar': '#e5e9f0', '--bg-card': '#f8fafc', '--bg-input': '#ffffff', '--bg-rail': '#d8dee9', '--border': '#cbd3e0', '--accent': '#5e81ac', '--accent-hover': '#4c6c94', '--accent-dim': 'rgba(94, 129, 172, 0.14)', '--text-primary': '#2e3440', '--text-secondary': '#4c566a' }
            },
            'everforest-light': {
                mode: 'light',
                name: 'Everforest Light',
                desc: 'Natürliches Pergament mit beruhigendem Salbeigrün.',
                vars: { '--bg-main': '#f8f5e4', '--bg-sidebar': '#efebd4', '--bg-card': '#fffdf5', '--bg-input': '#fffdf5', '--bg-rail': '#e6e0c8', '--border': '#d5ceba', '--accent': '#3f8f5c', '--accent-hover': '#2f7448', '--accent-dim': 'rgba(63, 143, 92, 0.14)', '--text-primary': '#3c474d', '--text-secondary': '#6c7a74' }
            },
            'rose-pine-dawn': {
                mode: 'light',
                name: 'Rosé Pine Dawn',
                desc: 'Zartes Sand- & Rosenholz-Farbschema mit warmem Rosé-Akzent.',
                vars: { '--bg-main': '#faf4ed', '--bg-sidebar': '#f2e9e1', '--bg-card': '#fffaf3', '--bg-input': '#fffaf3', '--bg-rail': '#e8ddd4', '--border': '#dfd3c9', '--accent': '#b4637a', '--accent-hover': '#90495d', '--accent-dim': 'rgba(180, 99, 122, 0.14)', '--text-primary': '#575279', '--text-secondary': '#797593' }
            },
            rusty: {
                mode: 'dark',
                name: 'Rusty Electric (Standard)',
                desc: 'Dunkler Schiefer mit elektrisierendem Cyan-Akzent.',
                vars: { '--bg-main': '#0b0f19', '--bg-sidebar': '#0f172a', '--bg-card': '#1e293b', '--bg-input': '#111827', '--border': '#334155', '--accent': '#38bdf8', '--accent-hover': '#0ea5e9', '--accent-dim': 'rgba(56, 189, 248, 0.15)', '--text-primary': '#f8fafc', '--text-secondary': '#94a3b8' }
            },
            github: {
                mode: 'dark',
                name: 'GitHub Dark',
                desc: 'Klassisches Entwickler-Farbschema mit blauem Akzent.',
                vars: { '--bg-main': '#0d1117', '--bg-sidebar': '#161b22', '--bg-card': '#21262d', '--bg-input': '#0d1117', '--border': '#30363d', '--accent': '#58a6ff', '--accent-hover': '#1f6feb', '--accent-dim': 'rgba(88, 166, 255, 0.15)', '--text-primary': '#f0f6fc', '--text-secondary': '#8b949e' }
            },
            catppuccin: {
                mode: 'dark',
                name: 'Catppuccin Mocha',
                desc: 'Sanfte Pastellfarben mit samtigem Fliederton.',
                vars: { '--bg-main': '#1e1e2e', '--bg-sidebar': '#181825', '--bg-card': '#313244', '--bg-input': '#11111b', '--border': '#45475a', '--accent': '#cba6f7', '--accent-hover': '#b4befe', '--accent-dim': 'rgba(203, 166, 247, 0.15)', '--text-primary': '#cdd6f4', '--text-secondary': '#a6adc8' }
            },
            everforest: {
                mode: 'dark',
                name: 'Everforest Dark',
                desc: 'Beruhigende Waldtöne mit Salbeigrün-Akzent.',
                vars: { '--bg-main': '#272e33', '--bg-sidebar': '#2d353b', '--bg-card': '#343f44', '--bg-input': '#1e2326', '--border': '#414b50', '--accent': '#a7c080', '--accent-hover': '#83c092', '--accent-dim': 'rgba(167, 192, 128, 0.15)', '--text-primary': '#d3c6aa', '--text-secondary': '#9da9a0' }
            },
            solarized: {
                mode: 'dark',
                name: 'Solarized Dark',
                desc: 'Tiefes Petrolblau mit Cyan und Türkis.',
                vars: { '--bg-main': '#002b36', '--bg-sidebar': '#073642', '--bg-card': '#094756', '--bg-input': '#00212b', '--border': '#586e75', '--accent': '#2aa198', '--accent-hover': '#268bd2', '--accent-dim': 'rgba(42, 161, 152, 0.15)', '--text-primary': '#93a1a1', '--text-secondary': '#657b83' }
            },
            midnight: {
                mode: 'dark',
                name: 'OLED Midnight',
                desc: 'Tiefstes Schwarz mit königsblauem Kontrast.',
                vars: { '--bg-main': '#000000', '--bg-sidebar': '#0a0a0a', '--bg-card': '#141414', '--bg-input': '#050505', '--border': '#262626', '--accent': '#3b82f6', '--accent-hover': '#2563eb', '--accent-dim': 'rgba(59, 130, 246, 0.2)', '--text-primary': '#ffffff', '--text-secondary': '#a3a3a3' }
            },
            ember: {
                mode: 'dark',
                name: 'Ember Glow',
                desc: 'Warme Holzkohle mit lebhaftem Bernstein-Orange.',
                vars: { '--bg-main': '#181210', '--bg-sidebar': '#221a16', '--bg-card': '#2e221d', '--bg-input': '#120d0b', '--border': '#4a3830', '--accent': '#f97316', '--accent-hover': '#ea580c', '--accent-dim': 'rgba(249, 115, 22, 0.18)', '--text-primary': '#fed7aa', '--text-secondary': '#a8a29e' }
            },
            mono: {
                mode: 'dark',
                name: 'Monochrome High-Contrast',
                desc: 'Reines Weiß auf tiefem Graphitgrau.',
                vars: { '--bg-main': '#121212', '--bg-sidebar': '#1a1a1a', '--bg-card': '#242424', '--bg-input': '#0a0a0a', '--border': '#404040', '--accent': '#e5e5e5', '--accent-hover': '#ffffff', '--accent-dim': 'rgba(255, 255, 255, 0.15)', '--text-primary': '#ffffff', '--text-secondary': '#a3a3a3' }
            },
            cyberpunk: {
                mode: 'dark',
                name: 'Cyberpunk Neon',
                desc: 'Lila Nachtatmosphäre mit grellem Pink und Gelb.',
                vars: { '--bg-main': '#1a0b2e', '--bg-sidebar': '#261245', '--bg-card': '#351a5e', '--bg-input': '#130722', '--border': '#632c9b', '--accent': '#ff0055', '--accent-hover': '#ff3377', '--accent-dim': 'rgba(255, 0, 85, 0.2)', '--text-primary': '#fce7f3', '--text-secondary': '#d8b4fe' }
            },
            slate: {
                mode: 'dark',
                name: 'Classic Slate',
                desc: 'Ausgewogenes Schieferblau für lange Coding-Sessions.',
                vars: { '--bg-main': '#0f172a', '--bg-sidebar': '#1e293b', '--bg-card': '#334155', '--bg-input': '#090d16', '--border': '#475569', '--accent': '#38bdf8', '--accent-hover': '#0284c7', '--accent-dim': 'rgba(56, 189, 248, 0.15)', '--text-primary': '#f8fafc', '--text-secondary': '#94a3b8' }
            },
            dracula: {
                mode: 'dark',
                name: 'Dracula Dark',
                desc: 'Berühmtes Gothic-Thema mit Purpur und Magenta.',
                vars: { '--bg-main': '#282a36', '--bg-sidebar': '#21222c', '--bg-card': '#343746', '--bg-input': '#191a21', '--border': '#44475a', '--accent': '#bd93f9', '--accent-hover': '#ff79c6', '--accent-dim': 'rgba(189, 147, 249, 0.15)', '--text-primary': '#f8f8f2', '--text-secondary': '#6272a4' }
            },
            nord: {
                mode: 'dark',
                name: 'Nordic Frost',
                desc: 'Arktische Blautöne und elegantes Eisgrau.',
                vars: { '--bg-main': '#2e3440', '--bg-sidebar': '#3b4252', '--bg-card': '#434c5e', '--bg-input': '#242933', '--border': '#4c566a', '--accent': '#88c0d0', '--accent-hover': '#81a1c1', '--accent-dim': 'rgba(136, 192, 208, 0.15)', '--text-primary': '#eceff4', '--text-secondary': '#d8dee9' }
            },
            nous: {
                mode: 'dark',
                name: 'Nous Dark (Original)',
                desc: 'Das originale Nous-Research-Design mit tiefem Schiefer und elektrischem Blau.',
                vars: { '--bg-main': '#0b0e14', '--bg-sidebar': '#0f131b', '--bg-card': '#161b26', '--bg-input': '#0d1017', '--border': '#252d3d', '--accent': '#3b82f6', '--accent-hover': '#2563eb', '--accent-dim': 'rgba(59, 130, 246, 0.16)', '--text-primary': '#f1f5f9', '--text-secondary': '#94a3b8', '--midground': '#3b82f6', '--composer-ring': '#3b82f6' }
            },
            'nous-alt': {
                mode: 'dark',
                name: 'Nous Alt Cobalt (Original)',
                desc: 'First-Party Kobalt-Blau (#0053FD / #1540B1) aus dem Original-Hermes.',
                vars: { '--bg-main': '#090d16', '--bg-sidebar': '#0d1424', '--bg-card': '#131d33', '--bg-input': '#070b12', '--border': '#1e2e4f', '--accent': '#0053FD', '--accent-hover': '#1540B1', '--accent-dim': 'rgba(0, 83, 253, 0.18)', '--text-primary': '#f8fafc', '--text-secondary': '#93a8cf', '--midground': '#0053FD', '--composer-ring': '#0053FD' }
            }
        };

        let currentActiveTheme = 'rusty';
        let lastDarkPreset = 'rusty';
        let lastLightPreset = 'light';
        let currentThemeMode = 'Dark'; // 'Dark' | 'Light' | 'System'

        function isLightThemePreset(presetKey) {
            const t = THEMES[presetKey];
            return Boolean(t && (t.mode === 'light' || presetKey === 'light'));
        }

        function isEffectiveLightMode(mode) {
            const m = String(mode || currentThemeMode || 'Dark');
            if (m === 'Light') return true;
            if (m === 'System') {
                return Boolean(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
            }
            return false;
        }

        function applyThemeVarsToDom(presetKey, effectiveLight) {
            const root = document.documentElement;
            const t = THEMES[presetKey] || THEMES[effectiveLight ? 'light' : 'rusty'];
            const resolvedVars = Object.assign(
                { '--bg-rail': (t && t.vars && t.vars['--bg-rail']) || (effectiveLight ? '#e2e8f0' : '#070a13') },
                (t && t.vars) ? t.vars : {}
            );
            if (t && t.vars) {
                resolvedVars['--midground'] = t.vars['--midground'] || t.vars['--accent'];
                resolvedVars['--composer-ring'] = t.vars['--composer-ring'] || t.vars['--accent'];
            }
            root.setAttribute('data-theme-mode', effectiveLight ? 'light' : 'dark');
            document.body.classList.toggle('theme-light', Boolean(effectiveLight));
            root.style.setProperty('color-scheme', effectiveLight ? 'light' : 'dark');
            for (const [k, v] of Object.entries(resolvedVars)) {
                root.style.setProperty(k, v);
            }
            try {
                localStorage.setItem('hermes.activeThemeSnapshot', JSON.stringify({
                    effectiveLight: Boolean(effectiveLight),
                    preset: presetKey,
                    vars: resolvedVars
                }));
            } catch (_) {}
        }

        function syncThemeGridActiveState() {
            const effLight = isEffectiveLightMode(currentThemeMode);
            const activePreset = effLight
                ? (isLightThemePreset(currentActiveTheme) ? currentActiveTheme : (isLightThemePreset(lastLightPreset) ? lastLightPreset : 'light'))
                : (!isLightThemePreset(currentActiveTheme) && THEMES[currentActiveTheme] ? currentActiveTheme : (THEMES[lastDarkPreset] ? lastDarkPreset : 'rusty'));
            document.querySelectorAll('.theme-card[data-theme-preset]').forEach(card => {
                card.classList.toggle('active', card.dataset.themePreset === activePreset);
            });
            document.querySelectorAll('[data-theme-mode-btn]').forEach(btn => {
                btn.classList.toggle('active', btn.dataset.themeModeBtn === currentThemeMode);
            });
        }

        function applyThemeMode(mode, opts) {
            const persist = !(opts && opts.persist === false);
            const notify = !(opts && opts.notify === false);
            currentThemeMode = mode || 'Dark';
            const effectiveLight = isEffectiveLightMode(currentThemeMode);
            const targetKey = effectiveLight
                ? (isLightThemePreset(currentActiveTheme) ? currentActiveTheme : (isLightThemePreset(lastLightPreset) ? lastLightPreset : 'light'))
                : (!isLightThemePreset(currentActiveTheme) && THEMES[currentActiveTheme] ? currentActiveTheme : (THEMES[lastDarkPreset] ? lastDarkPreset : 'rusty'));

            currentActiveTheme = targetKey;
            if (effectiveLight) {
                lastLightPreset = targetKey;
            } else {
                lastDarkPreset = targetKey;
            }
            applyThemeVarsToDom(targetKey, effectiveLight);

            if (persist) {
                saveConfigField('appearance.mode', currentThemeMode, { silent: true, skipSideEffect: true });
                saveConfigField('appearance.preset', targetKey, { silent: true, skipSideEffect: true });
            }
            const modeSelect = document.getElementById('setting-input-appearance-mode');
            if (modeSelect) modeSelect.value = currentThemeMode;
            syncFieldDef('appearance.mode', currentThemeMode);
            syncFieldDef('appearance.preset', targetKey);
            syncThemeGridActiveState();
            if (notify) showButterbarNotice(`Theme-Modus: ${currentThemeMode}`);
        }

        if (window.matchMedia) {
            window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
                if (currentThemeMode === 'System') {
                    applyThemeMode('System', { persist: false, notify: false });
                }
            });
        }

        function applyTheme(preset, opts) {
            const persist = !(opts && opts.persist === false);
            const notify = !(opts && opts.notify === false);
            const key = THEMES[preset] ? preset : 'rusty';
            const t = THEMES[key];
            if (!t) return;

            const isLight = isLightThemePreset(key);
            currentActiveTheme = key;
            if (isLight) {
                lastLightPreset = key;
            } else {
                lastDarkPreset = key;
            }
            currentThemeMode = isLight ? 'Light' : 'Dark';

            applyThemeVarsToDom(key, isLight);

            if (persist) {
                saveConfigField('appearance.preset', key, { silent: true, skipSideEffect: true });
                saveConfigField('appearance.mode', currentThemeMode, { silent: true, skipSideEffect: true });
            }
            syncFieldDef('appearance.preset', key);
            syncFieldDef('appearance.mode', currentThemeMode);
            const modeSelect = document.getElementById('setting-input-appearance-mode');
            if (modeSelect) modeSelect.value = currentThemeMode;
            syncThemeGridActiveState();

            if (notify) showButterbarNotice(`Theme gewechselt zu: ${t.name}`);
        }

        /* ==========================================================================
           8. EINSTELLUNGEN MIT 19 SEKTIONEN & 42 SUBPAGES (100% HERMES PARITÄT)
           ========================================================================== */
        const SETTINGS_SECTIONS = window.createSettingsSections(Object.keys(THEMES).length);

        function stx(key, fallback, vars) {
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

        function rebuildSettingsSections(lang) {
            const next = window.createSettingsSections(Object.keys(THEMES).length, lang);
            const cfg = (window.__configCache && typeof window.__configCache === 'object') ? window.__configCache : {};
            const activeLang = lang || (typeof getLang === 'function' ? getLang() : 'de');
            next.forEach(sec => {
                if (!sec || !Array.isArray(sec.subpages)) return;
                sec.subpages.forEach(sub => {
                    if (!sub || !Array.isArray(sub.fields)) return;
                    sub.fields.forEach(f => {
                        if (f.key === 'ui.language') {
                            f.def = activeLang;
                        } else if (Object.prototype.hasOwnProperty.call(cfg, f.key) && cfg[f.key] !== undefined && cfg[f.key] !== null) {
                            const v = cfg[f.key];
                            f.def = (f.type === 'boolean') ? (v === true || v === 'true') : v;
                        }
                    });
                });
            });
            SETTINGS_SECTIONS.splice(0, SETTINGS_SECTIONS.length, ...next);
        }
        window.rebuildSettingsSections = rebuildSettingsSections;

        let activeSettingsSection = 'model';
        let activeSettingsSubpage = 'main';
        let settingsSearchQuery = '';

        function handleSettingsSearch(val) {
            settingsSearchQuery = String(val ?? '');
            renderSettingsNav({ skipContent: true });
        }

        function filterSettingsTag(tag) {
            settingsSearchQuery = String(tag ?? '');
            renderSettingsNav({ skipContent: true });
            const inp = document.getElementById("settings-search-input");
            if (inp) {
                inp.value = settingsSearchQuery;
                inp.focus();
            }
        }

        function clearSettingsSearch() {
            settingsSearchQuery = "";
            renderSettingsNav({ skipContent: true });
            const inp = document.getElementById("settings-search-input");
            if (inp) {
                inp.value = "";
                inp.focus();
            }
        }

        function parseModelIdListConfig(key) {
            const raw = (window.__configCache && window.__configCache[key]) || '';
            if (Array.isArray(raw)) return raw.map(s => String(s || '').trim()).filter(Boolean);
            const str = String(raw || '').trim();
            if (!str) return [];
            if (str.startsWith('[')) {
                try {
                    const arr = JSON.parse(str);
                    if (Array.isArray(arr)) return arr.map(s => String(s || '').trim()).filter(Boolean);
                } catch (_) { /* Fallback auf CSV */ }
            }
            return str.split(',').map(s => s.trim()).filter(Boolean);
        }

        function getFavoriteModelIds() {
            return parseModelIdListConfig('models.favorites');
        }

        function getBlockedModelIds() {
            return parseModelIdListConfig('models.blocked');
        }

        function isFavoriteModel(id) {
            return getFavoriteModelIds().includes(String(id || '').trim());
        }

        function isBlockedModel(id) {
            return getBlockedModelIds().includes(String(id || '').trim());
        }

        function refreshModelUiViews() {
            if (document.getElementById('view-settings')?.classList.contains('active')) {
                renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
            }
            if (document.getElementById('modal-model-picker')?.classList.contains('open')) {
                filterModelPicker(modelPickerQuery);
            }
        }

        async function toggleFavoriteModel(modelId) {
            const id = String(modelId || '').trim();
            if (!id) return;
            const list = getFavoriteModelIds();
            const idx = list.indexOf(id);
            let added = false;
            if (idx >= 0) {
                list.splice(idx, 1);
            } else {
                list.push(id);
                added = true;
            }
            await saveConfigField('models.favorites', JSON.stringify(list));
            refreshModelUiViews();
            showButterbarNotice(added ? `⭐ Favorit hinzugefügt: ${id}` : `☆ Aus Favoriten entfernt: ${id}`);
        }

        async function toggleBlockedModel(modelId) {
            const id = String(modelId || '').trim();
            if (!id) return;
            const list = getBlockedModelIds();
            const idx = list.indexOf(id);
            let blocked = false;
            if (idx >= 0) {
                list.splice(idx, 1);
            } else {
                list.push(id);
                blocked = true;
            }
            await saveConfigField('models.blocked', JSON.stringify(list));
            refreshModelUiViews();
            showButterbarNotice(blocked ? `🔒 Modell gesperrt: ${id}` : `🔓 Modell freigegeben: ${id}`);
        }

        function inferProviderPrefixForModel(modelObj) {
            const prov = String(modelObj?.provider || '').toLowerCase();
            if (prov.includes('ollama')) return 'ollama';
            if (prov.includes('anthropic')) return 'anthropic';
            if (prov.includes('openai')) return 'openai';
            if (prov.includes('openrouter')) return 'openrouter';
            if (prov.includes('deepseek')) return 'deepseek';
            if (prov.includes('gemini') || prov.includes('google')) return 'gemini';
            if (prov.includes('groq')) return 'groq';
            if (prov.includes('mistral')) return 'mistral';
            return 'local';
        }

        function formatModelValueForField(fieldKey, modelObj) {
            const id = String(modelObj?.id || '').trim();
            if (fieldKey === 'fallback_providers' || fieldKey === 'moa.reference_models') {
                return `${inferProviderPrefixForModel(modelObj)}:${id}`;
            }
            return id;
        }

        function getAllKnownModelEntries() {
            const byId = new Map();
            (Array.isArray(AVAILABLE_MODELS) ? AVAILABLE_MODELS : []).forEach(m => {
                if (m && m.id && !byId.has(m.id)) {
                    byId.set(m.id, m);
                }
            });
            const favSet = new Set(getFavoriteModelIds());
            const list = Array.from(byId.values());
            list.sort((a, b) => {
                const af = favSet.has(a.id) ? 0 : 1;
                const bf = favSet.has(b.id) ? 0 : 1;
                if (af !== bf) return af - bf;
                const ar = (typeof RUNNING_MODEL_IDS !== 'undefined' && RUNNING_MODEL_IDS.has(a.id)) ? 0 : 1;
                const br = (typeof RUNNING_MODEL_IDS !== 'undefined' && RUNNING_MODEL_IDS.has(b.id)) ? 0 : 1;
                if (ar !== br) return ar - br;
                return String(a.id).localeCompare(String(b.id));
            });
            return list;
        }

        window.__modelSuggState = window.__modelSuggState || {};
        function setModelSuggTab(fieldKey, tab) {
            window.__modelSuggState[fieldKey] = window.__modelSuggState[fieldKey] || { tab: 'all', q: '' };
            window.__modelSuggState[fieldKey].tab = tab;
            renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
        }

        function setModelSuggSearch(fieldKey, q) {
            window.__modelSuggState[fieldKey] = window.__modelSuggState[fieldKey] || { tab: 'all', q: '' };
            window.__modelSuggState[fieldKey].q = String(q || '');
            const host = document.getElementById(`model-sugg-box-${fieldKey.replace(/\./g, '-')}`);
            if (host) {
                host.outerHTML = buildModelSuggestionChipsHtml(fieldKey);
                const inp = document.getElementById(`model-sugg-search-${fieldKey.replace(/\./g, '-')}`);
                if (inp) {
                    inp.focus();
                    const len = inp.value.length;
                    inp.setSelectionRange(len, len);
                }
            }
        }

        async function toggleModelFieldSuggestion(fieldKey, formattedVal) {
            const isMulti = (fieldKey === 'fallback_providers' || fieldKey === 'moa.reference_models');
            if (!isMulti) {
                if (fieldKey === 'model' && typeof changeMainModel === 'function') {
                    await changeMainModel(formattedVal);
                    renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
                    return;
                }
                applyFieldSuggestion(fieldKey, formattedVal);
                return;
            }
            const fieldId = `setting-input-${fieldKey.replace(/\./g, '-')}`;
            const inputEl = document.getElementById(fieldId);
            const rawCur = inputEl ? inputEl.value : ((window.__configCache && window.__configCache[fieldKey]) || '');
            const parts = String(rawCur || '').split(',').map(s => s.trim()).filter(Boolean);
            const idx = parts.indexOf(formattedVal);
            if (idx >= 0) {
                parts.splice(idx, 1);
            } else {
                parts.push(formattedVal);
            }
            const nextVal = parts.join(',');
            await saveConfigField(fieldKey, nextVal);
            renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
            showButterbarNotice(idx >= 0 ? `Entfernt: ${formattedVal}` : `Hinzugefügt: ${formattedVal}`);
        }

        function buildModelSuggestionChipsHtml(fieldKey) {
            const state = (window.__modelSuggState && window.__modelSuggState[fieldKey]) || { tab: 'all', q: '' };
            const tab = state.tab || 'all';
            const q = String(state.q || '').trim().toLowerCase();
            const allEntries = getAllKnownModelEntries();
            const favSet = new Set(getFavoriteModelIds());
            const blockedSet = new Set(getBlockedModelIds());

            const activeModels = allEntries.filter(m => !blockedSet.has(m.id));
            const favModels = activeModels.filter(m => favSet.has(m.id));
            const byIdAll = new Map(allEntries.map(m => [m.id, m]));
            const blockedModels = Array.from(blockedSet).map(id => byIdAll.get(id) || { id, name: id, provider: 'Gesperrt', icon: '🔒' });

            let visible = tab === 'fav' ? favModels : (tab === 'blocked' ? blockedModels : activeModels);
            if (q) {
                visible = visible.filter(m => m.id.toLowerCase().includes(q) || String(m.name || '').toLowerCase().includes(q));
            }

            const curRaw = String((window.__configCache && window.__configCache[fieldKey]) || '');
            const isMulti = (fieldKey === 'fallback_providers' || fieldKey === 'moa.reference_models');
            const selectedSet = new Set(isMulti ? curRaw.split(',').map(s => s.trim()).filter(Boolean) : [curRaw.trim()].filter(Boolean));

            const safeFk = escComposerAttr(fieldKey);
            const domKey = escComposerAttr(fieldKey.replace(/\./g, '-'));
            const chipsHtml = visible.length === 0
                ? `<span style="font-size:0.72rem; color:var(--text-secondary); padding:2px 0;">${escapeHtml(tab === 'fav' ? stx('model_empty_fav', 'Noch keine Favoriten markiert (☆ klicken).') : (tab === 'blocked' ? stx('model_empty_blocked', 'Keine gesperrten Modelle.') : stx('model_empty_all', 'Keine passenden Modelle gefunden.')))}</span>`
                : visible.map(m => {
                    const fmtVal = formatModelValueForField(fieldKey, m);
                    const safeVal = escComposerAttr(fmtVal);
                    const safeId = escComposerAttr(m.id);
                    const isFav = favSet.has(m.id);
                    const isBlocked = blockedSet.has(m.id);
                    const isSelected = selectedSet.has(fmtVal) || (!isMulti && selectedSet.has(m.id));
                    const cls = ['model-chip-wrap', isFav ? 'is-fav' : '', isSelected ? 'is-selected' : '', isBlocked ? 'is-locked' : ''].filter(Boolean).join(' ');
                    const titleAction = isMulti
                        ? stx('model_chip_add_rm_tip', `${fmtVal} zur Liste hinzufügen/entfernen`, { val: fmtVal })
                        : stx('model_chip_use_tip', `Modell ${m.id} übernehmen`, { id: m.id });
                    return `
                        <span class="${cls}">
                            <button type="button" class="model-chip-btn" title="${escapeHtml(titleAction)}" data-field-key="${safeFk}" data-model-val="${safeVal}" data-on-click="toggleModelFieldSuggestion(this.dataset.fieldKey, this.dataset.modelVal)">
                                ${isSelected ? '✓ ' : ''}${escapeHtml(stx('model_chip_prefix', 'Modell:'))} ${escapeHtml(m.id)}
                            </button>
                            <button type="button" class="model-chip-act ${isFav ? 'fav-on' : ''}" title="${escapeHtml(isFav ? stx('model_fav_rm_tip', 'Aus Favoriten entfernen') : stx('model_fav_add_tip', 'Als Favorit markieren'))}" data-model-id="${safeId}" data-on-click="toggleFavoriteModel(this.dataset.modelId)">${isFav ? '⭐' : '☆'}</button>
                            <button type="button" class="model-chip-act" title="${escapeHtml(isBlocked ? stx('model_unblock_tip', 'Modell wieder freigeben') : stx('model_block_tip', 'Modell sperren (aus Vorschlägen ausblenden)'))}" data-model-id="${safeId}" data-on-click="toggleBlockedModel(this.dataset.modelId)">${isBlocked ? '🔓' : '🔒'}</button>
                        </span>
                    `;
                }).join('');

            return `
                <div class="model-sugg-box" id="model-sugg-box-${domKey}">
                    <div class="model-sugg-toolbar">
                        <button type="button" class="model-sugg-tab ${tab === 'all' ? 'active' : ''}" data-field-key="${safeFk}" data-on-click="setModelSuggTab(this.dataset.fieldKey, 'all')">${escapeHtml(stx('model_tab_all', `Alle (${activeModels.length})`, { count: activeModels.length }))}</button>
                        <button type="button" class="model-sugg-tab ${tab === 'fav' ? 'active' : ''}" data-field-key="${safeFk}" data-on-click="setModelSuggTab(this.dataset.fieldKey, 'fav')">${escapeHtml(stx('model_tab_fav', `⭐ Favoriten (${favModels.length})`, { count: favModels.length }))}</button>
                        <button type="button" class="model-sugg-tab ${tab === 'blocked' ? 'active' : ''}" data-field-key="${safeFk}" data-on-click="setModelSuggTab(this.dataset.fieldKey, 'blocked')">${escapeHtml(stx('model_tab_blocked', `🔒 Gesperrt (${blockedModels.length})`, { count: blockedModels.length }))}</button>
                        ${allEntries.length > 8 ? `<input type="text" id="model-sugg-search-${domKey}" class="model-sugg-search" placeholder="${escapeHtml(stx('model_filter_ph', 'Modelle filtern…'))}" value="${escapeHtml(state.q || '')}" data-field-key="${safeFk}" data-on-input="setModelSuggSearch(this.dataset.fieldKey, this.value)">` : ''}
                    </div>
                    <div class="field-quick-chips">${chipsHtml}</div>
                </div>
            `;
        }

        function applyFieldSuggestion(key, val) {
            saveConfigField(key, val);
            renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
            showButterbarNotice(`Vorschlag angewendet: ${val}`);
        }

        function getExperienceMode() {
            const raw = String((window.__configCache && window.__configCache['ui.experience_mode']) || 'easy').trim().toLowerCase();
            return raw === 'developer' ? 'developer' : 'easy';
        }
        window.getExperienceMode = getExperienceMode;

        function setExperienceMode(mode, opts) {
            const clean = String(mode || '').trim().toLowerCase() === 'developer' ? 'developer' : 'easy';
            window.__configCache = window.__configCache || {};
            window.__configCache['ui.experience_mode'] = clean;
            if (typeof saveConfigField === 'function') {
                saveConfigField('ui.experience_mode', clean, { silent: true });
            } else if (typeof applySettingSideEffect === 'function') {
                applySettingSideEffect('ui.experience_mode', clean);
            } else if (typeof renderSettingsNav === 'function') {
                renderSettingsNav();
            }
            if (!(opts && opts.silent) && typeof showButterbarNotice === 'function') {
                showButterbarNotice(clean === 'developer'
                    ? '🛠️ Developer-Modus aktiv — alle Profi-Einstellungen sichtbar'
                    : '✨ Easy-Modus aktiv — aufgeräumte Einsteiger-Ansicht');
            }
        }
        window.setExperienceMode = setExperienceMode;

        function jumpToSetting(secId, subId, fieldKey) {
            const targetSec = SETTINGS_SECTIONS.find(s => s.id === secId);
            const targetSub = targetSec && targetSec.subpages && targetSec.subpages.find(p => p.id === subId);
            if (getExperienceMode() === 'easy' && targetSub && !targetSub.easy) {
                setExperienceMode('developer', { silent: true });
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice('🛠️ Für diese Option automatisch auf Developer-Modus umgeschaltet');
                }
            }
            activeSettingsSection = secId;
            activeSettingsSubpage = subId;
            renderSettingsNav();
            if (fieldKey) {
                setTimeout(() => {
                    const cardId = `card-setting-${fieldKey.replace(/\./g, '-')}`;
                    const el = document.getElementById(cardId);
                    if (el) {
                        el.scrollIntoView({ behavior: 'smooth', block: 'center' });
                        el.classList.add('highlight-pulse');
                        setTimeout(() => el.classList.remove('highlight-pulse'), 2500);
                    }
                }, 80);
            }
        }

        function renderSettingsNav(opts) {
            const nav = document.getElementById("settings-nav-pane");
            if (!nav) return;
            const uiLang = (typeof getLang === 'function')
                ? String(getLang() || 'de')
                : String((document.documentElement && document.documentElement.lang) || 'de');
            let dyn = document.getElementById("settings-nav-dynamic");
            const headerEl = document.getElementById("settings-search-header");
            const existingInp = document.getElementById("settings-search-input");
            const needsShellRebuild = !dyn || !headerEl || !existingInp || (headerEl.dataset && headerEl.dataset.lang !== uiLang);

            if (needsShellRebuild) {
                const hadFocus = Boolean(existingInp && document.activeElement === existingInp);
                const selStart = hadFocus && typeof existingInp.selectionStart === 'number' ? existingInp.selectionStart : null;
                const selEnd = hadFocus && typeof existingInp.selectionEnd === 'number' ? existingInp.selectionEnd : null;
                nav.innerHTML = `
                    <div class="settings-search-header" id="settings-search-header" data-lang="${escComposerAttr(uiLang)}">
                        <div class="settings-search-input-wrap">
                            <span style="font-size:0.8rem; color:var(--text-secondary);">🔍</span>
                            <input type="text" id="settings-search-input" class="settings-search-input" placeholder="${escapeHtml(stx('search_placeholder', 'Einstellungen filtern & durchsuchen…'))}" value="${escapeHtml(settingsSearchQuery)}" data-on-input="handleSettingsSearch(this.value)">
                            <button type="button" id="settings-search-clear" class="settings-search-clear" style="display:${settingsSearchQuery.length > 0 ? 'inline-flex' : 'none'};" data-on-click="clearSettingsSearch()" title="${escapeHtml(stx('search_clear', 'Suche leeren'))}">✕</button>
                        </div>
                        <div class="settings-quick-suggestions">
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_persona_q', 'Persona'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_persona', '🧠 Profile & Soul'))}</div>
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_inference_q', 'Inferenz'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_inference', '⚡ Inferenz'))}</div>
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_themes_q', 'Themes'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_themes', '🎨 Themes'))}</div>
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_vault_q', 'Vault'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_vault', '🔑 Vault'))}</div>
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_terminal_q', 'Terminal'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_terminal', '💻 Terminal'))}</div>
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_approvals_q', 'Freigabe'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_approvals', '🛡️ Freigabe'))}</div>
                            <div class="sugg-tag" data-tag-q="${escComposerAttr(stx('tag_updates_q', 'Updates'))}" data-on-click="filterSettingsTag(this.dataset.tagQ)">${escapeHtml(stx('tag_updates', 'ℹ️ Updates'))}</div>
                        </div>
                    </div>
                    <div id="settings-nav-dynamic"></div>
                `;
                dyn = document.getElementById("settings-nav-dynamic");
                const freshInp = document.getElementById("settings-search-input");
                if (hadFocus && freshInp && typeof freshInp.focus === 'function') {
                    freshInp.focus();
                    if (selStart !== null && selEnd !== null && typeof freshInp.setSelectionRange === 'function') {
                        try { freshInp.setSelectionRange(selStart, selEnd); } catch (_) {}
                    }
                }
            } else {
                if (document.activeElement !== existingInp && existingInp.value !== settingsSearchQuery) {
                    existingInp.value = settingsSearchQuery;
                }
                const clearBtn = document.getElementById("settings-search-clear");
                if (clearBtn) {
                    clearBtn.style.display = settingsSearchQuery.length > 0 ? 'inline-flex' : 'none';
                }
            }

            let html = '';
            const q = settingsSearchQuery.trim().toLowerCase();
            let matchedFields = [];
            let matchedSubpages = [];

            if (q) {
                // Suche nach Feldern & Subpages (inkl. zweisprachiger DE/EN Keywords)
                SETTINGS_SECTIONS.forEach(sec => {
                    if (sec.subpages) {
                        sec.subpages.forEach(sub => {
                            const subKeywords = String(sub.keywords || '').toLowerCase();
                            if (sub.title.toLowerCase().includes(q) || (subKeywords && subKeywords.includes(q))) {
                                matchedSubpages.push({ secId: sec.id, secTitle: sec.title, secIcon: sec.icon, subId: sub.id, subTitle: sub.title });
                            }
                            if (sub.fields) {
                                sub.fields.forEach(f => {
                                    const searchHay = String(f.searchText || `${f.label} ${f.hint} ${f.key}`).toLowerCase();
                                    if (searchHay.includes(q)) {
                                        matchedFields.push({ secId: sec.id, secTitle: sec.title, secIcon: sec.icon, subId: sub.id, subTitle: sub.title, field: f });
                                    }
                                });
                            }
                        });
                    }
                });

                const totalMatches = matchedSubpages.length + matchedFields.length;
                if (totalMatches > 0) {
                    html += `
                        <div class="settings-search-dropdown">
                            <div style="font-size:0.67rem; font-weight:700; color:var(--accent); text-transform:uppercase; padding:0.25rem 0.5rem;">
                                ${escapeHtml(stx('sugg_header', `💡 Vorgeschlagene Optionen (${totalMatches})`, { count: totalMatches }))}
                            </div>
                    `;
                    const subSlice = matchedSubpages.slice(0, 4);
                    subSlice.forEach(m => {
                        html += `
                            <div class="settings-sugg-item" data-sec-id="${escComposerAttr(m.secId)}" data-sub-id="${escComposerAttr(m.subId)}" data-on-click="jumpToSetting(this.dataset.secId, this.dataset.subId)">
                                <div class="settings-sugg-title">
                                    <span>${m.secIcon}</span>
                                    <span>${escapeHtml(m.subTitle)}</span>
                                </div>
                                <div class="settings-sugg-sub">${escapeHtml(stx('sugg_open_section', `${m.secTitle} → Bereich öffnen`, { sec: m.secTitle }))}</div>
                            </div>
                        `;
                    });
                    matchedFields.slice(0, Math.max(0, 8 - subSlice.length)).forEach(m => {
                        html += `
                            <div class="settings-sugg-item" data-sec-id="${escComposerAttr(m.secId)}" data-sub-id="${escComposerAttr(m.subId)}" data-field-key="${escComposerAttr(m.field.key)}" data-on-click="jumpToSetting(this.dataset.secId, this.dataset.subId, this.dataset.fieldKey)">
                                <div class="settings-sugg-title">
                                    <span>${m.secIcon}</span>
                                    <span>${escapeHtml(m.field.label)}</span>
                                </div>
                                <div class="settings-sugg-sub">${escapeHtml(m.secTitle)} → ${escapeHtml(m.subTitle)} (${escapeHtml(m.field.key)})</div>
                            </div>
                        `;
                    });
                    html += `</div>`;
                }
            }

            const expMode = getExperienceMode();
            const isEasy = expMode === 'easy';
            html += `
                <div style="display:flex; flex-direction:column; gap:0.35rem; padding:0.45rem 0.5rem; margin-bottom:0.55rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">
                    <div style="font-size:0.66rem; font-weight:700; color:var(--text-secondary); text-transform:uppercase; letter-spacing:0.04em;">Benutzermodus</div>
                    <div style="display:grid; grid-template-columns:1fr 1fr; gap:4px;">
                        <button type="button" class="btn-outline ${isEasy ? 'active' : ''}" style="font-size:0.71rem; padding:4px 6px; ${isEasy ? 'border-color:var(--accent); color:var(--accent); font-weight:700;' : ''}" data-on-click="setExperienceMode('easy')" title="Aufgeräumte Oberfläche für KI-Einsteiger">✨ Easy</button>
                        <button type="button" class="btn-outline ${!isEasy ? 'active' : ''}" style="font-size:0.71rem; padding:4px 6px; ${!isEasy ? 'border-color:var(--accent); color:var(--accent); font-weight:700;' : ''}" data-on-click="setExperienceMode('developer')" title="Alle Einstellungen & Entwickler-Optionen">🛠️ Developer</button>
                    </div>
                </div>
            `;

            const visibleSections = isEasy
                ? SETTINGS_SECTIONS.map(sec => {
                    const subs = (sec.subpages || []).filter(p => p.easy);
                    return subs.length ? Object.assign({}, sec, { subpages: subs }) : null;
                }).filter(Boolean)
                : SETTINGS_SECTIONS;

            if (isEasy && !q) {
                const curSec = visibleSections.find(s => s.id === activeSettingsSection);
                if (!curSec) {
                    activeSettingsSection = visibleSections[0] ? visibleSections[0].id : 'model';
                    activeSettingsSubpage = visibleSections[0]?.subpages?.[0]?.id || 'main';
                } else if (!curSec.subpages.some(p => p.id === activeSettingsSubpage)) {
                    activeSettingsSubpage = curSec.subpages[0].id;
                }
            }

            (q ? SETTINGS_SECTIONS : visibleSections).forEach(sec => {
                const secMatches = !q
                    || sec.title.toLowerCase().includes(q)
                    || (sec.subpages && sec.subpages.some(p => p.title.toLowerCase().includes(q) || String(p.keywords || '').toLowerCase().includes(q)))
                    || matchedFields.some(m => m.secId === sec.id);
                if (!secMatches) return;

                const isSecActive = sec.id === activeSettingsSection;
                html += `
                    <div class="nav-item ${isSecActive ? 'active' : ''}" data-sec-id="${escComposerAttr(sec.id)}" data-on-click="selectSettingsSection(this.dataset.secId)">
                        <span>${sec.icon}</span>
                        <span>${escapeHtml(sec.title)}</span>
                    </div>
                `;
                if (isSecActive && sec.subpages) {
                    sec.subpages.forEach(sub => {
                        const isSubActive = sub.id === activeSettingsSubpage;
                        const subTitle = sub.title;
                        const devTag = (isEasy && !sub.easy) ? ' <span style="font-size:0.62rem; opacity:0.75;">[Dev]</span>' : '';
                        html += `
                            <div class="subpage-item ${isSubActive ? 'active' : ''}" data-sec-id="${escComposerAttr(sec.id)}" data-sub-id="${escComposerAttr(sub.id)}" data-on-click="selectSettingsSubpage(this.dataset.secId, this.dataset.subId)">
                                • ${escapeHtml(subTitle)}${devTag}
                            </div>
                        `;
                    });
                }
            });
            if (isEasy && !q) {
                html += `
                    <div style="margin-top:0.75rem; padding:0.5rem 0.6rem; border:1px dashed var(--border); border-radius:8px; font-size:0.71rem; color:var(--text-secondary); line-height:1.4;">
                        <div style="margin-bottom:0.35rem;">Sandbox, Guardrails, MCP, Terminal-Deck &amp; KV-Cache findest du im Developer-Modus.</div>
                        <button type="button" class="btn-outline" style="width:100%; font-size:0.72rem; padding:4px 8px;" data-on-click="setExperienceMode('developer')">🛠️ Developer-Modus öffnen</button>
                    </div>
                `;
            }
            if (dyn) {
                dyn.innerHTML = html;
            } else {
                nav.innerHTML = html;
            }
            if (!(opts && opts.skipContent)) {
                renderSettingsContent(activeSettingsSection, activeSettingsSubpage);
            }
        }

        function selectSettingsSection(secId) {
            activeSettingsSection = secId;
            const sec = SETTINGS_SECTIONS.find(s => s.id === secId);
            const subs = (sec && sec.subpages) ? (getExperienceMode() === 'easy' ? sec.subpages.filter(p => p.easy) : sec.subpages) : [];
            activeSettingsSubpage = subs[0] ? subs[0].id : ((sec && sec.subpages && sec.subpages[0]) ? sec.subpages[0].id : 'main');
            renderSettingsNav();
        }

        function selectSettingsSubpage(secId, subId) {
            activeSettingsSection = secId;
            activeSettingsSubpage = subId;
            renderSettingsNav();
        }

        const ENV_PASSTHROUGH_GROUPS = [
            { id: 'base', labelDe: 'System-Basis:', labelEn: 'System base:', vars: ['PATH', 'TEMP', 'TMP', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'HOME', 'SYSTEMROOT'] },
            { id: 'locale', labelDe: 'Sprache & Proxy:', labelEn: 'Locale & proxy:', vars: ['LANG', 'TZ', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY'] },
            { id: 'dev', labelDe: 'Entwickler-Pfade:', labelEn: 'Dev toolchains:', vars: ['CARGO_HOME', 'RUSTUP_HOME', 'GOPATH', 'NPM_CONFIG_PREFIX', 'VIRTUAL_ENV', 'CONDA_PREFIX', 'JAVA_HOME', 'DOTNET_ROOT'] }
        ];
        const ENV_PASSTHROUGH_BLOCKED_KEYS = new Set([
            'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'NODE_OPTIONS',
            'PYTHONSTARTUP', 'PYTHONPATH', 'RUBYOPT', 'PERL5OPT', 'PERL5LIB', 'PERL5DB',
            'BASH_ENV', 'ENV', 'ZDOTDIR', 'PROMPT_COMMAND', 'SSLKEYLOGFILE', 'OPENSSL_CONF',
            'OPENSSL_ENGINES', 'PSMODULEPATH', 'IFS', 'HERMES_GATEWAY_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN',
            'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'
        ]);

        function isSafePassthroughEnvKey(rawName) {
            const name = String(rawName || '').trim().toUpperCase();
            if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(name)) return false;
            if (ENV_PASSTHROUGH_BLOCKED_KEYS.has(name)) return false;
            if (name.startsWith('DYLD_')) return false;
            if (
                name.endsWith('_API_KEY')
                || name.endsWith('_BOT_TOKEN')
                || name.endsWith('_SIGNING_SECRET')
                || name.endsWith('_SECRET')
                || name.endsWith('_TOKEN')
                || name.endsWith('_PASSWORD')
                || name.endsWith('_PASSWD')
                || name.endsWith('_PRIVATE_KEY')
                || name.endsWith('_CREDENTIAL')
                || name.endsWith('_CREDENTIALS')
            ) return false;
            if (name.startsWith('HERMES_') && (name.endsWith('_TOKEN') || name.endsWith('_SECRET') || name.endsWith('_KEY'))) return false;
            return true;
        }

        function parseEnvPassthroughList(rawVal) {
            const raw = String(rawVal ?? '').trim();
            if (!raw || raw.toLowerCase() === 'none' || raw.toLowerCase() === 'false') return [];
            const seen = new Set();
            const list = [];
            raw.split(/[,;\s]+/).forEach(part => {
                const clean = part.trim().toUpperCase();
                if (!clean || seen.has(clean)) return;
                if (!isSafePassthroughEnvKey(clean)) return;
                seen.add(clean);
                list.push(clean);
            });
            return list;
        }

        function commitEnvPassthroughList(list) {
            const cleanList = [];
            const seen = new Set();
            (Array.isArray(list) ? list : []).forEach(v => {
                const up = String(v || '').trim().toUpperCase();
                if (!up || seen.has(up) || !isSafePassthroughEnvKey(up)) return;
                seen.add(up);
                cleanList.push(up);
            });
            const csv = cleanList.length > 0 ? cleanList.join(',') : 'none';
            if (typeof saveConfigField === 'function') {
                saveConfigField('terminal.env_passthrough', csv);
            }
            const hiddenInp = document.getElementById('setting-input-terminal-env-passthrough');
            if (hiddenInp) hiddenInp.value = csv;
            const mount = document.getElementById('env-passthrough-picker-mount');
            if (mount) {
                mount.innerHTML = buildEnvPassthroughPickerInnerHtml(csv);
            }
        }

        function toggleEnvPassthroughChip(varName) {
            const up = String(varName || '').trim().toUpperCase();
            if (!isSafePassthroughEnvKey(up)) return;
            const hiddenInp = document.getElementById('setting-input-terminal-env-passthrough');
            const curVal = hiddenInp ? hiddenInp.value : ((window.__configCache && window.__configCache['terminal.env_passthrough']) || 'PATH,LOCALAPPDATA,TEMP');
            const cur = parseEnvPassthroughList(curVal);
            const idx = cur.indexOf(up);
            if (idx >= 0) cur.splice(idx, 1);
            else cur.push(up);
            commitEnvPassthroughList(cur);
        }

        function applyEnvPassthroughPreset(preset) {
            if (preset === 'none') {
                commitEnvPassthroughList([]);
            } else if (preset === 'dev') {
                commitEnvPassthroughList(['PATH', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP', 'USERPROFILE', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME', 'GOPATH', 'NPM_CONFIG_PREFIX', 'VIRTUAL_ENV', 'JAVA_HOME', 'DOTNET_ROOT']);
            } else {
                commitEnvPassthroughList(['PATH', 'LOCALAPPDATA', 'TEMP']);
            }
        }

        function addCustomEnvPassthroughVar() {
            const inp = document.getElementById('env-passthrough-custom-input');
            const raw = inp ? String(inp.value || '').trim().toUpperCase() : '';
            if (!raw) return;
            const isEn = typeof window.getUiLang === 'function' && window.getUiLang() === 'en';
            if (!isSafePassthroughEnvKey(raw)) {
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice(isEn
                        ? `⚠️ Variable "${raw}" is invalid or blocked for security reasons (no API keys, tokens, or injection vars like NODE_OPTIONS / LD_PRELOAD).`
                        : `⚠️ Variable „${raw}“ ist ungültig oder aus Sicherheitsgründen gesperrt (keine API-Keys, Tokens oder Injection-Variablen wie NODE_OPTIONS / LD_PRELOAD).`);
                }
                return;
            }
            const hiddenInp = document.getElementById('setting-input-terminal-env-passthrough');
            const cur = parseEnvPassthroughList(hiddenInp ? hiddenInp.value : '');
            if (!cur.includes(raw)) cur.push(raw);
            if (inp) inp.value = '';
            commitEnvPassthroughList(cur);
        }

        function buildEnvPassthroughPickerInnerHtml(rawVal) {
            const isEn = typeof window.getUiLang === 'function' && window.getUiLang() === 'en';
            const selected = parseEnvPassthroughList(rawVal);
            const selectedSet = new Set(selected);
            const knownVars = new Set(ENV_PASSTHROUGH_GROUPS.flatMap(g => g.vars));
            const customVars = selected.filter(v => !knownVars.has(v));
            const groupsHtml = ENV_PASSTHROUGH_GROUPS.map(g => {
                const chipsHtml = g.vars.map(v => {
                    const active = selectedSet.has(v);
                    return `<button type="button" class="env-chip ${active ? 'is-active' : ''}" data-env-var="${escComposerAttr(v)}" data-on-click="toggleEnvPassthroughChip(this.dataset.envVar)">${active ? '✓ ' : '+ '}${escapeHtml(v)}</button>`;
                }).join('');
                return `<div class="env-passthrough-chips"><span class="env-passthrough-group-label">${escapeHtml(isEn ? g.labelEn : g.labelDe)}</span>${chipsHtml}</div>`;
            }).join('');
            const customChipsHtml = customVars.length > 0
                ? `<div class="env-passthrough-chips"><span class="env-passthrough-group-label">${escapeHtml(isEn ? 'Custom:' : 'Eigene:')}</span>${customVars.map(v => `<button type="button" class="env-chip is-active" data-env-var="${escComposerAttr(v)}" data-on-click="toggleEnvPassthroughChip(this.dataset.envVar)" title="${escapeHtml(isEn ? 'Click to remove' : 'Klick zum Entfernen')}">✕ ${escapeHtml(v)}</button>`).join('')}</div>`
                : '';
            const activeSummary = selected.length > 0
                ? selected.join(', ')
                : (isEn ? 'none (minimal OS boot variables only)' : 'none (nur minimale OS-Startvariablen)');
            return `
                <div class="env-passthrough-presets">
                    <button type="button" class="btn-outline" style="font-size:0.72rem; padding:3px 9px;" data-on-click="applyEnvPassthroughPreset('standard')">⚡ ${escapeHtml(isEn ? 'Standard' : 'Standard')}</button>
                    <button type="button" class="btn-outline" style="font-size:0.72rem; padding:3px 9px;" data-on-click="applyEnvPassthroughPreset('dev')">🛠️ ${escapeHtml(isEn ? 'Developer Tools' : 'Entwickler-Tools')}</button>
                    <button type="button" class="btn-outline" style="font-size:0.72rem; padding:3px 9px;" data-on-click="applyEnvPassthroughPreset('none')">🔒 ${escapeHtml(isEn ? 'Minimal / None' : 'Minimal / Keine')}</button>
                </div>
                ${groupsHtml}
                ${customChipsHtml}
                <div style="display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap; margin-top:0.15rem;">
                    <input type="text" id="env-passthrough-custom-input" class="input-text" style="flex:1; min-width:190px; font-family:monospace; font-size:0.76rem;" placeholder="${escapeHtml(isEn ? 'Add custom variable (e.g. CMAKE_PREFIX_PATH)…' : 'Eigene Variable hinzufügen (z. B. CMAKE_PREFIX_PATH)…')}" data-on-keydown="if(event.key==='Enter'){event.preventDefault();addCustomEnvPassthroughVar();}">
                    <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 10px;" data-on-click="addCustomEnvPassthroughVar()">+ ${escapeHtml(isEn ? 'Add' : 'Hinzufügen')}</button>
                </div>
                <div style="font-size:0.71rem; color:var(--text-secondary);">
                    ${escapeHtml(isEn ? 'Active:' : 'Aktiv:')} <code style="font-size:0.71rem;">${escapeHtml(activeSummary)}</code>
                </div>
            `;
        }

        function renderSettingsContent(secId, subId) {
            const body = document.getElementById("settings-body-pane");
            const sec = SETTINGS_SECTIONS.find(s => s.id === secId);
            const sub = sec?.subpages?.find(p => p.id === subId);
            const subTitle = sub ? sub.title : sec.title;

            // Screenshot 1 Parität: Speziell für Einstellungen > Modell > Hauptmodell
            if (secId === 'model' && subId === 'main') {
                renderMainModelPage(body);
                return;
            }

            // Prüfe auf spezialisierte Custom Renderer
            if (sub && sub.customRenderer) {
                renderCustomSettingsPage(sub.customRenderer, sec, sub, body);
                return;
            }

            let fieldsHtml = '';
            let terminalBackendBannerHtml = '';
            let terminalBackendExtraHtml = '';
            const activeTermBackend = (secId === 'advanced' && subId === 'terminal')
                ? String((window.__configCache && window.__configCache['terminal.backend']) || (sub && sub.fields && sub.fields.find(fld => fld.key === 'terminal.backend')?.def) || 'local').trim().toLowerCase() || 'local'
                : '';
            if (secId === 'advanced' && subId === 'terminal') {
                terminalBackendBannerHtml = `
                    <div class="card" style="border-left:4px solid var(--accent); margin-bottom:0.85rem;">
                        <div class="card-row" style="flex-wrap:wrap; gap:0.75rem; align-items:center;">
                            <div class="card-info" style="flex:1; min-width:240px;">
                                <div class="card-label">${escapeHtml(stx('term_backend_sb_title', '🛡️ Hinweis: Lokale Hermes-Sandbox vs. Terminal-Backend'))}</div>
                                <div class="card-hint">${escapeHtml(stx('term_backend_sb_hint', 'Für die lokale Hermes-Sandbox (hermes-sandbox:dev, /sandbox, schreibgeschützter Workspace) bleibt das Ausführungs-Backend hier auf „local“. Konfiguriert wird die Sandbox unter Berechtigungen & Regeln → Dateisystem & Sandboxing.'))}</div>
                            </div>
                            <button type="button" class="btn-outline" style="white-space:nowrap; font-size:0.76rem;" data-on-click="selectSettingsSubpage('permissions', 'sandbox')">${escapeHtml(stx('term_backend_sb_btn', '🛡️ Zu Dateisystem & Sandboxing'))}</button>
                        </div>
                    </div>
                `;
                if (activeTermBackend === 'local') {
                    terminalBackendExtraHtml = `
                        <div class="card" style="border-left:3px solid #22c55e;">
                            <div class="card-row">
                                <div class="card-info">
                                    <div class="card-label">${escapeHtml(stx('term_backend_local_title', '✔ Lokaler Modus aktiv'))}</div>
                                    <div class="card-hint">${escapeHtml(stx('term_backend_local_hint', 'Shell-Befehle nutzen deine lokale Umgebung bzw. die konfigurierte Hermes-Sandbox. Zusätzliche docker-exec- oder SSH-Parameter werden bei „local“ nicht benötigt.'))}</div>
                                </div>
                            </div>
                        </div>
                    `;
                } else if (['modal', 'daytona', 'vercel'].includes(activeTermBackend)) {
                    terminalBackendExtraHtml = `
                        <div class="card" style="border-left:3px solid #38bdf8;">
                            <div class="card-row" style="flex-wrap:wrap; gap:0.75rem; align-items:center;">
                                <div class="card-info" style="flex:1; min-width:240px;">
                                    <div class="card-label">${escapeHtml(stx('term_backend_cloud_title', `☁️ Cloud-Sandbox (${activeTermBackend}) Konfiguration`, { backend: activeTermBackend }))}</div>
                                    <div class="card-hint">${escapeHtml(stx('term_backend_cloud_hint', 'Cloud-Backends (modal / daytona / vercel) werden über API-Keys & Endpunkte im lokalen Passwort-Tresor bzw. als Umgebungsvariablen konfiguriert.'))}</div>
                                </div>
                                <button type="button" class="btn-outline" style="white-space:nowrap; font-size:0.76rem;" data-on-click="selectSettingsSubpage('vault', 'credentials')">${escapeHtml(stx('term_backend_cloud_btn', '🔑 Passwörter & Logins öffnen'))}</button>
                            </div>
                        </div>
                    `;
                }
            }
            if (sub && sub.fields) {
                sub.fields.forEach(f => {
                    if (secId === 'advanced' && subId === 'terminal' && f.showWhenBackend && f.showWhenBackend !== activeTermBackend) {
                        return;
                    }
                    let control = '';
                    let chips = '';

                    // Feld-spezifische Schnellvorschläge (Quick Suggestion Chips)
                    if (f.key === 'model' || f.key === 'delegation.model' || f.key === 'compression.model' || f.key === 'fallback_providers' || f.key === 'moa.reference_models') {
                        chips = buildModelSuggestionChipsHtml(f.key);
                    } else if (f.key === 'terminal.cwd') {
                        chips = `
                            <div class="field-quick-chips" style="margin-top:0.45rem;">
                                <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 10px;" data-on-click="openDirectoryPickerModal({ tab: 'global' })">📂 ${escapeHtml(stx('ws_manage_multi_btn', 'Mehrere Arbeitsverzeichnisse verwalten…'))}</button>
                                <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 10px;" data-on-click="openDirectoryPickerModal({ tab: 'chat' })">💬 ${escapeHtml(stx('ws_manage_chat_btn', 'Ordner für aktiven Chat zuweisen…'))}</button>
                            </div>
                        `;
                    } else if (f.key === 'sessions.default_path') {
                        chips = `
                            <div class="field-quick-chips">
                                <span class="field-chip" data-config-key="${escComposerAttr(f.key)}" data-on-click="applyFieldSuggestion(this.dataset.configKey, '.')">${escapeHtml(stx('chip_cwd_current', '💡 Aktuelles Verzeichnis (.)'))}</span>
                            </div>
                        `;
                    }

                    const fieldId = `setting-input-${f.key.replace(/\./g, '-')}`;
                    const safeFieldId = escComposerAttr(fieldId);
                    const safeFieldKey = escComposerAttr(f.key);
                    const isTestableProviderField = (secId === 'providers' && subId === 'keys') && (
                        String(f.key || '').endsWith('_API_KEY')
                        || f.key === 'OLLAMA_BASE_URL'
                        || f.key === 'LMSTUDIO_BASE_URL'
                    );
                    const testBtnHtml = isTestableProviderField
                        ? `<button type="button" class="btn-outline" style="white-space:nowrap; font-size:0.78rem; padding:0.38rem 0.65rem;" data-config-key="${safeFieldKey}" data-field-id="${safeFieldId}" data-on-click="testProviderApiKey(this.dataset.configKey, this.dataset.fieldId)">${escapeHtml(stx('provider_test_btn', '⚡ Testen'))}</button>`
                        : '';
                    const testStatusHtml = isTestableProviderField
                        ? `<div id="provider-test-status-${safeFieldId}" style="font-size:0.74rem; margin-top:0.35rem; min-height:1em;"></div>`
                        : '';
                    if (f.cliOnly) {
                        const rawDisplayVal = f.type === 'boolean'
                            ? (f.def ? stx('bool_active', 'aktiv (true)') : stx('bool_inactive', 'inaktiv (false)'))
                            : ((f.optionLabels && f.optionLabels[String(f.def ?? '')]) || String(f.def ?? ''));
                        // Audit HIGH-4: Kanonische CLI-Werte statt lokalisierter Anzeige-Labels (`&`, `(`),
                        // und für reine Anzeige-Felder (`gateway.ws_status`) keinen unsicheren CLI-Set-Befehl erzeugen.
                        let cliValueToken = '';
                        if (f.type === 'boolean') {
                            cliValueToken = f.def ? 'false' : 'true';
                        } else if (f.key === 'permissions.sandbox_mode') {
                            const low = String(f.def || '').toLowerCase();
                            cliValueToken = low.includes('unrestricted') || low.includes('uneingeschränkt')
                                ? 'unrestricted'
                                : (low.includes('home') || low.includes('benutzerprofil') || low.includes('user profile')
                                    ? 'home'
                                    : 'project');
                        } else if (f.key === 'gateway.ws_status') {
                            cliValueToken = '';
                        } else {
                            const cand = String(f.def ?? '').trim();
                            cliValueToken = (cand && /^[A-Za-z0-9._:@\/-]+$/.test(cand)) ? cand : '';
                        }
                        const cliCmd = cliValueToken ? `rusty_hermes config set ${f.key} ${cliValueToken}` : '';
                        const cliButtonsHtml = cliCmd
                            ? `<button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 9px;" data-cli-cmd="${escComposerAttr(cliCmd)}" data-on-click="window.HermesBackendHub && window.HermesBackendHub.copyCli(this.dataset.cliCmd)">${escapeHtml(stx('cli_copy', '📋 CLI kopieren'))}</button>`
                              + `<button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 9px;" data-cli-cmd="${escComposerAttr(cliCmd)}" data-on-click="window.HermesBackendHub && window.HermesBackendHub.sendCliToTerminal(this.dataset.cliCmd)" title="${escapeHtml(stx('cli_send_term_tip', 'Befehl in die lokale Terminal-Prüfleiste einfügen (ohne automatische Ausführung)'))}">${escapeHtml(stx('cli_send_term', '▶ Terminal'))}</button>`
                            : '';
                        if (f.key === 'security.prompt_guard.fail_closed' && window.HermesSecuritySettings) {
                            const cfgSnapshot = Object.assign({}, window.__configCache || {}, {
                                'security.prompt_guard.fail_closed': (window.__configCache && window.__configCache['security.prompt_guard.fail_closed'] !== undefined)
                                    ? window.__configCache['security.prompt_guard.fail_closed']
                                    : f.def,
                            });
                            const badge = window.HermesSecuritySettings.formatFailClosedBadge(cfgSnapshot);
                            control = `
                                <div style="display:flex; align-items:center; gap:0.45rem; flex-wrap:wrap;">
                                    <span class="badge-status" id="settings-effective-fail-closed-badge" data-cli-only="true" style="background:${badge.bg}; color:${badge.color}; font-size:0.74rem;">${escapeHtml(badge.text)}</span>
                                    ${cliButtonsHtml}
                                </div>
                            `;
                        } else {
                            control = `
                                <div style="display:flex; align-items:center; gap:0.45rem; flex-wrap:wrap;">
                                    <span class="badge-status" data-cli-only="true" style="background:rgba(245,158,11,0.14); color:#fbbf24; font-size:0.74rem;">${escapeHtml(stx('cli_protected', `🔒 CLI-geschützt (${rawDisplayVal})`, { val: rawDisplayVal }))}</span>
                                    ${cliButtonsHtml}
                                </div>
                            `;
                        }
                    } else if (f.key === 'terminal.env_passthrough') {
                        const rawCsv = String((window.__configCache && window.__configCache['terminal.env_passthrough'] !== undefined) ? window.__configCache['terminal.env_passthrough'] : f.def);
                        chips = `
                            <div class="env-passthrough-picker" id="env-passthrough-picker-mount">
                                ${buildEnvPassthroughPickerInnerHtml(rawCsv)}
                            </div>
                        `;
                        control = `<input type="hidden" id="${safeFieldId}" data-config-key="${safeFieldKey}" value="${escComposerAttr(rawCsv)}">`;
                    } else if (f.type === 'boolean') {
                        control = `<label class="switch"><input type="checkbox" id="${safeFieldId}" data-config-key="${safeFieldKey}" ${f.def ? 'checked' : ''} data-on-change="saveConfigField(this.dataset.configKey, this.checked)"><span class="slider"></span></label>`;
                    } else if (f.type === 'select') {
                        let opts = f.options.map(opt => {
                            const optDisp = (f.optionLabels && Object.prototype.hasOwnProperty.call(f.optionLabels, opt))
                                ? f.optionLabels[opt]
                                : opt;
                            return `<option value="${escComposerAttr(opt)}" ${String(opt).toLowerCase() === String(f.def).toLowerCase() ? 'selected' : ''}>${escapeHtml(optDisp)}</option>`;
                        }).join('');
                        control = `<select class="input-select" id="${safeFieldId}" data-config-key="${safeFieldKey}" data-on-change="saveConfigField(this.dataset.configKey, this.value)">${opts}</select>`;
                    } else if (f.type === 'number') {
                        const numAttrs = [
                            `step="${f.step !== undefined ? f.step : 'any'}"`,
                            f.min !== undefined ? `min="${f.min}"` : '',
                            f.max !== undefined ? `max="${f.max}"` : ''
                        ].filter(Boolean).join(' ');
                        control = `<input type="number" class="input-text" id="${safeFieldId}" data-config-key="${safeFieldKey}" value="${escComposerAttr(f.def)}" ${numAttrs} data-on-change="saveConfigField(this.dataset.configKey, this.value)">`;
                    } else if (f.type === 'password') {
                        control = `
                            <div style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">
                                <input type="password" class="input-text" id="${safeFieldId}" data-config-key="${safeFieldKey}" value="${escapeHtml(String(f.def || ''))}" placeholder="●●●●●●●●" data-on-change="saveConfigField(this.dataset.configKey, this.value)">
                                <button type="button" class="btn-outline" style="padding:0.38rem 0.55rem;" data-field-id="${safeFieldId}" data-on-click="togglePasswordVisibility(this.dataset.fieldId, this)" title="${escapeHtml(stx('pw_toggle_tip', 'Klartext anzeigen / verbergen'))}">👁</button>
                                ${testBtnHtml}
                            </div>
                        `;
                    } else if (f.type === 'range') {
                        control = `
                            <div style="display:flex; align-items:center; gap:0.75rem;">
                                <input type="range" class="input-range" id="${safeFieldId}" data-config-key="${safeFieldKey}" data-label-id="lbl-${safeFieldId}" min="${f.min}" max="${f.max}" step="${f.step}" value="${escComposerAttr(f.def)}" data-on-input="const l = document.getElementById(this.dataset.labelId); if(l) l.innerText = this.value + 'x';" data-on-change="saveConfigField(this.dataset.configKey, this.value)">
                                <span id="lbl-${safeFieldId}" style="font-size:0.78rem; font-weight:600; min-width:36px; color:var(--accent);">${f.def}x</span>
                            </div>
                        `;
                    } else {
                        const textInput = `<input type="text" class="input-text" id="${safeFieldId}" data-config-key="${safeFieldKey}" value="${escapeHtml(String(f.def))}" data-on-change="saveConfigField(this.dataset.configKey, this.value)">`;
                        control = testBtnHtml
                            ? `<div style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">${textInput}${testBtnHtml}</div>`
                            : textInput;
                    }

                    const cardId = `card-setting-${f.key.replace(/\./g, '-')}`;
                    fieldsHtml += `
                        <div class="card" id="${cardId}">
                            <div class="card-row ${f.type === 'boolean' ? 'has-switch' : ''}">
                                <div class="card-info">
                                    <div class="card-label">${escapeHtml(f.label)}</div>
                                    <div class="card-hint">${escapeHtml(f.hint)}</div>
                                    ${chips}
                                    ${testStatusHtml}
                                </div>
                                ${control}
                            </div>
                        </div>
                    `;
                });
            } else {
                fieldsHtml = `<div class="card"><div class="card-row"><div class="card-info"><div class="card-label">${escapeHtml(stx('section_empty', 'Bereich leer'))}</div></div></div></div>`;
            }

            let extraPetHtml = '';
            if (secId === 'appearance' && subId === 'pet') {
                const posInfo = window.HermesPetDrag ? window.HermesPetDrag.getPosition() : null;
                const posText = posInfo
                    ? stx('pet_pos_free', `Frei platziert (${posInfo.x}px, ${posInfo.y}px)`, { x: posInfo.x, y: posInfo.y })
                    : stx('pet_pos_default', 'Standard-Position (unten rechts)');
                extraPetHtml = `
                    <div class="card">
                        <div class="card-row">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(stx('pet_pos_title', 'Begleiter-Position & Fenster'))}</div>
                                <div class="card-hint">${escapeHtml(stx('pet_pos_hint', 'Ziehe den Begleiter per Maus/Touch frei im Fenster oder löse ihn in ein eigenes schwebendes Fenster.'))} <span id="pet-position-readout" style="color:var(--accent); font-weight:600;">${escapeHtml(posText)}</span></div>
                            </div>
                            <div style="display:flex; gap:0.5rem; flex-wrap:wrap;">
                                <button type="button" class="btn-outline" data-on-click="window.HermesPetDrag && window.HermesPetDrag.reset()">${escapeHtml(stx('pet_pos_reset', '📍 Position zurücksetzen'))}</button>
                                <button type="button" class="btn-outline" data-on-click="window.HermesNative && window.HermesNative.openAuxWindow('pet-overlay')">${escapeHtml(stx('pet_pos_popout', '↗ Eigenes Fenster'))}</button>
                            </div>
                        </div>
                    </div>
                `;
            }

            if (secId === 'chat' && subId === 'behavior') {
                body.innerHTML = `
                    <div class="page-header" style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:1rem;">
                        <div>
                            <h1 class="page-title">${sec.icon} ${escapeHtml(sec.title)} → ${escapeHtml(subTitle)}</h1>
                            <p class="page-desc">${escapeHtml(stx('beh_desc', 'Verwalte isolierte Profile (Datenbank + eigene Markdown-Dateien), die Assistenten-Persönlichkeit sowie SOUL.md, AGENTS.md, USER.md und MEMORY.md zentral an einem Ort.'))}</p>
                        </div>
                        <button class="btn-send" style="padding:0.5rem 1.2rem; font-size:0.85rem; display:flex; align-items:center; gap:0.4rem; background:#38bdf8; color:#041019; font-weight:700;" data-on-click="saveAllSettingsInCurrentView()">
                            <span>💾</span> ${escapeHtml(stx('save_all_btn', 'Einstellungen speichern'))}
                        </button>
                    </div>

                    <div class="settings-section-heading">
                        <span>${escapeHtml(stx('beh_sec1', '👤 1. Profile (Isolierte Datenbank + Eigene Dateien)'))}</span>
                    </div>
                    <div class="card" id="settings-profile-manager-card">
                        <div class="card-row" style="margin-bottom:0.75rem; flex-wrap:wrap; gap:0.65rem;">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(stx('beh_active_profile', 'Aktives Profil:'))} <span class="badge-status" id="settings-active-profile-pill">default</span></div>
                                <div class="card-hint">${escapeHtml(stx('beh_profile_hint', 'Wechseln, anlegen, umbenennen oder löschen. Grüne Badges zeigen profil-eigene SOUL.md-, AGENTS.md-, USER.md- und MEMORY.md-Dateien an.'))}</div>
                            </div>
                            <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
                                <button type="button" class="btn-outline" data-on-click="loadProfiles()">${escapeHtml(stx('beh_btn_refresh', '🔄 Aktualisieren'))}</button>
                                <button type="button" class="btn-send" style="padding:0.38rem 0.85rem; font-size:0.78rem;" data-on-click="createProfilePrompt()">${escapeHtml(stx('beh_btn_new_profile', '➕ Neues Profil…'))}</button>
                            </div>
                        </div>
                        <div id="settings-profile-manager-list" class="settings-profile-grid">
                            <div style="font-size:0.78rem; color:var(--text-secondary);">${escapeHtml(stx('beh_loading_profiles', 'Lade Profile…'))}</div>
                        </div>
                    </div>

                    <div class="settings-section-heading">
                        <span>${escapeHtml(stx('beh_sec2', '🎭 2. Verhalten & Persönlichkeit'))}</span>
                    </div>
                    ${fieldsHtml}
                    <div class="card persona-presets-editor" id="settings-persona-presets-card">
                        <div class="card-row" style="margin-bottom:0.55rem; flex-wrap:wrap; gap:0.5rem;">
                            <div class="card-info">
                                <div class="card-label">${escapeHtml(stx('beh_persona_title', '🎭 Editierbare Persona-Vorlagen'))} (<span id="persona-preset-active-label">Hermes</span>)</div>
                                <div class="card-hint">${escapeHtml(stx('beh_persona_hint', 'Passe den Stil-Prompt der gewählten Persona an oder lege eigene Personas für das Dropdown oben an. (Hermes nutzt pur deine SOUL.md.)'))}</div>
                            </div>
                            <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
                                <button type="button" class="btn-outline" id="btn-persona-preset-delete" data-on-click="deleteCurrentPersonalityPreset()">${escapeHtml(stx('beh_btn_delete', '🗑️ Löschen'))}</button>
                                <button type="button" class="btn-send" id="btn-persona-preset-save" style="padding:0.35rem 0.8rem; font-size:0.78rem;" data-on-click="saveCurrentPersonalityPreset()">${escapeHtml(stx('beh_btn_save_persona', '💾 Persona speichern'))}</button>
                            </div>
                        </div>
                        <textarea id="persona-preset-prompt-input" class="persona-doc-editor" style="min-height:92px; height:105px; margin-bottom:0.6rem;" placeholder="${escapeHtml(stx('beh_persona_prompt_ph', 'Optionaler Stil-/Verhaltens-Prompt für diese Persona…'))}" data-on-input="onPersonalityPresetPromptInput()"></textarea>
                        <div style="display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;">
                            <input type="text" class="input-text" id="persona-preset-new-name" placeholder="${escapeHtml(stx('beh_persona_new_ph', 'Neue Persona anlegen (z. B. Architekt, Reviewer)…'))}" style="flex:1; min-width:200px;" data-on-keydown="if(event.key==='Enter'){event.preventDefault();addCustomPersonalityPreset();}">
                            <button type="button" class="btn-outline" data-on-click="addCustomPersonalityPreset()">${escapeHtml(stx('beh_btn_new_persona', '➕ Neue Persona'))}</button>
                        </div>
                    </div>

                    <div class="settings-section-heading">
                        <span>${escapeHtml(stx('beh_sec3', '🧠 3. Persona-, Agent- & Gedächtnis-Dateien'))}</span>
                    </div>
                    <div class="card" id="settings-persona-files-card">
                        <div class="persona-editor-tabs">
                            <button type="button" class="btn-outline" id="btn-set-doc-soul" data-on-click="loadSettingsPersonaFile('SOUL.md')">🧠 SOUL.md</button>
                            <button type="button" class="btn-outline" id="btn-set-doc-agents" data-on-click="loadSettingsPersonaFile('AGENTS.md')">🤖 AGENTS.md</button>
                            <button type="button" class="btn-outline" id="btn-set-doc-user" data-on-click="loadSettingsPersonaFile('USER.md')">👤 USER.md</button>
                            <button type="button" class="btn-outline" id="btn-set-doc-memory" data-on-click="loadSettingsPersonaFile('MEMORY.md')">📚 MEMORY.md</button>
                            <div style="margin-left:auto; display:flex; gap:0.45rem; flex-wrap:wrap;">
                                <button type="button" class="btn-outline" id="btn-set-doc-reload" data-on-click="reloadSettingsPersonaFileFromDisk()" title="${escapeHtml(stx('beh_btn_reload_tip', 'Lokalen Entwurf verwerfen und Datei von Festplatte neu laden'))}">${escapeHtml(stx('beh_btn_reload', '🔄 Neu laden'))}</button>
                                <button type="button" class="btn-send" id="btn-set-doc-save" style="padding:0.35rem 0.85rem; font-size:0.78rem;" data-on-click="saveSettingsPersonaFile()">${escapeHtml(stx('beh_btn_save_file', '💾 Datei speichern'))}</button>
                            </div>
                        </div>
                        <div class="persona-meta-bar">
                            <span>${escapeHtml(stx('beh_meta_profile', 'Profil:'))} <strong id="settings-persona-profile-badge">default</strong></span>
                            <span class="persona-scope-pill is-template" id="settings-persona-scope-badge">${escapeHtml(typeof t === 'function' ? t('loading') : 'Lade…')}</span>
                            <span class="persona-scope-pill is-inherited" id="settings-persona-dirty-badge" style="display:none;">${escapeHtml(stx('beh_meta_unsaved', '● Ungespeichert'))}</span>
                            <code id="settings-persona-path" style="font-size:0.72rem; word-break:break-all;">…</code>
                            <span id="settings-persona-charcount" style="margin-left:auto; font-size:0.72rem;">0 ${escapeHtml(stx('beh_chars_unit', 'Zeichen'))}</span>
                        </div>
                        <textarea id="settings-persona-textarea" class="persona-doc-editor" placeholder="${escapeHtml(stx('beh_editor_ph', 'Lade Markdown-Inhalt…'))}" data-on-input="onSettingsPersonaInput(this.value)" data-on-keydown="if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='s'){event.preventDefault();saveSettingsPersonaFile();}"></textarea>
                    </div>
                `;
                renderSettingsProfileManager();
                syncPersonalityDropdownAndEditor();
                loadSettingsPersonaFile(window.__settingsPersonaFile || 'SOUL.md');
                return;
            }

            let extraSectionHtml = '';
            if (secId === 'model' && subId === 'delegation') {
                extraSectionHtml = `<div id="settings-subagent-matrix-mount" style="margin-top:0.85rem;"></div>`;
            }

            body.innerHTML = `
                <div class="page-header" style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:1rem;">
                    <div>
                        <h1 class="page-title">${sec.icon} ${escapeHtml(sec.title)} → ${escapeHtml(subTitle)}</h1>
                        <p class="page-desc">${escapeHtml(stx('page_desc_tpl', `Konfiguration für ${sec.title} (${subTitle}). Alle Änderungen werden nativ in der SQLite-Datenbank persistiert.`, { sec: sec.title, sub: subTitle }))}</p>
                    </div>
                    <button class="btn-send" style="padding:0.5rem 1.2rem; font-size:0.85rem; display:flex; align-items:center; gap:0.4rem; background:#38bdf8; color:#041019; font-weight:700;" data-on-click="saveAllSettingsInCurrentView()">
                        <span>💾</span> ${escapeHtml(stx('save_all_btn', 'Einstellungen speichern'))}
                    </button>
                </div>
                ${terminalBackendBannerHtml}
                ${fieldsHtml}
                ${terminalBackendExtraHtml}
                ${extraPetHtml}
                ${extraSectionHtml}
            `;
            if (secId === 'model' && subId === 'delegation' && typeof renderSubagentMatrix === 'function') {
                renderSubagentMatrix('settings-subagent-matrix-mount');
            }
        }

        const DEFAULT_PERSONALITY_PRESETS = [
            { name: 'Hermes', prompt: '' },
            { name: 'Helpful', prompt: 'Sei besonders hilfsbereit, strukturiert und erkläre Schritte verständlich.' },
            { name: 'Concise', prompt: 'Antworte extrem präzise, knapp und direkt ohne Fülltext.' },
            { name: 'Curious', prompt: 'Hinterfrage Annahmen konstruktiv, zeige Alternativen und prüfe Edge-Cases.' },
            { name: 'Academic', prompt: 'Antworte analytisch, fachlich fundiert und mit klarer Begründung.' },
        ];
        window.__personaPresetDirty = false;

        function getPersonalityPresets() {
            const merged = DEFAULT_PERSONALITY_PRESETS.map(p => ({ name: p.name, prompt: p.prompt }));
            const raw = window.__configCache && window.__configCache['display.personality_presets'];
            if (raw) {
                try {
                    const arr = typeof raw === 'string' ? JSON.parse(raw) : raw;
                    if (Array.isArray(arr)) {
                        arr.forEach(item => {
                            const name = String(item && item.name || '').trim();
                            const prompt = String(item && item.prompt || '');
                            if (!name) return;
                            const idx = merged.findIndex(x => x.name.toLowerCase() === name.toLowerCase());
                            if (idx >= 0) merged[idx] = { name: merged[idx].name, prompt };
                            else merged.push({ name, prompt });
                        });
                    }
                } catch (_) { /* ignore invalid JSON */ }
            }
            return merged;
        }

        function syncPersonalityDropdownAndEditor() {
            const sel = document.getElementById('setting-input-display-personality');
            const promptEl = document.getElementById('persona-preset-prompt-input');
            const lblEl = document.getElementById('persona-preset-active-label');
            const delBtn = document.getElementById('btn-persona-preset-delete');
            const presets = getPersonalityPresets();
            const activeName = String((window.__configCache && window.__configCache['display.personality']) || (sel && sel.value) || 'Hermes').trim() || 'Hermes';

            if (sel) {
                const hasMatch = presets.some(p => p.name.toLowerCase() === activeName.toLowerCase());
                const list = hasMatch ? presets : presets.concat([{ name: activeName, prompt: '' }]);
                sel.innerHTML = list.map(p =>
                    `<option value="${escapeHtml(p.name)}" ${p.name.toLowerCase() === activeName.toLowerCase() ? 'selected' : ''}>${escapeHtml(p.name)}</option>`
                ).join('');
                sel.onchange = function () { onPersonalitySelectionChanged(this.value); };
            }

            const matched = presets.find(p => p.name.toLowerCase() === activeName.toLowerCase()) || { name: activeName, prompt: '' };
            if (lblEl) lblEl.textContent = matched.name;
            if (promptEl) {
                promptEl.value = matched.prompt || '';
                window.__personaPresetDirty = false;
            }
            if (delBtn) {
                delBtn.disabled = matched.name.toLowerCase() === 'hermes';
            }
        }

        async function onPersonalitySelectionChanged(val) {
            const name = String(val || 'Hermes').trim() || 'Hermes';
            await saveConfigField('display.personality', name);
            syncPersonalityDropdownAndEditor();
        }

        function onPersonalityPresetPromptInput() {
            window.__personaPresetDirty = true;
        }

        async function saveCurrentPersonalityPreset(opts) {
            const sel = document.getElementById('setting-input-display-personality');
            const promptEl = document.getElementById('persona-preset-prompt-input');
            if (!sel || !promptEl) return false;
            const name = String(sel.value || 'Hermes').trim() || 'Hermes';
            const prompt = promptEl.value;
            const presets = getPersonalityPresets();
            const idx = presets.findIndex(p => p.name.toLowerCase() === name.toLowerCase());
            if (idx >= 0) presets[idx] = { name: presets[idx].name, prompt };
            else presets.push({ name, prompt });
            await saveConfigField('display.personality_presets', JSON.stringify(presets), { silent: !!(opts && opts.quiet) });
            window.__personaPresetDirty = false;
            if (!(opts && opts.quiet)) {
                showButterbarNotice(`✔ Persona "${name}" gespeichert!`);
            }
            return true;
        }

        async function addCustomPersonalityPreset() {
            const inp = document.getElementById('persona-preset-new-name');
            const promptEl = document.getElementById('persona-preset-prompt-input');
            const name = inp ? inp.value.trim() : '';
            if (!name) {
                showButterbarNotice('Bitte einen Namen für die neue Persona eingeben.');
                return;
            }
            const presets = getPersonalityPresets();
            if (!presets.some(p => p.name.toLowerCase() === name.toLowerCase())) {
                presets.push({
                    name,
                    prompt: `Antworte im gewünschten Charakterstil '${name}'.`,
                });
            }
            await saveConfigField('display.personality_presets', JSON.stringify(presets), { silent: true });
            await saveConfigField('display.personality', name, { silent: true });
            if (inp) inp.value = '';
            syncPersonalityDropdownAndEditor();
            if (promptEl) promptEl.focus();
            showButterbarNotice(`✔ Neue Persona "${name}" angelegt & aktiviert!`);
        }

        async function deleteCurrentPersonalityPreset() {
            const sel = document.getElementById('setting-input-display-personality');
            const name = sel ? String(sel.value || '').trim() : '';
            if (!name || name.toLowerCase() === 'hermes') return;
            const next = getPersonalityPresets().filter(p => p.name.toLowerCase() !== name.toLowerCase());
            await saveConfigField('display.personality_presets', JSON.stringify(next), { silent: true });
            await saveConfigField('display.personality', 'Hermes', { silent: true });
            syncPersonalityDropdownAndEditor();
            showButterbarNotice(`🗑️ Persona "${name}" entfernt (zurück auf Hermes).`);
        }

        window.__personaDrafts = window.__personaDrafts || {};
        window.__settingsPersonaFile = window.__settingsPersonaFile || 'SOUL.md';
        window.__settingsPersonaDirty = false;
        window.__settingsPersonaMeta = null;
        let __settingsPersonaLoadSeq = 0;

        function getSettingsPersonaProfileKey() {
            return String(window.__activeProfileName || 'default');
        }

        function setSettingsPersonaDirty(isDirty) {
            window.__settingsPersonaDirty = !!isDirty;
            const badge = document.getElementById('settings-persona-dirty-badge');
            if (badge) badge.style.display = window.__settingsPersonaDirty ? 'inline-flex' : 'none';
        }

        function openProfilePersonaSettings(file) {
            if (typeof closeAllHeaderMenus === 'function') closeAllHeaderMenus();
            if (file) window.__settingsPersonaFile = String(file);
            settingsSearchQuery = '';
            activeSettingsSection = 'chat';
            activeSettingsSubpage = 'behavior';
            switchNav('settings');
            selectSettingsSubpage('chat', 'behavior');
        }

        function renderSettingsProfileManager() {
            const listEl = document.getElementById('settings-profile-manager-list');
            const activePill = document.getElementById('settings-active-profile-pill');
            const activeName = getSettingsPersonaProfileKey();
            const defaultLbl = (typeof t === 'function') ? t('profile_default', 'Standard') : 'Standard';
            if (activePill) {
                activePill.textContent = activeName === 'default' ? `default (${defaultLbl})` : activeName;
            }
            if (!listEl) return;

            let profiles = Array.isArray(window.__profiles) ? window.__profiles : [];
            if (!profiles.length) {
                profiles = [{
                    name: 'default',
                    is_default: true,
                    active: !activeName || activeName === 'default',
                    has_soul: false,
                    has_agents: false,
                    has_user: false,
                    has_memory: false,
                }];
            }

            const activeWord = (typeof t === 'function') ? t('active', 'Aktiv') : 'Aktiv';
            const inactiveWord = (typeof t === 'function') ? t('inactive', 'Inaktiv') : 'Inaktiv';
            listEl.innerHTML = profiles.map(p => {
                const safeProfileName = escComposerAttr(p.name);
                const docBadge = (present, label, title) =>
                    `<span class="profile-doc-badge ${present ? 'present' : ''}" title="${escapeHtml(title)}">${escapeHtml(label)}</span>`;
                const badgesHtml =
                    docBadge(p.has_soul, 'SOUL', 'SOUL.md') +
                    docBadge(p.has_agents, 'AGENTS', 'AGENTS.md') +
                    docBadge(p.has_user, 'USER', 'USER.md') +
                    docBadge(p.has_memory, 'MEMORY', 'MEMORY.md');
                const renameDeleteHtml = p.is_default ? '' : (
                    `<button type="button" class="btn-outline" style="padding:0.2rem 0.45rem; font-size:0.72rem;" data-profile-name="${safeProfileName}" data-on-click="renameProfile(this.dataset.profileName)" ${p.active ? `disabled title="${escapeHtml(stx('beh_prof_rename_dis', 'Aktives Profil erst wechseln zum Umbenennen'))}"` : `title="${escapeHtml(stx('beh_prof_rename_tip', 'Profil umbenennen'))}"`}>✏️</button>` +
                    `<button type="button" class="btn-outline" style="padding:0.2rem 0.45rem; font-size:0.72rem;" data-profile-name="${safeProfileName}" data-on-click="deleteProfile(this.dataset.profileName)" ${p.active ? `disabled title="${escapeHtml(stx('beh_prof_del_dis', 'Aktives Profil kann nicht gelöscht werden'))}"` : `title="${escapeHtml(stx('beh_prof_del_tip', 'Profil löschen'))}"`}>🗑️</button>`
                );
                return `
                    <div class="settings-profile-item ${p.active ? 'is-active' : ''}">
                        <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem;">
                            <div style="font-weight:700; font-size:0.84rem; color:var(--text-primary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                                ${p.active ? '🟢' : '⚪'} ${escapeHtml(p.name)}${p.is_default ? ` (${escapeHtml(defaultLbl)})` : ''}
                            </div>
                            <span class="badge-status" style="font-size:0.66rem; ${p.active ? 'background:rgba(34,197,94,0.18); color:#4ade80;' : ''}">${escapeHtml(p.active ? activeWord : inactiveWord)}</span>
                        </div>
                        <div class="profile-doc-badges">${badgesHtml}</div>
                        <div style="display:flex; align-items:center; gap:0.35rem; margin-top:auto; flex-wrap:wrap;">
                            <button type="button" class="${p.active ? 'btn-outline' : 'btn-send'}" style="padding:0.24rem 0.65rem; font-size:0.74rem;" data-profile-name="${safeProfileName}" data-on-click="switchProfile(this.dataset.profileName)" ${p.active ? 'disabled' : ''}>${escapeHtml(p.active ? stx('beh_prof_active_btn', '✓ Aktiv') : stx('beh_prof_activate', 'Aktivieren'))}</button>
                            ${renameDeleteHtml}
                        </div>
                    </div>
                `;
            }).join('');
        }

        function formatPersonaScopeBadge(scope, exists) {
            if (scope === 'profile') return { text: stx('scope_profile', 'Profil-Datei'), cls: 'is-profile' };
            if (scope === 'global') return { text: stx('scope_global', 'Globale Datei'), cls: 'is-global' };
            if (scope === 'inherited') return { text: stx('scope_inherited', 'Geerbt (noch nicht im Profil)'), cls: 'is-inherited' };
            if (scope === 'workspace') {
                return exists
                    ? { text: stx('scope_workspace', 'Workspace-Datei'), cls: 'is-global' }
                    : { text: stx('scope_workspace_new', 'Workspace (noch nicht im Profil)'), cls: 'is-inherited' };
            }
            return { text: stx('scope_template', 'Vorlage (ungespeichert)'), cls: 'is-template' };
        }

        function applySettingsPersonaMeta(meta, charLen) {
            const profEl = document.getElementById('settings-persona-profile-badge');
            const scopeEl = document.getElementById('settings-persona-scope-badge');
            const pathEl = document.getElementById('settings-persona-path');
            const countEl = document.getElementById('settings-persona-charcount');
            const m = meta || {};
            if (profEl) profEl.textContent = m.profile || getSettingsPersonaProfileKey();
            if (scopeEl) {
                const badge = formatPersonaScopeBadge(m.scope || 'template', !!m.exists);
                scopeEl.textContent = badge.text;
                scopeEl.className = 'persona-scope-pill ' + badge.cls;
            }
            if (pathEl) {
                const srcPath = m.path || '';
                const savePath = m.save_path || '';
                if (savePath && srcPath && savePath !== srcPath && (m.scope === 'inherited' || (m.scope === 'workspace' && !m.exists))) {
                    pathEl.textContent = stx('scope_src_dst', `Quelle: ${srcPath} → Ziel: ${savePath}`, { src: srcPath, dst: savePath });
                } else {
                    pathEl.textContent = srcPath || savePath || '—';
                }
            }
            if (countEl) {
                const localeFmt = (typeof getLang === 'function' && getLang() === 'en') ? 'en-US' : 'de-DE';
                countEl.textContent = `${Number(charLen || 0).toLocaleString(localeFmt)} ${stx('beh_chars_unit', 'Zeichen')}`;
            }
        }

        async function loadSettingsPersonaFile(file) {
            const validFiles = ['SOUL.md', 'AGENTS.md', 'USER.md', 'MEMORY.md'];
            const targetFile = validFiles.includes(file) ? file : 'SOUL.md';
            window.__settingsPersonaFile = targetFile;

            const btnMap = {
                'SOUL.md': 'btn-set-doc-soul',
                'AGENTS.md': 'btn-set-doc-agents',
                'USER.md': 'btn-set-doc-user',
                'MEMORY.md': 'btn-set-doc-memory',
            };
            Object.entries(btnMap).forEach(([fname, id]) => {
                const btn = document.getElementById(id);
                if (btn) btn.classList.toggle('active', fname === targetFile);
            });

            const textarea = document.getElementById('settings-persona-textarea');
            if (!textarea) return;

            const seq = ++__settingsPersonaLoadSeq;
            const profKey = getSettingsPersonaProfileKey();
            const draftKey = `${profKey}::${targetFile}`;
            const cachedDraft = window.__personaDrafts && window.__personaDrafts[draftKey];
            if (cachedDraft && typeof cachedDraft.content === 'string') {
                textarea.value = cachedDraft.content;
                window.__settingsPersonaMeta = cachedDraft.meta || { profile: profKey, scope: 'template', path: '' };
                setSettingsPersonaDirty(true);
                applySettingsPersonaMeta(window.__settingsPersonaMeta, cachedDraft.content.length);
                return;
            }

            setSettingsPersonaDirty(false);
            textarea.value = '';
            textarea.placeholder = `Lade ${targetFile}...`;
            applySettingsPersonaMeta({ profile: profKey, scope: 'template', path: 'Lade…' }, 0);

            try {
                const res = await fetch(`${API_BASE}/api/memory?file=${encodeURIComponent(targetFile)}`);
                const data = await res.json();
                if (seq !== __settingsPersonaLoadSeq) return;
                const currentTa = document.getElementById('settings-persona-textarea');
                if (!currentTa) return;
                const text = String(data.content || '');
                currentTa.value = text;
                window.__settingsPersonaMeta = data;
                setSettingsPersonaDirty(false);
                applySettingsPersonaMeta(data, text.length);
            } catch (err) {
                if (seq !== __settingsPersonaLoadSeq) return;
                const currentTa = document.getElementById('settings-persona-textarea');
                if (!currentTa) return;
                currentTa.value = `# ${targetFile}\nKonnte nicht geladen werden: ${err && err.message ? err.message : 'Fehler'}`;
                applySettingsPersonaMeta({ profile: profKey, scope: 'template', path: 'Fehler beim Laden' }, currentTa.value.length);
            }
        }

