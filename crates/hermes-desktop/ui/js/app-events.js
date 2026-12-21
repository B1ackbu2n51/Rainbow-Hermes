        function playEventSound(kind) {
            const cfg = window.__configCache || {};
            if (kind === 'pet') {
                if (cfg['pet.sound'] === false || cfg['pet.sound'] === 'false') return;
            } else {
                if (!(cfg['notify.sound_enabled'] === true || cfg['notify.sound_enabled'] === 'true')) return;
            }
            try {
                const Ctx = window.AudioContext || window.webkitAudioContext;
                if (!Ctx) return;
                if (!_hermesAudioCtx) _hermesAudioCtx = new Ctx();
                if (_hermesAudioCtx.state === 'suspended') _hermesAudioCtx.resume();
                const osc = _hermesAudioCtx.createOscillator();
                const gain = _hermesAudioCtx.createGain();
                osc.type = kind === 'pet' ? 'triangle' : 'sine';
                osc.frequency.setValueAtTime(kind === 'pet' ? 660 : 523.25, _hermesAudioCtx.currentTime);
                osc.frequency.exponentialRampToValueAtTime(kind === 'pet' ? 880 : 659.25, _hermesAudioCtx.currentTime + 0.11);
                gain.gain.setValueAtTime(0.06, _hermesAudioCtx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.001, _hermesAudioCtx.currentTime + 0.16);
                osc.connect(gain);
                gain.connect(_hermesAudioCtx.destination);
                osc.start();
                osc.stop(_hermesAudioCtx.currentTime + 0.17);
            } catch {}
        }

        let _petSpeechHideTimer = null;
        function showPetReactionBubble(text) {
            const bubble = document.getElementById("pet-speech-bubble");
            const txt = document.getElementById("pet-speech-text");
            if (!bubble || !txt) return;
            txt.textContent = text;
            bubble.style.display = "block";
            bubble.style.opacity = "1";
            if (window.HermesPetDrag && typeof window.HermesPetDrag.updateBubblePlacement === "function") {
                window.HermesPetDrag.updateBubblePlacement();
            }
            if (_petSpeechHideTimer) clearTimeout(_petSpeechHideTimer);
            _petSpeechHideTimer = setTimeout(() => {
                if (bubble) bubble.style.display = "none";
            }, 3800);
        }

        function interactWithPet(action) {
            const kind = typeof action === 'string' && action ? action : 'pet';
            const wrap = document.getElementById("pet-avatar-wrap");
            if (wrap) {
                wrap.classList.remove("pet-patted");
                void wrap.offsetWidth;
                wrap.classList.add("pet-patted");
                setTimeout(() => { if (wrap) wrap.classList.remove("pet-patted"); }, 480);
            }

            const nameEl = document.getElementById("pet-name-label");
            const petName = (nameEl && nameEl.textContent ? nameEl.textContent.trim() : '') || 'Kira';
            const reactions = {
                pet: {
                    particle: '❤️',
                    lines: [
                        `Mrrr~ ${petName} schnurrt zufrieden! ❤️`,
                        `${petName} reibt sich am Fensterrahmen… 🐾`,
                        `Purrr! Weiter so! ✨`
                    ]
                },
                feed: {
                    particle: '🐟',
                    lines: [
                        `Nom nom nom! Danke für das Leckerli! 🐟`,
                        `${petName} hat neue Energie für lange Chats! ⚡`,
                        `Lecker! ${petName} leckt sich die Pfoten. 😻`
                    ]
                },
                play: {
                    particle: '🧶',
                    lines: [
                        `Wusch! ${petName} jagt dem Wollknäuel hinterher! 🧶`,
                        `Spielpause! Kurz durchatmen und weiter geht's! 🐾`,
                        `${petName} macht einen kleinen Luftsprung! ✨`
                    ]
                },
                talk: {
                    particle: '💬',
                    lines: [
                        `Tipp von ${petName}: Mit /fork teilst du den KV-Cache-Präfix!`,
                        `Alles unter Kontrolle — ${petName} passt auf deine Tasks auf! 🚀`,
                        `Bereit für den nächsten Prompt! 💪`
                    ]
                }
            };
            const picked = reactions[kind] || reactions.pet;
            const line = picked.lines[Math.floor(Math.random() * picked.lines.length)];
            playEventSound('pet');
            spawnHeartParticle(picked.particle);
            showPetReactionBubble(line);
        }

        function spawnHeartParticle(emoji) {
            const cfg = window.__configCache || {};
            if (cfg['appearance.vibe_hearts'] === false || cfg['appearance.vibe_hearts'] === 'false') return;
            const container = document.getElementById("desktop-pet-container");
            if (!container) return;
            const heart = document.createElement("div");
            heart.innerText = emoji || "❤️";
            heart.style.position = "absolute";
            heart.style.right = (20 + Math.random() * 30) + "px";
            heart.style.bottom = "60px";
            heart.style.fontSize = "1.2rem";
            heart.style.pointerEvents = "none";
            heart.style.transition = "all 0.8s ease-out";
            heart.style.opacity = "1";
            container.appendChild(heart);

            requestAnimationFrame(() => {
                heart.style.transform = "translateY(-40px) scale(1.4)";
                heart.style.opacity = "0";
            });

            setTimeout(() => heart.remove(), 850);
        }

        /* ----------------------------------------------------------------------
           REALTIME WEBSOCKET EVENT BUS (PROPOSAL 1)
           ---------------------------------------------------------------------- */
        let eventSocket = null;
        let wsReconnectTimer = null;
        let wsReconnectDelay = 1000; // F-09: Backoff-Start (exponentiell, Cap 30s)
        let wsHasConnectedOnce = false;

        function initEventWebSocket(force) {
            if (!force && eventSocket && (eventSocket.readyState === WebSocket.OPEN || eventSocket.readyState === WebSocket.CONNECTING)) {
                return;
            }
            if (force && wsReconnectTimer) {
                clearTimeout(wsReconnectTimer);
                wsReconnectTimer = null;
            }
            if (force && eventSocket) {
                try {
                    eventSocket.onopen = null;
                    eventSocket.onclose = null;
                    eventSocket.onerror = null;
                    eventSocket.close();
                } catch {}
                eventSocket = null;
            }
            const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            const wsUrl = `${wsProtocol}//${window.location.host}/api/ws/events`;

            try {
                eventSocket = new WebSocket(wsUrl);

                eventSocket.onopen = () => {
                    const isReconnect = wsHasConnectedOnce;
                    wsHasConnectedOnce = true;
                    console.log("✔ WebSocket Realtime Bus verbunden:", wsUrl);
                    wsReconnectDelay = 1000; // F-09: Backoff bei erfolgreicher Verbindung zurücksetzen
                    if (window.HermesConnectivity) {
                        window.HermesConnectivity.handleWsOpen();
                    } else {
                        const wsDot = document.getElementById("sb-gateway");
                        if (wsDot) wsDot.innerText = `Online :${window.location.port || '8808'} (WS Push)`;
                    }
                    if (isReconnect && typeof reloadActiveTabMessages === 'function' && Array.isArray(chatTabs)) {
                        const activeTab = chatTabs[activeChatTabIndex];
                        if (activeTab && !activeTab.ephemeral && activeTab.sessionId) {
                            reloadActiveTabMessages(activeTab.sessionId);
                        }
                    }
                };

                eventSocket.onmessage = (event) => {
                    try {
                        const data = JSON.parse(event.data);
                        handleRealtimeEvent(data);
                    } catch (e) {
                        console.warn("WS Parse Error:", e);
                    }
                };

                eventSocket.onclose = () => {
                    if (window.HermesConnectivity) {
                        const st = window.HermesConnectivity.getState();
                        window.HermesConnectivity.handleWsClose((st.reconnectAttempt || 0) + 1);
                    }
                    if (!wsReconnectTimer) {
                        // F-09: exponentieller Backoff mit Jitter (1s → Cap 30s), statt fix 3s endlos
                        const delay = Math.min(wsReconnectDelay, 30000);
                        wsReconnectDelay = Math.min(wsReconnectDelay * 2, 60000);
                        wsReconnectTimer = setTimeout(() => {
                            wsReconnectTimer = null;
                            initEventWebSocket();
                        }, delay + Math.floor(Math.random() * 500));
                    }
                };

                eventSocket.onerror = (err) => {
                    console.warn("WebSocket Bus Fehler:", err);
                };
            } catch (e) {
                console.warn("WebSocket Verbindungsfehler:", e);
            }
        }

        // Phase 2.2: Composer-Pill nach Turn-Ende auf das konfigurierte Modell zurücksetzen
        function resetComposerModelPill() {
            const compModelEl = document.getElementById("composer-model-pill-name");
            if (compModelEl && window.__composerModelBaseLabel) {
                compModelEl.innerText = window.__composerModelBaseLabel;
                compModelEl.title = "";
            }
            delete window.__composerModelBaseLabel;
        }

        const wsBackgroundPlaceholders = new Map();

        function handleRealtimeEvent(data) {
            if (!data || !data.type) return;
            if (data.profile && window.__activeProfileName && data.type !== 'profile_switched') {
                if (String(data.profile).toLowerCase() !== String(window.__activeProfileName).toLowerCase()) {
                    return;
                }
            }

            if (data.type === 'session_usage') {
                if (window.HermesStatusMetrics && data.session_id) {
                    window.HermesStatusMetrics.setSessionUsage(data.session_id, data);
                    window.HermesStatusMetrics.refreshContextMeter(null, null, data.session_id, document);
                }
            } else if (data.type === 'context_compressed') {
                if (window.HermesStatusMetrics && data.session_id && Number(data.new_active_tokens || 0) > 0) {
                    const prevUsage = (typeof window.HermesStatusMetrics.getSessionUsage === 'function'
                        ? window.HermesStatusMetrics.getSessionUsage(data.session_id)
                        : null) || {};
                    window.HermesStatusMetrics.setSessionUsage(data.session_id, {
                        ...prevUsage,
                        last_prompt_tokens: Number(data.new_active_tokens)
                    });
                    window.HermesStatusMetrics.refreshContextMeter(null, null, data.session_id, document);
                }
            } else if (data.type === 'turn_complete' || data.type === 'message.complete') {
                const sid = data.session_id;
                const bgPh = sid ? wsBackgroundPlaceholders.get(sid) : null;
                if (sid) wsBackgroundPlaceholders.delete(sid);
                if (bgPh) {
                    bgPh.streaming = false;
                    bgPh.providerWait = null;
                    bgPh.timestamp = data.timestamp || bgPh.timestamp || new Date().toISOString();
                    const pt = Number(data.prompt_tokens || 0);
                    const ct = Number(data.completion_tokens || 0);
                    const tt = Number(data.total_tokens || (pt + ct));
                    const tps = Number(data.tps || 0);
                    const dur = Number(data.duration_secs || 0);
                    const modelName = typeof data.model === 'string' && data.model.trim()
                        ? data.model.trim()
                        : (bgPh.model || null);
                    if (pt > 0 || ct > 0 || tt > 0 || tps > 0 || modelName) {
                        bgPh.turnUsage = {
                            prompt_tokens: pt,
                            completion_tokens: ct,
                            total_tokens: tt,
                            tps,
                            duration_secs: dur,
                            model: modelName
                        };
                    }
                    const bgTab = sid && Array.isArray(chatTabs) ? chatTabs.find(t => t && t.sessionId === sid) : null;
                    const aIdx = bgTab && Array.isArray(bgTab.messages)
                        ? bgTab.messages.filter(x => x && x.role === 'assistant').indexOf(bgPh)
                        : -1;
                    saveTurnMetaEntry(sid, aIdx, bgPh.rowId || null, bgPh.turnUsage || null, bgPh.timestamp || null);
                    if (typeof data.response === 'string' && data.response.length > 0) {
                        const interim = Array.isArray(bgPh._interimParts) ? bgPh._interimParts : [];
                        bgPh.text = (interim.length > 0 && interim[interim.length - 1] !== data.response.trim())
                            ? interim.concat([data.response]).join('\n\n')
                            : data.response;
                    }
                    if (data.reasoning) bgPh.reasoning = data.reasoning;
                }
                if (sid && !(window.HermesChatStream && window.HermesChatStream.isStreamActive && window.HermesChatStream.isStreamActive(sid))) {
                    setTurnRunning(false, sid);
                }
                setPetMood('success', 'Turn erfolgreich abgeschlossen! 🚀');
                // Phase 2.2: Fallback-Markierung zurücksetzen → konfiguriertes Modell anzeigen
                resetComposerModelPill();
                if (window.HermesStatusMetrics) {
                    window.HermesStatusMetrics.onTurnComplete(sid, data, document);
                }
                if (typeof loadSessions === "function") loadSessions();
                // Phase 4: Notification + row_ids für Context-Menü aktuell halten
                if (typeof pushNotification === 'function') pushNotification('✅', 'Turn abgeschlossen', sid ? 'Session: ' + sid : '', sid);
                playEventSound('notify');
                const autoTtsCfg = window.__configCache && window.__configCache['voice.auto_tts'];
                if (autoTtsCfg === true || autoTtsCfg === 'true') {
                    setTimeout(() => {
                        const btns = document.querySelectorAll('#chat-messages .msg-bubble.assistant .tts-always');
                        if (btns.length > 0 && typeof speakAssistantMessage === 'function') {
                            speakAssistantMessage(btns[btns.length - 1]);
                        }
                    }, 220);
                }
                if (sid && typeof reloadActiveTabMessages === 'function' && chatTabs.some(t => t && t.sessionId === sid)) {
                    setTimeout(() => reloadActiveTabMessages(sid), 450);
                }
            } else if (data.type === 'profile_switched') {
                if (typeof loadProfiles === 'function') loadProfiles();
            } else if (data.type === 'model_fallback') {
                // Phase 2.2: Fallback-Modell aktiv → Composer-Pill + Hinweis
                const compModelEl = document.getElementById("composer-model-pill-name");
                if (compModelEl && data.active_model) {
                    if (!window.__composerModelBaseLabel) window.__composerModelBaseLabel = compModelEl.innerText;
                    const label = String(data.active_model);
                    compModelEl.innerText = (label.length > 20 ? label.slice(0, 20) + '...' : label) + " ⚡Fallback";
                    compModelEl.title = `Fallback aktiv: ${data.active_provider || "?"}/${label}` + (data.reason ? `\nGrund: ${data.reason}` : "");
                }
                showButterbarNotice(`🔁 Fallback-Modell aktiv: ${data.active_provider || "?"}/${data.active_model || "?"}`);
            } else if (data.type === 'cwd_changed' || data.type === 'workspaces_changed') {
                if (typeof applyGlobalWorkspacePayload === "function") {
                    applyGlobalWorkspacePayload(data);
                } else if (data.cwd) {
                    const sbCwd = document.getElementById("sb-cwd");
                    if (sbCwd) sbCwd.innerText = data.cwd;
                    if (typeof switchDirectory === "function") switchDirectory(data.cwd);
                }
                if (document.getElementById('modal-cwd-picker')?.classList.contains('open') && typeof renderWorkspaceModalState === 'function') {
                    renderWorkspaceModalState({ preserveInputs: true });
                }
                if (data.type === 'cwd_changed' && data.cwd) {
                    showButterbarNotice(`✔ Arbeitsverzeichnis gewechselt: ${data.cwd}`);
                }
            } else if (data.type === 'session_cwd_changed') {
                const activeSid = (typeof activeSessionId !== 'undefined' && activeSessionId) || window.__activeSessionId;
                if (data.session_id && data.session_id === activeSid && typeof refreshActiveSessionCwd === 'function') {
                    refreshActiveSessionCwd({ sessionId: activeSid });
                }
            } else if (data.type === 'remote_activity') {
                if (typeof pollRemoteSession === "function") pollRemoteSession();
            } else if (data.type === 'clarify_pending' || data.type === 'clarify.requested' || data.type === 'approval_pending' || data.type === 'approval.requested') {
                // Phase 2.6: Agent wartet auf Nutzer-Eingabe → Overlay sofort aktualisieren
                refreshPendingRequests();
                const isClarify = data.type === 'clarify_pending' || data.type === 'clarify.requested';
                if (typeof setPetMood === 'function') {
                    setPetMood('waiting', isClarify ? 'Rückfrage offen!' : 'Freigabe nötig!');
                }
                const cfgNotifyApp = window.__configCache && window.__configCache['notify.approval_required'];
                if (cfgNotifyApp !== false && cfgNotifyApp !== 'false') {
                    pushNotification('🛡️', 'Freigabe erforderlich', data.summary || 'Agent wartet auf Bestätigung.', data.session_id);
                    playEventSound('notify');
                }
            } else if (data.type === 'moa_started') {
                // Phase 2.5: MoA-Engine aktiv — Advisor-Liste anzeigen
                const names = (data.advisors || []).map(a => `${a.provider}/${a.model}`).join(', ');
                showButterbarNotice(`🧠 MoA aktiv (${data.layers || 1} Layer): ${names}`);
            } else if (data.type === 'moa_completed') {
                showButterbarNotice(`🧠 MoA abgeschlossen: ${data.ok} Advisor ok, ${data.failed} fehlgeschlagen`);
            } else if (data.type === 'moa_skipped') {
                showButterbarNotice(`⚠️ MoA übersprungen: ${data.reason || "keine Reference-Modelle"}`);
            } else if (data.type === 'delegation_started') {
                // Phase 2.7: Subagent gestartet
                const shortId = (data.delegation_id || "").slice(0, 8);
                if (typeof setPetMood === 'function') setPetMood('working', `Subagent aktiv… (${shortId})`);
                showButterbarNotice(`🤖 Subagent gestartet (${shortId}): ${data.goal_preview || ""}`);
                if (typeof pushNotification === 'function') pushNotification('🤖', 'Subagent gestartet (' + shortId + ')', data.goal_preview || '', data.child_session_id || data.child_session || data.session_id);
                if (window.HermesSubagents) window.HermesSubagents.onEvent(data);
                if (typeof loadSessions === 'function') loadSessions();
                const agentsView = document.getElementById('view-agents');
                if (agentsView && agentsView.style.display !== 'none' && typeof renderAgentsPanel === 'function') renderAgentsPanel();
            } else if (data.type === 'bg_jobs_waiting') {
                const cnt = data.count || 1;
                if (typeof setPetMood === 'function') setPetMood('working', `Hintergrund-Job läuft… (${cnt})`);
                showButterbarNotice(`⏳ ${cnt} Hintergrund-Aufgabe(n) aktiv — Ergebnis wird automatisch in den Chat gestreamt…`);
            } else if (data.type === 'delegation_completed') {
                const icon = data.status === "completed" ? "✅" : data.status === "stopped" ? "⏹️" : "❌";
                const shortId = (data.delegation_id || "").slice(0, 8);
                showButterbarNotice(`${icon} Subagent ${shortId}: ${data.status}`);
                if (typeof pushNotification === 'function') pushNotification(icon, 'Subagent ' + shortId + ': ' + data.status, data.result_summary ? String(data.result_summary).slice(0, 120) : '', data.child_session_id || data.child_session || data.session_id);
                if (window.HermesSubagents) window.HermesSubagents.onEvent(data);
                if (typeof loadSessions === 'function') loadSessions();
                const agentsView = document.getElementById('view-agents');
                if (agentsView && agentsView.style.display !== 'none' && typeof renderAgentsPanel === 'function') renderAgentsPanel();
            } else if (data.type === 'steer_applied') {
                const icon = data.interrupt ? '⚡' : '🧭';
                const label = data.interrupt ? 'Interrupt-Steuerung angewendet' : 'Kurskorrektur angewendet';
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`${icon} ${label}: ${data.text_preview || ''}`);
                }
            } else if (data.type === 'goal_updated') {
                if (typeof refreshGoalsPanel === 'function') refreshGoalsPanel();
                if (data.status === 'achieved' && typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`🎯 Ziel erreicht: ${data.title || data.goal_id || ''}`);
                } else if (data.status === 'paused_budget' && typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`⏸️ Ziel pausiert (Budget): ${data.title || data.goal_id || ''}`);
                }
            } else if (data.type === 'platform_pairing_requested') {
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`🔐 Pairing-Anfrage (${data.platform || '?'}): Code ${data.code || '?'}`);
                }
                if (typeof pushNotification === 'function') {
                    pushNotification('🔐', 'Plattform-Pairing erforderlich', `${data.platform || 'Plattform'} Code: ${data.code || '?'}`, data.session_id);
                }
                if (typeof loadPairingLists === 'function') loadPairingLists();
            } else if (data.type === 'platform_pairing_approved' || data.type === 'platform_pairing_revoked') {
                if (typeof loadPairingLists === 'function') loadPairingLists();
            } else if (data.type === 'session_inbox_message') {
                if (typeof refreshSessionInbox === 'function') refreshSessionInbox();
                if (typeof showButterbarNotice === 'function' && !data.delivered_live) {
                    showButterbarNotice(`📨 Neue Inbox-Nachricht für ${data.session_id || 'Session'}`);
                }
            } else if (data.type === 'turn_started' || data.type === 'message.start') {
                // WP-8.3a: Wake-Indicator — ehrliche Seam: in-Fenster-Badge statt nativem OS-Overlay
                if (typeof showWakeBadge === 'function') showWakeBadge(data.session_id || '');
                if (typeof setPetMood === 'function' && ['idle', 'success', 'error'].includes(currentPetMood)) {
                    setPetMood('thinking', 'Starte Aufgabe… 💭');
                }
                if (data.session_id && (!Array.isArray(allDbSessions) || !allDbSessions.some(s => s && s.id === data.session_id))) {
                    const matchTab = Array.isArray(chatTabs) ? chatTabs.find(t => t && t.sessionId === data.session_id) : null;
                    upsertLocalDbSession(data.session_id, {
                        title: matchTab && matchTab.title ? matchTab.title : null,
                        last_activity: Date.now() / 1000,
                        source: 'chat'
                    });
                }
                const sid = data.session_id;
                const hasHttpStream = !!(window.HermesChatStream && window.HermesChatStream.isStreamActive && window.HermesChatStream.isStreamActive(sid));
                if (sid && !hasHttpStream) {
                    setTurnRunning(true, sid);
                    const tab = Array.isArray(chatTabs) ? chatTabs.find(t => t && t.sessionId === sid) : null;
                    if (tab) {
                        const last = tab.messages[tab.messages.length - 1];
                        let ph = (last && last.role === 'assistant' && last.streaming) ? last : null;
                        if (!ph) {
                            ph = { role: 'assistant', text: '', streaming: true, toolCalls: [], reasoning: null, providerWait: null, timestamp: new Date().toISOString() };
                            tab.messages.push(ph);
                            if (chatTabs[activeChatTabIndex] === tab) renderActiveTabMessages();
                            else renderSplitView();
                        }
                        wsBackgroundPlaceholders.set(sid, ph);
                    }
                }
            } else if (
                data.session_id &&
                wsBackgroundPlaceholders.has(data.session_id) &&
                !(window.HermesChatStream && window.HermesChatStream.isStreamActive && window.HermesChatStream.isStreamActive(data.session_id)) &&
                ['assistant_delta', 'message.delta', 'reasoning_delta', 'reasoning.delta', 'reasoning.available', 'thinking.delta', 'thinking_wait', 'provider_wait', 'message_interim', 'message.interim', 'tool_call', 'tool.start', 'tool.generating', 'tool_progress', 'tool.progress', 'tool_result', 'tool.complete'].includes(data.type)
            ) {
                const sid = data.session_id;
                const ph = wsBackgroundPlaceholders.get(sid);
                const tab = Array.isArray(chatTabs) ? chatTabs.find(t => t && t.sessionId === sid) : null;
                if (ph && typeof handleStreamFrame === 'function') {
                    const frame = `event: ${data.type}\ndata: ${JSON.stringify(data)}`;
                    handleStreamFrame(frame, ph, tab || sid);
                }
            } else if (data.type === 'turn_error' || data.type === 'error') {
                if (data.session_id) {
                    wsBackgroundPlaceholders.delete(data.session_id);
                    if (!(window.HermesChatStream && window.HermesChatStream.isStreamActive && window.HermesChatStream.isStreamActive(data.session_id))) {
                        setTurnRunning(false, data.session_id);
                    }
                }
                const msg = data.error || data.message || 'Unbekannter Fehler';
                if (typeof setPetMood === 'function') setPetMood('error', 'Fehler: ' + msg);
                showButterbarNotice('⚠️ ' + msg);
            } else if (data.type === 'session_title' || data.type === 'session.title') {
                if (typeof applySessionTitleLocally === 'function' && data.session_id && data.title) {
                    applySessionTitleLocally(data.session_id, data.title, { auto: true });
                } else if (typeof loadSessions === 'function') {
                    loadSessions();
                }
            } else if (data.type === 'sessions_changed' || data.type === 'sessions.changed') {
                if (typeof loadSessions === 'function') loadSessions();
            } else if (data.type === 'config_synced' || data.type === 'toolsets_updated') {
                if (data.added_allowlist_entry && typeof showToast === 'function') {
                    showToast(`📌 „${data.added_allowlist_entry}“ dauerhaft zur Befehls-Whitelist hinzugefügt`);
                }
                if (typeof loadSavedConfigs === 'function') loadSavedConfigs();
                if (typeof loadToolsetsConfig === 'function' && document.getElementById('toolsets-status-badge')) {
                    loadToolsetsConfig();
                }
                if (window.HermesCapabilities && typeof window.HermesCapabilities.syncToolsetsFromEvent === 'function') {
                    window.HermesCapabilities.syncToolsetsFromEvent(data);
                }
                if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.refreshApprovalStatus === 'function') {
                    window.HermesStatusMetrics.refreshApprovalStatus();
                }
                if (window.HermesBackendHub && document.getElementById('effective-security-mount')) {
                    window.HermesBackendHub.refreshEffectiveSecurityPanel();
                }
                if (document.getElementById('cc-permissions-sync-card')) {
                    refreshCommandCenterPermissionsCard();
                }
            } else if (data.type === 'live_lease_changed') {
                if (typeof refreshSessionLiveLeaseBar === 'function') {
                    const activeSid = typeof currentLiveSessionId === 'function' ? currentLiveSessionId() : null;
                    if (!data.session_id || !activeSid || String(data.session_id) === String(activeSid)) {
                        refreshSessionLiveLeaseBar();
                    }
                }
                if (window.HermesBackendHub && document.getElementById('effective-security-mount')) {
                    window.HermesBackendHub.refreshEffectiveSecurityPanel();
                }
            } else if (data.type === 'skills_changed' || data.type === 'skills.changed') {
                if (window.HermesCapabilities && document.getElementById('skills-panel-mount')) {
                    window.HermesCapabilities.refreshSkills();
                } else if (typeof loadSkillsCatalog === 'function') {
                    loadSkillsCatalog();
                }
            } else if (data.type === 'desktop_ui' && window.HermesArtifacts) {
                window.HermesArtifacts.handleDesktopUiEvent(data);
            } else if (data.type === 'subagent_preview_artifact') {
                if (typeof showToast === 'function') {
                    showToast(`🧪 Subagent-Vorschau bereit: ${data.label || data.url || '/sandbox'}`);
                }
                if (window.HermesArtifacts) {
                    if (typeof window.HermesArtifacts.registerSubagentPreviewArtifact === 'function') {
                        window.HermesArtifacts.registerSubagentPreviewArtifact(data);
                    }
                    if (typeof window.HermesArtifacts.refreshSandboxFiles === 'function') {
                        window.HermesArtifacts.refreshSandboxFiles();
                    }
                }
            } else if (data.type === 'memory_extracted') {
                const cnt = Number(data.count || 0);
                if (cnt > 0) {
                    const prof = data.profile || 'default';
                    if (typeof showToast === 'function') {
                        showToast(`🧠 ${cnt} Erinnerung(en) automatisch gespeichert (${prof})`);
                    }
                    if (typeof loadProfiles === 'function') loadProfiles();
                    const curDoc = window.__settingsPersonaFile;
                    if (document.getElementById('settings-persona-textarea')
                        && (curDoc === 'MEMORY.md' || curDoc === 'USER.md')
                        && !window.__settingsPersonaDirty
                        && typeof loadSettingsPersonaFile === 'function') {
                        loadSettingsPersonaFile(curDoc);
                    }
                }
            } else if (data.type === 'cron_changed' || data.type === 'cron.changed') {
                if (typeof refreshActiveCronView === 'function') refreshActiveCronView();
                else if (typeof loadCronJobs === 'function') loadCronJobs();
            } else if (data.type === 'artifacts_changed' || data.type === 'artifacts.changed') {
                if (typeof refreshActiveArtifactsView === 'function') refreshActiveArtifactsView();
            }
        }

        // ── Phase 2.6: Inline-Approvals (aktiver Tab) + Pending Requests Overlay ──────
        function renderApprovalExplanationHtml(a) {
            if (!a || typeof a !== "object") return "";
            const summary = typeof a.explanation === "string" ? a.explanation.trim() : "";
            const tags = Array.isArray(a.impact_tags) ? a.impact_tags.filter(t => typeof t === "string" && t.trim()) : [];
            const targets = Array.isArray(a.targets) ? a.targets.filter(t => typeof t === "string" && t.trim()) : [];
            const rawReasons = Array.isArray(a.reasons)
                ? a.reasons
                : (a.details && Array.isArray(a.details.approval_reasons) ? a.details.approval_reasons : []);
            const reasons = rawReasons.filter(r => typeof r === "string" && r.trim());
            if (!summary && tags.length === 0 && targets.length === 0 && reasons.length === 0) return "";

            const tr = (key, fb) => (typeof t === "function" ? t(key, fb) : fb);
            const tagHtml = tags.length > 0
                ? `<div class="approval-impact-tags">${tags.map(tg => {
                    let tone = "tag-neutral";
                    if (tg.includes("Nur lesend") || tg.includes("Kein Netzwerk") || tg.includes("Lokal")) tone = "tag-safe";
                    else if (tg.includes("Löscht") || tg.includes("Netzwerk") || tg.includes("System") || tg.includes("Dynamische") || tg.includes("Zugangsdaten")) tone = "tag-danger";
                    else if (tg.includes("Verketteter") || tg.includes("Ändert") || tg.includes("Skript") || tg.includes("Desktop") || tg.includes("MCP")) tone = "tag-warn";
                    return `<span class="approval-impact-tag ${tone}">${escapeHtml(tg)}</span>`;
                }).join("")}</div>`
                : "";
            const isDanger = a.risk_level === "dangerous" || Boolean(a.details && a.details.live_host === true);
            const reasonsTitle = isDanger
                ? tr("approval_why_critical_title", "Warum als kritisch eingestuft:")
                : tr("approval_why_title", "Warum Freigabe erforderlich:");
            const reasonsHtml = reasons.length > 0
                ? `<div class="approval-reasons-box${isDanger ? " is-danger" : ""}">
                    <div class="approval-reasons-title">${isDanger ? "🚨" : "ℹ️"} ${escapeHtml(reasonsTitle)}</div>
                    <ul class="approval-reasons-list">${reasons.map(r => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
                </div>`
                : "";
            const targetsHtml = targets.length > 0
                ? `<div class="approval-targets-line"><span>${escapeHtml(tr("approval_targets_label", "Betrifft:"))}</span> ${targets.map(tg => `<code>${escapeHtml(tg)}</code>`).join(" ")}</div>`
                : "";
            return `<div class="approval-explanation-box">
                ${summary ? `<div class="approval-explanation-text"><strong>${escapeHtml(tr("approval_rough_explain", "💡 Grob erklärt:"))}</strong> ${escapeHtml(summary)}</div>` : ""}
                ${reasonsHtml}
                ${tagHtml}
                ${targetsHtml}
            </div>`;
        }

        function isDuplicateApprovalCommandPreview(a) {
            if (!a || !a.details || typeof a.details !== "object") return false;
            if (a.details.kind === "code" && typeof a.details.code === "string" && a.details.code.trim()) {
                return true;
            }
            if (a.details.kind !== "command" || typeof a.details.cmd !== "string") return false;
            const detailCmd = a.details.cmd.trim();
            if (!detailCmd) return false;
            const summary = String(a.input_summary || "").trim();
            if (!summary) return true;
            return summary === detailCmd || detailCmd.startsWith(summary.replace(/…$/, ""));
        }

        function renderApprovalDiffHtml(details) {
            if (!details || typeof details !== "object") return "";
            if ((details.kind === "diff" || details.kind === "write") && typeof details.diff === "string" && details.diff.trim()) {
                const lines = details.diff.split(/\r?\n/).map(line => {
                    let cls = "approval-diff-line";
                    if (line.startsWith("+++ ") || line.startsWith("--- ") || line.startsWith("@@")) {
                        cls += " approval-diff-meta";
                    } else if (line.startsWith("+")) {
                        cls += " approval-diff-add";
                    } else if (line.startsWith("-")) {
                        cls += " approval-diff-del";
                    }
                    return `<div class="${cls}">${escapeHtml(line)}</div>`;
                }).join("");
                return `<pre class="approval-diff-preview">${lines}</pre>`;
            }
            if (details.kind === "command" && typeof details.cmd === "string" && details.cmd.trim()) {
                return `<pre class="approval-diff-preview"><div class="approval-diff-line approval-diff-meta">$ ${escapeHtml(details.cmd)}</div></pre>`;
            }
            if (details.kind === "code" && typeof details.code === "string" && details.code.trim()) {
                return `<pre class="approval-diff-preview"><div class="approval-diff-line">${escapeHtml(details.code)}</div></pre>`;
            }
            return "";
        }

        function formatApprovalRiskBadge(riskLevel) {
            const tr = (key, fb) => (typeof t === "function" ? t(key, fb) : fb);
            if (riskLevel === "dangerous") return `<span class="pending-risk-badge risk-dangerous">${escapeHtml(tr("approval_risk_dangerous", "⚠ Kritisch (Dangerous)"))}</span>`;
            if (riskLevel === "mutating") return `<span class="pending-risk-badge risk-mutating">${escapeHtml(tr("approval_risk_mutating", "✎ Verändernd (Mutating)"))}</span>`;
            if (riskLevel === "safe") return `<span class="pending-risk-badge risk-safe">${escapeHtml(tr("approval_risk_safe", "👁 Nur lesend (Safe)"))}</span>`;
            return "";
        }

        function stripSubagentRolePrefix(text) {
            return String(text || "")
                .replace(/^\s*(?:\[Aufgaben-Rolle:[^\]]*\]\s*)+/i, "")
                .replace(/\s+/g, " ")
                .trim();
        }

        function cleanSubagentTitle(s) {
            if (!s) return "Subagent";
            const goalClean = stripSubagentRolePrefix(s.delegation_goal);
            if (goalClean) return goalClean;
            if (window.HermesSubagents && typeof window.HermesSubagents.getAllDelegations === "function" && s.id) {
                const allDels = window.HermesSubagents.getAllDelegations() || [];
                const hit = allDels.find(d => d && String(d.child_session_id || "") === String(s.id));
                const liveGoal = hit ? stripSubagentRolePrefix(hit.goal) : "";
                if (liveGoal) return liveGoal;
            }
            const titleClean = stripSubagentRolePrefix(s.title);
            if (titleClean) return titleClean;
            const rawTitle = String(s.title || "").replace(/\s+/g, " ").trim();
            if (rawTitle) return rawTitle;
            if (typeof getSessionDisplayTitle === "function") {
                return getSessionDisplayTitle(s.id, s.title);
            }
            return String(s.id || "Subagent");
        }
        window.cleanSubagentTitle = cleanSubagentTitle;

        function isChildSessionOf(childSid, parentSid) {
            const cSid = String(childSid || "").trim();
            const pSid = String(parentSid || "").trim();
            if (!cSid || !pSid || cSid === pSid) return false;

            if (window.HermesSubagents) {
                if (typeof window.HermesSubagents.getItemsForSession === "function") {
                    const directItems = window.HermesSubagents.getItemsForSession(pSid) || [];
                    if (directItems.some(it => it && String(it.child_session_id || "").trim() === cSid)) {
                        return true;
                    }
                }
                if (typeof window.HermesSubagents.getAllDelegations === "function") {
                    const allDels = window.HermesSubagents.getAllDelegations() || [];
                    let cur = cSid;
                    const seen = new Set([cur]);
                    for (let depth = 0; depth < 4 && cur; depth++) {
                        const hit = allDels.find(d => d && String(d.child_session_id || "").trim() === cur);
                        if (!hit || !hit.parent_session_id) break;
                        const nextParent = String(hit.parent_session_id).trim();
                        if (!nextParent || seen.has(nextParent)) break;
                        if (nextParent === pSid) return true;
                        seen.add(nextParent);
                        cur = nextParent;
                    }
                }
            }

            if (typeof allDbSessions !== "undefined" && Array.isArray(allDbSessions) && allDbSessions.length > 0) {
                const byId = new Map();
                for (const s of allDbSessions) {
                    if (s && s.id) byId.set(String(s.id), s);
                }
                let cur = cSid;
                const visited = new Set([cur]);
                for (let depth = 0; depth < 4; depth++) {
                    const entry = byId.get(cur);
                    if (!entry || !entry.parent_session_id) break;
                    const nextParent = String(entry.parent_session_id).trim();
                    if (!nextParent || visited.has(nextParent)) break;
                    if (nextParent === pSid) return true;
                    visited.add(nextParent);
                    cur = nextParent;
                }
            }
            return false;
        }
        window.isChildSessionOf = isChildSessionOf;

        function resolveSubagentBadgeLabel(sid) {
            const cleanSid = String(sid || "").trim();
            if (!cleanSid) return "Subagent";
            let label = "";
            if (window.HermesSubagents && typeof window.HermesSubagents.getAllDelegations === "function") {
                const hit = (window.HermesSubagents.getAllDelegations() || [])
                    .find(d => d && String(d.child_session_id || "").trim() === cleanSid);
                if (hit && hit.goal) label = stripSubagentRolePrefix(hit.goal);
            }
            if (!label && typeof allDbSessions !== "undefined" && Array.isArray(allDbSessions)) {
                const entry = allDbSessions.find(s => s && String(s.id) === cleanSid);
                if (entry) label = cleanSubagentTitle(entry);
            }
            const raw = label || cleanSid;
            return raw.length > 36 ? (raw.slice(0, 35) + "…") : raw;
        }

        function renderSubagentOriginBadge(sid) {
            const cleanSid = String(sid || "").trim();
            if (!cleanSid) return "";
            const label = resolveSubagentBadgeLabel(cleanSid);
            return `<span class="inline-subagent-origin-badge" title="Anfrage aus Subagent-Session: ${escapeHtml(cleanSid)}">🤖 Subagent (${escapeHtml(label)})</span>`;
        }

        const clarifyDrafts = Object.create(null);
        const clarifyMetaById = Object.create(null);
        const clarifySubmitting = new Set();

        function ensureClarifyDraft(cid, qid) {
            if (!clarifyDrafts[cid]) clarifyDrafts[cid] = Object.create(null);
            if (!clarifyDrafts[cid][qid]) clarifyDrafts[cid][qid] = { selected: [], customText: "" };
            return clarifyDrafts[cid][qid];
        }

        function findClarifyCardEls(cid) {
            return Array.from(document.querySelectorAll("[data-clarify-card]"))
                .filter(el => el.dataset.clarifyCard === cid);
        }

        function renderClarifyCardHtml(c, isInline, currentSessionId) {
            const cid = String(c && c.id || "");
            const cidEsc = escapeHtml(cid);
            const qs = Array.isArray(c && c.questions) ? c.questions : [];
            const cardClass = isInline ? "inline-clarify-card" : "pending-card";
            const headerClass = isInline ? "inline-clarify-header" : "pending-card-title";
            const qWrapClass = isInline ? "inline-clarify-questions" : "pending-clarify-questions";
            const qItemClass = isInline ? "inline-clarify-q" : "pending-clarify-q";
            const rawClarifySid = c && c.session_id ? String(c.session_id) : "";
            const isFromSubagent = Boolean(isInline && rawClarifySid && currentSessionId && rawClarifySid !== String(currentSessionId));
            const subagentBadge = isFromSubagent ? (" " + renderSubagentOriginBadge(rawClarifySid)) : "";
            const sessBadge = (!isInline && rawClarifySid)
                ? ` <span style="font-size:0.74rem;color:var(--text-secondary);font-weight:500;">(Session: ${escapeHtml(rawClarifySid)})</span>`
                : "";
            const payload = window.HermesChatStream.buildClarifyAnswersPayload(qs, clarifyDrafts[cid] || {});
            const isBusy = clarifySubmitting.has(cid);
            const qLabel = qs.length === 1 ? "Frage" : "Fragen";

            let questionsHtml = "";
            qs.forEach((q, i) => {
                const qid = window.HermesChatStream.resolveClarifyQid(q, i);
                const qidEsc = escapeHtml(qid);
                const isMulti = Boolean(q && q.multi_select);
                const draft = ensureClarifyDraft(cid, qid);
                const selected = Array.isArray(draft.selected) ? draft.selected : [];
                const customText = typeof draft.customText === "string" ? draft.customText : "";
                const choices = Array.isArray(q && q.choices) ? q.choices : [];
                const hasChoices = choices.length > 0;
                const qNumPrefix = qs.length > 1 ? `<strong>${i + 1}.</strong> ` : "";
                const multiBadge = isMulti ? `<span class="clarify-multi-badge">Mehrfachauswahl</span>` : "";

                let choicesHtml = "";
                if (hasChoices) {
                    choicesHtml = `<div class="pending-choices">` + choices.map(ch => {
                        const chStr = String(ch);
                        const chEsc = escapeHtml(chStr);
                        const isSel = selected.includes(chStr);
                        const mark = isMulti ? (isSel ? "[x]" : "[ ]") : (isSel ? "(•)" : "( )");
                        return `<button type="button" class="btn-choice${isSel ? " is-selected" : ""}" aria-pressed="${isSel ? "true" : "false"}" data-clarify-id="${cidEsc}" data-clarify-qid="${qidEsc}" data-clarify-choice="${chEsc}" data-clarify-multi="${isMulti ? "1" : "0"}" data-on-click="toggleClarifyChoice(this)"><span class="clarify-choice-mark">${mark}</span><span>${chEsc}</span></button>`;
                    }).join("") + `</div>`;
                }

                const placeholder = hasChoices
                    ? "Optional: eigene Ergänzung oder andere Antwort..."
                    : "Deine Antwort eingeben...";

                questionsHtml += `<div class="${qItemClass}">
                    <div class="inline-clarify-q-head">
                        <div class="pending-question">${qNumPrefix}${escapeHtml(String(q && q.question || ""))}</div>
                        ${multiBadge}
                    </div>
                    ${choicesHtml}
                    <input type="text" class="pending-text-input" value="${escapeHtml(customText)}" placeholder="${placeholder}" data-clarify-id="${cidEsc}" data-clarify-qid="${qidEsc}" data-on-input="updateClarifyText(this)" data-on-keydown="handleClarifyInputKeydown(event, this)">
                </div>`;
            });

            const isPartialMultiInit = payload.totalCount > 1 && payload.answeredCount > 0 && payload.answeredCount < payload.totalCount;
            const progressTextInit = isPartialMultiInit
                ? `${payload.answeredCount} / ${payload.totalCount} beantwortet — offene Fragen ggf. noch ausfüllen`
                : `${payload.answeredCount} / ${payload.totalCount} beantwortet`;
            const confirmTextInit = isBusy
                ? "⏳ Sende..."
                : (isPartialMultiInit
                    ? `✔ Teilweise senden (${payload.answeredCount}/${payload.totalCount})`
                    : "✔ Bestätigen");
            return `<div class="${cardClass}" data-clarify-card="${cidEsc}">
                <div class="${headerClass}">
                    <span>❓ <strong>Rückfrage (${qs.length} ${qLabel})</strong>${subagentBadge}${sessBadge}</span>
                    <span class="clarify-header-meta">Auswählen &amp; mit Bestätigen absenden</span>
                </div>
                <div class="${qWrapClass}">${questionsHtml}</div>
                <div class="inline-clarify-footer">
                    <span class="clarify-progress-hint" data-clarify-progress="${cidEsc}">${progressTextInit}</span>
                    <div class="pending-actions">
                        <button type="button" class="btn-secondary" data-clarify-skip="${cidEsc}" data-clarify-id="${cidEsc}" ${isBusy ? "disabled" : ""} data-on-click="skipClarify(this.dataset.clarifyId)">Überspringen</button>
                        <button type="button" class="btn-clarify-confirm" data-clarify-confirm="${cidEsc}" data-clarify-id="${cidEsc}" ${(isBusy || payload.answeredCount === 0) ? "disabled" : ""} data-on-click="submitClarifyAnswers(this.dataset.clarifyId)">${confirmTextInit}</button>
                    </div>
                </div>
            </div>`;
        }

        function syncClarifyCardUi(cid) {
            const meta = clarifyMetaById[cid];
            const qs = Array.isArray(meta && meta.questions) ? meta.questions : [];
            const payload = window.HermesChatStream.buildClarifyAnswersPayload(qs, clarifyDrafts[cid] || {});
            const isBusy = clarifySubmitting.has(cid);
            for (const card of findClarifyCardEls(cid)) {
                card.querySelectorAll("button.btn-choice").forEach(btn => {
                    const bQid = String(btn.dataset.clarifyQid || "");
                    const bChoice = String(btn.dataset.clarifyChoice || "");
                    const bMulti = btn.dataset.clarifyMulti === "1";
                    const d = ensureClarifyDraft(cid, bQid);
                    const sel = Array.isArray(d.selected) && d.selected.includes(bChoice);
                    btn.classList.toggle("is-selected", sel);
                    btn.setAttribute("aria-pressed", sel ? "true" : "false");
                    const markEl = btn.querySelector(".clarify-choice-mark");
                    if (markEl) markEl.textContent = bMulti ? (sel ? "[x]" : "[ ]") : (sel ? "(•)" : "( )");
                });
                const hintEl = card.querySelector("[data-clarify-progress]");
                const isPartialMulti = payload.totalCount > 1 && payload.answeredCount > 0 && payload.answeredCount < payload.totalCount;
                if (hintEl) {
                    hintEl.textContent = isPartialMulti
                        ? `${payload.answeredCount} / ${payload.totalCount} beantwortet — offene Fragen ggf. noch ausfüllen`
                        : `${payload.answeredCount} / ${payload.totalCount} beantwortet`;
                }
                const confirmBtn = card.querySelector("[data-clarify-confirm]");
                if (confirmBtn) {
                    confirmBtn.disabled = isBusy || payload.answeredCount === 0;
                    confirmBtn.textContent = isBusy
                        ? "⏳ Sende..."
                        : (isPartialMulti
                            ? `✔ Teilweise senden (${payload.answeredCount}/${payload.totalCount})`
                            : "✔ Bestätigen");
                }
                const skipBtn = card.querySelector("[data-clarify-skip]");
                if (skipBtn) skipBtn.disabled = isBusy;
            }
        }

        function toggleClarifyChoice(btn) {
            if (!btn || !btn.dataset) return;
            const cid = String(btn.dataset.clarifyId || "");
            const qid = String(btn.dataset.clarifyQid || "");
            const choice = String(btn.dataset.clarifyChoice || "");
            const isMulti = btn.dataset.clarifyMulti === "1";
            if (!cid || !qid || clarifySubmitting.has(cid)) return;
            ensureClarifyDraft(cid, qid);
            clarifyDrafts[cid][qid] = window.HermesChatStream.toggleClarifyDraftChoice(
                clarifyDrafts[cid][qid],
                choice,
                isMulti
            );
            syncClarifyCardUi(cid);
        }

        function updateClarifyText(inputEl) {
            if (!inputEl || !inputEl.dataset) return;
            const cid = String(inputEl.dataset.clarifyId || "");
            const qid = String(inputEl.dataset.clarifyQid || "");
            if (!cid || !qid) return;
            const draft = ensureClarifyDraft(cid, qid);
            draft.customText = String(inputEl.value || "");
            syncClarifyCardUi(cid);
        }

        function handleClarifyInputKeydown(event, inputEl) {
            if (!event || event.key !== "Enter" || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey) {
                return;
            }
            if (!inputEl || !inputEl.dataset) return;
            const cid = String(inputEl.dataset.clarifyId || "");
            if (!cid || clarifySubmitting.has(cid)) return;
            const meta = clarifyMetaById[cid];
            const qs = Array.isArray(meta && meta.questions) ? meta.questions : [];
            const payload = window.HermesChatStream.buildClarifyAnswersPayload(qs, clarifyDrafts[cid] || {});
            event.preventDefault();
            if (qs.length === 1 && payload.answeredCount > 0) {
                submitClarifyAnswers(cid);
            }
        }

        async function refreshPendingRequests() {
            const overlay = document.getElementById("pending-requests-overlay");
            const list = document.getElementById("pending-requests-list");
            const inlineBar = document.getElementById("hermes-inline-approval-bar");
            const clarifyBar = document.getElementById("hermes-inline-clarify-bar");
            if (!overlay || !list) return;
            let clarifies = [], approvals = [];
            try {
                const [cr, ar] = await Promise.all([
                    fetch(`${API_BASE}/api/clarify/pending`).then(r => r.json()),
                    fetch(`${API_BASE}/api/approvals/pending`).then(r => r.json())
                ]);
                clarifies = cr.pending || [];
                approvals = ar.pending || [];
            } catch (e) { return; }

            const activeClarifyIds = new Set();
            const pendingClarifySessionIds = new Set();
            for (const c of clarifies) {
                if (c && c.id) {
                    const cid = String(c.id);
                    activeClarifyIds.add(cid);
                    clarifyMetaById[cid] = c;
                    if (c.session_id) pendingClarifySessionIds.add(String(c.session_id));
                }
            }
            window.__pendingClarifySessionIds = pendingClarifySessionIds;
            for (const cid of Object.keys(clarifyDrafts)) {
                if (!activeClarifyIds.has(cid)) delete clarifyDrafts[cid];
            }
            for (const cid of Object.keys(clarifyMetaById)) {
                if (!activeClarifyIds.has(cid)) delete clarifyMetaById[cid];
            }

            const curTab = (Array.isArray(chatTabs) && activeChatTabIndex >= 0) ? chatTabs[activeChatTabIndex] : null;
            const curSid = (curTab && curTab.sessionId) ? String(curTab.sessionId) : "";
            const activeSessionClarifies = [];
            const otherClarifies = [];
            for (const c of clarifies) {
                const sid = c && c.session_id ? String(c.session_id) : "";
                if (!curSid || !sid || sid === curSid || isChildSessionOf(sid, curSid)) {
                    activeSessionClarifies.push(c);
                } else {
                    otherClarifies.push(c);
                }
            }

            const activeApprovalIds = new Set();
            const pendingApprovalSessionIds = new Set();
            const approvalSessionById = (window.__approvalSessionById = window.__approvalSessionById || {});
            for (const a of approvals) {
                if (a && a.id) {
                    const aidKey = String(a.id);
                    activeApprovalIds.add(aidKey);
                    if (a.session_id) {
                        const asidStr = String(a.session_id);
                        approvalSessionById[aidKey] = asidStr;
                        pendingApprovalSessionIds.add(asidStr);
                    }
                }
            }
            for (const aidKey of Object.keys(approvalSessionById)) {
                if (!activeApprovalIds.has(aidKey)) delete approvalSessionById[aidKey];
            }
            const nextPendingApprovalSig = `${Array.from(pendingApprovalSessionIds).sort().join(",")}::${Array.from(pendingClarifySessionIds).sort().join(",")}`;
            const prevPendingApprovalSig = window.__pendingApprovalSessionSig || "";
            window.__pendingApprovalSessionIds = pendingApprovalSessionIds;
            window.__pendingApprovalSessionSig = nextPendingApprovalSig;
            if (nextPendingApprovalSig !== prevPendingApprovalSig && window.HermesSubagents && typeof window.HermesSubagents.render === "function") {
                window.HermesSubagents.render();
            }

            const activeSessionApprovals = [];
            const otherApprovals = [];
            for (const a of approvals) {
                const sid = a && a.session_id ? String(a.session_id) : "";
                if (!curSid || !sid || sid === curSid || isChildSessionOf(sid, curSid)) {
                    activeSessionApprovals.push(a);
                } else {
                    otherApprovals.push(a);
                }
            }

            if (clarifyBar) {
                if (activeSessionClarifies.length === 0) {
                    if (clarifyBar.style.display !== "none" || clarifyBar.innerHTML !== "") {
                        clarifyBar.style.display = "none";
                        clarifyBar.innerHTML = "";
                        delete clarifyBar.dataset.lastIds;
                        if (typeof window.syncComposerLayout === "function") window.syncComposerLayout();
                    }
                } else {
                    const clarifyIdsSig = `${curSid}::${activeSessionClarifies.map(c => `${String(c.id || "")}@${String(c.session_id || "")}`).join(",")}`;
                    if (clarifyBar.dataset.lastIds !== clarifyIdsSig) {
                        clarifyBar.innerHTML = activeSessionClarifies.map(c => renderClarifyCardHtml(c, true, curSid)).join("");
                        clarifyBar.dataset.lastIds = clarifyIdsSig;
                        clarifyBar.style.display = "flex";
                        if (typeof window.syncComposerLayout === "function") window.syncComposerLayout();
                    }
                }
            }

            if (inlineBar) {
                if (activeSessionApprovals.length === 0) {
                    if (inlineBar.style.display !== "none" || inlineBar.innerHTML !== "") {
                        inlineBar.style.display = "none";
                        inlineBar.innerHTML = "";
                        delete inlineBar.dataset.lastHtml;
                        if (typeof window.syncComposerLayout === "function") window.syncComposerLayout();
                    }
                } else {
                    const inlineHtml = activeSessionApprovals.map(a => {
                        const riskBadge = formatApprovalRiskBadge(a.risk_level);
                        const isLiveHost = Boolean(a.details && a.details.live_host === true);
                        const isGuardrailOverride = Boolean(a.details && a.details.guardrail_override === true);
                        const overrideLabel = (a.details && typeof a.details.override_label === "string" && a.details.override_label.trim())
                            ? a.details.override_label.trim()
                            : "Gesperrte Aktion";
                        const isLiveLease = !isLiveHost && !isGuardrailOverride && Boolean(a.details && a.details.live_lease_active === true);
                        const oneShotOnly = isLiveHost || isGuardrailOverride || Boolean(a.details && a.details.one_shot_only === true);
                        const dangerCls = (a.risk_level === "dangerous" || isLiveHost || isGuardrailOverride) ? " risk-dangerous" : "";
                        const liveStyle = (isLiveHost || isGuardrailOverride) ? ' style="border:2px solid #ef4444; background:rgba(239,68,68,0.12);"' : '';
                        const leaseBannerText = (typeof t === "function")
                            ? t("approval_live_lease_banner", "⚡ LIVE-PC-LEASE AKTIV (echter PC) — Direkter Host-Zugriff nach Freigabemodus (blocked_paths & Audit-Log aktiv)")
                            : "⚡ LIVE-PC-LEASE AKTIV (echter PC) — Direkter Host-Zugriff nach Freigabemodus (blocked_paths & Audit-Log aktiv)";
                        const liveBanner = isGuardrailOverride
                            ? `<div class="approval-live-banner is-oneshot">🚨 MANUELLE AUSNAHMEFREIGABE (nicht standardmäßig erlaubt · nur 1×): ${escapeHtml(overrideLabel)}${isLiveHost ? ' · Live-PC' : ''}</div>`
                            : (isLiveHost
                                ? `<div class="approval-live-banner is-oneshot">⚠️ LIVESYSTEM-AUSFÜHRUNG (echter PC, außerhalb Sandbox — einmalige 1-Shot-Freigabe)</div>`
                                : (isLiveLease
                                    ? `<div class="approval-live-banner is-lease">${escapeHtml(leaseBannerText)}</div>`
                                    : ""));
                        const aid = escapeHtml(String(a.id || ""));
                        const rawApprovalSid = a && a.session_id ? String(a.session_id) : "";
                        const isFromSubagent = Boolean(rawApprovalSid && curSid && rawApprovalSid !== curSid);
                        const subagentOriginBadge = isFromSubagent ? (" " + renderSubagentOriginBadge(rawApprovalSid)) : "";
                        const asid = escapeHtml(rawApprovalSid || curSid || "");
                        const summaryHtml = isDuplicateApprovalCommandPreview(a)
                            ? ""
                            : `<div class="inline-approval-cmd">${escapeHtml(String(a.input_summary || ""))}</div>`;
                        const patternBtn = oneShotOnly
                            ? ""
                            : `<button class="btn-secondary" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'approve_pattern', this.dataset.approvalSession)">🔁 Immer für dieses Pattern</button>`;
                        const allowlistCand = (!oneShotOnly && a.details && typeof a.details.allowlist_candidate === "string" && a.details.allowlist_candidate.trim())
                            ? a.details.allowlist_candidate.trim()
                            : "";
                        const allowlistBtn = allowlistCand
                            ? `<button class="btn-secondary" style="border-color:rgba(56,189,248,0.45); color:#7dd3fc;" title="Genehmigt diesen Befehl und ergänzt „${escapeHtml(allowlistCand)}“ dauerhaft in der Befehls-Whitelist (Einstellungen → Berechtigungen)" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'approve_allowlist', this.dataset.approvalSession)">📌 + „${escapeHtml(allowlistCand)}“ in Whitelist</button>`
                            : "";
                        const headerIcon = isGuardrailOverride ? '🚨' : (isLiveHost ? '⚡' : '🔐');
                        const headerTitle = isGuardrailOverride
                            ? 'Manuelle Ausnahmefreigabe erforderlich'
                            : (isLiveHost ? 'Live-PC-Freigabe erforderlich' : 'Freigabe erforderlich');
                        const approveLabel = isGuardrailOverride
                            ? (isLiveHost ? '🔓 Trotzdem 1× auf Live-PC ausführen' : '🔓 Trotzdem 1× manuell freigeben')
                            : (isLiveHost ? '⚡ Einmalig auf Live-PC ausführen' : '✔ Freigeben');
                        return `<div class="inline-approval-card${dangerCls}"${liveStyle} data-approval-id="${aid}" data-approval-session="${asid}">
                            ${liveBanner}
                            <div class="inline-approval-header">
                                <span>${headerIcon} <strong>${headerTitle}</strong> · Tool: <code>${escapeHtml(String(a.tool_name || ""))}</code>${subagentOriginBadge}</span>
                                ${riskBadge}
                            </div>
                            ${renderApprovalExplanationHtml(a)}
                            ${summaryHtml}
                            ${renderApprovalDiffHtml(a.details)}
                            <div class="pending-actions">
                                <button class="btn-approve" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'approve', this.dataset.approvalSession)">${approveLabel}</button>
                                ${patternBtn}
                                ${allowlistBtn}
                                <button class="btn-danger" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'deny', this.dataset.approvalSession)">✖ Ablehnen</button>
                            </div>
                        </div>`;
                    }).join("");
                    if (inlineBar.dataset.lastHtml !== inlineHtml) {
                        inlineBar.innerHTML = inlineHtml;
                        inlineBar.dataset.lastHtml = inlineHtml;
                        inlineBar.style.display = "flex";
                        if (typeof window.syncComposerLayout === "function") window.syncComposerLayout();
                    }
                }
            }

            if (otherClarifies.length === 0 && otherApprovals.length === 0) {
                overlay.classList.remove("open");
                if (list.innerHTML !== "") list.innerHTML = "";
                delete list.dataset.lastSignature;
                return;
            }

            const overlaySig = `${otherClarifies.map(c => String(c.id || "")).join(",")}::${otherApprovals.map(a => String(a.id || "")).join(",")}`;
            if (list.dataset.lastSignature !== overlaySig) {
                let html = "";
                for (const c of otherClarifies) {
                    html += renderClarifyCardHtml(c, false);
                }
                for (const a of otherApprovals) {
                    const risk = formatApprovalRiskBadge(a.risk_level);
                    const isLiveHost = Boolean(a.details && a.details.live_host === true);
                    const isGuardrailOverride = Boolean(a.details && a.details.guardrail_override === true);
                    const overrideLabel = (a.details && typeof a.details.override_label === "string" && a.details.override_label.trim())
                        ? a.details.override_label.trim()
                        : "Gesperrte Aktion";
                    const isLiveLease = !isLiveHost && !isGuardrailOverride && Boolean(a.details && a.details.live_lease_active === true);
                    const oneShotOnly = isLiveHost || isGuardrailOverride || Boolean(a.details && a.details.one_shot_only === true);
                    const liveStyle = (isLiveHost || isGuardrailOverride) ? ' style="border:2px solid #ef4444; background:rgba(239,68,68,0.12);"' : '';
                    const leaseBannerText = (typeof t === "function")
                        ? t("approval_live_lease_banner", "⚡ LIVE-PC-LEASE AKTIV (echter PC) — Direkter Host-Zugriff nach Freigabemodus (blocked_paths & Audit-Log aktiv)")
                        : "⚡ LIVE-PC-LEASE AKTIV (echter PC) — Direkter Host-Zugriff nach Freigabemodus (blocked_paths & Audit-Log aktiv)";
                    const topBanner = isGuardrailOverride
                        ? `<div class="approval-live-banner is-oneshot">🚨 MANUELLE AUSNAHMEFREIGABE (nicht standardmäßig erlaubt · nur 1×): ${escapeHtml(overrideLabel)}${isLiveHost ? ' · Live-PC' : ''}</div>`
                        : (isLiveLease ? `<div class="approval-live-banner is-lease">${escapeHtml(leaseBannerText)}</div>` : "");
                    const aid = escapeHtml(String(a.id || ""));
                    const asid = escapeHtml(String(a.session_id || ""));
                    const sessHint = a.session_id ? ` <span style="font-size:0.74rem;color:var(--text-secondary);">(Session: ${asid})</span>` : "";
                    const summaryHtml = isDuplicateApprovalCommandPreview(a)
                        ? ""
                        : `<div class="pending-cmd">${escapeHtml(String(a.input_summary || ""))}</div>`;
                    const patternBtn = oneShotOnly
                        ? ""
                        : `<button class="btn-secondary" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'approve_pattern', this.dataset.approvalSession)">🔁 Immer für dieses Pattern</button>`;
                    const allowlistCand = (!oneShotOnly && a.details && typeof a.details.allowlist_candidate === "string" && a.details.allowlist_candidate.trim())
                        ? a.details.allowlist_candidate.trim()
                        : "";
                    const allowlistBtn = allowlistCand
                        ? `<button class="btn-secondary" style="border-color:rgba(56,189,248,0.45); color:#7dd3fc;" title="Genehmigt diesen Befehl und ergänzt „${escapeHtml(allowlistCand)}“ dauerhaft in der Befehls-Whitelist" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'approve_allowlist', this.dataset.approvalSession)">📌 + „${escapeHtml(allowlistCand)}“ in Whitelist</button>`
                        : "";
                    const cardTitle = isGuardrailOverride
                        ? '🚨 MANUELLE AUSNAHMEFREIGABE (1-Shot)'
                        : (isLiveHost ? '⚠️ LIVESYSTEM-FREIGABE (1-Shot)' : '🔐 Freigabe erforderlich');
                    const approveLabel = isGuardrailOverride
                        ? (isLiveHost ? '🔓 Trotzdem 1× auf Live-PC' : '🔓 Trotzdem 1× manuell freigeben')
                        : (isLiveHost ? '⚡ Einmalig auf Live-PC' : '✔ Freigeben');
                    html += `<div class="pending-card"${liveStyle} data-approval-id="${aid}" data-approval-session="${asid}">
                        ${topBanner}
                        <div class="pending-card-title">${cardTitle} ${risk}${sessHint}</div>
                        <div style="font-size:0.8rem;color:var(--text-secondary);">Tool: <strong>${escapeHtml(String(a.tool_name || ""))}</strong></div>
                        ${renderApprovalExplanationHtml(a)}
                        ${summaryHtml}
                        ${renderApprovalDiffHtml(a.details)}
                        <div class="pending-actions">
                            <button class="btn-approve" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'approve', this.dataset.approvalSession)">${approveLabel}</button>
                            ${patternBtn}
                            ${allowlistBtn}
                            <button class="btn-danger" data-approval-id="${aid}" data-approval-session="${asid}" data-on-click="answerApproval(this.dataset.approvalId, 'deny', this.dataset.approvalSession)">✖ Ablehnen</button>
                        </div></div>`;
                }
                list.innerHTML = html;
                list.dataset.lastSignature = overlaySig;
            }
            overlay.classList.add("open");
        }

        async function submitClarifyAnswers(id) {
            const cid = String(id || "");
            if (!cid || clarifySubmitting.has(cid)) return;
            const meta = clarifyMetaById[cid];
            const qs = Array.isArray(meta && meta.questions) ? meta.questions : [];
            const payload = window.HermesChatStream.buildClarifyAnswersPayload(qs, clarifyDrafts[cid] || {});
            if (payload.answeredCount === 0) return;
            clarifySubmitting.add(cid);
            syncClarifyCardUi(cid);
            try {
                const resp = await fetch(`${API_BASE}/api/clarify/${encodeURIComponent(cid)}/answer`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ answers: payload.answers })
                });
                const data = await resp.json().catch(() => ({ ok: resp.ok }));
                if (data && data.ok !== false) {
                    delete clarifyDrafts[cid];
                    delete clarifyMetaById[cid];
                }
            } catch (e) {} finally {
                clarifySubmitting.delete(cid);
                await refreshPendingRequests();
            }
        }

        async function skipClarify(id) {
            const cid = String(id || "");
            if (!cid || clarifySubmitting.has(cid)) return;
            clarifySubmitting.add(cid);
            syncClarifyCardUi(cid);
            try {
                await fetch(`${API_BASE}/api/clarify/${encodeURIComponent(cid)}/answer`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ answers: {} })
                });
                delete clarifyDrafts[cid];
                delete clarifyMetaById[cid];
            } catch (e) {} finally {
                clarifySubmitting.delete(cid);
                await refreshPendingRequests();
            }
        }

        async function answerApproval(id, decision, sessionId) {
            const aidKey = String(id || "");
            const cachedSession = (window.__approvalSessionById && window.__approvalSessionById[aidKey]) || "";
            const activeTab = (typeof chatTabs !== "undefined" && Array.isArray(chatTabs) && typeof activeChatTabIndex === "number" && activeChatTabIndex >= 0)
                ? chatTabs[activeChatTabIndex]
                : null;
            const resolvedSessionId = (typeof sessionId === "string" && sessionId.trim())
                ? sessionId.trim()
                : (cachedSession
                    || (activeTab && activeTab.sessionId ? String(activeTab.sessionId) : "")
                    || (typeof window !== "undefined" && window.__activeSessionId ? String(window.__activeSessionId) : ""));
            try {
                await fetch(`${API_BASE}/api/approvals/${encodeURIComponent(aidKey)}/answer`, {
                    method: "POST", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ decision, session_id: resolvedSessionId })
                });
            } catch (e) {}
            refreshPendingRequests();
        }

        // Phase 2.6: Fallback-Polling (falls WS-Events verloren gehen) + Initial-State
        setInterval(() => { if (!document.hidden) refreshPendingRequests(); }, 3000);
        // Geladene Modelle alle 10 s aktualisieren (Picker + Badge bleiben aktuell)
        refreshLoadedModels();
        refreshAllModels();
        setInterval(() => { if (!document.hidden) refreshLoadedModels(); }, 10000);
        refreshPendingRequests();

        // Realer Statusbar Git-Ticker (nutzt kanonisches CWD via ?path=...)
        function resolveActiveWorkspacePathForGit() {
            const s = window.__activeSessionCwdState || null;
            const g = window.__globalCwdState || null;
            if (s && s.session_cwd && !s.inherited && String(s.session_cwd).trim()) {
                return String(s.session_cwd).trim();
            }
            if (s && s.effective_cwd && String(s.effective_cwd).trim()) {
                return String(s.effective_cwd).trim();
            }
            if (g && g.cwd && String(g.cwd).trim()) {
                return String(g.cwd).trim();
            }
            const cwdText = (document.getElementById("sb-cwd")?.innerText || "").trim();
            return (cwdText && cwdText !== "—") ? cwdText : ".";
        }
        window.resolveActiveWorkspacePathForGit = resolveActiveWorkspacePathForGit;

        async function refreshGitStatusBar() {
            const el = document.getElementById("sb-git");
            if (!el) return;
            const wrapEl = document.getElementById("sb-git-wrap") || el.parentElement;
            const trGit = (k, fb) => (typeof t === 'function' ? t(k, fb) : fb);
            const pathParam = resolveActiveWorkspacePathForGit();
            const setNoRepo = () => {
                el.innerText = trGit('sb_git_no_repo', 'Git: Kein Repo');
                el.dataset.hasRepo = "0";
                if (wrapEl) wrapEl.title = trGit('sb_git_no_repo_tip', 'Kein Git-Repository im aktiven Ordner — Klick öffnet Ordner-Auswahl');
            };
            try {
                const res = await fetch(`${API_BASE}/api/git/status?path=${encodeURIComponent(pathParam)}`);
                if (!res.ok) {
                    setNoRepo();
                    return;
                }
                const data = await res.json();
                if (!data || (!data.branch && !data.detached)) {
                    setNoRepo();
                    return;
                }
                const branch = data.detached ? "detached" : (data.branch || "HEAD");
                const changed = Number(data.changed || 0);
                const changedLbl = trGit('sb_git_changed', 'geändert');
                el.innerText = changed === 0 ? `Git: ${branch} ✓` : `Git: ${branch} (${changed} ${changedLbl})`;
                el.dataset.hasRepo = "1";
                if (wrapEl) {
                    wrapEl.title = changed === 0
                        ? `Git: ${branch} (${trGit('sb_git_clean_tip', 'sauber — Klick öffnet Git & Diff')})`
                        : `Git: ${branch} (${changed} ${trGit('sb_git_dirty_tip', 'Änderungen — Klick öffnet Git & Diff')})`;
                }
            } catch {}
        }
        function handleStatusbarGitClick() {
            const el = document.getElementById("sb-git");
            if (el && el.dataset.hasRepo === "0") {
                if (typeof openDirectoryPickerModal === "function") {
                    openDirectoryPickerModal();
                    return;
                }
            }
            const sidePane = document.getElementById("pane-side-tools");
            const sideResizer = document.getElementById("resizer-side-tools");
            const reviewTab = document.getElementById("tab-review");
            if (sidePane) {
                const isReviewOpen = sidePane.style.display !== "none" && reviewTab && reviewTab.classList.contains("active");
                if (isReviewOpen && typeof closeSideToolsPane === "function") {
                    closeSideToolsPane();
                    return;
                }
                sidePane.style.display = "flex";
                if (sideResizer) sideResizer.style.display = "block";
                if (typeof switchSideToolTab === "function") switchSideToolTab('review');
                return;
            }
            if (typeof switchSideToolTab === "function") switchSideToolTab('review');
        }
        setTimeout(refreshGitStatusBar, 350);
        setInterval(() => { if (!document.hidden) refreshGitStatusBar(); }, 5000);
        document.addEventListener("visibilitychange", () => {
            if (!document.hidden) {
                refreshPendingRequests();
                refreshLoadedModels();
                refreshGitStatusBar();
            }
        });

        function scanDirectInferenceHost(type) {
            const inp = document.getElementById("lan-direct-host-input");
            const host = inp ? inp.value.trim() : "";
            if (!host) {
                if (inp) inp.focus();
                showButterbarNotice("Bitte zuerst IP-Adresse, Hostname oder URL eingeben.");
                return;
            }
            scanLocalInferenceServers(type || 'localInference', { host });
        }

        async function scanLocalInferenceServers(type, options = {}) {
            const container = document.getElementById("local-inference-detected-card");
            if (!container) return;
            const directHost = (options && options.host) ? String(options.host).trim() : '';
            const lanMode = !directHost && Boolean(options && options.lan);
            container.innerHTML = directHost
                ? `<div style="color:var(--text-secondary); font-size:0.8rem; padding:0.5rem 0;">🔎 Prüfe Host <code>${escapeHtml(directHost)}</code> auf :1234, :11434, :8000, :8080…</div>`
                : (lanMode
                    ? `<div style="color:var(--text-secondary); font-size:0.8rem; padding:0.5rem 0;">📡 Scanne LAN &amp; Tailscale auf :1234, :11434, :8000, :8080 (ca. 1–3 Sek.)…</div>`
                    : `<div style="color:var(--text-secondary); font-size:0.8rem; padding:0.5rem 0;">Scanne Ports :1234, :11434, :8000, :8080...</div>`);
            try {
                const url = directHost
                    ? `${API_BASE}/api/providers/local-inference/discover?host=${encodeURIComponent(directHost)}`
                    : (lanMode
                        ? `${API_BASE}/api/providers/local-inference/discover?lan=true`
                        : `${API_BASE}/api/providers/local-inference/discover`);
                const res = await fetch(url);
                const data = await res.json();
                const servers = data.servers || [];
                const subnets = Array.isArray(data.scanned_subnets) ? data.scanned_subnets : [];
                if (servers.length > 0) {
                    let cardsHtml = '';
                    if ((lanMode || directHost) && subnets.length > 0) {
                        cardsHtml += `<div style="color:var(--text-secondary); font-size:0.74rem; margin-bottom:0.55rem;">📡 Scan abgeschlossen (${escapeHtml(subnets.join(', '))}) — ${servers.length} Server gefunden.</div>`;
                    }
                    ingestServerContextMetadata(servers);
                    servers.forEach(s => {
                        const modelsArr = s.models || [];
                        const sCtx = (s.model_context_lengths && typeof s.model_context_lengths === 'object') ? s.model_context_lengths : {};
                        // 1. Registriere alle Modelle sofort in AVAILABLE_MODELS
                        modelsArr.forEach(m => {
                            registerDiscoveredModel(m, s.name, s.base_url, { contextInfo: sCtx[m] || null });
                        });

                        const listJsonAttr = escapeHtml(JSON.stringify(modelsArr));
                        let modelsListHtml = '';
                        if (modelsArr.length > 0) {
                            modelsListHtml = '<div style="margin-top:0.5rem; display:flex; flex-wrap:wrap; gap:0.35rem;">';
                            modelsArr.forEach(m => {
                                modelsListHtml += `<button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.7rem;" data-model="${escapeHtml(String(m || ''))}" data-url="${escapeHtml(String(s.base_url || ''))}" data-server-name="${escapeHtml(String(s.name || ''))}" data-models-json="${listJsonAttr}" data-on-click="quickConnectDiscoveredServer(this.dataset.model, this.dataset.url, this.dataset.serverName, this.dataset.modelsJson)">Modell: ${escapeHtml(m)}</button>`;
                            });
                            modelsListHtml += '</div>';
                        }

                        const lanBadge = s.is_lan
                            ? `<span class="badge-status" style="font-size:0.65rem; padding:1px 6px; background:rgba(56,189,248,0.18); color:#38bdf8; border-color:rgba(56,189,248,0.4);">LAN</span>`
                            : '';
                        cardsHtml += `
                            <div style="background:rgba(16, 185, 129, 0.1); border:1px solid rgba(16, 185, 129, 0.35); border-radius:12px; padding:1.25rem; margin-bottom:1rem;">
                                <div style="display:flex; justify-content:space-between; align-items:center; gap:1rem; flex-wrap:wrap;">
                                    <div style="display:flex; align-items:flex-start; gap:0.85rem;">
                                        <div style="width:42px; height:42px; border-radius:10px; background:rgba(16, 185, 129, 0.2); color:#10b981; display:flex; align-items:center; justify-content:center; font-size:1.3rem; flex-shrink:0;">${s.is_lan ? '📡' : '⚡'}</div>
                                        <div>
                                            <div style="display:flex; align-items:center; gap:0.5rem;">
                                                <span style="font-size:0.7rem; font-weight:700; text-transform:uppercase; color:#34d399; letter-spacing:0.05em;">${s.is_lan ? 'LAN-Inferenz erkannt' : 'Laufende Inferenz erkannt'}</span>
                                                <span class="badge-status" style="font-size:0.65rem; padding:1px 6px;">Sofort startklar</span>
                                                ${lanBadge}
                                            </div>
                                            <div style="font-size:1.05rem; font-weight:700; color:#f8fafc; margin-top:2px;">
                                                ${escapeHtml(s.name)} <span style="font-size:0.75rem; color:#94a3b8; font-family:monospace;">(${escapeHtml(s.base_url)})</span>
                                            </div>
                                            <div style="font-size:0.78rem; color:#94a3b8; margin-top:3px;">
                                                Standardmodell: <code style="color:#f8fafc; background:rgba(0,0,0,0.3); padding:2px 6px; border-radius:4px; border:1px solid rgba(255,255,255,0.1); font-weight:600;">${escapeHtml(s.default_model)}</code>
                                                <span style="margin-left:8px; opacity:0.8;">(${modelsArr.length} Modelle gefunden)</span>
                                            </div>
                                        </div>
                                    </div>
                                    <button type="button" class="btn-send" style="background:#10b981; color:#041019; font-weight:700;" data-model="${escapeHtml(String(s.default_model || ''))}" data-url="${escapeHtml(String(s.base_url || ''))}" data-server-name="${escapeHtml(String(s.name || ''))}" data-models-json="${listJsonAttr}" data-on-click="quickConnectDiscoveredServer(this.dataset.model, this.dataset.url, this.dataset.serverName, this.dataset.modelsJson)">
                                        ⚡ Sofort verbinden &amp; aktivieren
                                    </button>
                                </div>
                                ${modelsListHtml}
                            </div>
                        `;
                    });
                    container.innerHTML = cardsHtml;
                } else {
                    const subnetInfo = subnets.length > 0 ? ` (${escapeHtml(subnets.join(', '))})` : '';
                    container.innerHTML = directHost
                        ? `
                        <div style="background:rgba(255, 255, 255, 0.03); border:1px dashed var(--border); border-radius:10px; padding:1.25rem; text-align:center;">
                            <div style="font-size:1.1rem; margin-bottom:0.35rem;">🔎 Kein Inferenz-Server unter <code>${escapeHtml(directHost)}</code> erreichbar</div>
                            <div style="font-size:0.8rem; color:var(--text-secondary); line-height:1.45;">
                                Prüfe Ziel-IP/Port, <em>„Serve on Local Network“</em> (LM Studio) bzw. <code>OLLAMA_HOST=0.0.0.0</code> sowie die Firewall auf dem Zielrechner.
                            </div>
                        </div>
                        `
                        : (lanMode
                            ? `
                            <div style="background:rgba(255, 255, 255, 0.03); border:1px dashed var(--border); border-radius:10px; padding:1.25rem; text-align:center;">
                                <div style="font-size:1.1rem; margin-bottom:0.35rem;">📡 Kein LAN-Inferenz-Server gefunden${subnetInfo}</div>
                                <div style="font-size:0.8rem; color:var(--text-secondary); line-height:1.45;">
                                    Prüfe auf dem Inferenz-PC: In <strong>LM Studio</strong> muss <em>„Serve on Local Network“</em> aktiv sein (bei Ollama <code>OLLAMA_HOST=0.0.0.0</code>) und die Windows-Firewall muss Port <code>1234</code> bzw. <code>11434</code> im privaten Netzwerk erlauben. Alternativ oben eine IP/Tailscale-Adresse direkt prüfen.
                                </div>
                            </div>
                            `
                            : `
                            <div style="background:rgba(255, 255, 255, 0.03); border:1px dashed var(--border); border-radius:10px; padding:1.25rem; text-align:center;">
                                <div style="font-size:1.1rem; margin-bottom:0.35rem;">⚡ Lokale Inferenz bereit</div>
                                <div style="font-size:0.8rem; color:var(--text-secondary); line-height:1.4;">
                                    Starte LM Studio (:1234) oder Ollama (:11434) lokal — oder nutze <strong>„📡 LAN scannen“</strong> bzw. das Direkt-Host-Feld, falls die Inferenz auf einem anderen PC läuft.
                                </div>
                            </div>
                            `);
                }
            } catch {
                container.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem;">Kein Server auf :1234/:11434 antwortet zurzeit.</div>`;
            }
        }

        function syncCustomEndpointFormFields(ep, options = {}) {
            const force = Boolean(options && options.force);
            const cfg = (window.__configCache && typeof window.__configCache === 'object') ? window.__configCache : {};
            const activeId = document.activeElement && document.activeElement.id;
            const editingForm = !force && ['ce-name', 'ce-id', 'ce-url', 'ce-model', 'ce-ctx'].includes(activeId);
            if (editingForm) return;

            const nameEl = document.getElementById("ce-name");
            const idEl = document.getElementById("ce-id");
            const urlEl = document.getElementById("ce-url");
            const modelEl = document.getElementById("ce-model");
            const ctxEl = document.getElementById("ce-ctx");

            const nextName = (ep && ep.name) || cfg['custom.endpoint.name'] || '';
            const nextId = (ep && ep.id && ep.id !== 'direct-custom') ? ep.id : (cfg['model.provider'] && cfg['model.provider'] !== 'custom' ? cfg['model.provider'] : 'local-lmstudio');
            const nextUrl = (ep && ep.base_url) || cfg['custom.endpoint.url'] || '';
            const nextModel = (ep && ep.model) || currentSelectedModel || cfg['model'] || cfg['model.default'] || '';
            const nextCtx = (ep && ep.context_length) || cfg['model_context_length'] || '';

            if (nameEl && nextName) nameEl.value = nextName;
            if (idEl && nextId) idEl.value = nextId;
            if (urlEl && nextUrl) urlEl.value = nextUrl;
            if (modelEl && nextModel) modelEl.value = nextModel;
            if (ctxEl && nextCtx) ctxEl.value = String(nextCtx);
        }

        function applyActiveModelUi(model, providerName, endpointUrl) {
            if (!model) return;
            currentSelectedModel = model;
            delete window.__composerModelBaseLabel;
            const activeModelEl = document.getElementById("active-model-name");
            if (activeModelEl) activeModelEl.innerText = model;
            const compModelEl = document.getElementById("composer-model-pill-name");
            if (compModelEl) compModelEl.innerText = model.length > 25 ? model.slice(0, 25) + '...' : model;
            if (window.__configCache && typeof window.__configCache === 'object') {
                window.__configCache['model'] = model;
                window.__configCache['model.default'] = model;
                if (endpointUrl) window.__configCache['custom.endpoint.url'] = endpointUrl;
                if (providerName) window.__configCache['custom.endpoint.name'] = providerName;
            }
            if (typeof syncContextControlsUi === 'function') syncContextControlsUi();
        }

        async function quickConnectDiscoveredServer(model, url, name, modelsListJson) {
            let modelsList = [];
            if (modelsListJson) {
                try {
                    modelsList = typeof modelsListJson === 'string' ? JSON.parse(modelsListJson) : modelsListJson;
                } catch {
                    modelsList = [model];
                }
            } else {
                modelsList = [model];
            }
            if (model && !modelsList.includes(model)) modelsList.unshift(model);

            // 1. Alle Modelle dieses Inferenz-Anbieters umgehend in die Modellauswahl (AVAILABLE_MODELS) einbinden
            modelsList.forEach(m => {
                registerDiscoveredModel(m, name, url);
            });

            // 2. Formularfelder + aktives Modell in Header & Composer-Pill sofort übernehmen
            const existingEndpoints = Array.isArray(window.__savedCustomEndpoints) ? window.__savedCustomEndpoints : [];
            const matched = existingEndpoints.find(ep => ep && String(ep.base_url || '').replace(/\/+$/, '') === String(url || '').replace(/\/+$/, ''));
            let isLocalUrl = true;
            let hostSlug = '';
            try {
                const parsedUrl = new URL(String(url || 'http://127.0.0.1:1234/v1'));
                const h = parsedUrl.hostname.toLowerCase();
                isLocalUrl = (h === '127.0.0.1' || h === 'localhost' || h === '::1');
                const portPart = parsedUrl.port ? `-${parsedUrl.port}` : '';
                hostSlug = h.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') + portPart;
            } catch (_) {}
            const isOllama = /ollama/i.test(name) || /:11434\b/.test(url);
            const guessedId = (matched && matched.id && matched.id !== 'direct-custom')
                ? matched.id
                : (isLocalUrl
                    ? (isOllama ? 'local-ollama' : 'local-lmstudio')
                    : `lan-${isOllama ? 'ollama' : 'lmstudio'}${hostSlug ? '-' + hostSlug : ''}`);
            const ctxMeta = (typeof getModelContextMeta === 'function') ? getModelContextMeta(model) : null;
            const ctxLen = (ctxMeta && (ctxMeta.loaded_context_length || ctxMeta.max_context_length))
                || (document.getElementById("ce-ctx")?.value || '').trim()
                || '32768';

            syncCustomEndpointFormFields({
                id: guessedId,
                name,
                base_url: url,
                model,
                context_length: ctxLen
            }, { force: true });
            applyActiveModelUi(model, name, url);

            // 3. Endpunkt & Standardmodell sauber über /api/providers/custom-endpoints + Config persistieren
            try {
                await fetch(`${API_BASE}/api/providers/custom-endpoints`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        id: guessedId,
                        name,
                        base_url: url,
                        model,
                        models: modelsList,
                        context_length: Number.isFinite(parseInt(ctxLen, 10)) ? parseInt(ctxLen, 10) : undefined,
                        discover_models: true,
                        make_default: true
                    })
                });
            } catch (_) { /* Fallback über saveConfigField folgt */ }

            await saveConfigField('model', model, { silent: true });
            await saveConfigField('custom.endpoint.url', url, { silent: true });
            await saveConfigField('custom.endpoint.name', name, { silent: true });
            await saveConfigField('provider.name', name, { silent: true });
            await saveConfigField('providers.active_account', name, { silent: true });
            const ctxStr = String(ctxLen || '32768');
            await saveConfigField('model_context_length', ctxStr, { silent: true });
            await saveConfigField('compression.context_length', ctxStr, { silent: true });
            await saveConfigField('agent.ctx', ctxStr, { silent: true });
            if (window.__configCache && typeof window.__configCache === 'object') {
                window.__configCache['model_context_length'] = ctxStr;
                window.__configCache['compression.context_length'] = ctxStr;
                window.__configCache['agent.ctx'] = ctxStr;
            }
            if (typeof syncContextControlsUi === 'function') syncContextControlsUi(Number(ctxStr));

            // 4. Liste gespeicherter Endpunkte sauber aus Backend neu laden
            if (typeof loadSavedCustomEndpoints === 'function') await loadSavedCustomEndpoints();

            // 5. Modell-Picker Modal (falls geöffnet) umgehend aktualisieren
            filterModelPicker(document.getElementById("model-picker-search")?.value || "");

            // 6. Bestätigungsmeldung in Butterbar anzeigen
            showButterbarNotice(`✔ Modell '${model}' für '${name}' übernommen & als Standard gespeichert!`);
        }

        async function loadSavedCustomEndpoints() {
            const list = document.getElementById("custom-endpoints-list");
            try {
                const res = await fetch(`${API_BASE}/api/providers/custom-endpoints`);
                const data = await res.json();
                const eps = (data && Array.isArray(data.endpoints)) ? data.endpoints : [];
                window.__savedCustomEndpoints = eps;
                const activeEp = eps.find(ep => Boolean(ep && ep.is_current)) || eps[0] || null;
                if (typeof syncCustomEndpointFormFields === 'function') syncCustomEndpointFormFields(activeEp);
                if (!list) return;
                if (eps.length === 0) {
                    list.innerHTML = `<div class="card"><div class="card-row"><div class="card-info"><div class="card-label">Noch keine benutzerdefinierten Endpunkte gespeichert</div><div class="card-hint">Nutze „Lokale Server scannen“ oder lege unten einen Endpunkt an.</div></div></div></div>`;
                    return;
                }
                list.innerHTML = eps.map(ep => {
                    const active = Boolean(ep.is_current);
                    const modelsCount = Array.isArray(ep.models) ? ep.models.length : 0;
                    const eid = escapeHtml(ep.id || ep.name || '');
                    return `
                        <div class="card" style="${active ? 'border:1px solid #10b981; background:rgba(16,185,129,0.08);' : ''}">
                            <div class="card-row">
                                <div class="card-info">
                                    <div class="card-label" style="${active ? 'color:#10b981; font-weight:700;' : ''}">${active ? '● ' : ''}${escapeHtml(ep.name || ep.id)}${active ? ' (Aktiv)' : ''}</div>
                                    <div class="card-hint">${escapeHtml(ep.base_url || '')} • Modell: <strong>${escapeHtml(ep.model || '—')}</strong>${modelsCount ? ` • ${modelsCount} Modell(e)` : ''}</div>
                                </div>
                                <div style="display:flex; gap:0.4rem; align-items:center;">
                                    ${active ? '<span class="badge-status">Aktiv</span>' : `<button type="button" class="btn-outline" data-endpoint-id="${eid}" data-on-click="activateCustomEndpoint(this.dataset.endpointId)">Aktivieren</button>`}
                                    ${ep.source === 'direct-config' ? '' : `<button type="button" class="btn-outline" style="color:var(--danger); border-color:rgba(239,68,68,0.35);" data-endpoint-id="${eid}" data-on-click="deleteCustomEndpoint(this.dataset.endpointId)" title="Endpunkt löschen">🗑️</button>`}
                                </div>
                            </div>
                        </div>
                    `;
                }).join('');
            } catch (err) {
                if (list) {
                    list.innerHTML = `<div style="color:var(--danger); font-size:0.8rem;">Endpunkte konnten nicht geladen werden: ${escapeHtml(err && err.message ? err.message : 'Offline')}</div>`;
                }
            }
        }

        async function activateCustomEndpoint(endpointId) {
            try {
                const res = await fetch(`${API_BASE}/api/providers/custom-endpoints/${encodeURIComponent(endpointId)}/activate`, { method: 'POST' });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`✔ Endpunkt aktiviert: ${endpointId}`);
                    await loadSavedConfigs();
                    loadSavedCustomEndpoints();
                } else {
                    showButterbarNotice(`✖ Aktivierung fehlgeschlagen: ${data.error || data.message || '?'}`);
                }
            } catch (err) {
                showButterbarNotice(`✖ Netzwerkfehler beim Aktivieren: ${err.message}`);
            }
        }

        async function deleteCustomEndpoint(endpointId) {
            try {
                const res = await fetch(`${API_BASE}/api/providers/custom-endpoints/${encodeURIComponent(endpointId)}`, { method: 'DELETE' });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`🗑️ Endpunkt entfernt: ${endpointId}`);
                    loadSavedCustomEndpoints();
                } else {
                    showButterbarNotice(`✖ Löschen fehlgeschlagen: ${data.error || '?'}`);
                }
            } catch (err) {
                showButterbarNotice(`✖ Fehler beim Löschen: ${err.message}`);
            }
        }

        async function testCustomEndpoint() {
            const url = (document.getElementById("ce-url")?.value || "").trim();
            if (!url) {
                showButterbarNotice("⚠️ Bitte zuerst eine Endpunkt-URL eingeben.");
                return;
            }
            showButterbarNotice(`Prüfe Verbindung zu ${url}…`);
            try {
                const res = await fetch(`${API_BASE}/api/providers/custom-endpoints/validate`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ base_url: url })
                });
                const data = await res.json();
                if (data && data.ok) {
                    const count = Array.isArray(data.models) ? data.models.length : 0;
                    if (count > 0 && Array.isArray(data.models)) {
                        const name = (document.getElementById("ce-name")?.value || "").trim() || "Custom Endpoint";
                        data.models.forEach(m => registerDiscoveredModel(m, name, url));
                    }
                    showButterbarNotice(`✔ Verbindung erfolgreich! ${count} Modell(e) erkannt.`);
                } else {
                    showButterbarNotice(`✖ Test fehlgeschlagen: ${(data && data.message) || 'Endpunkt nicht erreichbar'}`);
                }
            } catch (err) {
                showButterbarNotice(`✖ Verbindungstest fehlgeschlagen: ${err && err.message ? err.message : 'Gateway offline'}`);
            }
        }

        async function saveCustomEndpointForm() {
            const id = (document.getElementById("ce-id")?.value || "").trim();
            const name = (document.getElementById("ce-name")?.value || "").trim() || "Local Endpoint";
            const url = (document.getElementById("ce-url")?.value || "").trim() || "http://127.0.0.1:1234/v1";
            const model = (document.getElementById("ce-model")?.value || "").trim();
            const ctx = (document.getElementById("ce-ctx")?.value || "").trim() || "32768";
            if (!model) {
                showButterbarNotice("⚠️ Bitte ein Standard-Modell (Model ID) eingeben oder oben auswählen.");
                return;
            }

            try {
                const res = await fetch(`${API_BASE}/api/providers/custom-endpoints`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        id: id || undefined,
                        name,
                        base_url: url,
                        model,
                        context_length: Number.isFinite(parseInt(ctx, 10)) ? parseInt(ctx, 10) : undefined,
                        discover_models: true,
                        make_default: true
                    })
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok || data.ok === false) {
                    showButterbarNotice(`✖ Speichern fehlgeschlagen: ${data.error || res.statusText}`);
                    return;
                }
            } catch (err) {
                showButterbarNotice(`✖ Gateway nicht erreichbar: ${err.message}`);
                return;
            }

            applyActiveModelUi(model, name, url);
            await saveConfigField('model', model, { silent: true });
            await saveConfigField('custom.endpoint.url', url, { silent: true });
            await saveConfigField('custom.endpoint.name', name, { silent: true });
            await saveConfigField('model_context_length', ctx, { silent: true });
            await saveConfigField('compression.context_length', ctx, { silent: true });
            await saveConfigField('agent.ctx', ctx, { silent: true });
            await saveConfigField('providers.active_account', name, { silent: true });
            if (window.__configCache && typeof window.__configCache === 'object') {
                window.__configCache['model_context_length'] = ctx;
                window.__configCache['compression.context_length'] = ctx;
                window.__configCache['agent.ctx'] = ctx;
                window.__configCache['providers.active_account'] = name;
            }
            if (typeof syncContextControlsUi === 'function') syncContextControlsUi(Number(ctx));

            // Registriere das Modell sofort in der Modellauswahl
            registerDiscoveredModel(model, name, url);
            showButterbarNotice(`✔ Inferenz-Anbieter '${name}' (${model}) gespeichert & aktiviert!`);
            await loadSavedCustomEndpoints();
            filterModelPicker("");
        }

        let allSkillsData = [];
        let activeSkillFilter = 'all'; // 'all', 'active', 'disabled'

        async function loadSkillsCatalog() {
            const mount = document.getElementById("skills-panel-mount");
            if (mount && window.HermesCapabilities) {
                return window.HermesCapabilities.renderSkillsTab(mount);
            }
            const container = document.getElementById("skills-grid-container");
            const badge = document.getElementById("skills-count-badge");
            try {
                const res = await fetch(`${API_BASE}/api/skills/list`);
                const data = await res.json();
                allSkillsData = data.skills || [];
                const activeCount = allSkillsData.filter(s => s.enabled).length;
                if (badge) badge.innerText = `${allSkillsData.length} Skills (${activeCount} Aktiv)`;
                applySkillFilters();
            } catch (err) {
                if (badge) badge.innerText = "Offline";
                if (container) container.innerHTML = `<div style="color:var(--text-secondary);">Skills konnten nicht geladen werden.</div>`;
            }
        }

        function setSkillStatusFilter(status) {
            activeSkillFilter = status;
            document.querySelectorAll('.skill-filter-btn').forEach(b => b.classList.remove('active'));
            const activeBtn = document.getElementById(`btn-skill-filter-${status}`);
            if (activeBtn) activeBtn.classList.add('active');
            applySkillFilters();
        }

        function applySkillFilters() {
            const query = (document.getElementById("skills-search-input")?.value || "").toLowerCase();
            let filtered = allSkillsData;

            if (activeSkillFilter === 'active') {
                filtered = filtered.filter(s => s.enabled);
            } else if (activeSkillFilter === 'disabled') {
                filtered = filtered.filter(s => !s.enabled);
            }

            if (query) {
                filtered = filtered.filter(s => 
                    s.name.toLowerCase().includes(query) || 
                    (s.description && s.description.toLowerCase().includes(query)) ||
                    (s.path && s.path.toLowerCase().includes(query))
                );
            }

            renderSkillsList(filtered);
        }

        function filterSkillsCatalog(query) {
            applySkillFilters();
        }

        function renderSkillsList(skills) {
            const container = document.getElementById("skills-grid-container");
            if (!container) return;
            if (skills.length === 0) {
                container.innerHTML = `<div style="color:var(--text-secondary); padding:1rem;">Keine Skills für den aktuellen Filter gefunden.</div>`;
                return;
            }
            let html = '';
            skills.forEach(s => {
                const icon = s.name.includes("wiki") ? '📖' : s.name.includes("ghidra") ? '🔬' : s.name.includes("graph") ? '🕸️' : s.name.includes("history") ? '📜' : s.name.includes("timeline") ? '🏢' : '🛠️';
                const isEnabled = s.enabled !== false;
                const statusBadge = isEnabled
                    ? `<span class="badge-status" style="font-size:0.65rem; padding:1px 6px; background:rgba(16,185,129,0.15); color:#10b981;">Aktiv</span>`
                    : `<span class="badge-status" style="font-size:0.65rem; padding:1px 6px; background:rgba(239,68,68,0.15); color:#ef4444;">Deaktiviert</span>`;

                html += `
                    <div class="card" style="margin-bottom:0; display:flex; flex-direction:column; justify-content:space-between; opacity:${isEnabled ? '1' : '0.65'}; transition:opacity 0.2s ease;">
                        <div>
                            <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.35rem;">
                                <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); display:flex; align-items:center; gap:0.4rem; overflow:hidden;">
                                    <span>${icon}</span>
                                    <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(s.name)}">${escapeHtml(s.name)}</span>
                                </div>
                                <div style="display:flex; align-items:center; gap:0.4rem;">
                                    ${statusBadge}
                                    <label class="switch" style="transform:scale(0.8); margin:0;">
                                        <input type="checkbox" ${isEnabled ? 'checked' : ''} data-skill-name="${escapeHtml(s.name)}" data-on-change="toggleSkillActive(this.dataset.skillName, this.checked)">
                                        <span class="slider"></span>
                                    </label>
                                </div>
                            </div>
                            <div style="font-size:0.75rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.5rem; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden;" title="${escapeHtml(s.description || '')}">
                                ${escapeHtml(s.description || 'Autonomes Skill-Modul')}
                            </div>
                        </div>
                        <div style="display:flex; justify-content:space-between; align-items:center; border-top:1px solid rgba(255,255,255,0.05); padding-top:0.4rem; font-size:0.68rem; color:#64748b;">
                            <span style="font-family:monospace; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:180px;" title="${escapeHtml(s.path)}">${escapeHtml(s.path || 'skills/' + s.name)}</span>
                            <span style="color:var(--accent); cursor:pointer; font-weight:600;" data-skill-name="${escapeHtml(s.name)}" data-on-click="viewSkillDocDetails(this.dataset.skillName)">📄 Details</span>
                        </div>
                    </div>
                `;
            });
            container.innerHTML = html;
        }

        function captureAncestorsScroll(el) {
            const chain = [];
            let cur = el;
            while (cur && cur.nodeType === 1) {
                if (cur.scrollTop > 0) chain.push([cur, cur.scrollTop]);
                cur = cur.parentElement;
            }
            return chain;
        }

        function restoreAncestorsScroll(chain) {
            if (!chain || !chain.length) return;
            const apply = () => { for (const [n, t] of chain) n.scrollTop = t; };
            apply();
            if (typeof requestAnimationFrame === 'function') requestAnimationFrame(apply);
        }

        async function toggleSkillActive(skillName, enabled) {
            const grid = document.getElementById("skills-grid-container");
            const scrollChain = captureAncestorsScroll(grid);
            try {
                const res = await fetch(`${API_BASE}/api/skills/toggle`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name: skillName, enabled: enabled })
                });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`Skill '${skillName}' ${enabled ? 'aktiviert' : 'deaktiviert'}`);
                    const idx = allSkillsData.findIndex(s => s.name === skillName);
                    if (idx !== -1) {
                        allSkillsData[idx].enabled = enabled;
                    }
                    const badge = document.getElementById("skills-count-badge");
                    const activeCount = allSkillsData.filter(s => s.enabled).length;
                    if (badge) badge.innerText = `${allSkillsData.length} Skills (${activeCount} Aktiv)`;
                    applySkillFilters();
                    restoreAncestorsScroll(scrollChain);
                } else {
                    showButterbarNotice(`Fehler: ${data.error || 'Umschalten fehlgeschlagen'}`);
                    await loadSkillsCatalog();
                    restoreAncestorsScroll(scrollChain);
                }
            } catch (err) {
                showButterbarNotice(`Netzwerkfehler: ${err.message}`);
                await loadSkillsCatalog();
                restoreAncestorsScroll(scrollChain);
            }
        }

        async function viewSkillDocDetails(skillName) {
            if (window.HermesCapabilities) {
                return window.HermesCapabilities.openSkillDetails(skillName, false);
            }
            try {
                const res = await fetch(`${API_BASE}/api/skills/details?name=${encodeURIComponent(skillName)}`);
                const data = await res.json();
                if (data.ok) {
                    const modal = document.getElementById("modal-skill-details");
                    if (modal) {
                        document.getElementById("modal-skill-details-title").innerText = `Skill: ${data.name}`;
                        document.getElementById("modal-skill-details-path").innerText = data.path;
                        document.getElementById("modal-skill-details-content").innerText = data.content;
                        modal.classList.add("open");
                    } else if (typeof window.hermesNotice === 'function') {
                        window.hermesNotice(`Skill ${data.name} (${data.path}): ${String(data.content || '').slice(0, 240)}`, 'info');
                    } else {
                        showButterbarNotice(`Skill ${data.name} (${data.path})`);
                    }
                } else {
                    showButterbarNotice("Skill-Details konnten nicht geladen werden.");
                }
            } catch (err) {
                showButterbarNotice(`Fehler beim Laden der Details: ${err.message}`);
            }
        }

        function closeSkillDetailsModal() {
            const modal = document.getElementById("modal-skill-details");
            if (modal) modal.classList.remove("open");
        }

        function toggleSkillImportPanel() {
            const panel = document.getElementById("skill-import-panel");
            if (!panel) return;
            const isHidden = panel.style.display === 'none';
            panel.style.display = isHidden ? 'block' : 'none';
            if (isHidden) {
                const el = document.getElementById("import-skill-name");
                if (el) el.focus();
            }
        }

        async function executeSkillImport() {
            const nameInput = document.getElementById("import-skill-name");
            const pathInput = document.getElementById("import-skill-path");
            const contentInput = document.getElementById("import-skill-content");

            const name = nameInput ? nameInput.value.trim() : "";
            const source_path = pathInput ? pathInput.value.trim() : "";
            const content = contentInput ? contentInput.value.trim() : "";

            if (!name) {
                showButterbarNotice("Bitte gib einen Skill-Namen ein!");
                return;
            }
            if (!source_path && !content) {
                showButterbarNotice("Bitte gib einen Quellpfad an oder füge SKILL.md Markdown ein!");
                return;
            }

            showButterbarNotice(`Importiere Skill '${name}'...`);
            try {
                const res = await fetch(`${API_BASE}/api/skills/import`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        name: name,
                        source_path: source_path || null,
                        content: content || null
                    })
                });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`✔ ${data.message}`);
                    toggleSkillImportPanel();
                    if (nameInput) nameInput.value = '';
                    if (pathInput) pathInput.value = '';
                    if (contentInput) contentInput.value = '';
                    loadSkillsCatalog();
                } else {
                    showButterbarNotice(`Fehler: ${data.error || 'Import fehlgeschlagen'}`);
                }
            } catch (e) {
                showButterbarNotice(`Import-Fehler: ${e.message}`);
            }
        }

        let currentPluginsData = { installed: [], marketplace: [] };
        let activePluginsSubTab = 'installed';

        async function renderPluginsComponent(container, defaultTab) {
            if (!container) return;
            if (window.HermesCapabilities) {
                return window.HermesCapabilities.renderPluginsTab(container, defaultTab);
            }
            if (defaultTab) activePluginsSubTab = defaultTab;

            container.innerHTML = `
                <div class="page-header">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:gap:0.5rem;">
                        <div>
                            <h1 class="page-title">📦 Desktop-Plugins &amp; Marktplatz</h1>
                            <p class="page-desc">Erweitere Rainbow Hermes mit Plugins, Entwickler-Modulen und Community-Erweiterungen.</p>
                        </div>
                        <div style="display:flex; gap:0.5rem;">
                            <button class="profile-pill-btn ${activePluginsSubTab === 'installed' ? 'active' : ''}" id="btn-plugins-installed" data-on-click="switchPluginsSubTab('installed')">📦 Installiert (<span id="installed-count-pill">...</span>)</button>
                            <button class="profile-pill-btn ${activePluginsSubTab === 'marketplace' ? 'active' : ''}" id="btn-plugins-marketplace" data-on-click="switchPluginsSubTab('marketplace')">🌐 Marktplatz &amp; Store</button>
                        </div>
                    </div>
                </div>

                <div id="plugins-view-body">
                    <div style="color:var(--text-secondary); padding:1rem;">Lade Plugins...</div>
                </div>
            `;

            await loadPluginsData();
            renderPluginsSubTabContent();
        }

        async function loadPluginsData() {
            try {
                const res = await fetch(`${API_BASE}/api/plugins/list`);
                const data = await res.json();
                currentPluginsData = data;
                const countPill = document.getElementById("installed-count-pill");
                if (countPill) countPill.innerText = (data.installed || []).length;
            } catch (e) {
                currentPluginsData = { installed: [], marketplace: [] };
            }
        }

        function switchPluginsSubTab(tab) {
            activePluginsSubTab = tab;
            const btnInst = document.getElementById("btn-plugins-installed");
            const btnMkt = document.getElementById("btn-plugins-marketplace");
            if (btnInst) btnInst.classList.toggle("active", tab === 'installed');
            if (btnMkt) btnMkt.classList.toggle("active", tab === 'marketplace');
            renderPluginsSubTabContent();
        }

        function renderPluginsSubTabContent() {
            const body = document.getElementById("plugins-view-body");
            if (!body) return;

            if (activePluginsSubTab === 'installed') {
                let html = `
                    <div class="card" style="border-left: 3px solid var(--accent); background:rgba(30, 41, 59, 0.25); margin-bottom:1.25rem;">
                        <div style="font-weight:700; font-size:0.85rem; color:var(--text-primary); margin-bottom:0.4rem; display:flex; align-items:center; gap:0.4rem;">
                            <span>🛠️</span> <span>Lokales Entwickler-Plugin laden</span>
                        </div>
                        <div style="font-size:0.75rem; color:var(--text-secondary); margin-bottom:0.75rem;">
                            Lade ein lokales Plugin direkt aus dem Entwickler-Verzeichnis mit automatischer Live-Aktualisierung.
                        </div>
                        <div style="display:flex; gap:0.5rem; flex-wrap:wrap;">
                            <input type="text" id="dev-plugin-path" class="input-text" placeholder="Pfad zur plugin.json (z. B. .\plugins\mein-plugin\plugin.json)" style="flex:1; min-width:280px;">
                            <button class="btn-send" style="padding:0.4rem 1rem;" data-on-click="loadDeveloperPlugin()">Laden</button>
                        </div>
                    </div>

                    <div style="margin-bottom:0.75rem; display:flex; justify-content:space-between; align-items:center;">
                        <div style="font-size:0.8rem; font-weight:700; color:var(--text-secondary); text-transform:uppercase; letter-spacing:0.04em;">Aktive &amp; Installierte Plugins</div>
                        <input type="text" class="input-text" placeholder="Plugins filtern..." data-on-input="filterInstalledPlugins(this.value)" style="width:220px; font-size:0.78rem;">
                    </div>
                    <div id="installed-plugins-list">
                `;

                const installed = currentPluginsData.installed || [];
                if (installed.length === 0) {
                    html += `<div style="color:var(--text-secondary); padding:1rem;">Keine Plugins installiert. Besuche den Marktplatz!</div>`;
                } else {
                    installed.forEach(p => {
                        const isChecked = p.enabled ? 'checked' : '';
                        const badge = p.is_builtin ? '<span class="badge-status" style="font-size:0.65rem; padding:1px 6px;">Eingebaut</span>' : '<span class="badge-status" style="font-size:0.65rem; padding:1px 6px;">Community</span>';
                        const statusBadge = ({
                            'rust-native': '<span class="badge-status" title="Nativ in Rust im Desktop-Core implementiert." style="font-size:0.62rem; padding:1px 6px; background:rgba(16,185,129,0.16); color:#34d399;">🦀 Rust-Nativ</span>',
                            'frontend-native': '<span class="badge-status" title="Direkt im Desktop-UI integriert." style="font-size:0.62rem; padding:1px 6px; background:rgba(6,182,212,0.16); color:#22d3ee;">🎨 Frontend-Nativ</span>',
                            'python-bridge': '<span class="badge-status" title="Ausführbar über die Python-Plugin-Bridge." style="font-size:0.62rem; padding:1px 6px; background:rgba(99,102,241,0.16); color:#a5b4fc;">🐍 Python-Bridge</span>',
                            'mcp-bridge': '<span class="badge-status" title="Über MCP-Server angebunden." style="font-size:0.62rem; padding:1px 6px; background:rgba(16,185,129,0.15); color:#6ee7b7;">🔌 MCP-Bridge</span>',
                            'requires-config': '<span class="badge-status" title="Externe Abhängigkeit/Konfiguration erforderlich." style="font-size:0.62rem; padding:1px 6px; background:rgba(245,158,11,0.15); color:#fbbf24;">⚙️ Einrichtung nötig</span>',
                            'requires-python': '<span class="badge-status" title="Benötigt eine lokale Python-Runtime für die Plugin-Bridge." style="font-size:0.62rem; padding:1px 6px; background:rgba(245,158,11,0.15); color:#fbbf24;">🐍 Python benötigt</span>',
                            'config-only': '<span class="badge-status" title="Steuert Integrations-Konfiguration." style="font-size:0.62rem; padding:1px 6px; background:rgba(245,158,11,0.15); color:#f59e0b;">⚙ Konfiguration</span>',
                            'legacy-python': '<span class="badge-status" title="Legacy Python-Plugin über Python-Bridge." style="font-size:0.62rem; padding:1px 6px; background:rgba(99,102,241,0.15); color:#a5b4fc;">🐍 Python-Plugin</span>',
                            'catalog': '<span class="badge-status" title="Katalog-Eintrag." style="font-size:0.62rem; padding:1px 6px; background:rgba(56,189,248,0.15); color:#38bdf8;">📋 Katalog</span>',
                            'dev': '<span class="badge-status" title="Lokales Entwickler-Plugin aus Manifest (plugin.json) registriert." style="font-size:0.62rem; padding:1px 6px; background:rgba(168,85,247,0.15); color:#a855f7;">🔧 Dev-Plugin</span>'
                        })[p.status] || '';
                        html += `
                            <div class="card" style="margin-bottom:0.75rem;">
                                <div class="card-row">
                                    <div class="card-info">
                                        <div style="display:flex; align-items:center; gap:0.5rem; margin-bottom:0.25rem;">
                                            <div class="card-label">${escapeHtml(p.name)} <span style="font-size:0.75rem; color:var(--text-secondary); font-weight:normal;">v${escapeHtml(p.version)}</span></div>
                                            ${badge}${statusBadge ? ' ' + statusBadge : ''}
                                        </div>
                                        <div class="card-hint">${escapeHtml(p.description)}</div>
                                        <div style="font-size:0.7rem; color:#64748b; margin-top:0.35rem;">Kategorie: ${escapeHtml(p.category)} • Autor: ${escapeHtml(p.author)}</div>
                                    </div>
                                    <div style="display:flex; align-items:center; gap:0.6rem;">
                                        <button type="button" class="btn-outline" style="font-size:0.75rem; padding:4px 10px;" data-plugin-id="${escapeHtml(p.id)}" data-on-click="window.HermesCapabilities && window.HermesCapabilities.openPluginSettingsModal(this.dataset.pluginId)">⚙️ Einstellungen</button>
                                        <label class="switch"><input type="checkbox" ${isChecked} data-plugin-id="${escapeHtml(p.id)}" data-on-change="togglePlugin(this.dataset.pluginId, this.checked)"><span class="slider"></span></label>
                                    </div>
                                </div>
                            </div>
                        `;
                    });
                }
                html += `</div>`;
                body.innerHTML = html;
            } else {
                let html = `
                    <div style="margin-bottom:1rem; display:flex; gap:0.5rem; flex-wrap:wrap; align-items:center;">
                        <input type="text" class="input-text" placeholder="Marktplatz durchsuchen (z. B. SQLite, GitHub, Mermaid)..." data-on-input="filterMarketplacePlugins(this.value)" style="flex:1; min-width:240px;">
                        <select class="input-select" data-on-change="filterMarketplaceCategory(this.value)" style="width:160px;">
                            <option value="all">Alle Kategorien</option>
                            <option value="Database">Database</option>
                            <option value="Code Quality">Code Quality</option>
                            <option value="Terminal">Terminal</option>
                            <option value="Visualization">Visualization</option>
                            <option value="Security">Security</option>
                        </select>
                    </div>
                    <div id="marketplace-plugins-grid" style="display:grid; grid-template-columns:repeat(auto-fill, minmax(320px, 1fr)); gap:0.75rem;">
                `;

                const marketplace = currentPluginsData.marketplace || [];
                const mktBadgeMap = {
                    'rust-native': '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(16,185,129,0.16); color:#34d399;">🦀 Rust-Nativ</span>',
                    'frontend-native': '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(6,182,212,0.16); color:#22d3ee;">🎨 Frontend-Nativ</span>',
                    'mcp-bridge': '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(16,185,129,0.15); color:#6ee7b7;">🔌 MCP-Bridge</span>',
                    'python-bridge': '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(99,102,241,0.16); color:#a5b4fc;">🐍 Python-Bridge</span>',
                    'requires-config': '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(245,158,11,0.15); color:#fbbf24;">⚙️ Einrichtung nötig</span>',
                    'requires-python': '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(245,158,11,0.15); color:#fbbf24;">🐍 Python benötigt</span>',
                };
                marketplace.forEach(p => {
                    const isInstalled = p.is_installed || (currentPluginsData.installed && currentPluginsData.installed.some(i => i.id === p.id));
                    const actionBtn = isInstalled 
                        ? `<span class="badge-status" style="background:rgba(34, 197, 94, 0.15); color:#22c55e; border:1px solid rgba(34, 197, 94, 0.3);">✔ Installiert</span>`
                        : `<button class="btn-send" style="padding:0.35rem 0.85rem; font-size:0.78rem;" data-plugin-id="${escapeHtml(p.id)}" data-on-click="installPlugin(this.dataset.pluginId)">Installieren</button>`;
                    const mktPill = mktBadgeMap[p.status] || '<span class="badge-status" style="font-size:0.62rem; padding:1px 6px; background:rgba(56,189,248,0.15); color:#38bdf8;">📋 Katalog</span>';

                    html += `
                        <div class="card" style="margin-bottom:0; display:flex; flex-direction:column; justify-content:space-between;">
                            <div>
                                <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:0.4rem;">
                                    <div style="font-weight:700; font-size:0.88rem; color:var(--text-primary);">${escapeHtml(p.name)}</div>
                                    <span style="font-size:0.7rem; color:var(--text-secondary); background:rgba(255,255,255,0.05); padding:1px 6px; border-radius:4px;">${escapeHtml(p.category)}</span>
                                </div>
                                <div style="font-size:0.78rem; color:var(--text-secondary); line-height:1.4; margin-bottom:0.75rem;">
                                    ${escapeHtml(p.description)}
                                </div>
                            </div>
                            <div style="display:flex; justify-content:space-between; align-items:center; border-top:1px solid rgba(255,255,255,0.05); padding-top:0.5rem; font-size:0.7rem; color:#64748b;">
                                <div>${mktPill}</div>
                                ${actionBtn}
                            </div>
                        </div>
                    `;
                });
                html += `</div>`;
                body.innerHTML = html;
            }
        }

        async function installPlugin(id) {
            showButterbarNotice(`Installiere Plugin ${id}...`);
            try {
                const res = await fetch(`${API_BASE}/api/plugins/install`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: id })
                });
                const data = await res.json();
                showButterbarNotice(`✔ ${data.message || 'Plugin erfolgreich installiert!'}`);
                await loadPluginsData();
                renderPluginsSubTabContent();
            } catch (e) {
                showButterbarNotice(`Fehler bei Plugin-Installation: ${e.message}`);
            }
        }

        async function togglePlugin(id, enabled) {
            try {
                const res = await fetch(`${API_BASE}/api/plugins/toggle`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: id, enabled: enabled })
                });
                const data = await res.json();
                showButterbarNotice(`✔ ${data.message || 'Plugin-Status aktualisiert'}`);
            } catch (e) {
                showButterbarNotice(`Fehler bei Plugin-Statusänderung`);
            }
        }

        async function loadDeveloperPlugin() {
            const pathInput = document.getElementById("dev-plugin-path");
            if (!pathInput || !pathInput.value.trim()) {
                showButterbarNotice("Bitte gib den Pfad zur plugin.json an");
                return;
            }
            const val = pathInput.value.trim();
            try {
                const res = await fetch(`${API_BASE}/api/plugins/dev-load`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: val })
                });
                const data = await res.json();
                if (data.ok) showButterbarNotice(`✔ ${data.message || 'Entwickler-Plugin registriert.'}`);
                else showButterbarNotice(`Fehler: ${data.error || 'plugin.json konnte nicht geladen werden.'}`);
            } catch (e) {
                showButterbarNotice(`Fehler beim Laden des Entwickler-Plugins: ${e.message}`);
            }
        }

        function filterInstalledPlugins(q) {
            const query = q.toLowerCase();
            const cards = document.querySelectorAll("#installed-plugins-list .card");
            cards.forEach(c => {
                c.style.display = c.innerText.toLowerCase().includes(query) ? "" : "none";
            });
        }

        function filterMarketplacePlugins(q) {
            const query = q.toLowerCase();
            const cards = document.querySelectorAll("#marketplace-plugins-grid .card");
            cards.forEach(c => {
                c.style.display = c.innerText.toLowerCase().includes(query) ? "" : "none";
            });
        }

        function filterMarketplaceCategory(cat) {
            const cards = document.querySelectorAll("#marketplace-plugins-grid .card");
            cards.forEach(c => {
                if (cat === 'all') {
                    c.style.display = "";
                } else {
                    c.style.display = c.innerText.includes(cat) ? "" : "none";
                }
            });
        }

        /* ==========================================================================
           7. SCREENSHOT 1 PARITÄT: HAUPTMODELL EINSTELLUNGEN
           ========================================================================== */
        function renderMainModelPage(body) {
            const st = (k, fb, vars) => (typeof window.hermesSettingsText === 'function' ? window.hermesSettingsText(k, fb, vars) : fb);
            const tx = (k, fb) => (typeof t === 'function' ? t(k, fb) : fb);
            const cfg = window.__configCache || {};
            const savedProvider = cfg['model.provider'] || 'lmstudio';
            const savedModel = cfg['model'] || cfg['model.default'] || currentSelectedModel;
            const savedPreset = cfg['model.preset'] || 'Standard Assistant';
            const savedEffort = String(cfg['agent.reasoning_effort'] || 'medium').toLowerCase();
            const savedAutoCtx = cfg['model.auto_context_window'] !== 'false';

            const favSet = new Set(getFavoriteModelIds());
            const blockedSet = new Set(getBlockedModelIds());
            let modelOptionsHtml = '';
            const hasSavedInList = AVAILABLE_MODELS.some(m => m.id === savedModel);
            if (savedModel && !hasSavedInList) {
                modelOptionsHtml += `<option value="${escapeHtml(savedModel)}" selected>${escapeHtml(savedModel)}</option>`;
            }
            const sortedModels = [...AVAILABLE_MODELS]
                .filter(m => !blockedSet.has(m.id) || m.id === savedModel)
                .sort((a, b) => (favSet.has(a.id) ? 0 : 1) - (favSet.has(b.id) ? 0 : 1));
            sortedModels.forEach(m => {
                const isSelected = m.id === savedModel;
                const prefix = favSet.has(m.id) ? '⭐ ' : '';
                modelOptionsHtml += `<option value="${escapeHtml(m.id)}" ${isSelected ? 'selected' : ''}>${prefix}${escapeHtml(m.name || m.id)}</option>`;
            });

            const profiles = (Array.isArray(window.__profiles) && window.__profiles.length > 0)
                ? window.__profiles
                : [{ name: 'default', is_default: true, active: true }];
            const defaultProfileLbl = tx('profile_default', 'Standard');
            const profilePillsHtml = profiles.map(p => {
                const label = p.is_default ? defaultProfileLbl : p.name;
                return `<button type="button" class="profile-pill-btn ${p.active ? 'active' : ''}" data-profile-name="${escapeHtml(p.name)}" data-on-click="switchProfile(this.dataset.profileName)">${escapeHtml(label)}</button>`;
            }).join('')
                + `<button type="button" class="profile-pill-btn" data-on-click="createProfilePrompt()" title="${escapeHtml(st('mm_btn_new_profile_tip', 'Neues Profil anlegen'))}">${escapeHtml(st('mm_btn_new_profile', '➕ Neu'))}</button>`
                + `<button type="button" class="profile-pill-btn" data-on-click="openProfilePersonaSettings()" title="${escapeHtml(st('mm_btn_persona_tip', 'Profile, SOUL.md & AGENTS.md in Einstellungen verwalten'))}">${escapeHtml(st('mm_btn_persona', '🧠 Persona…'))}</button>`;

            const providers = [
                ['lmstudio', 'LM Studio (Local :1234)'],
                ['ollama', 'Ollama (Local :11434)'],
                ['openrouter', 'OpenRouter (Multi-Provider Aggregator)'],
                ['deepseek', 'DeepSeek AI (api.deepseek.com)'],
                ['anthropic', 'Anthropic (Claude 4 / 3.7)'],
                ['openai', 'OpenAI (GPT-4.1 / GPT-4o / o3-mini)'],
                ['gemini', 'Google Gemini (Gemini 2.5 / 2.0)'],
                ['groq', 'Groq (Ultra-Fast LPU Inference)'],
                ['mistral', 'Mistral AI (Large / Codestral)'],
                ['together', 'Together AI'],
                ['xai', 'xAI (Grok)'],
                ['vllm', 'vLLM / llama.cpp (:8000/:8080)'],
                ['custom', st('mm_provider_custom', 'Benutzerdefiniert (Eigener Endpoint)')]
            ];
            if (Array.isArray(window.__savedCustomEndpoints)) {
                window.__savedCustomEndpoints.forEach(ep => {
                    const eid = String(ep?.id || '').trim();
                    if (!eid || providers.some(([v]) => v === eid)) return;
                    const label = ep.base_url
                        ? `${ep.name || eid} (${ep.base_url})`
                        : (ep.name || eid);
                    providers.push([eid, label]);
                });
            }
            if (savedProvider && !providers.some(([v]) => v === savedProvider)) {
                providers.push([savedProvider, savedProvider]);
            }
            const providerOptsHtml = providers.map(([val, lbl]) =>
                `<option value="${escapeHtml(val)}" ${savedProvider === val ? 'selected' : ''}>${escapeHtml(lbl)}</option>`
            ).join('');

            const efforts = [
                ['none', tx('reasoning_none_short', 'Aus')],
                ['low', tx('reasoning_low_short', 'Niedrig')],
                ['medium', tx('reasoning_medium_short', 'Mittel')],
                ['high', tx('reasoning_high_short', 'Hoch')]
            ];
            const effortOptsHtml = efforts.map(([val, lbl]) =>
                `<option value="${val}" ${savedEffort === val ? 'selected' : ''}>${escapeHtml(lbl)}</option>`
            ).join('');

            body.innerHTML = `
                <div class="page-header" style="margin-bottom:1.5rem; display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:1rem;">
                    <div>
                        <div style="font-size:0.8rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                            ${escapeHtml(st('mm_breadcrumb_settings', 'Einstellungen'))} &gt; ${escapeHtml(st('mm_breadcrumb_model', 'Modell'))} &gt; <strong style="color:var(--text-primary);">${escapeHtml(st('mm_breadcrumb_main', 'Hauptmodell'))}</strong>
                        </div>
                        <div style="font-size:0.75rem; color:var(--text-secondary); margin-bottom:0.35rem;">${escapeHtml(st('mm_applies_profile', 'Gilt für Profil:'))}</div>
                        <div class="profile-pills-row">${profilePillsHtml}</div>
                        <p style="font-size:0.75rem; color:var(--text-secondary); line-height:1.5; margin-top:0.35rem;">
                            ${escapeHtml(st('mm_applies_hint', 'Gilt für neue Sessions. Verwende die Modellauswahl im Composer, um im aktiven Chat schnell zu wechseln.'))}
                        </p>
                    </div>
                    <button class="btn-send" style="padding:0.5rem 1.2rem; font-size:0.85rem; display:flex; align-items:center; gap:0.4rem; background:#38bdf8; color:#041019; font-weight:700;" data-on-click="saveAllSettingsInCurrentView()">
                        <span>💾</span> ${escapeHtml(st('save_all_btn', 'Einstellungen speichern'))}
                    </button>
                </div>

                <div class="card">
                    <div class="card-row">
                        <div class="card-info">
                            <div class="card-label">${escapeHtml(st('mm_provider_label', 'Anbieter'))}</div>
                            <div class="card-hint">${escapeHtml(st('mm_provider_hint', 'Inferenz-Backend für das primäre Sprachmodell.'))}</div>
                        </div>
                        <select class="input-select" id="setting-input-model-provider" data-config-key="model.provider" data-on-change="saveConfigField('model.provider', this.value)" style="min-width:240px;">
                            ${providerOptsHtml}
                        </select>
                    </div>
                </div>

                <div class="card">
                    <div class="card-row">
                        <div class="card-info">
                            <div class="card-label">${escapeHtml(st('mm_model_label', 'Modell'))}</div>
                            <div class="card-hint">${escapeHtml(st('mm_model_hint', 'Das Hauptmodell, das standardmäßig für Agenten-Entwicklungsaufgaben ausgeführt wird.'))}</div>
                        </div>
                        <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                            <select class="input-select" id="setting-input-model" data-config-key="model" data-on-change="changeMainModel(this.value)" style="min-width:300px; font-family:monospace; font-size:0.78rem;">
                                ${modelOptionsHtml}
                            </select>
                            <button type="button" class="btn-outline" id="btn-refresh-models-settings" data-on-click="refreshAllModels({ notify: true })" style="white-space:nowrap;">${escapeHtml(tx('modal_model_picker_refresh', '↻ Aktualisieren'))}</button>
                        </div>
                    </div>
                    <div style="margin-top:0.55rem; padding-top:0.55rem; border-top:1px solid var(--border);">
                        <div style="font-size:0.72rem; color:var(--text-secondary); margin-bottom:0.2rem;">${escapeHtml(st('mm_quick_fav_label', 'Schnellauswahl, ⭐ Favoriten & 🔒 Modell-Freigaben:'))}</div>
                        ${buildModelSuggestionChipsHtml('model')}
                    </div>
                </div>

                <div class="card">
                    <div class="card-row">
                        <div class="card-info">
                            <div class="card-label">${escapeHtml(st('mm_preset_label', 'Voreinstellungen'))}</div>
                            <div class="card-hint">${escapeHtml(st('mm_preset_hint', 'System-Prompt Preset oder Verhaltensrichtlinien.'))}</div>
                        </div>
                        <input type="text" class="input-text" id="setting-input-model-preset" data-config-key="model.preset" value="${escapeHtml(savedPreset)}" data-on-change="saveConfigField('model.preset', this.value)" style="min-width:240px;">
                    </div>
                </div>

                <div class="card">
                    <div class="card-row">
                        <div class="card-info">
                            <div class="card-label">${escapeHtml(st('mm_thinking_label', 'Denken'))}</div>
                            <div class="card-hint">${escapeHtml(st('mm_thinking_hint', 'Denkaufwand und CoT-Reflexion für unterstützte Modelle.'))}</div>
                        </div>
                        <select class="input-select" id="setting-input-agent-reasoning-effort" data-config-key="agent.reasoning_effort" data-on-change="saveConfigField('agent.reasoning_effort', this.value)" style="min-width:180px;">
                            ${effortOptsHtml}
                        </select>
                    </div>
                </div>

                <div class="card">
                    <div class="card-row has-switch">
                        <div class="card-info">
                            <div class="card-label">${escapeHtml(st('mm_ctx_label', 'Kontextfenster'))}</div>
                            <div class="card-hint">${escapeHtml(st('mm_ctx_hint', 'Aktivieren, um das erkannte Kontextfenster des gewählten Modells zu verwenden.'))}</div>
                        </div>
                        <label class="switch">
                            <input type="checkbox" id="setting-input-model-auto-context-window" data-config-key="model.auto_context_window" ${savedAutoCtx ? 'checked' : ''} data-on-change="saveConfigField('model.auto_context_window', this.checked); if (this.checked && typeof autoSyncContextToInferenceLimit === 'function') autoSyncContextToInferenceLimit(currentSelectedModel, { force: true });">
                            <span class="slider"></span>
                        </label>
                    </div>
                </div>
            `;
        }

        function changeMainModel(modelId) {
            currentSelectedModel = modelId;
            delete window.__composerModelBaseLabel;
            window.__configCache = window.__configCache || {};
            window.__configCache['model'] = modelId;
            window.__configCache['model.default'] = modelId;
            saveConfigField('model.default', modelId);
            saveConfigField('model', modelId);
            const activeModelEl = document.getElementById("active-model-name");
            if (activeModelEl) activeModelEl.innerText = modelId;
            const compModelEl = document.getElementById("composer-model-pill-name");
            if (compModelEl) compModelEl.innerText = modelId.length > 25 ? modelId.slice(0, 25) + '...' : modelId;
            if (typeof autoSyncContextToInferenceLimit === 'function') {
                autoSyncContextToInferenceLimit(modelId);
            }
            if (typeof syncContextControlsUi === 'function') {
                syncContextControlsUi();
            }
            showButterbarNotice(`✔ Hauptmodell gesetzt: ${modelId}`);
        }

        /* ==========================================================================
           8. SCREENSHOT 2 PARITÄT: SESSIONS DYNAMISCH AUS SQLITE LADEN
           ========================================================================== */
        let allDbSessions = [];
        let activeSessionId = 'default';
        let sessionFilterText = '';

        async function loadSessions() {
            try {
                const res = await fetch(`${API_BASE}/api/sessions`);
                const data = await res.json();
                const incoming = data.sessions || [];
                const genericTitleRe = /^Chat(?:\s+\d+(?:-\d+)?)?$|^Neuer?(?:\s+Chat)?$|^default/i;
                chatTabs.forEach(tab => {
                    const m = incoming.find(s => s && s.id === tab.sessionId);
                    if (m && (!m.title || !m.title.trim()) && tab.title && !genericTitleRe.test(tab.title.trim()) && !tab.ephemeral) {
                        m.title = tab.title.trim();
                    }
                });
                allDbSessions = incoming;
                let tabChanged = false;
                chatTabs.forEach(tab => {
                    const m = allDbSessions.find(s => s && s.id === tab.sessionId);
                    if (m && m.title && m.title.trim() && tab.title !== m.title.trim()) {
                        tab.title = m.title.trim();
                        tabChanged = true;
                    }
                });
                renderSessionTree();
                if (tabChanged) {
                    renderChatTabs();
                    persistOpenTabs();
                }
                if (typeof updateForkProvenanceBanner === 'function') {
                    updateForkProvenanceBanner();
                }
                if (window.HermesQueue && typeof window.HermesQueue.rerender === 'function') {
                    window.HermesQueue.rerender();
                }
            } catch (e) {
                console.warn("Konnte Sessions nicht von Gateway abrufen:", e);
            }
        }

        async function togglePinSession(id, pinned) {
            try {
                const res = await fetch(`${API_BASE}/api/sessions/pin`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, pinned })
                });
                const data = await res.json();
                if (data.ok) {
                    showButterbarNotice(`Session ${pinned ? 'angepinnt' : 'gelöst'}.`);
                    await loadSessions();
                } else {
                    showButterbarNotice(`Fehler: ${data.error || 'Pin fehlgeschlagen'}`);
                }
            } catch (e) {
                console.error("Fehler beim Anpinnen:", e);
            }
        }

        function handleSessionSearch(val) {
            sessionFilterText = (val || "").trim().toLowerCase();
            renderSessionTree();
        }

        const SESSIONS_SIDEBAR_COLLAPSED_KEY = "hermes.pane.sessions.collapsed";

        function isNarrowSidebarViewport() {
            return typeof window !== "undefined" && typeof window.innerWidth === "number" && window.innerWidth <= 820;
        }

        function syncSessionsSidebarToggleUi() {
            const pane = document.getElementById("pane-sessions");
            const btn = document.getElementById("btn-toggle-sidebar");
            if (!pane || !btn) return;
            const narrow = isNarrowSidebarViewport();
            const isHidden = narrow
                ? !pane.classList.contains("drawer-open")
                : (pane.classList.contains("sidebar-collapsed") || pane.style.display === "none");
            btn.classList.toggle("is-collapsed", isHidden);
            if (typeof btn.setAttribute === "function") btn.setAttribute("aria-expanded", isHidden ? "false" : "true");
            const tipShow = (typeof t === "function") ? t("sidebar_show_tip", "Chathistorie einblenden") : "Chathistorie einblenden";
            const tipHide = (typeof t === "function") ? t("sidebar_hide_tip", "Chathistorie ausblenden") : "Chathistorie ausblenden";
            btn.title = isHidden ? tipShow : tipHide;
        }

        function toggleSessionsSidebar(forceState, opts) {
            const pane = document.getElementById("pane-sessions");
            const resizer = document.getElementById("resizer-sessions");
            const backdrop = document.getElementById("sidebar-drawer-backdrop");
            if (!pane) return;
            if (isNarrowSidebarViewport()) {
                const shouldOpen = forceState !== undefined ? Boolean(forceState) : !pane.classList.contains("drawer-open");
                if (shouldOpen) {
                    pane.classList.add("drawer-open");
                    if (backdrop) backdrop.classList.add("open");
                } else {
                    pane.classList.remove("drawer-open");
                    if (backdrop) backdrop.classList.remove("open");
                }
                syncSessionsSidebarToggleUi();
                return;
            }
            const currentlyHidden = pane.classList.contains("sidebar-collapsed") || pane.style.display === "none";
            const shouldShow = forceState !== undefined ? Boolean(forceState) : currentlyHidden;
            pane.classList.remove("drawer-open");
            if (backdrop) backdrop.classList.remove("open");
            // Inline display leeren, damit CSS (.sidebar-collapsed & @media <= 820px) konfliktfrei steuert
            pane.style.display = "";
            if (resizer) resizer.style.display = "";
            if (shouldShow) {
                pane.classList.remove("sidebar-collapsed");
            } else {
                pane.classList.add("sidebar-collapsed");
            }
            if (!(opts && opts.persist === false)) {
                try {
                    localStorage.setItem(SESSIONS_SIDEBAR_COLLAPSED_KEY, shouldShow ? "0" : "1");
                } catch (_) {}
            }
            syncSessionsSidebarToggleUi();
        }

        function restoreSessionsSidebarState() {
            let collapsed = false;
            try {
                collapsed = localStorage.getItem(SESSIONS_SIDEBAR_COLLAPSED_KEY) === "1";
            } catch (_) {}
            if (collapsed && !isNarrowSidebarViewport()) {
                toggleSessionsSidebar(false, { persist: false });
            } else {
                syncSessionsSidebarToggleUi();
            }
        }
        if (typeof window !== "undefined" && typeof window.addEventListener === "function" && !window.__hermesSidebarResizeBound) {
            window.__hermesSidebarResizeBound = true;
            window.addEventListener("resize", () => {
                if (typeof syncSessionsSidebarToggleUi === "function") syncSessionsSidebarToggleUi();
            });
        }

        function switchSidebarTab(tab) {
            document.querySelectorAll(".sidebar-toggle-btn").forEach(b => b.classList.remove("active"));
            const btn = document.getElementById("btn-toggle-" + tab);
            if (btn) btn.classList.add("active");
            if (tab === 'bots') {
                renderBotsSidebar();
            } else {
                renderSessionTree();
            }
        }

        function renderBotsSidebar() {
            const container = document.getElementById("sessions-container");
            if (!container) return;
            container.innerHTML = `
                <div class="session-group-header"><span>▼</span> BOT-INTEGRATIONEN</div>
                <div class="session-item active" data-on-click="switchNav('messaging')">
                    <div class="session-item-title">✈️ Telegram Relay Bot</div>
                    <span class="session-count-badge">Bereit</span>
                </div>
                <div class="session-item" data-on-click="switchNav('messaging')">
                    <div class="session-item-title">🎮 Discord Gateway Bot</div>
                    <span class="session-count-badge">Bereit</span>
                </div>
                <div class="session-item" data-on-click="switchNav('messaging')">
                    <div class="session-item-title">💼 Slack App Bot</div>
                    <span class="session-count-badge">Bereit</span>
                </div>
            `;
        }

        const EXPANDED_SUBAGENT_PARENTS_KEY = 'hermes.expandedSubagentParents';
        const ORPHAN_SUBAGENTS_BUCKET_ID = '__orphan_subagents__';

        function isSubagentSessionEntry(s) {
            return Boolean(s && (s.source === 'delegation' || String(s.id || '').startsWith('subagent_')));
        }
        window.isSubagentSessionEntry = isSubagentSessionEntry;

        function loadExpandedSubagentParents() {
            const out = new Set();
            try {
                const raw = localStorage.getItem(EXPANDED_SUBAGENT_PARENTS_KEY);
                if (!raw) return out;
                const parsed = JSON.parse(raw);
                if (Array.isArray(parsed)) {
                    parsed.forEach(id => {
                        if (typeof id === 'string' && id.trim()) out.add(id);
                    });
                } else if (parsed && typeof parsed === 'object') {
                    Object.keys(parsed).forEach(k => {
                        if (parsed[k]) out.add(k);
                    });
                }
            } catch (_) { /* localStorage optional */ }
            return out;
        }

        function saveExpandedSubagentParents(set) {
            try {
                localStorage.setItem(EXPANDED_SUBAGENT_PARENTS_KEY, JSON.stringify(Array.from(set)));
            } catch (_) { /* localStorage optional */ }
        }

        function toggleSubagentParentExpanded(parentId, evt) {
            if (evt && typeof evt.stopPropagation === 'function') evt.stopPropagation();
            const key = String(parentId || '').trim();
            if (!key) return;
            const expanded = loadExpandedSubagentParents();
            if (expanded.has(key)) {
                expanded.delete(key);
            } else {
                expanded.add(key);
            }
            saveExpandedSubagentParents(expanded);
            renderSessionTree(true);
        }
        window.toggleSubagentParentExpanded = toggleSubagentParentExpanded;

        function resolveSubagentTopLevelParent(s, byId) {
            let curPid = s && s.parent_session_id ? String(s.parent_session_id).trim() : '';
            const visited = new Set([s && s.id ? String(s.id) : '']);
            let depth = 1;
            while (curPid && depth <= 8) {
                if (visited.has(curPid)) break;
                visited.add(curPid);
                const parent = byId.get(curPid);
                if (!parent) return { parentId: null, depth };
                if (!isSubagentSessionEntry(parent)) {
                    return { parentId: String(parent.id), depth };
                }
                curPid = parent.parent_session_id ? String(parent.parent_session_id).trim() : '';
                depth++;
            }
            return { parentId: null, depth };
        }

        function renderSessionTree(force) {
            if (!force && document.querySelector('.session-rename-input')) return;
            const container = document.getElementById("sessions-container");
            if (!container) return;

            const curTabSid = (typeof chatTabs !== 'undefined' && Array.isArray(chatTabs) && typeof activeChatTabIndex === 'number' && activeChatTabIndex >= 0 && chatTabs[activeChatTabIndex]?.sessionId)
                || (typeof activeSessionId !== 'undefined' ? activeSessionId : '')
                || (typeof window !== 'undefined' && window.__activeSessionId ? window.__activeSessionId : '');

            const byId = new Map();
            const topLevelSessions = [];
            const subagentSessions = [];
            (Array.isArray(allDbSessions) ? allDbSessions : []).forEach(s => {
                if (!s || !s.id) return;
                byId.set(String(s.id), s);
                if (isSubagentSessionEntry(s)) {
                    subagentSessions.push(s);
                } else {
                    topLevelSessions.push(s);
                }
            });

            const liveDelegationsByChild = new Map();
            if (window.HermesSubagents && typeof window.HermesSubagents.getAllDelegations === 'function') {
                (window.HermesSubagents.getAllDelegations() || []).forEach(d => {
                    if (d && d.child_session_id) {
                        liveDelegationsByChild.set(String(d.child_session_id), d);
                    }
                });
            }

            function getEffectiveSubagentStatus(s) {
                const live = liveDelegationsByChild.get(String(s && s.id || ''));
                const raw = String((s && s.delegation_status) || (live && live.status) || '').trim().toLowerCase();
                if (raw === 'running' || raw === 'queued' || raw === 'started') return 'running';
                if (raw === 'failed' || raw === 'error' || raw === 'timed_out' || raw === 'stopped') return 'error';
                return 'completed';
            }

            const childrenByParent = new Map();
            const orphanSubagents = [];
            subagentSessions.forEach(s => {
                const { parentId, depth } = resolveSubagentTopLevelParent(s, byId);
                const enriched = Object.assign({}, s, { _subagentDepth: depth, _effectiveStatus: getEffectiveSubagentStatus(s) });
                if (parentId && byId.has(parentId)) {
                    if (!childrenByParent.has(parentId)) childrenByParent.set(parentId, []);
                    childrenByParent.get(parentId).push(enriched);
                } else {
                    orphanSubagents.push(enriched);
                }
            });

            const sortChildren = (arr) => {
                arr.sort((a, b) => {
                    const aRun = a._effectiveStatus === 'running' ? 1 : 0;
                    const bRun = b._effectiveStatus === 'running' ? 1 : 0;
                    if (aRun !== bRun) return bRun - aRun;
                    return Number(b.last_activity || 0) - Number(a.last_activity || 0);
                });
            };
            childrenByParent.forEach(sortChildren);
            sortChildren(orphanSubagents);

            const filterQ = String(sessionFilterText || '').trim().toLowerCase();
            function sessionMatchesFilter(s) {
                if (!filterQ) return true;
                const hayTitle = String(s.title || s.id || '').toLowerCase();
                const hayGoal = String(s.delegation_goal || '').toLowerCase();
                const hayClean = isSubagentSessionEntry(s) ? cleanSubagentTitle(s).toLowerCase() : '';
                const hayModel = String(s.model || '').toLowerCase();
                const hayId = String(s.id || '').toLowerCase();
                return hayTitle.includes(filterQ)
                    || hayGoal.includes(filterQ)
                    || hayClean.includes(filterQ)
                    || hayModel.includes(filterQ)
                    || hayId.includes(filterQ);
            }

            const visibleTopLevel = [];
            const visibleChildrenByParent = new Map();
            const filterAutoExpandParents = new Set();

            topLevelSessions.forEach(p => {
                const allChildren = childrenByParent.get(String(p.id)) || [];
                if (!filterQ) {
                    visibleTopLevel.push(p);
                    if (allChildren.length > 0) visibleChildrenByParent.set(String(p.id), allChildren);
                    return;
                }
                const parentHit = sessionMatchesFilter(p);
                const matchedChildren = allChildren.filter(sessionMatchesFilter);
                if (parentHit || matchedChildren.length > 0) {
                    visibleTopLevel.push(p);
                    if (matchedChildren.length > 0) {
                        visibleChildrenByParent.set(String(p.id), matchedChildren);
                        filterAutoExpandParents.add(String(p.id));
                    } else if (allChildren.length > 0) {
                        visibleChildrenByParent.set(String(p.id), allChildren);
                    }
                }
            });

            const visibleOrphans = filterQ ? orphanSubagents.filter(sessionMatchesFilter) : orphanSubagents;

            const pinnedList = [];
            const todayList = [];
            const yesterdayList = [];
            const monthBuckets = new Map();
            const telegramList = [];

            const now = Date.now() / 1000;
            const oneDay = 86400;

            visibleTopLevel.forEach(s => {
                if (s.pinned) {
                    pinnedList.push(s);
                    return;
                }
                if (s.source === 'telegram' || s.source === 'discord' || s.source === 'slack' || s.source === 'bot') {
                    telegramList.push(s);
                    return;
                }
                const ts = s.last_activity || 0;
                const age = now - ts;
                if (age < oneDay) {
                    todayList.push(s);
                } else if (age < 2 * oneDay) {
                    yesterdayList.push(s);
                } else {
                    const label = ts > 0
                        ? new Date(ts * 1000).toLocaleString('de', { month: 'long', year: 'numeric' }).toUpperCase()
                        : 'ÄLTER';
                    if (!monthBuckets.has(label)) monthBuckets.set(label, []);
                    monthBuckets.get(label).push(s);
                }
            });

            const expandedParents = loadExpandedSubagentParents();

            function renderSubagentChildItem(c) {
                const isActive = c.id === curTabSid;
                const cleanTitle = cleanSubagentTitle(c);
                const badge = c.message_count ? `<span class="session-count-badge">${c.message_count}</span>` : '';
                const safeSid = escapeHtml(c.id);
                const st = c._effectiveStatus || 'completed';
                const statusIcon = st === 'running'
                    ? '<span class="subagent-child-status is-running" title="Subagent läuft">⏳</span>'
                    : (st === 'error'
                        ? '<span class="subagent-child-status is-warn" title="Fehlgeschlagen / Gestoppt">⚠️</span>'
                        : '<span class="subagent-child-status is-done" title="Abgeschlossen">✅</span>');
                const nestedCls = (c._subagentDepth && c._subagentDepth > 1) ? ' is-subagent-nested' : '';
                const nestedPrefix = (c._subagentDepth && c._subagentDepth > 1) ? '<span class="subagent-nested-glyph" title="Verschachtelter Subagent">↳</span>' : '';
                return `
                    <div class="session-item is-subagent-child${nestedCls} ${isActive ? 'active' : ''}" data-sid="${safeSid}" data-on-click="selectSession(this.dataset.sid, this)" title="${escapeHtml(cleanTitle)} (${safeSid}) — Doppelklick: Umbenennen • Rechtsklick: Aktionen">
                        <div class="session-child-row-inner">
                            ${nestedPrefix}${statusIcon}
                            <div class="session-item-title" data-sid="${safeSid}" data-on-dblclick="event.stopPropagation(); startInlineRenameSession(this.dataset.sid)">${escapeHtml(cleanTitle)}</div>
                            <div class="session-item-actions" style="display:flex; align-items:center; gap:2px; flex-shrink:0;">
                                ${badge}
                                <button type="button" class="session-item-btn" data-sid="${safeSid}" data-on-click="event.stopPropagation(); startInlineRenameSession(this.dataset.sid)" title="Umbenennen">✎</button>
                                <button type="button" class="session-item-btn" data-sid="${safeSid}" data-on-click="event.stopPropagation(); openSessionContextMenuFromBtn(event, this.dataset.sid)" title="Weitere Aktionen">⋯</button>
                            </div>
                        </div>
                    </div>
                `;
            }

            function renderItem(s) {
                const isActive = s.id === curTabSid;
                const title = getSessionDisplayTitle(s.id, s.title);
                const badge = s.message_count ? `<span class="session-count-badge">${s.message_count}</span>` : '';
                const pinTitle = s.pinned ? 'Lösen' : 'Anpinnen';
                const pinIcon = s.pinned ? '📌' : '📍';
                const safeSid = escapeHtml(s.id);
                const baseItemHtml = `
                    <div class="session-item ${isActive ? 'active' : ''}" data-sid="${safeSid}" data-on-click="selectSession(this.dataset.sid, this)" title="${escapeHtml(title)} (Doppelklick: Umbenennen • Rechtsklick: Aktionen)">
                        <div style="display:flex; align-items:center; width:100%; justify-content:space-between; gap:4px;">
                            <div class="session-item-title" style="flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" data-sid="${safeSid}" data-on-dblclick="event.stopPropagation(); startInlineRenameSession(this.dataset.sid)">${escapeHtml(title)}</div>
                            <div class="session-item-actions" style="display:flex; align-items:center; gap:2px; flex-shrink:0;">
                                ${badge}
                                <button type="button" class="session-item-btn" data-sid="${safeSid}" data-on-click="event.stopPropagation(); startInlineRenameSession(this.dataset.sid)" title="Umbenennen">✎</button>
                                <button type="button" class="session-item-btn" data-sid="${safeSid}" data-next-pin="${!s.pinned ? '1' : '0'}" data-on-click="event.stopPropagation(); togglePinSession(this.dataset.sid, this.dataset.nextPin === '1')" title="${pinTitle}">${pinIcon}</button>
                                <button type="button" class="session-item-btn" data-sid="${safeSid}" data-on-click="event.stopPropagation(); openSessionContextMenuFromBtn(event, this.dataset.sid)" title="Weitere Aktionen">⋯</button>
                            </div>
                        </div>
                    </div>
                `;
                const children = visibleChildrenByParent.get(String(s.id)) || [];
                if (children.length === 0) return baseItemHtml;

                const runningCount = children.filter(c => c._effectiveStatus === 'running').length;
                const hasActiveChild = Boolean(curTabSid && children.some(c => c.id === curTabSid));
                const isExpanded = expandedParents.has(String(s.id)) || filterAutoExpandParents.has(String(s.id)) || hasActiveChild;
                const countLabel = children.length === 1 ? '1 Subagent' : `${children.length} Subagents`;
                const runningPill = runningCount > 0
                    ? `<span class="session-subagent-running-pill" title="${runningCount} Subagent(s) aktiv"><span class="h-subagent-dot is-running"></span>${runningCount} aktiv</span>`
                    : '';

                return `
                    <div class="session-parent-group" data-parent-sid="${safeSid}">
                        ${baseItemHtml}
                        <button type="button" class="session-subagent-toggle ${isExpanded ? 'is-expanded' : ''} ${runningCount > 0 ? 'has-running' : ''}" data-parent-sid="${safeSid}" data-on-click="toggleSubagentParentExpanded(this.dataset.parentSid, event)" aria-expanded="${isExpanded ? 'true' : 'false'}" title="${isExpanded ? 'Subagents einklappen' : 'Subagents ausklappen'}">
                            <span class="session-subagent-caret">${isExpanded ? '▾' : '▸'}</span>
                            <span class="session-subagent-label">🤖 ${countLabel}</span>
                            ${runningPill}
                        </button>
                        ${isExpanded ? `<div class="session-subagent-children">${children.map(renderSubagentChildItem).join('')}</div>` : ''}
                    </div>
                `;
            }

            let html = '';

            // Group 1: ANGEPINNT (Matching Screenshot 2: Analyse der Auto-Compaction)
            if (pinnedList.length > 0) {
                html += `
                    <div class="session-group-header">
                        <span>▼</span> ANGEPINNT
                    </div>
                    <div>
                        ${pinnedList.map(renderItem).join('')}
                    </div>
                `;
            }

            // Group 2: SESSIONS
            html += `
                <div class="session-group-header">
                    <span>▼</span> SESSIONS
                </div>
            `;

            if (todayList.length > 0) {
                html += `<div class="session-subdate-header">HEUTE</div>` + todayList.map(renderItem).join('');
            }
            if (yesterdayList.length > 0) {
                html += `<div class="session-subdate-header">GESTERN</div>` + yesterdayList.map(renderItem).join('');
            }
            for (const [monthLabel, items] of monthBuckets.entries()) {
                html += `<div class="session-subdate-header">${escapeHtml(monthLabel)}</div>` + items.slice(0, 30).map(renderItem).join('');
            }
            if (todayList.length === 0 && yesterdayList.length === 0 && monthBuckets.size === 0 && pinnedList.length === 0) {
                html += `<div style="padding:0.45rem 0.75rem; font-size:0.75rem; color:var(--text-secondary);">Noch keine lokalen Sessions vorhanden.</div>`;
            }

            // Group 3: BOT-SESSIONS (Telegram / Discord / Slack)
            html += `
                <div class="session-group-header">
                    <span>▼</span> BOT-SESSIONS
                </div>
                <div>
                    ${telegramList.length > 0 ? telegramList.map(renderItem).join('') : `
                        <div class="session-item" data-on-click="switchNav('messaging')" style="opacity:0.72;" title="Messaging-Gateways konfigurieren">
                            <div class="session-item-title" style="font-size:0.75rem; color:var(--text-secondary);">Keine Bot-Sessions — Einrichten →</div>
                        </div>
                    `}
                </div>
            `;

            // Group 4: Verwaiste Subagents (Parent gelöscht oder parent_session_id fehlt) — standardmäßig eingeklappt
            if (visibleOrphans.length > 0) {
                const orphanRunningCount = visibleOrphans.filter(c => c._effectiveStatus === 'running').length;
                const orphanHasActive = Boolean(curTabSid && visibleOrphans.some(c => c.id === curTabSid));
                const orphanExpanded = expandedParents.has(ORPHAN_SUBAGENTS_BUCKET_ID) || Boolean(filterQ) || orphanHasActive;
                const orphanRunningPill = orphanRunningCount > 0
                    ? `<span class="session-subagent-running-pill" title="${orphanRunningCount} aktiv"><span class="h-subagent-dot is-running"></span>${orphanRunningCount} aktiv</span>`
                    : '';
                html += `
                    <div class="session-orphan-subagents">
                        <button type="button" class="session-subagent-toggle session-orphan-toggle ${orphanExpanded ? 'is-expanded' : ''} ${orphanRunningCount > 0 ? 'has-running' : ''}" data-parent-sid="${ORPHAN_SUBAGENTS_BUCKET_ID}" data-on-click="toggleSubagentParentExpanded(this.dataset.parentSid, event)" aria-expanded="${orphanExpanded ? 'true' : 'false'}" title="${orphanExpanded ? 'Verwaiste Subagents einklappen' : 'Verwaiste Subagents ausklappen'}">
                            <span class="session-subagent-caret">${orphanExpanded ? '▾' : '▸'}</span>
                            <span class="session-subagent-label">🤖 Verwaiste Subagents (${visibleOrphans.length})</span>
                            ${orphanRunningPill}
                        </button>
                        ${orphanExpanded ? `<div class="session-subagent-children">${visibleOrphans.map(renderSubagentChildItem).join('')}</div>` : ''}
                    </div>
                `;
            }

            container.innerHTML = html;
        }

        function selectSession(id, el, opts) {
            if (!id) return;
            if (window.innerWidth <= 820) {
                toggleSessionsSidebar(false);
            }
            const existingIdx = chatTabs.findIndex(t => t.sessionId === id);
            if (!opts?.inNewTab && existingIdx >= 0) {
                switchChatTab(existingIdx);
                return;
            }

            let targetTab = chatTabs[activeChatTabIndex];
            const mustOpenNew = !targetTab || opts?.inNewTab || isSessionTurnRunning(targetTab.sessionId);
            if (mustOpenNew) {
                targetTab = {
                    id: 'tab-' + id + '-' + Date.now(),
                    title: getSessionDisplayTitle(id),
                    sessionId: id,
                    messages: [],
                    ephemeral: false,
                    loadedFromDb: false
                };
                chatTabs.push(targetTab);
                activeChatTabIndex = chatTabs.length - 1;
            } else {
                targetTab.id = 'tab-' + id;
                targetTab.sessionId = id;
                targetTab.title = getSessionDisplayTitle(id);
                targetTab.customTitle = false;
                targetTab.ephemeral = false;
                targetTab.loadedFromDb = false;
                targetTab.messages = [];
            }

            syncActiveSessionHighlight();
            renderSessionTree();
            renderChatTabs();
            if (typeof updateForkProvenanceBanner === 'function') {
                updateForkProvenanceBanner();
            }
            renderActiveTabMessages({ forceBottom: true });
            renderSplitView();
            persistOpenTabs();
            hydrateTabMessages(targetTab);
            if (window.HermesSubagents) {
                window.HermesSubagents.setActiveSession(targetTab ? targetTab.sessionId : null);
            }
        }

        async function renameSession(sid, newTitle) {
            const clean = String(newTitle || '').trim();
            if (!clean) {
                showButterbarNotice('Session-Titel darf nicht leer sein.');
                renderSessionTree();
                renderChatTabs();
                return false;
            }
            await ensureSessionInDb(sid, clean);
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}`, {
                    method: 'PATCH',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ title: clean })
                });
                const d = await res.json().catch(() => ({}));
                if (!res.ok) {
                    showButterbarNotice(`Umbenennen fehlgeschlagen: ${d.error || ('HTTP ' + res.status)}`);
                    return false;
                }
                applySessionTitleLocally(sid, clean);
                showToast(`✎ Umbenannt: ${clean}`);
                await loadSessions();
                return true;
            } catch (e) {
                showButterbarNotice(`Umbenennen fehlgeschlagen: ${e.message}`);
                return false;
            }
        }

        function attachInlineRenameInput(containerEl, initialValue, onCommit, onCancel) {
            if (!containerEl || containerEl.querySelector('input')) return;
            const inp = document.createElement('input');
            inp.type = 'text';
            inp.className = containerEl.classList.contains('tab-title') ? 'chat-tab-rename-input' : 'session-rename-input';
            inp.value = initialValue;
            inp.setAttribute('aria-label', 'Session umbenennen');
            let settled = false;
            const finishCommit = async () => {
                if (settled) return;
                settled = true;
                const val = inp.value.trim();
                inp.remove();
                if (!val || val === initialValue.trim()) {
                    containerEl.textContent = initialValue;
                    onCancel();
                    return;
                }
                containerEl.textContent = val;
                await onCommit(val);
            };
            const finishCancel = () => {
                if (settled) return;
                settled = true;
                inp.remove();
                containerEl.textContent = initialValue;
                onCancel();
            };
            inp.addEventListener('click', ev => ev.stopPropagation());
            inp.addEventListener('dblclick', ev => ev.stopPropagation());
            inp.addEventListener('keydown', ev => {
                if (ev.key === 'Enter') {
                    ev.preventDefault();
                    ev.stopPropagation();
                    finishCommit();
                } else if (ev.key === 'Escape') {
                    ev.preventDefault();
                    ev.stopPropagation();
                    finishCancel();
                }
            });
            inp.addEventListener('blur', () => {
                finishCommit();
            });
            containerEl.textContent = '';
            containerEl.appendChild(inp);
            inp.focus();
            inp.select();
        }

        function startInlineRenameSession(sid) {
            if (!sid) return;
            const items = Array.from(document.querySelectorAll('.session-item[data-sid]'));
            const item = items.find(el => el.dataset.sid === sid);
            const titleEl = item ? item.querySelector('.session-item-title') : null;
            const current = getSessionDisplayTitle(sid);
            if (!titleEl) {
                const tabIdx = chatTabs.findIndex(t => t.sessionId === sid);
                if (tabIdx >= 0) startInlineRenameTab(tabIdx);
                return;
            }
            attachInlineRenameInput(
                titleEl,
                current,
                (val) => renameSession(sid, val),
                () => renderSessionTree(true)
            );
        }

        function startInlineRenameTab(tabIdx) {
            const tab = chatTabs[tabIdx];
            if (!tab) return;
            const tabEl = document.querySelector(`.chat-tab[data-tab-idx="${tabIdx}"] .tab-title`);
            const current = getSessionDisplayTitle(tab.sessionId, tab.title);
            if (!tabEl) return;
            tab._renaming = true;
            attachInlineRenameInput(
                tabEl,
                current,
                async (val) => {
                    tab._renaming = false;
                    await renameSession(tab.sessionId, val);
                },
                () => {
                    tab._renaming = false;
                    renderChatTabs(true);
                }
            );
        }

        let sessionCtxTarget = null;
        function openSessionContextMenu(clientX, clientY, sid, tabIdx) {
            if (!sid) return;
            const dbEntry = allDbSessions.find(s => s && s.id === sid);
            const validTabIdx = (Number.isInteger(tabIdx) && tabIdx >= 0 && tabIdx < chatTabs.length) ? tabIdx : null;
            sessionCtxTarget = { sid, tabIdx: validTabIdx, pinned: !!(dbEntry && dbEntry.pinned) };
            const tr = (k, fb) => (typeof t === 'function' ? t(k, fb) : fb);
            const pinBtn = document.getElementById('sctx-pin');
            if (pinBtn) {
                pinBtn.textContent = sessionCtxTarget.pinned
                    ? '📍 ' + tr('sctx_unpin', 'Aus angepinnt lösen')
                    : '📌 ' + tr('sctx_pin', 'Anpinnen');
            }
            const tabGroup = document.getElementById('sctx-tab-actions-group');
            const newTabBtn = document.getElementById('sctx-new-tab');
            if (validTabIdx !== null) {
                if (tabGroup) tabGroup.style.display = 'block';
                if (newTabBtn) newTabBtn.style.display = 'none';
                const btnOthers = document.getElementById('sctx-tab-close-others');
                const btnLeft = document.getElementById('sctx-tab-close-left');
                const btnRight = document.getElementById('sctx-tab-close-right');
                if (btnOthers) btnOthers.disabled = chatTabs.length <= 1;
                if (btnLeft) btnLeft.disabled = validTabIdx <= 0;
                if (btnRight) btnRight.disabled = validTabIdx >= chatTabs.length - 1;
            } else {
                if (tabGroup) tabGroup.style.display = 'none';
                if (newTabBtn) newTabBtn.style.display = '';
            }
            const msgMenu = document.getElementById('msg-context-menu');
            if (msgMenu) msgMenu.style.display = 'none';
            const menu = document.getElementById('session-context-menu');
            if (!menu) return;
            menu.style.display = 'block';
            const maxH = validTabIdx !== null ? 450 : 320;
            menu.style.left = Math.max(8, Math.min(clientX, window.innerWidth - 235)) + 'px';
            menu.style.top = Math.max(8, Math.min(clientY, window.innerHeight - maxH)) + 'px';
        }

        function syncTabsAfterBulkClose(nextActiveIndex) {
            if (!Array.isArray(chatTabs) || chatTabs.length === 0) {
                chatTabs = [makeFreshEphemeralTab('Chat 1')];
                activeChatTabIndex = 0;
            } else {
                activeChatTabIndex = Math.max(0, Math.min(nextActiveIndex, chatTabs.length - 1));
            }
            syncActiveSessionHighlight();
            renderChatTabs();
            renderActiveTabMessages({ forceBottom: true });
            renderSplitView();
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

        function ctxCloseTab() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target || !Number.isInteger(target.tabIdx)) return;
            const idx = target.tabIdx;
            if (idx < 0 || idx >= chatTabs.length) return;
            if (chatTabs.length <= 1) {
                chatTabs = [makeFreshEphemeralTab('Chat 1')];
                syncTabsAfterBulkClose(0);
                return;
            }
            chatTabs.splice(idx, 1);
            const nextIdx = activeChatTabIndex > idx ? (activeChatTabIndex - 1) : Math.min(activeChatTabIndex, chatTabs.length - 1);
            syncTabsAfterBulkClose(nextIdx);
        }

        function ctxCloseOtherTabs() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target || !Number.isInteger(target.tabIdx)) return;
            const keep = chatTabs[target.tabIdx];
            if (!keep) return;
            chatTabs = [keep];
            syncTabsAfterBulkClose(0);
        }

        function ctxCloseTabsLeft() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target || !Number.isInteger(target.tabIdx) || target.tabIdx <= 0) return;
            const cut = target.tabIdx;
            chatTabs = chatTabs.slice(cut);
            const nextIdx = activeChatTabIndex < cut ? 0 : (activeChatTabIndex - cut);
            syncTabsAfterBulkClose(nextIdx);
        }

        function ctxCloseTabsRight() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target || !Number.isInteger(target.tabIdx) || target.tabIdx >= chatTabs.length - 1) return;
            chatTabs = chatTabs.slice(0, target.tabIdx + 1);
            const nextIdx = Math.min(activeChatTabIndex, chatTabs.length - 1);
            syncTabsAfterBulkClose(nextIdx);
        }

        function ctxCloseAllTabs() {
            closeSessionContextMenu();
            chatTabs = [makeFreshEphemeralTab('Chat 1')];
            syncTabsAfterBulkClose(0);
        }

        function openSessionContextMenuFromBtn(e, sid) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            if (e && typeof e.stopImmediatePropagation === 'function') e.stopImmediatePropagation();
            const btn = (e && e.currentTarget && typeof e.currentTarget.getBoundingClientRect === 'function')
                ? e.currentTarget
                : (e && e.target && e.target.closest ? e.target.closest('button') : null);
            const r = btn ? btn.getBoundingClientRect() : { right: 200, bottom: 200 };
            openSessionContextMenu(r.right - 160, r.bottom + 4, sid, null);
        }

        function closeSessionContextMenu() {
            const menu = document.getElementById('session-context-menu');
            if (menu) menu.style.display = 'none';
        }

        function ctxRenameSession() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target) return;
            if (target.tabIdx !== null) startInlineRenameTab(target.tabIdx);
            else startInlineRenameSession(target.sid);
        }

        async function ctxTogglePinSession() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target) return;
            await ensureSessionInDb(target.sid);
            await togglePinSession(target.sid, !target.pinned);
        }

        function ctxOpenSessionInNewTab() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target) return;
            selectSession(target.sid, null, { inNewTab: true });
        }

        function ctxSetSessionCwd() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target || !target.sid) return;
            if (typeof openDirectoryPickerModal === 'function') {
                openDirectoryPickerModal({ tab: 'chat', sessionId: target.sid });
            }
        }

        async function ctxDuplicateSession() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target) return;
            const existingTab = chatTabs.find(t => t.sessionId === target.sid);
            if (existingTab && existingTab.ephemeral && existingTab.messages.length === 0) {
                createNewChatTab();
                return;
            }
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(target.sid)}/fork`, { method: 'POST' });
                const d = await res.json().catch(() => ({}));
                if (d.ok && d.session_id) {
                    await loadSessions();
                    selectSession(d.session_id, null, { inNewTab: true });
                    showToast(`⑂ ${(typeof t === 'function' ? t('fork_toast_done') : 'Chat geforkt')}: ${d.title || d.session_id}`);
                } else {
                    showButterbarNotice(`Duplizieren fehlgeschlagen: ${d.error || ('HTTP ' + res.status)}`);
                }
            } catch (e) {
                showButterbarNotice(`Duplizieren fehlgeschlagen: ${e.message}`);
            }
        }

        async function ctxExportSession(fmt) {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target || !target.sid) return;
            if (typeof exportActiveSession === 'function') {
                await exportActiveSession(fmt, target.sid);
            }
        }

        async function ctxDeleteSession() {
            const target = sessionCtxTarget;
            closeSessionContextMenu();
            if (!target) return;
            const title = getSessionDisplayTitle(target.sid);
            if (typeof window.hermesConfirm !== 'function' || !(await window.hermesConfirm(`Session "${title}" wirklich dauerhaft löschen?`, { title: 'Session löschen', okLabel: 'Löschen', danger: true }))) return;
            const targetTab = chatTabs.find(t => t.sessionId === target.sid);
            if (targetTab && targetTab.ephemeral && !allDbSessions.some(s => s.id === target.sid)) {
                removeSessionTabsAndSync(target.sid);
                showToast('🗑 Tab verworfen');
                return;
            }
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(target.sid)}`, { method: 'DELETE' });
                if (!res.ok && res.status !== 404) {
                    const d = await res.json().catch(() => ({}));
                    showButterbarNotice(`Löschen fehlgeschlagen: ${d.error || ('HTTP ' + res.status)}`);
                    return;
                }
                allDbSessions = allDbSessions.filter(s => s && s.id !== target.sid);
                removeSessionTabsAndSync(target.sid);
                renderSessionTree();
                showToast(`🗑 Gelöscht: ${title}`);
                await loadSessions();
            } catch (e) {
                showButterbarNotice(`Löschen fehlgeschlagen: ${e.message}`);
            }
        }

        function removeSessionTabsAndSync(sid) {
            chatTabs = chatTabs.filter(t => t.sessionId !== sid);
            if (chatTabs.length === 0) {
                chatTabs = [makeFreshEphemeralTab('Chat 1')];
            }
            if (activeChatTabIndex >= chatTabs.length) {
                activeChatTabIndex = chatTabs.length - 1;
            }
            syncActiveSessionHighlight();
            renderSessionTree();
            renderChatTabs();
            if (typeof updateForkProvenanceBanner === 'function') {
                updateForkProvenanceBanner();
            }
            renderActiveTabMessages({ forceBottom: true });
            renderSplitView();
            persistOpenTabs();
            const cur = chatTabs[activeChatTabIndex];
            if (cur && !cur.loadedFromDb && cur.messages.length === 0) {
                hydrateTabMessages(cur);
            }
        }

        function restoreOrInitTabsForProfile(profileName) {
            const pname = profileName || window.__activeProfileName || 'default';
            let saved = null;
            try {
                const raw = localStorage.getItem(getTabsStorageKey(pname));
                if (raw) saved = JSON.parse(raw);
            } catch (_) { saved = null; }

            const dbIds = new Set((allDbSessions || []).map(s => s.id));
            let restoredTabs = [];
            if (saved && Array.isArray(saved.tabs)) {
                restoredTabs = saved.tabs
                    .filter(t => t && t.sessionId && (dbIds.has(t.sessionId) || !t.ephemeral))
                    .map(t => ({
                        id: t.id || ('tab-' + t.sessionId),
                        sessionId: t.sessionId,
                        title: getSessionDisplayTitle(t.sessionId, t.title),
                        customTitle: !!t.customTitle,
                        ephemeral: !dbIds.has(t.sessionId) && !!t.ephemeral,
                        loadedFromDb: false,
                        messages: []
                    }));
            }

            if (restoredTabs.length > 0) {
                chatTabs = restoredTabs;
                const savedIdx = Number.isInteger(saved?.activeIndex) ? saved.activeIndex : 0;
                activeChatTabIndex = Math.max(0, Math.min(savedIdx, chatTabs.length - 1));
            } else if (Array.isArray(allDbSessions) && allDbSessions.length > 0) {
                const best = allDbSessions.find(s => (s.message_count || 0) > 0 && s.source !== 'cron' && !isSubagentSessionEntry(s))
                    || allDbSessions.find(s => !isSubagentSessionEntry(s))
                    || allDbSessions[0];
                chatTabs = [{
                    id: 'tab-' + best.id,
                    title: getSessionDisplayTitle(best.id, best.title),
                    sessionId: best.id,
                    ephemeral: false,
                    loadedFromDb: false,
                    messages: []
                }];
                activeChatTabIndex = 0;
            } else {
                chatTabs = [makeFreshEphemeralTab('Chat 1')];
                activeChatTabIndex = 0;
            }

            syncActiveSessionHighlight();
            renderSessionTree();
            renderChatTabs();
            if (typeof updateForkProvenanceBanner === 'function') {
                updateForkProvenanceBanner();
            }
            renderActiveTabMessages({ forceBottom: true });
            renderSplitView();
            persistOpenTabs(pname);
            const curTab = chatTabs[activeChatTabIndex];
            if (curTab && !curTab.ephemeral) {
                hydrateTabMessages(curTab);
            }
        }

        document.addEventListener('keydown', (e) => {
            if (e.key === 'F2' && !e.metaKey && !e.ctrlKey && !e.altKey) {
                const tag = (document.activeElement && document.activeElement.tagName) || '';
                if (tag === 'INPUT' || tag === 'TEXTAREA' || document.activeElement?.isContentEditable) return;
                const curSid = chatTabs[activeChatTabIndex]?.sessionId || activeSessionId;
                if (curSid) {
                    e.preventDefault();
                    startInlineRenameSession(curSid);
                }
            }
        });

        function createNewSession() {
            createNewChatTab();
        }

        /* ==========================================================================
           9. SCREENSHOT 3 PARITÄT: COMMAND CENTER & NUTZUNGSANALYSE
           ========================================================================== */
        let activeCcDays = 30;
        async function renderCommandCenter(days) {
            if (days !== undefined) activeCcDays = days;
            const pane = document.getElementById("cc-content-pane");
            if (!pane) return;

            pane.innerHTML = `<div style="color:var(--text-secondary); padding:2rem; text-align:center;">Lade Nutzungsanalysen aus SQLite-Datenbank...</div>`;

            try {
                const [res, optRes, effRes] = await Promise.all([
                    fetch(`${API_BASE}/api/analytics/usage?days=${activeCcDays}`),
                    fetch(`${API_BASE}/api/analytics/optimization?days=${activeCcDays}&include_markdown=true`).catch(() => null),
                    fetch(`${API_BASE}/api/security/effective`).catch(() => null)
                ]);
                const data = await res.json();
                const optData = optRes && optRes.ok ? await optRes.json().catch(() => null) : null;
                const effData = effRes && effRes.ok ? await effRes.json().catch(() => null) : null;
                window.__lastOptimizationMarkdown = optData && optData.markdown ? optData.markdown : '';

                const sessCount = data.sessions ?? 0;
                const apiCalls = data.api_calls > 1000 ? (data.api_calls / 1000).toFixed(1) + 'k' : data.api_calls;
                const inTokensM = (data.input_tokens / 1000000).toFixed(1) + 'M';
                const outTokensM = (data.output_tokens / 1000000).toFixed(1) + 'M';

                const daily = data.daily || [];
                let maxDaily = 1;
                daily.forEach(d => {
                    const tot = (d.input_tokens || 0) + (d.output_tokens || 0);
                    if (tot > maxDaily) maxDaily = tot;
                });

                let barsSvg = '';
                const svgW = 860;
                const svgH = 160;
                const barSlotW = daily.length > 0 ? svgW / Math.max(daily.length, 12) : 28;
                const barWidth = Math.max(barSlotW * 0.7, 6);

                daily.forEach((d, idx) => {
                    const inH = Math.max(((d.input_tokens || 0) / maxDaily) * (svgH - 30), 4);
                    const outH = Math.max(((d.output_tokens || 0) / maxDaily) * (svgH - 30), 2);
                    const x = idx * barSlotW + (barSlotW - barWidth) / 2;
                    const inY = svgH - 24 - inH;
                    const outY = inY - outH;

                    barsSvg += `
                        <rect x="${x}" y="${inY}" width="${barWidth}" height="${inH}" fill="#3b82f6" rx="2" />
                        <rect x="${x}" y="${outY}" width="${barWidth}" height="${outH}" fill="#06b6d4" rx="2" />
                    `;
                });

                let topModelsHtml = '';
                (data.top_models || []).forEach(m => {
                    const tokM = m.tokens > 1000000 ? (m.tokens / 1000000).toFixed(1) + 'M' : (m.tokens / 1000).toFixed(0) + 'k';
                    topModelsHtml += `
                        <div class="cc-rank-row">
                            <span class="cc-rank-name" title="${escapeHtml(m.name)}">${escapeHtml(m.name)}</span>
                            <span class="cc-rank-val">${tokM}</span>
                        </div>
                    `;
                });

                let topSkillsHtml = '';
                (data.top_skills || []).forEach(s => {
                    topSkillsHtml += `
                        <div class="cc-rank-row">
                            <span class="cc-rank-name">${escapeHtml(s.name)}</span>
                            <span class="cc-rank-val">${s.actions} Aktionen</span>
                        </div>
                    `;
                });

                pane.innerHTML = `
                    <div class="cc-header-row">
                        <div class="cc-breadcrumb">Command Center &gt; <strong>Nutzung</strong></div>
                        <div class="cc-time-pills">
                            <button class="cc-time-btn ${activeCcDays === 7 ? 'active' : ''}" data-on-click="renderCommandCenter(7)">7 T</button>
                            <button class="cc-time-btn ${activeCcDays === 14 ? 'active' : ''}" data-on-click="renderCommandCenter(14)">14 T</button>
                            <button class="cc-time-btn ${activeCcDays === 30 ? 'active' : ''}" data-on-click="renderCommandCenter(30)">30 T</button>
                        </div>
                    </div>

                    <div class="cc-stat-cards">
                        <div class="cc-stat-card">
                            <span class="cc-stat-label">SESSIONS</span>
                            <span class="cc-stat-value">${sessCount}</span>
                        </div>
                        <div class="cc-stat-card">
                            <span class="cc-stat-label">API-AUFRUFE</span>
                            <span class="cc-stat-value">${apiCalls}</span>
                        </div>
                        <div class="cc-stat-card">
                            <span class="cc-stat-label">TOKEN (IN/AUS)</span>
                            <span class="cc-stat-value">${inTokensM} / ${outTokensM}</span>
                        </div>
                    </div>

                    <div class="cc-chart-card">
                        <div class="cc-chart-header">
                            <span class="cc-chart-title">TÄGLICHE TOKEN</span>
                            <div class="cc-chart-legend">
                                <div class="cc-legend-item">
                                    <div class="cc-legend-dot" style="background:#3b82f6;"></div>
                                    <span>Eingang</span>
                                </div>
                                <div class="cc-legend-item">
                                    <div class="cc-legend-dot" style="background:#06b6d4;"></div>
                                    <span>Ausgang</span>
                                </div>
                            </div>
                        </div>
                        <div style="width:100%; overflow-x:auto;">
                            <svg viewBox="0 0 ${svgW} ${svgH}" style="width:100%; height:160px; display:block;">
                                <line x1="0" y1="${svgH - 24}" x2="${svgW}" y2="${svgH - 24}" stroke="rgba(255,255,255,0.1)" stroke-width="1" />
                                ${barsSvg}
                                <text x="10" y="${svgH - 8}" fill="#64748b" font-size="11" font-family="monospace">${daily[0]?.date || '2025-10-01'}</text>
                                <text x="${svgW - 80}" y="${svgH - 8}" fill="#64748b" font-size="11" font-family="monospace">${daily[daily.length - 1]?.date || '2025-10-31'}</text>
                            </svg>
                        </div>
                    </div>

                    <div class="cc-two-cols">
                        <div class="cc-rank-card">
                            <div class="cc-rank-title">TOP-MODELLE</div>
                            ${topModelsHtml}
                        </div>
                        <div class="cc-rank-card">
                            <div class="cc-rank-title">TOP-SKILLS</div>
                            ${topSkillsHtml}
                        </div>
                    </div>
                    ${renderCommandCenterPermissionsCardHtml(effData)}
                    ${renderOptimizationCardHtml(optData)}
                `;
                // Phase 4: Maintenance-Karte (FTS-Reindex, Integrität, Session-Import)
                if (typeof ccAppendMaintenanceCard === 'function') ccAppendMaintenanceCard(pane);
            } catch (e) {
                pane.innerHTML = `<div style="color:var(--danger); padding:2rem;">Fehler beim Laden der Analysen: ${escapeHtml(e.message)}</div>`;
            }
        }

        function renderCommandCenterPermissionsCardHtml(eff) {
            if (!eff || eff.error) return '';
            const mode = String(eff.approval_mode || 'smart');
            const lvlClr = eff.overall_level === 'green' ? '#22c55e' : (eff.overall_level === 'red' ? '#ef4444' : '#f59e0b');
            const buildsChecked = eff.allow_workspace_builds ? 'checked' : '';
            const scriptsChecked = eff.allow_workspace_scripts ? 'checked' : '';
            const floorBadge = eff.windows_os_manual_floor
                ? `<span style="font-size:0.7rem; padding:2px 7px; border-radius:999px; background:rgba(245,158,11,0.16); color:#fbbf24;">RH-001 Manual-Floor</span>`
                : '';
            return `
                <div class="cc-chart-card" id="cc-permissions-sync-card" style="margin-top:1rem; border-left:3px solid ${lvlClr};">
                    <div class="cc-chart-header" style="margin-bottom:0.65rem; flex-wrap:wrap; gap:0.5rem;">
                        <span class="cc-chart-title">🛡️ TOOL-USE &amp; BERECHTIGUNGEN (LIVE-SYNC)</span>
                        <div style="display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;">
                            ${floorBadge}
                            <span style="font-size:0.74rem; color:var(--text-secondary);">Toolsets: <strong>${Number(eff.active_toolsets || 0)}/${Number(eff.total_toolsets || 0)}</strong> · Sandbox: <code>${escapeHtml(eff.sandbox_backend || 'os')}</code> · Patterns: <strong>${Number(eff.approved_patterns_count || 0)}</strong></span>
                            <button type="button" class="cc-time-btn" data-on-click="switchCommandCenterTab('capabilities')">🛠️ Toolsets</button>
                            <button type="button" class="cc-time-btn" data-on-click="openSettingsSection('security', 'effective-security')">🛡️ Sicherheitslage</button>
                        </div>
                    </div>
                    <div style="display:flex; flex-wrap:wrap; gap:1rem; align-items:center; justify-content:space-between; font-size:0.8rem;">
                        <label style="display:flex; align-items:center; gap:0.45rem;">
                            <span>Freigabemodus:</span>
                            <select id="cc-sync-approval-mode" class="input-text" style="width:175px; padding:4px 8px; font-size:0.78rem;" data-on-change="saveConfigField('security.approval_mode', this.value)">
                                <option value="smart" ${mode === 'smart' ? 'selected' : ''}>Smart Approval</option>
                                <option value="auto" ${mode === 'auto' ? 'selected' : ''}>Auto-Approve</option>
                                <option value="manual" ${mode === 'manual' ? 'selected' : ''}>Manuell (Strict)</option>
                            </select>
                        </label>
                        <label style="display:flex; align-items:center; gap:0.4rem; cursor:pointer;">
                            <input type="checkbox" ${buildsChecked} data-on-change="saveConfigField('permissions.allow_workspace_builds', this.checked)">
                            <span>Projekt-Builds erlauben</span>
                        </label>
                        <label style="display:flex; align-items:center; gap:0.4rem; cursor:pointer;">
                            <input type="checkbox" ${scriptsChecked} data-on-change="saveConfigField('permissions.allow_workspace_scripts', this.checked)">
                            <span>Projekt-Skripte erlauben</span>
                        </label>
                    </div>
                </div>`;
        }

        async function refreshCommandCenterPermissionsCard() {
            const card = document.getElementById('cc-permissions-sync-card');
            if (!card) return;
            try {
                const res = await fetch(`${API_BASE}/api/security/effective`);
                if (!res.ok) return;
                const eff = await res.json();
                const wrapper = document.createElement('div');
                wrapper.innerHTML = renderCommandCenterPermissionsCardHtml(eff);
                if (wrapper.firstElementChild) {
                    card.replaceWith(wrapper.firstElementChild);
                }
            } catch {}
        }

        function renderOptimizationCardHtml(opt) {
            if (!opt || opt.error) return '';
            const cachePct = Number(opt.cache_hit_pct || 0).toFixed(1);
            const reasonPct = Number(opt.reasoning_share_pct || 0).toFixed(1);
            const dups = Number(opt.duplicate_tool_outputs || 0);
            const calls = Number(opt.total_tool_calls || 0);
            const fr = opt.approval_friction || {};
            const recs = Array.isArray(opt.recommendations) ? opt.recommendations : [];
            const cacheColor = Number(cachePct) >= 35 ? '#22c55e' : (Number(cachePct) >= 15 ? '#f59e0b' : '#ef4444');
            const recHtml = recs.length === 0
                ? `<div style="font-size:0.78rem; color:#22c55e; padding:0.35rem 0;">✓ Keine kritischen Engpässe im gewählten Zeitraum erkannt.</div>`
                : recs.slice(0, 6).map(r => {
                    const clr = r.severity === 'critical' ? '#ef4444' : (r.severity === 'warning' ? '#f59e0b' : '#38bdf8');
                    const icon = r.severity === 'critical' ? '🔴' : (r.severity === 'warning' ? '🟡' : '🔵');
                    return `
                        <div style="border-left:3px solid ${clr}; background:rgba(255,255,255,0.03); padding:0.45rem 0.65rem; border-radius:4px; margin-bottom:0.45rem;">
                            <div style="display:flex; justify-content:space-between; gap:0.5rem; font-size:0.8rem; font-weight:600;">
                                <span>${icon} ${escapeHtml(r.title)}</span>
                                <span style="font-family:monospace; color:${clr};">${escapeHtml(r.metric_value || '')}</span>
                            </div>
                            <div style="font-size:0.75rem; color:var(--text-secondary); margin-top:0.15rem;">${escapeHtml(r.detail)}</div>
                            <div style="font-size:0.74rem; color:var(--text-primary); margin-top:0.15rem;">→ ${escapeHtml(r.recommendation)}</div>
                        </div>`;
                }).join('');
            return `
                <div class="cc-chart-card" id="cc-optimization-card" style="margin-top:1rem;">
                    <div class="cc-chart-header" style="margin-bottom:0.65rem;">
                        <span class="cc-chart-title">📈 CHAT-LOG-OPTIMIERUNG (READ-ONLY)</span>
                        <div style="display:flex; gap:0.45rem; align-items:center;">
                            <button type="button" class="cc-time-btn" data-on-click="copyOptimizationReportMarkdown()">📋 Markdown kopieren</button>
                        </div>
                    </div>
                    <div class="cc-stat-cards" style="margin-bottom:0.75rem;">
                        <div class="cc-stat-card">
                            <span class="cc-stat-label">KV-CACHE HIT</span>
                            <span class="cc-stat-value" style="color:${cacheColor};">${cachePct} %</span>
                        </div>
                        <div class="cc-stat-card">
                            <span class="cc-stat-label">TOOL-DUPLIKATE</span>
                            <span class="cc-stat-value">${dups} / ${calls}</span>
                        </div>
                        <div class="cc-stat-card">
                            <span class="cc-stat-label">REASONING / APPROVALS</span>
                            <span class="cc-stat-value" style="font-size:0.95rem;">${reasonPct}% · ${fr.denied || 0} Deny / ${fr.approved || 0} OK</span>
                        </div>
                    </div>
                    <div>${recHtml}</div>
                </div>`;
        }

        async function copyOptimizationReportMarkdown() {
            const md = window.__lastOptimizationMarkdown || '';
            if (!md) {
                if (typeof showToast === 'function') showToast('Kein Optimierungsbericht geladen.', 'warn');
                return;
            }
            try {
                await navigator.clipboard.writeText(md);
                if (typeof showToast === 'function') showToast('Optimierungsbericht (Markdown) kopiert.', 'success');
            } catch (_e) {
                if (typeof showToast === 'function') showToast('Zwischenablage nicht erreichbar.', 'warn');
            }
        }

        // ── Phase 4: Zero-Trust Sandbox → Live-PC UI Controller (Mechanismen A + B, strikt pro Session) ──
        let __liveLeaseState = { lease_active: false, remaining_secs: 0, allow_live_requests: false };
        let __liveLeaseTimer = null;
        let __liveLeaseSessionId = null;
        let __sandboxLiveStatus = null;
        let __sandboxLiveLoading = false;

        function currentLiveSessionId() {
            if (typeof getActiveChatTab === 'function') {
                const t = getActiveChatTab();
                if (t && t.sessionId) return String(t.sessionId);
            }
            return (typeof activeSessionId !== 'undefined' && activeSessionId) ? String(activeSessionId) : 'default_session';
        }

        function toggleLivePcMenu(e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            const menu = document.getElementById('composer-live-menu');
            if (!menu) return;
            const opening = !menu.classList.contains('open');
            menu.classList.toggle('open', opening);
            if (opening) {
                refreshSessionLiveLeaseBar();
                refreshSandboxLiveStatus(true);
            }
        }

        async function refreshSandboxLiveStatus(forceRefresh) {
            if (__sandboxLiveLoading && !forceRefresh) return;
            __sandboxLiveLoading = true;
            renderSandboxDiagCard();
            try {
                const q = forceRefresh ? '?refresh=1' : '';
                const res = await fetch(`${API_BASE}/api/security/sandbox-status${q}`, { cache: 'no-store' });
                if (res && res.ok) {
                    const data = await res.json();
                    if (data && typeof data === 'object') {
                        __sandboxLiveStatus = data;
                    }
                }
            } catch (_) {
                // Gateway noch nicht bereit
            } finally {
                __sandboxLiveLoading = false;
                renderLiveLeaseUi();
            }
        }

        function openSandboxSettingsFromMenu() {
            const menu = document.getElementById('composer-live-menu');
            if (menu) menu.classList.remove('open');
            if (typeof openSettingsPage === 'function') {
                openSettingsPage('permissions', 'sandbox');
            } else if (typeof switchMainView === 'function') {
                switchMainView('settings');
            }
        }

        function copySandboxFixCommand(btn) {
            const cmd = btn && btn.dataset ? String(btn.dataset.fixCmd || '') : '';
            if (!cmd) return;
            if (typeof copyTextReliable === 'function') {
                copyTextReliable(cmd).then(() => {
                    if (typeof showToast === 'function') showToast('📋 Befehl kopiert');
                });
            } else if (typeof copyToClipboard === 'function') {
                copyToClipboard(cmd);
            }
        }

        function getSandboxPillPresentation() {
            const sb = __sandboxLiveStatus;
            const probe = sb && sb.live_probe ? sb.live_probe : null;
            if (!probe) {
                return {
                    icon: '🛡️',
                    label: 'Sandbox-Modus',
                    badge: '🛡️ Sandbox',
                    badgeColor: '#34d399',
                    pillClass: 'live-pill-sandbox',
                    title: 'Ausführungsort: Sandbox (Live-Status wird geprüft…). Klicken für Diagnose oder Live-PC-Lease.',
                };
            }
            const st = String(probe.state || '');
            const b = String(probe.backend || sb.backend || 'os');
            const lbl = String(probe.backend_label || b);
            if (st === 'ready') {
                const iconMap = { docker: '🐳', podman: '🦭', wsl_bwrap: '🐧', bwrap: '🛡️', os: '🛡️' };
                const shortMap = {
                    docker: 'Sandbox (Docker)',
                    podman: 'Sandbox (Podman)',
                    wsl_bwrap: 'Sandbox (WSL2)',
                    bwrap: 'Sandbox (bwrap)',
                    os: 'Sandbox (Linux)',
                };
                return {
                    icon: iconMap[b] || '🛡️',
                    label: shortMap[b] || `Sandbox (${lbl})`,
                    badge: `${iconMap[b] || '🛡️'} ${lbl} bereit`,
                    badgeColor: '#34d399',
                    pillClass: 'live-pill-sandbox',
                    title: `${probe.summary || 'Isolierte Sandbox bereit'} · /sandbox RW, Projektordner standardmäßig RO. Klicken für Diagnose oder Lease.`,
                };
            }
            if (st === 'os_only') {
                return {
                    icon: '💻',
                    label: 'Nur Live-PC',
                    badge: '💻 Nur Live-PC (OS)',
                    badgeColor: '#fbbf24',
                    pillClass: 'live-pill-oneshot',
                    title: `${probe.summary || 'Keine Container-/WSL-Sandbox aktiv (Windows OS-Guardrails)'}. Klicken für Details oder WSL2/Docker-Hinweis.`,
                };
            }
            return {
                icon: '⚠️',
                label: `${lbl}-Fehler`,
                badge: `⚠️ ${lbl}: Fehler`,
                badgeColor: '#f87171',
                pillClass: 'live-pill-active',
                title: `${probe.summary || 'Sandbox-Backend-Fehler'}${probe.error_detail ? ' — ' + probe.error_detail : ''}. Klicken für Diagnose & Fix.`,
            };
        }

        function renderSandboxDiagCard() {
            const box = document.getElementById('live-menu-sandbox-diag');
            if (!box) return;
            const escFn = typeof escapeHtml === 'function'
                ? escapeHtml
                : (s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'));
            if (__sandboxLiveLoading && !__sandboxLiveStatus) {
                box.innerHTML = `<div style="display:flex; align-items:center; justify-content:space-between; color:var(--text-secondary);"><span>⏳ Prüfe Sandbox-Live-Status…</span></div>`;
                return;
            }
            const sb = __sandboxLiveStatus;
            const probe = sb && sb.live_probe ? sb.live_probe : null;
            if (!probe) {
                box.innerHTML = `
                    <div style="display:flex; align-items:center; justify-content:space-between; gap:0.4rem;">
                        <span style="color:var(--text-secondary);">Sandbox-Status noch nicht abgefragt</span>
                        <button type="button" class="btn-outline" style="font-size:0.65rem; padding:1px 7px;" data-on-click="refreshSandboxLiveStatus(true)">🔄 Prüfen</button>
                    </div>
                `;
                return;
            }
            const st = String(probe.state || '');
            const isReady = st === 'ready';
            const isOsOnly = st === 'os_only';
            const borderCol = isReady ? 'rgba(52,211,153,0.4)' : (isOsOnly ? 'rgba(251,191,36,0.45)' : 'rgba(248,113,113,0.55)');
            const bgCol = isReady ? 'rgba(16,185,129,0.08)' : (isOsOnly ? 'rgba(245,158,11,0.08)' : 'rgba(239,68,68,0.1)');
            const titleCol = isReady ? '#34d399' : (isOsOnly ? '#fbbf24' : '#f87171');
            const statusIcon = isReady ? '✅' : (isOsOnly ? '💻' : '⚠️');
            const detailHtml = probe.error_detail
                ? `<div style="font-family:monospace; font-size:0.66rem; color:var(--text-secondary); background:rgba(0,0,0,0.22); padding:0.28rem 0.4rem; border-radius:4px; word-break:break-word;">${escFn(probe.error_detail)}</div>`
                : '';
            const hintHtml = probe.remediation_hint
                ? `<div style="font-size:0.67rem; color:var(--text-secondary); line-height:1.35;">${escFn(probe.remediation_hint)}</div>`
                : '';
            const fixBtnHtml = probe.remediation_cmd
                ? `<button type="button" class="btn-outline" style="font-size:0.65rem; padding:1px 7px;" data-fix-cmd="${escFn(probe.remediation_cmd)}" data-on-click="copySandboxFixCommand(this)" title="${escFn(probe.remediation_cmd)}">📋 Fix-Befehl</button>`
                : '';
            box.innerHTML = `
                <div style="border:1px solid ${borderCol}; background:${bgCol}; border-radius:6px; padding:0.4rem 0.5rem; display:flex; flex-direction:column; gap:0.28rem;">
                    <div style="display:flex; align-items:center; justify-content:space-between; gap:0.35rem;">
                        <strong style="font-size:0.71rem; color:${titleCol};">${statusIcon} ${escFn(probe.backend_label || probe.backend || 'Sandbox')}</strong>
                        <button type="button" class="btn-outline" style="font-size:0.64rem; padding:1px 6px;" data-on-click="refreshSandboxLiveStatus(true)" title="Live-Status jetzt neu prüfen">${__sandboxLiveLoading ? '⏳' : '🔄 Neu prüfen'}</button>
                    </div>
                    <div style="font-size:0.68rem; color:var(--text-primary); line-height:1.35;">${escFn(probe.summary || '')}</div>
                    ${detailHtml}
                    ${hintHtml}
                    <div style="display:flex; gap:0.3rem; flex-wrap:wrap; margin-top:0.1rem;">
                        ${fixBtnHtml}
                        <button type="button" class="btn-outline" style="font-size:0.65rem; padding:1px 7px;" data-on-click="openSandboxSettingsFromMenu()">⚙️ Sandbox-Einstellungen</button>
                    </div>
                </div>
            `;
        }

        const MAX_LIVE_LEASE_MINUTES_UI = 720;

        function formatLiveLeaseRemaining(secs) {
            const total = Math.max(0, Math.floor(Number(secs) || 0));
            const hh = Math.floor(total / 3600);
            const mm = Math.floor((total % 3600) / 60);
            const ss = String(total % 60).padStart(2, '0');
            if (hh > 0) {
                return `${hh}:${String(mm).padStart(2, '0')}:${ss}`;
            }
            return `${mm}:${ss}`;
        }

        function formatLiveLeaseMinutesLabel(mins) {
            const m = Math.max(1, Math.round(Number(mins) || 15));
            if (m >= 60 && m % 60 === 0) return `${m} Min. (${m / 60} h)`;
            if (m > 60) return `${m} Min. (${Math.floor(m / 60)} h ${m % 60} Min.)`;
            return `${m} Min.`;
        }

        function renderLiveLeaseUi() {
            const bar = document.getElementById('hermes-live-lease-bar');
            const pill = document.getElementById('composer-live-pill');
            const pillIco = document.getElementById('composer-live-pill-icon');
            const pillLbl = document.getElementById('composer-live-pill-name');
            const statusBadge = document.getElementById('live-menu-status-badge');
            const reqStateEl = document.getElementById('live-menu-req-state');
            const st = __liveLeaseState || {};
            if (reqStateEl) reqStateEl.textContent = st.allow_live_requests ? 'An' : 'Aus';
            if (pill) {
                pill.classList.remove('live-pill-sandbox', 'live-pill-oneshot', 'live-pill-active');
            }
            if (st.lease_active && st.remaining_secs > 0) {
                const remStr = formatLiveLeaseRemaining(st.remaining_secs);
                const isWorkspaceScope = st.lease_scope === 'workspace';
                if (isWorkspaceScope) {
                    if (pillIco) pillIco.textContent = '📂';
                    if (pillLbl) pillLbl.textContent = `Ordner-Lease (${remStr})`;
                    if (pill) {
                        pill.classList.add('live-pill-oneshot');
                        pill.title = `Stufe 1: Arbeitsverzeichnisse-Lease aktiv (noch ${remStr}) — nur konfigurierte Ordner RW, Rest des PCs isoliert.`;
                    }
                    if (statusBadge) {
                        statusBadge.textContent = `📂 Stufe 1: Ordner RW (${remStr})`;
                        statusBadge.style.color = '#fbbf24';
                    }
                } else {
                    if (pillIco) pillIco.textContent = '🔴';
                    if (pillLbl) pillLbl.textContent = `Live-PC aktiv (${remStr})`;
                    if (pill) {
                        pill.classList.add('live-pill-active');
                        pill.title = `Stufe 2: Voller Live-PC-Lease aktiv (noch ${remStr}). Klicken zum Beenden oder Anpassen.`;
                    }
                    if (statusBadge) {
                        statusBadge.textContent = `🔴 Stufe 2: Live-PC (${remStr})`;
                        statusBadge.style.color = '#f87171';
                    }
                }
            } else if (st.allow_live_requests) {
                if (pillIco) pillIco.textContent = '⚡';
                if (pillLbl) pillLbl.textContent = 'Live-PC (je Befehl)';
                if (pill) {
                    pill.classList.add('live-pill-oneshot');
                    pill.title = 'Live-PC-Anfragen erlaubt: Der Agent darf Live-PC-Befehle vorschlagen; jeder einzelne Befehl erfordert eine rote Einmal-Bestätigung.';
                }
                if (statusBadge) {
                    statusBadge.textContent = '⚡ Je Befehl fragen';
                    statusBadge.style.color = '#fbbf24';
                }
            } else {
                const pres = getSandboxPillPresentation();
                if (pillIco) pillIco.textContent = pres.icon;
                if (pillLbl) pillLbl.textContent = pres.label;
                if (pill) {
                    pill.classList.add(pres.pillClass);
                    pill.title = pres.title;
                }
                if (statusBadge) {
                    statusBadge.textContent = pres.badge;
                    statusBadge.style.color = pres.badgeColor;
                }
            }
            renderSandboxDiagCard();
            if (!bar) return;
            if (st.lease_active && st.remaining_secs > 0) {
                const remStr = formatLiveLeaseRemaining(st.remaining_secs);
                const isWorkspaceScope = st.lease_scope === 'workspace';
                bar.style.display = 'flex';
                if (isWorkspaceScope) {
                    bar.style.borderColor = '#f59e0b';
                    bar.style.background = 'rgba(245,158,11,0.12)';
                    bar.style.color = '#fde68a';
                    bar.innerHTML = `
                        <span>📂 <strong>Stufe 1: Arbeitsverzeichnisse-Lease aktiv (nur dieser Chat)</strong> · noch <code>${remStr}</code> · Konfigurierte Projektordner RW, Rest des PCs bleibt isoliert</span>
                        <button type="button" class="btn-outline" style="padding:2px 9px; font-size:0.74rem; border-color:#f59e0b; color:#fde68a;" data-on-click="revokeSessionLiveLease()">⛔ Lease beenden</button>
                    `;
                } else {
                    bar.style.borderColor = '#ef4444';
                    bar.style.background = 'rgba(239,68,68,0.12)';
                    bar.style.color = '#fecaca';
                    bar.innerHTML = `
                        <span>⚡ <strong>Stufe 2: Voller Live-PC-Lease aktiv (nur dieser Chat)</strong> · noch <code>${remStr}</code> · Host-Dateisystem &amp; Shell offen nach Freigabemodus (blocked_paths, Destruktiv-Schutz &amp; Audit-Log aktiv)</span>
                        <button type="button" class="btn-danger" style="padding:2px 9px; font-size:0.74rem;" data-on-click="revokeSessionLiveLease()">⛔ Live beenden</button>
                    `;
                }
            } else if (st.allow_live_requests) {
                bar.style.display = 'flex';
                bar.style.borderColor = '#f59e0b';
                bar.style.background = 'rgba(245,158,11,0.10)';
                bar.style.color = '#fde68a';
                bar.innerHTML = `
                    <span>🎯 <strong>1-Shot Live-PC-Anfragen aktiv (nur dieser Chat)</strong> · Der Agent darf getestete Befehle für den echten PC vorschlagen (rote Einmal-Freigabe erforderlich)</span>
                    <button type="button" class="btn-outline" style="padding:2px 9px; font-size:0.74rem;" data-on-click="revokeSessionLiveLease()">Deaktivieren</button>
                `;
            } else {
                bar.style.display = 'none';
                bar.innerHTML = '';
            }
        }

        async function refreshSessionLiveLeaseBar(opts) {
            const sid = currentLiveSessionId();
            const switched = __liveLeaseSessionId !== sid;
            if (switched || (opts && opts.resetFirst)) {
                __liveLeaseSessionId = sid;
                __liveLeaseState = { lease_active: false, remaining_secs: 0, allow_live_requests: false };
                if (__liveLeaseTimer) {
                    clearInterval(__liveLeaseTimer);
                    __liveLeaseTimer = null;
                }
                renderLiveLeaseUi();
            }
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/live-lease`);
                if (!res.ok) return;
                const d = await res.json();
                // Race-Schutz: Falls der Nutzer während des Fetches auf einen anderen Tab gewechselt ist, verwerfen!
                if (currentLiveSessionId() !== sid) return;
                if (d && d.status) {
                    __liveLeaseSessionId = sid;
                    __liveLeaseState = d.status;
                    renderLiveLeaseUi();
                    if (__liveLeaseTimer) {
                        clearInterval(__liveLeaseTimer);
                        __liveLeaseTimer = null;
                    }
                    if (__liveLeaseState.lease_active && __liveLeaseState.remaining_secs > 0) {
                        const timerSid = sid;
                        __liveLeaseTimer = setInterval(() => {
                            if (currentLiveSessionId() !== timerSid) {
                                clearInterval(__liveLeaseTimer);
                                __liveLeaseTimer = null;
                                return;
                            }
                            if (__liveLeaseState.remaining_secs > 0) {
                                __liveLeaseState.remaining_secs -= 1;
                                if (__liveLeaseState.remaining_secs <= 0) {
                                    __liveLeaseState.lease_active = false;
                                    clearInterval(__liveLeaseTimer);
                                    __liveLeaseTimer = null;
                                }
                                renderLiveLeaseUi();
                            }
                        }, 1000);
                    }
                }
            } catch {}
        }

        async function toggleSessionLiveRequests() {
            const menu = document.getElementById('composer-live-menu');
            if (menu) menu.classList.remove('open');
            const nextVal = !(__liveLeaseState && __liveLeaseState.allow_live_requests);
            if (nextVal) {
                const ok = typeof window.hermesConfirm === 'function'
                    ? await window.hermesConfirm(
                        'Einzelne Live-PC-Anfragen (1-Shot) für diesen Chat erlauben?\n\n• Der Agent bleibt weiter in der Sandbox — darf aber getestete Befehle für deinen echten PC vorschlagen.\n• Du prüfst und bestätigst JEDEN einzelnen Befehl separat in einer roten Sicherheitsabfrage (kein Dauerzugriff, gesperrte Pfade & Destruktiv-Schutz bleiben aktiv).',
                        { title: '🎯 Einzelne Live-PC-Anfragen (1-Shot) aktivieren', okLabel: 'Aktivieren', danger: true }
                    )
                    : false;
                if (!ok) return;
            }
            const sid = currentLiveSessionId();
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/live-lease`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'set_requests', allow_requests: nextVal, human_confirmed: true })
                });
                const d = await res.json().catch(() => ({}));
                if (res.ok && d.status) {
                    __liveLeaseState = d.status;
                    renderLiveLeaseUi();
                    if (typeof showToast === 'function') {
                        showToast(nextVal ? '🎯 1-Shot Live-PC-Anfragen aktiviert.' : 'Live-PC-Anfragen deaktiviert.');
                    }
                }
            } catch {}
        }

        function setLiveLeaseMinutesInput(mins, e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            const inp = document.getElementById('live-lease-minutes-input');
            if (inp) {
                inp.value = String(Math.max(1, Math.min(MAX_LIVE_LEASE_MINUTES_UI, Number(mins) || 15)));
                inp.focus();
            }
        }

        function handleLiveLeaseInputKeydown(e) {
            if (!e) return;
            if (e.key === 'Enter') {
                e.preventDefault();
                e.stopPropagation();
                startSessionLiveLeaseFromInput('workspace');
            }
        }

        function startSessionLiveLeaseFromInput(scope) {
            const inp = document.getElementById('live-lease-minutes-input');
            const raw = inp ? Number(inp.value) : 15;
            const mins = Math.max(1, Math.min(MAX_LIVE_LEASE_MINUTES_UI, Math.round(raw || 15)));
            if (inp) inp.value = String(mins);
            startSessionLiveLease(mins, scope || 'workspace');
        }

        async function startSessionLiveLease(minutes, scope) {
            const menu = document.getElementById('composer-live-menu');
            if (menu) menu.classList.remove('open');
            const normScope = scope === 'full_host' ? 'full_host' : 'workspace';
            const mins = Math.max(1, Math.min(MAX_LIVE_LEASE_MINUTES_UI, Number(minutes) || 15));
            const durLabel = formatLiveLeaseMinutesLabel(mins);
            const isWs = normScope === 'workspace';
            const longWarning = mins > 60
                ? `\n\n⚠️ Langzeit-Lease (> 60 Min.): Die Freigabe bleibt bis zu ${durLabel} aktiv (jederzeit oben über „⛔ Beenden“ stoppbar).`
                : '';
            const confirmMsg = isWs
                ? `Stufe 1 — Ordner-Lease (nur Projektordner schreibbar) für ${durLabel} starten?\n\n• Gilt nur in diesem Chat und nur im Arbeitsspeicher (endet automatisch nach ${durLabel}, per „⛔ Beenden“ oder Neustart)\n• Hebt den Nur-Lesen-Schutz (RO) ausschließlich für deine konfigurierten Projekt-/Arbeitsverzeichnisse auf (RW)\n• Der Rest deines PCs bleibt weiterhin isoliert; dein Freigabemodus, gesperrte Pfade (blocked_paths) & das Audit-Log bleiben aktiv.${longWarning}`
                : `Stufe 2 — Vollen Live-PC-Lease für ${durLabel} starten?\n\n• Gilt nur in diesem Chat und nur im Arbeitsspeicher (endet automatisch nach ${durLabel}, per „⛔ Beenden“ oder Neustart)\n• Hebt die Sandbox vorübergehend auf: aktivierte Shell- & Datei-Tools laufen direkt auf deinem echten PC (z. B. für Git, Builds oder lokale Tools)\n• Es gilt dein aktiver Freigabemodus (Auto / Smart / Manuell); gesperrte Pfade (blocked_paths), Destruktiv-/Credential-Schutz & Audit-Log bleiben zwingend aktiv.${longWarning}`;
            const ok = typeof window.hermesConfirm === 'function'
                ? await window.hermesConfirm(
                    confirmMsg,
                    {
                        title: isWs ? `📂 Stufe 1: Arbeitsverzeichnisse-Lease (${durLabel})` : `⚡ Stufe 2: Voller Live-PC-Lease (${durLabel})`,
                        okLabel: isWs ? `Ordner-Lease (${durLabel}) starten` : (mins > 60 ? `Ja, ${durLabel} starten` : 'Live-Lease starten'),
                        danger: !isWs
                    }
                )
                : false;
            if (!ok) return;
            const sid = currentLiveSessionId();
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/live-lease`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        action: 'grant',
                        scope: normScope,
                        duration_minutes: mins,
                        allow_requests: !isWs,
                        human_confirmed: true
                    })
                });
                const d = await res.json().catch(() => ({}));
                if (res.ok && d.ok) {
                    await refreshSessionLiveLeaseBar();
                    if (typeof showToast === 'function') {
                        showToast(
                            isWs ? `📂 Stufe-1 Ordner-Lease für ${durLabel} aktiviert.` : `⚡ Stufe-2 Live-PC-Lease für ${durLabel} aktiviert.`,
                            'warn'
                        );
                    }
                } else {
                    if (typeof showButterbarNotice === 'function') showButterbarNotice('⚠️ ' + (d.error || 'Lease abgelehnt'));
                }
            } catch (e) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice('⚠️ Lease Fehler: ' + e.message);
            }
        }

        async function revokeSessionLiveLease() {
            const menu = document.getElementById('composer-live-menu');
            if (menu) menu.classList.remove('open');
            const sid = currentLiveSessionId();
            try {
                await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/live-lease`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'revoke' })
                });
                __liveLeaseState = { lease_active: false, remaining_secs: 0, allow_live_requests: false };
                if (__liveLeaseTimer) { clearInterval(__liveLeaseTimer); __liveLeaseTimer = null; }
                renderLiveLeaseUi();
                if (typeof showToast === 'function') showToast('⛔ Live-PC-Modus beendet (zurück in Sandbox).');
            } catch {}
        }

        async function promoteSandboxCmdToLiveHost(rawCmd) {
            const cmd = String(rawCmd || '').trim();
            if (!cmd) return;
            const ok = typeof window.hermesConfirm === 'function'
                ? await window.hermesConfirm(
                    `Diesen zuvor in der Sandbox getesteten Befehl einmalig auf dem ECHTEN LIVE-PC ausführen?\n\nBefehl:\n${cmd}\n\n(Gesperrte Pfade, Destruktiv-Schutz & Audit-Log bleiben aktiv.)`,
                    { title: '⚠️ Einmalig auf Live-PC ausführen', okLabel: '⚡ Auf Live-PC ausführen', danger: true }
                )
                : false;
            if (!ok) return;
            const sid = currentLiveSessionId();
            try {
                const res = await fetch(`${API_BASE}/api/sessions/${encodeURIComponent(sid)}/live-promote`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ cmd, human_confirmed: true })
                });
                const d = await res.json().catch(() => ({}));
                if (res.ok && d.ok) {
                    const outText = String(d.output || '').trim() || '(keine Ausgabe)';
                    if (typeof appendMessage === 'function') {
                        appendMessage('assistant', `⚡ **Live-PC-Ausführung abgeschlossen** (Exit-Code: \`${d.exit_code}\`)\n\`\`\`text\n${outText.slice(0, 4000)}\n\`\`\``);
                    } else if (typeof showToast === 'function') {
                        showToast(`⚡ Live-PC Exit-Code ${d.exit_code}`);
                    }
                } else {
                    if (typeof showButterbarNotice === 'function') showButterbarNotice('⛔ Live-PC blockiert: ' + (d.error || 'Unbekannter Fehler'));
                }
            } catch (e) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice('⚠️ Live-PC Fehler: ' + e.message);
            }
        }

        function escapeHtml(text) {
            if (text === null || text === undefined || text === "") return "";
            return String(text)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#39;")
                .replace(/`/g, "&#96;");
        }

        // Initialisierung beim Laden (in separaten Begleitfenstern ?win=... deaktiviert)
        if (!window.__HERMES_AUX_WIN) {
            renderSettingsNav();
            renderChatTabs();
            restoreSessionsSidebarState();
            const initBb = document.getElementById("butterbar");
            if (initBb && initBb.style.display !== "none" && typeof scheduleButterbarAutoDismiss === "function") {
                scheduleButterbarAutoDismiss(initBb, "", { durationMs: 4500 });
            }
            loadSavedConfigs();
            Promise.allSettled([
                typeof loadProfiles === 'function' ? loadProfiles() : Promise.resolve(),
                loadSessions()
            ]).then(() => {
                restoreOrInitTabsForProfile(window.__activeProfileName || 'default');
            });
            loadInitialCwd();
            initEventWebSocket();
            refreshSandboxLiveStatus(false);
            if (window.HermesStatusMetrics) window.HermesStatusMetrics.start(3000);

            // Automatische lokale Inferenz-Erkennung beim Start (lädt Modelle aus LM Studio :1234 & Ollama :11434 in die Auswahlliste)
            setTimeout(async () => {
                try {
                    const res = await fetch(`${API_BASE}/api/providers/local-inference/discover`);
                    const data = await res.json();
                    if (data.servers && data.servers.length > 0) {
                        const collectedRunning = new Set(RUNNING_MODEL_IDS);
                        const collectedLoaded = new Set(LOADED_MODEL_IDS);
                        data.servers.forEach(s => {
                            const runningList = Array.isArray(s.running_models) ? s.running_models : (Array.isArray(s.vram_loaded) ? s.vram_loaded : []);
                            const sCtx = (s.model_context_lengths && typeof s.model_context_lengths === 'object') ? s.model_context_lengths : {};
                            if (window.HermesStatusMetrics && typeof window.HermesStatusMetrics.setModelContextMap === 'function') {
                                window.HermesStatusMetrics.setModelContextMap(sCtx);
                            }
                            runningList.forEach(m => collectedRunning.add(m));
                            if (s.models && s.models.length > 0) {
                                // Umgekehrt einfügen per unshift oder direkt anhängen nach Server-Sortierung: laufende bleiben ganz vorn
                                [...s.models].reverse().forEach(m => {
                                    collectedLoaded.add(m);
                                    registerDiscoveredModel(m, s.name, s.base_url, { contextInfo: sCtx[m] || null });
                                });
                            }
                        });
                        RUNNING_MODEL_IDS = collectedRunning;
                        LOADED_MODEL_IDS = collectedLoaded;
                        if (typeof autoSyncContextToInferenceLimit === 'function') {
                            autoSyncContextToInferenceLimit(currentSelectedModel);
                        }
                        syncContextControlsUi();
                        await refreshLoadedModels();
                    }
                } catch (e) {
                    // Offline oder Server noch im Startprozess
                }
            }, 500);
        }
