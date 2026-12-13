// ============================================================================
// Rainbow Hermes — Screenrecord + Skill-Lernen aus dem Gesehenen (v0.5.21)
// Smart zero-ffmpeg Keyframe Sampler (getDisplayMedia + Canvas RGB MAD diff)
// + Optional Microphone Narration (STT via /api/audio/transcribe)
// + VLM Skill Extraction Review Modal (/api/skills/learn-from-recording)
// ============================================================================
(function (global) {
    'use strict';

    const MAX_FRAMES = 16;
    const DIFF_WIDTH = 64;
    const DIFF_HEIGHT = 36;
    const DIFF_MAD_THRESHOLD = 7;
    const HEARTBEAT_MS = 8000;
    const MAX_CAPTURE_WIDTH = 1280;

    const state = {
        recording: false,
        starting: false,
        sessionGen: 0,
        analyzing: false,
        startedAt: 0,
        lastCapturedAt: 0,
        lastDiffRgba: null,
        frames: [], // { data_url, timestamp_ms, note }
        transcript: '',
        draftName: '',
        draftGroup: '',
        draftKind: 'workflow',
        draftContent: '',
        draftGuardVerdict: '',
        draftGuardFindings: [],
        draftModel: '',
        displayStream: null,
        micStream: null,
        micRecorder: null,
        micChunks: [],
        videoEl: null,
        initCaptureTimer: null,
        sampleTimer: null,
        tickTimer: null,
    };

    function base() {
        return typeof API_BASE !== 'undefined' ? API_BASE : global.location.origin;
    }

    function esc(v) {
        return String(v ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/`/g, '&#96;');
    }

    function notice(msg) {
        if (typeof showButterbarNotice === 'function') {
            showButterbarNotice(msg);
        }
    }

    function formatMmSs(ms) {
        const totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
        const mm = String(Math.floor(totalSec / 60)).padStart(2, '0');
        const ss = String(totalSec % 60).padStart(2, '0');
        return `${mm}:${ss}`;
    }

    /**
     * Berechnet den mittleren absoluten RGB-Pixelunterschied (0..255) zwischen zwei
     * gleich großen RGBA-Buffers (ignoriert Alpha-Kanal).
     */
    function computeFrameDiffMad(prevRgba, nextRgba) {
        if (!prevRgba || !nextRgba || prevRgba.length !== nextRgba.length || prevRgba.length < 4) {
            return 255;
        }
        let sum = 0;
        let pixels = 0;
        for (let i = 0; i < prevRgba.length; i += 4) {
            sum += Math.abs(prevRgba[i] - nextRgba[i])
                + Math.abs(prevRgba[i + 1] - nextRgba[i + 1])
                + Math.abs(prevRgba[i + 2] - nextRgba[i + 2]);
            pixels += 3;
        }
        return pixels > 0 ? sum / pixels : 0;
    }

    function ensureModal() {
        let modal = document.getElementById('modal-screen-learn');
        if (modal) return modal;
        modal = document.createElement('div');
        modal.id = 'modal-screen-learn';
        modal.className = 'modal-backdrop';
        modal.setAttribute('data-on-click', 'if(event.target===this && window.HermesScreenLearn) window.HermesScreenLearn.closeModal()');
        modal.innerHTML = `
            <div class="palette-window" style="width: 860px; max-width:96vw; max-height:90vh; display:flex; flex-direction:column; padding:1.25rem; background:var(--bg-card); border:1px solid var(--border); border-radius:12px; box-shadow:0 25px 50px rgba(0,0,0,0.45); gap:0.75rem;">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.75rem;">
                    <div>
                        <h2 style="margin:0; font-size:1.1rem; font-weight:700; color:var(--text-primary);">🎥 Screenrecord → Skill lernen</h2>
                        <div style="font-size:0.76rem; color:var(--text-secondary); margin-top:2px;">
                            Nimmt smarte Keyframes bei Bildänderung (ohne externes ffmpeg) + optionalen Sprachkommentar (STT) auf und erstellt einen prüfbaren <code>SKILL.md</code>-Entwurf.
                        </div>
                    </div>
                    <span style="cursor:pointer; color:var(--text-secondary); font-size:1.2rem;" data-on-click="window.HermesScreenLearn && window.HermesScreenLearn.closeModal()">✕</span>
                </div>

                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:0.5rem;">
                    <div>
                        <label style="font-size:0.71rem; color:var(--text-secondary); display:block; margin-bottom:2px; font-weight:600;">Ziel / Aufgabe (optional)</label>
                        <input id="sl-goal" type="text" class="input-text" placeholder="z. B. Monatsbericht exportieren" style="width:100%; font-size:0.78rem;">
                    </div>
                    <div>
                        <label style="font-size:0.71rem; color:var(--text-secondary); display:block; margin-bottom:2px; font-weight:600;">Gruppe / Ordner (optional)</label>
                        <input id="sl-group" type="text" class="input-text" placeholder="z. B. design oder workflows/erp" style="width:100%; font-size:0.78rem;">
                    </div>
                    <div>
                        <label style="font-size:0.71rem; color:var(--text-secondary); display:block; margin-bottom:2px; font-weight:600;">Skill-Typ</label>
                        <select id="sl-kind" class="input-select" style="width:100%; font-size:0.78rem;">
                            <option value="workflow">⚙️ Workflow (Standard)</option>
                            <option value="design">🎨 Design</option>
                            <option value="definition">📐 Definition</option>
                            <option value="group">📦 Gruppe</option>
                        </select>
                    </div>
                    <div>
                        <label style="font-size:0.71rem; color:var(--text-secondary); display:block; margin-bottom:2px; font-weight:600;">Keyframe-Intervall</label>
                        <select id="sl-interval" class="input-select" style="width:100%; font-size:0.78rem;">
                            <option value="1500">1,5 s (fein)</option>
                            <option value="2000" selected>2,0 s (Standard)</option>
                            <option value="3000">3,0 s (sparsam)</option>
                        </select>
                    </div>
                </div>

                <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:0.5rem; padding:0.55rem 0.7rem; border:1px solid var(--border); border-radius:8px; background:var(--bg-input);">
                    <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                        <button type="button" id="sl-btn-start" class="btn-send" style="padding:0.4rem 0.85rem; font-size:0.79rem; background:#f43f5e; color:#fff;" data-on-click="window.HermesScreenLearn.startRecording()">🔴 Aufnahme starten</button>
                        <button type="button" id="sl-btn-stop" class="btn-outline" style="display:none; padding:0.4rem 0.85rem; font-size:0.79rem; border-color:#f43f5e; color:#fb7185; font-weight:700;" data-on-click="window.HermesScreenLearn.stopRecording()">■ Aufnahme stoppen</button>
                        <button type="button" id="sl-btn-snap" class="btn-outline" style="display:none; padding:0.4rem 0.75rem; font-size:0.76rem;" data-on-click="window.HermesScreenLearn.captureManualFrame()">📸 Frame merken</button>
                        <label style="display:inline-flex; align-items:center; gap:5px; font-size:0.75rem; color:var(--text-secondary); cursor:pointer;">
                            <input id="sl-mic-toggle" type="checkbox" checked> 🎙️ Mikrofon-Kommentar (STT)
                        </label>
                    </div>
                    <div style="display:flex; align-items:center; gap:0.5rem;">
                        <span id="sl-status-pill" style="font-size:0.73rem; font-family:monospace; color:var(--text-secondary);">Bereit · 0/${MAX_FRAMES} Keyframes</span>
                        <button type="button" id="sl-btn-clear" class="btn-outline" style="font-size:0.72rem; padding:2px 8px;" data-on-click="window.HermesScreenLearn.clearFrames()">🗑️ Leeren</button>
                    </div>
                </div>

                <div style="flex:1; overflow-y:auto; display:flex; flex-direction:column; gap:0.65rem; min-height:220px;">
                    <div>
                        <div style="font-size:0.73rem; font-weight:700; color:var(--text-secondary); margin-bottom:0.35rem;">Aufgenommene Keyframes (sensible Frames vor Analyse mit ✕ entfernen)</div>
                        <div id="sl-frames-strip" style="display:flex; gap:0.5rem; overflow-x:auto; padding:0.35rem; min-height:84px; border:1px dashed var(--border); border-radius:8px; align-items:center;">
                            <span style="font-size:0.76rem; color:var(--text-secondary); padding:0 0.5rem;">Noch keine Keyframes aufgenommen — klicke auf „🔴 Aufnahme starten“.</span>
                        </div>
                    </div>

                    <div>
                        <label style="font-size:0.73rem; font-weight:700; color:var(--text-secondary); display:block; margin-bottom:0.25rem;">Gesprochener Kommentar / Zusatznotizen (optional, automatisch per STT befüllt)</label>
                        <textarea id="sl-transcript" rows="2" class="input-text" placeholder="Wird nach Mikrofon-Aufnahme automatisch transkribiert oder kann manuell ergänzt werden…" style="width:100%; font-size:0.78rem; resize:vertical;"></textarea>
                    </div>

                    <div id="sl-draft-section" style="display:none; flex-direction:column; gap:0.45rem; border-top:1px solid var(--border); padding-top:0.65rem;">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.4rem;">
                            <div style="display:flex; align-items:center; gap:0.45rem; flex-wrap:wrap;">
                                <strong style="font-size:0.84rem; color:var(--text-primary);">Generierter Skill-Entwurf (Review vor dem Speichern)</strong>
                                <span id="sl-guard-badge" style="font-size:0.68rem; padding:2px 7px; border-radius:999px; border:1px solid var(--border);"></span>
                            </div>
                            <div style="display:flex; align-items:center; gap:0.4rem;">
                                <label style="font-size:0.72rem; color:var(--text-secondary);">Skill-Name:</label>
                                <input id="sl-draft-name" type="text" class="input-text" style="width:210px; font-size:0.76rem;" placeholder="mein-gelernter-skill">
                            </div>
                        </div>
                        <div id="sl-guard-findings" style="display:none; flex-direction:column; gap:0.25rem; padding:0.45rem 0.6rem; border-radius:6px; background:rgba(239,68,68,0.08); border:1px solid rgba(239,68,68,0.28); font-size:0.73rem; color:var(--text-primary);"></div>
                        <textarea id="sl-draft-editor" rows="10" data-on-input="window.HermesScreenLearn.onDraftEdited()" style="width:100%; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.65rem; color:var(--text-primary); font-family:'JetBrains Mono', Consolas, monospace; font-size:0.77rem; line-height:1.45; resize:vertical;"></textarea>
                    </div>
                </div>

                <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap; border-top:1px solid var(--border); padding-top:0.65rem;">
                    <div style="font-size:0.72rem; color:var(--text-secondary);">
                        Hinweis: Benötigt ein multimodales/Vision-Modell (z. B. Qwen-VL, Gemma3, GPT-4o, Claude).
                    </div>
                    <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
                        <button type="button" id="sl-btn-analyze" class="btn-send" style="padding:0.42rem 0.9rem; font-size:0.8rem;" data-on-click="window.HermesScreenLearn.analyzeRecording()">✨ Skill aus Aufnahme generieren</button>
                        <button type="button" id="sl-btn-save" class="btn-send" style="display:none; padding:0.42rem 0.9rem; font-size:0.8rem; background:#10b981; color:#041019;" data-on-click="window.HermesScreenLearn.saveLearnedSkill()">💾 Als Skill speichern</button>
                        <button type="button" class="btn-outline" data-on-click="window.HermesScreenLearn.closeModal()">Schließen</button>
                    </div>
                </div>
            </div>
        `;
        document.body.appendChild(modal);
        return modal;
    }

    function updateTimerDisplay() {
        const statusEl = document.getElementById('sl-status-pill');
        if (!statusEl) return;
        if (state.recording) {
            const elapsed = formatMmSs(Date.now() - state.startedAt);
            statusEl.style.color = '#fb7185';
            statusEl.textContent = `● REC ${elapsed} · ${state.frames.length}/${MAX_FRAMES} Keyframes`;
        } else if (state.analyzing) {
            statusEl.style.color = 'var(--accent)';
            statusEl.textContent = `⏳ Vision-Modell analysiert ${state.frames.length} Keyframes…`;
        } else {
            statusEl.style.color = 'var(--text-secondary)';
            statusEl.textContent = `Bereit · ${state.frames.length}/${MAX_FRAMES} Keyframes`;
        }
    }

    function updateUiState() {
        const btnStart = document.getElementById('sl-btn-start');
        const btnStop = document.getElementById('sl-btn-stop');
        const btnSnap = document.getElementById('sl-btn-snap');
        const btnAnalyze = document.getElementById('sl-btn-analyze');
        const btnSave = document.getElementById('sl-btn-save');
        const strip = document.getElementById('sl-frames-strip');
        const composerBtn = document.getElementById('btn-screen-learn');

        if (btnStart) {
            btnStart.style.display = state.recording ? 'none' : 'inline-flex';
            btnStart.disabled = state.starting;
        }
        if (btnStop) btnStop.style.display = state.recording ? 'inline-flex' : 'none';
        if (btnSnap) btnSnap.style.display = state.recording ? 'inline-flex' : 'none';
        if (composerBtn) composerBtn.classList.toggle('is-recording', state.recording);

        updateTimerDisplay();
        if (btnAnalyze) {
            btnAnalyze.disabled = state.recording || state.starting || state.analyzing || state.frames.length === 0;
            btnAnalyze.textContent = state.analyzing ? '⏳ Analysiere…' : '✨ Skill aus Aufnahme generieren';
        }
        if (btnSave) {
            btnSave.style.display = state.draftContent ? 'inline-flex' : 'none';
            const verdictLow = String(state.draftGuardVerdict || '').trim().toLowerCase();
            btnSave.disabled = (verdictLow === 'danger' || verdictLow === 'dangerous');
        }
        if (strip) {
            if (state.frames.length === 0) {
                strip.innerHTML = `<span style="font-size:0.76rem; color:var(--text-secondary); padding:0 0.5rem;">Noch keine Keyframes aufgenommen — klicke auf „🔴 Aufnahme starten“.</span>`;
            } else {
                strip.innerHTML = state.frames.map((f, idx) => `
                    <div style="position:relative; flex-shrink:0; width:132px; border:1px solid var(--border); border-radius:6px; overflow:hidden; background:var(--bg-card);">
                        <img src="${esc(f.data_url)}" alt="Frame ${idx + 1}" style="width:132px; height:74px; object-fit:cover; display:block;">
                        <div style="display:flex; justify-content:space-between; align-items:center; padding:2px 5px; font-size:0.65rem; font-family:monospace; color:var(--text-secondary);">
                            <span>#${idx + 1} · ${formatMmSs(f.timestamp_ms)}</span>
                            <button type="button" style="background:none; border:none; color:#f87171; cursor:pointer; font-size:0.72rem; padding:0 2px;" data-frame-idx="${idx}" data-on-click="window.HermesScreenLearn.removeFrame(Number(this.dataset.frameIdx))" title="Keyframe entfernen">✕</button>
                        </div>
                    </div>
                `).join('');
            }
        }
    }

    function sampleCurrentVideoFrame(forceCapture) {
        if (!state.recording || !state.videoEl || state.frames.length >= MAX_FRAMES) {
            if (state.frames.length >= MAX_FRAMES && state.recording) {
                notice(`ℹ️ Maximum von ${MAX_FRAMES} Keyframes erreicht — Aufnahme wird beendet.`);
                stopRecording();
            }
            return false;
        }
        const vid = state.videoEl;
        const vw = vid.videoWidth || 0;
        const vh = vid.videoHeight || 0;
        if (vw < 16 || vh < 16) return false;

        // 1. Schneller 64x36 Pixel-Diff-Vergleich (vermeidet doppelte Standbilder)
        const diffCanvas = document.createElement('canvas');
        diffCanvas.width = DIFF_WIDTH;
        diffCanvas.height = DIFF_HEIGHT;
        const diffCtx = diffCanvas.getContext('2d');
        if (!diffCtx) return false;
        diffCtx.drawImage(vid, 0, 0, DIFF_WIDTH, DIFF_HEIGHT);
        const curRgba = diffCtx.getImageData(0, 0, DIFF_WIDTH, DIFF_HEIGHT).data;

        const now = Date.now();
        const elapsedSinceLast = now - state.lastCapturedAt;
        const mad = computeFrameDiffMad(state.lastDiffRgba, curRgba);
        if (!forceCapture && state.frames.length > 0 && mad < DIFF_MAD_THRESHOLD && elapsedSinceLast < HEARTBEAT_MS) {
            return false;
        }

        // 2. Skalierter JPEG-Keyframe für das Vision-Modell (max. 1280px Breite)
        const scale = vw > MAX_CAPTURE_WIDTH ? (MAX_CAPTURE_WIDTH / vw) : 1;
        const cw = Math.max(16, Math.round(vw * scale));
        const ch = Math.max(16, Math.round(vh * scale));
        const outCanvas = document.createElement('canvas');
        outCanvas.width = cw;
        outCanvas.height = ch;
        const outCtx = outCanvas.getContext('2d');
        if (!outCtx) return false;
        outCtx.drawImage(vid, 0, 0, cw, ch);
        const dataUrl = outCanvas.toDataURL('image/jpeg', 0.78);
        if (!dataUrl || !dataUrl.startsWith('data:image/')) return false;

        state.lastDiffRgba = new Uint8ClampedArray(curRgba);
        state.lastCapturedAt = now;
        state.frames.push({
            data_url: dataUrl,
            timestamp_ms: Math.max(0, now - state.startedAt),
            note: forceCapture ? 'Manuell markierter Schritt' : null,
        });
        updateUiState();
        return true;
    }

    async function transcribeRecordedAudio(blob) {
        if (!blob || blob.size === 0) return;
        const trEl = document.getElementById('sl-transcript');
        notice('🎙️ Transkribiere Sprachkommentar…');
        try {
            const dataUrl = await new Promise((resolve, reject) => {
                const fr = new FileReader();
                fr.onload = () => resolve(fr.result);
                fr.onerror = () => reject(new Error('Audio-Datei konnte nicht gelesen werden'));
                fr.readAsDataURL(blob);
            });
            const res = await fetch(`${base()}/api/audio/transcribe`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ data_url: dataUrl, mime_type: blob.type || 'audio/webm' }),
            });
            const data = await res.json().catch(() => null);
            if (res.ok && data && data.ok && data.transcript) {
                const text = String(data.transcript).trim();
                if (text) {
                    state.transcript = state.transcript ? `${state.transcript}\n${text}` : text;
                    if (trEl) trEl.value = state.transcript;
                    notice('✔ Sprachkommentar transkribiert.');
                }
            } else {
                notice(`ℹ️ Sprachkommentar-STT übersprungen: ${(data && data.error) || `HTTP ${res.status}`}`);
            }
        } catch (e) {
            notice(`ℹ️ Sprachkommentar-STT nicht verfügbar: ${e.message || e}`);
        }
    }

    async function startRecording() {
        if (state.recording || state.starting) return;
        ensureModal();
        if (!navigator.mediaDevices || typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
            notice('⚠️ Bildschirmaufnahme (getDisplayMedia) wird von dieser WebView-Umgebung nicht unterstützt.');
            return;
        }
        state.starting = true;
        const myGen = ++state.sessionGen;
        updateUiState();
        try {
            const displayStream = await navigator.mediaDevices.getDisplayMedia({
                video: { frameRate: 5 },
                audio: false,
            });
            if (myGen !== state.sessionGen) {
                displayStream.getTracks().forEach(t => { try { t.stop(); } catch {} });
                return;
            }
            state.displayStream = displayStream;

            // Optionales Mikrofon für gesprochenen Kommentar
            const wantMic = !!document.getElementById('sl-mic-toggle')?.checked;
            state.micChunks = [];
            if (wantMic && typeof navigator.mediaDevices.getUserMedia === 'function' && typeof MediaRecorder !== 'undefined') {
                try {
                    const micStream = await navigator.mediaDevices.getUserMedia({ audio: true });
                    if (myGen !== state.sessionGen) {
                        micStream.getTracks().forEach(t => { try { t.stop(); } catch {} });
                        await cleanupStreams();
                        return;
                    }
                    state.micStream = micStream;
                    const rec = new MediaRecorder(micStream);
                    rec.ondataavailable = (ev) => {
                        if (ev.data && ev.data.size > 0) state.micChunks.push(ev.data);
                    };
                    rec.start(1000);
                    state.micRecorder = rec;
                } catch {
                    if (myGen !== state.sessionGen) {
                        await cleanupStreams();
                        return;
                    }
                    notice('ℹ️ Mikrofon nicht freigegeben — Aufnahme läuft rein visuell weiter.');
                }
            }

            const vid = document.createElement('video');
            vid.muted = true;
            vid.playsInline = true;
            vid.srcObject = displayStream;
            await vid.play();
            if (myGen !== state.sessionGen) {
                try { vid.pause(); vid.srcObject = null; } catch {}
                await cleanupStreams();
                return;
            }
            state.videoEl = vid;

            state.recording = true;
            state.startedAt = Date.now();
            state.lastCapturedAt = 0;
            state.lastDiffRgba = null;

            const videoTrack = displayStream.getVideoTracks()[0];
            if (videoTrack) {
                videoTrack.addEventListener('ended', () => {
                    if (state.recording) stopRecording();
                });
            }

            const intervalEl = document.getElementById('sl-interval');
            const intervalMs = Math.max(1000, Math.min(5000, parseInt(intervalEl ? intervalEl.value : '2000', 10) || 2000));
            // Ersten Keyframe kurz nach Start sichern (Timer wird bei Stop sauber abgebrochen)
            state.initCaptureTimer = setTimeout(() => {
                state.initCaptureTimer = null;
                if (state.recording && myGen === state.sessionGen) sampleCurrentVideoFrame(true);
            }, 350);
            state.sampleTimer = setInterval(() => sampleCurrentVideoFrame(false), intervalMs);
            // Audit LOW-03: Sekündlicher Timer aktualisiert NUR die Status-Zeitanzeige (kein Base64-innerHTML-Rebuild).
            state.tickTimer = setInterval(updateTimerDisplay, 1000);
            updateUiState();
            notice('🔴 Bildschirmaufnahme gestartet — zeige jetzt den gewünschten Ablauf.');
        } catch (e) {
            await cleanupStreams();
            if (e && e.name === 'NotAllowedError') {
                notice('ℹ️ Bildschirmaufnahme abgebrochen.');
            } else {
                notice(`⚠️ Aufnahme konnte nicht gestartet werden: ${(e && e.message) || e}`);
            }
        } finally {
            state.starting = false;
            updateUiState();
        }
    }

    async function cleanupStreams() {
        if (state.initCaptureTimer) { clearTimeout(state.initCaptureTimer); state.initCaptureTimer = null; }
        if (state.sampleTimer) { clearInterval(state.sampleTimer); state.sampleTimer = null; }
        if (state.tickTimer) { clearInterval(state.tickTimer); state.tickTimer = null; }
        let audioBlob = null;
        try {
            if (state.micRecorder && state.micRecorder.state !== 'inactive') {
                const rec = state.micRecorder;
                const mime = rec.mimeType || 'audio/webm';
                audioBlob = await new Promise((resolve) => {
                    let settled = false;
                    const done = (val) => {
                        if (settled) return;
                        settled = true;
                        clearTimeout(timer);
                        resolve(val);
                    };
                    const timer = setTimeout(() => {
                        done(state.micChunks.length > 0 ? new Blob(state.micChunks, { type: mime }) : null);
                    }, 1500);
                    rec.onstop = () => done(new Blob(state.micChunks, { type: mime }));
                    rec.onerror = () => done(null);
                    try { rec.stop(); } catch { done(null); }
                });
            }
        } finally {
            state.micRecorder = null;
            if (state.micStream) {
                state.micStream.getTracks().forEach(t => { try { t.stop(); } catch {} });
                state.micStream = null;
            }
            if (state.displayStream) {
                state.displayStream.getTracks().forEach(t => { try { t.stop(); } catch {} });
                state.displayStream = null;
            }
            if (state.videoEl) {
                try { state.videoEl.pause(); state.videoEl.srcObject = null; } catch {}
                state.videoEl = null;
            }
        }
        return audioBlob;
    }

    async function stopRecording() {
        if (!state.recording) return;
        // Audit NEW-HIGH-02: Abschluss-Keyframe nur erfassen, solange unter MAX_FRAMES
        // (verhindert wechselseitige Endlos-Rekursion sampleCurrentVideoFrame <-> stopRecording!).
        if (state.frames.length < MAX_FRAMES) {
            sampleCurrentVideoFrame(false);
        }
        state.recording = false;
        const audioBlob = await cleanupStreams();
        updateUiState();
        notice(`■ Aufnahme beendet (${state.frames.length} Keyframes gesammelt).`);
        if (audioBlob && audioBlob.size > 0) {
            await transcribeRecordedAudio(audioBlob);
        }
    }

    function captureManualFrame() {
        if (sampleCurrentVideoFrame(true)) {
            notice(`📸 Keyframe #${state.frames.length} gemerkt.`);
        }
    }

    function removeFrame(idx) {
        if (idx >= 0 && idx < state.frames.length) {
            state.frames.splice(idx, 1);
            updateUiState();
        }
    }

    function clearFrames() {
        if (state.recording) return;
        state.frames = [];
        state.lastDiffRgba = null;
        state.draftContent = '';
        state.draftName = '';
        state.draftGuardVerdict = '';
        state.draftGuardFindings = [];
        const draftSec = document.getElementById('sl-draft-section');
        if (draftSec) draftSec.style.display = 'none';
        const findingsEl = document.getElementById('sl-guard-findings');
        if (findingsEl) {
            findingsEl.style.display = 'none';
            findingsEl.innerHTML = '';
        }
        updateUiState();
    }

    async function analyzeRecording() {
        if (state.recording || state.analyzing) return;
        if (state.frames.length === 0) {
            notice('⚠️ Bitte nimm zuerst mindestens 1 Keyframe auf.');
            return;
        }
        const trEl = document.getElementById('sl-transcript');
        const goalEl = document.getElementById('sl-goal');
        const groupEl = document.getElementById('sl-group');
        const kindEl = document.getElementById('sl-kind');
        state.transcript = trEl ? trEl.value : state.transcript;
        state.analyzing = true;
        updateUiState();
        try {
            const res = await fetch(`${base()}/api/skills/learn-from-recording`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    frames: state.frames,
                    transcript: state.transcript || null,
                    goal: goalEl ? (goalEl.value.trim() || null) : null,
                    group: groupEl ? (groupEl.value.trim() || null) : null,
                    kind: kindEl ? (kindEl.value.trim() || null) : null,
                }),
            });
            const data = await res.json().catch(() => null);
            if (!res.ok || !data || !data.ok) {
                notice(`⚠️ Skill-Extraktion fehlgeschlagen: ${(data && data.error) || `HTTP ${res.status}`}`);
                return;
            }
            state.draftName = data.name || 'screen-learned-skill';
            state.draftGroup = data.group || (groupEl ? groupEl.value.trim() : '');
            state.draftKind = data.kind || (kindEl ? kindEl.value.trim() : 'workflow');
            state.draftContent = data.content || '';
            state.draftGuardVerdict = String(data.guard_verdict || 'warn');
            state.draftGuardFindings = Array.isArray(data.guard_findings) ? data.guard_findings : [];
            state.draftModel = data.model || '';

            const draftSec = document.getElementById('sl-draft-section');
            const nameEl = document.getElementById('sl-draft-name');
            const edEl = document.getElementById('sl-draft-editor');
            const guardEl = document.getElementById('sl-guard-badge');
            const findingsEl = document.getElementById('sl-guard-findings');
            const btnSave = document.getElementById('sl-btn-save');
            if (draftSec) draftSec.style.display = 'flex';
            if (nameEl) nameEl.value = state.draftName;
            if (edEl) edEl.value = state.draftContent;
            // Audit HIGH-02 (Fail-Closed): Echte Backend-Labels (`pass`, `warn`, `danger`) + Aliase prüfen.
            // Unbekannte/kritische Verdicts dürfen NIEMALS grün als "Sicher" erscheinen.
            const v = String(state.draftGuardVerdict).trim().toLowerCase();
            const isDanger = v === 'danger' || v === 'dangerous';
            const isSafe = v === 'pass' || v === 'safe';
            if (guardEl) {
                if (isDanger) {
                    guardEl.style.color = '#f87171';
                    guardEl.style.borderColor = 'rgba(248,113,113,0.45)';
                    guardEl.textContent = `🔴 skills_guard: Blockiert (${state.draftGuardFindings.length} Funde)`;
                } else if (isSafe) {
                    guardEl.style.color = '#34d399';
                    guardEl.style.borderColor = 'rgba(16,185,129,0.45)';
                    guardEl.textContent = `🟢 skills_guard: Sicher (${state.draftModel || 'VLM'})`;
                } else {
                    guardEl.style.color = '#fbbf24';
                    guardEl.style.borderColor = 'rgba(245,158,11,0.45)';
                    guardEl.textContent = `🟡 skills_guard: Warnung (${state.draftGuardFindings.length})`;
                }
            }
            if (btnSave) {
                btnSave.disabled = isDanger;
                btnSave.title = isDanger
                    ? 'Speichern blockiert — entferne zuerst die kritischen skills_guard-Befunde und analysiere/prüfe erneut.'
                    : '';
            }
            if (findingsEl) {
                if (state.draftGuardFindings.length > 0 || isDanger) {
                    findingsEl.style.display = 'flex';
                    findingsEl.style.borderColor = isDanger ? 'rgba(239,68,68,0.45)' : 'rgba(245,158,11,0.4)';
                    findingsEl.style.background = isDanger ? 'rgba(239,68,68,0.1)' : 'rgba(245,158,11,0.08)';
                    const itemsHtml = state.draftGuardFindings.slice(0, 10).map((f) => {
                        const sev = esc((f && (f.severity || f.level)) || (isDanger ? 'HIGH' : 'WARN'));
                        const msg = esc((f && (f.message || f.title || f.rule || f.description || f.pattern)) || 'Auffälliger Inhalt erkannt');
                        const ln = (f && f.line) ? ` (Zeile ${Number(f.line)})` : '';
                        return `<div>• <strong>[${sev}]</strong> ${msg}${ln}</div>`;
                    }).join('');
                    findingsEl.innerHTML = itemsHtml || `<div>• <strong>[BLOCKIERT]</strong> Kritischer Sicherheitsbefund durch <code>skills_guard</code> erkannt.</div>`;
                } else {
                    findingsEl.style.display = 'none';
                    findingsEl.innerHTML = '';
                }
            }
            notice(
                isDanger
                    ? `🔴 skills_guard hat kritische Befunde im Entwurf „${state.draftName}“ erkannt — bitte bereinigen.`
                    : `✨ Skill-Entwurf „${state.draftName}“ aus ${data.frames_used || state.frames.length} Keyframes erstellt — bitte prüfen & speichern.`
            );
        } catch (e) {
            notice(`⚠️ Analysefehler: ${(e && e.message) || e}`);
        } finally {
            state.analyzing = false;
            updateUiState();
        }
    }

    function onDraftEdited() {
        const v = String(state.draftGuardVerdict || '').trim().toLowerCase();
        if (v === 'danger' || v === 'dangerous') {
            state.draftGuardVerdict = 'warn';
            const guardEl = document.getElementById('sl-guard-badge');
            const btnSave = document.getElementById('sl-btn-save');
            if (guardEl) {
                guardEl.style.color = '#fbbf24';
                guardEl.style.borderColor = 'rgba(245,158,11,0.45)';
                guardEl.textContent = '🟡 Bearbeitet — wird beim Speichern erneut durch skills_guard geprüft';
            }
            if (btnSave) {
                btnSave.disabled = false;
                btnSave.title = '';
            }
        }
    }

    async function saveLearnedSkill() {
        const nameEl = document.getElementById('sl-draft-name');
        const edEl = document.getElementById('sl-draft-editor');
        const groupEl = document.getElementById('sl-group');
        const kindEl = document.getElementById('sl-kind');
        const name = (nameEl ? nameEl.value.trim() : state.draftName).trim();
        const content = edEl ? edEl.value : state.draftContent;
        const group = (groupEl ? groupEl.value.trim() : state.draftGroup) || null;
        const kind = (kindEl ? kindEl.value.trim() : state.draftKind) || null;
        if (!name || !content || !content.trim()) {
            notice('⚠️ Bitte Skill-Name und SKILL.md-Inhalt prüfen.');
            return;
        }
        try {
            const res = await fetch(`${base()}/api/skills/save`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, content, group, kind }),
            });
            const data = await res.json().catch(() => null);
            if (!res.ok || !data || !data.ok) {
                notice(`⚠️ Speichern fehlgeschlagen: ${(data && data.error) || `HTTP ${res.status}`}`);
                return;
            }
            notice(`✔ Gelernter Skill „${data.name || name}“ gespeichert und aktiviert!`);
            closeModal();
            if (global.HermesCapabilities && typeof global.HermesCapabilities.refreshSkills === 'function') {
                global.HermesCapabilities.refreshSkills();
            }
        } catch (e) {
            notice(`⚠️ Fehler beim Speichern: ${(e && e.message) || e}`);
        }
    }

    function openModal() {
        const modal = ensureModal();
        modal.classList.add('open');
        updateUiState();
    }

    async function closeModal() {
        state.sessionGen += 1;
        if (state.recording || state.starting) {
            await stopRecording();
        }
        const modal = document.getElementById('modal-screen-learn');
        if (modal) modal.classList.remove('open');
    }

    global.HermesScreenLearn = {
        openModal,
        closeModal,
        startRecording,
        stopRecording,
        captureManualFrame,
        removeFrame,
        clearFrames,
        analyzeRecording,
        onDraftEdited,
        saveLearnedSkill,
        computeFrameDiffMad,
        _state: state,
    };
})(typeof window !== 'undefined' ? window : globalThis);
