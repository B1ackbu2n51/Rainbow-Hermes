// ============================================================================
// Rainbow Hermes — Screenrecord + Skill-Lernen aus dem Gesehenen (v0.5.21)
// Smart zero-ffmpeg Keyframe Sampler (getDisplayMedia + Canvas RGB MAD diff)
// + Optional Microphone Narration (STT via /api/audio/transcribe)
// + VLM Skill Extraction Review Modal (/api/skills/learn-from-recording)
// ============================================================================
(function (global) {
    'use strict';

    const MAX_FRAMES = 40;
    const DIFF_WIDTH = 64;
    const DIFF_HEIGHT = 36;
    const DIFF_MAD_THRESHOLD = 7;
    const BLANK_SPATIAL_MAD_THRESHOLD = 1.5;
    const HEARTBEAT_MS = 8000;
    const MAX_CAPTURE_WIDTH = 1280;
    const HIGH_COUNT_CAPTURE_WIDTH = 1024;
    const HIGH_COUNT_THRESHOLD = 20;

    const state = {
        recording: false,
        starting: false,
        capturingPhoto: false,
        sessionGen: 0,
        analyzing: false,
        startedAt: 0,
        timelineOffsetMs: 0,
        lastCapturedAt: 0,
        lastDiffRgba: null,
        framesVersion: 0,
        lastRenderedVersion: -1,
        frames: [], // { data_url, timestamp_ms, note, source }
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

    /**
     * Erkennt einfarbige Leer-/DWM-Initialframes (z. B. komplett blau/schwarz/weiß),
     * indem die räumliche mittlere Abweichung vom Durchschnittsfarbton berechnet wird.
     */
    function isUniformBlankFrame(rgba) {
        if (!rgba || rgba.length < 4) return true;
        const pxCount = Math.floor(rgba.length / 4);
        let sr = 0, sg = 0, sb = 0;
        for (let i = 0; i < rgba.length; i += 4) {
            sr += rgba[i];
            sg += rgba[i + 1];
            sb += rgba[i + 2];
        }
        const mr = sr / pxCount;
        const mg = sg / pxCount;
        const mb = sb / pxCount;
        let dev = 0;
        for (let i = 0; i < rgba.length; i += 4) {
            dev += Math.abs(rgba[i] - mr) + Math.abs(rgba[i + 1] - mg) + Math.abs(rgba[i + 2] - mb);
        }
        const spatialMad = dev / (pxCount * 3);
        return spatialMad < BLANK_SPATIAL_MAD_THRESHOLD;
    }

    function nextMonotonicTimestampMs(fromRecordingNow) {
        const prevTs = state.frames.length > 0
            ? (Number(state.frames[state.frames.length - 1].timestamp_ms) || 0)
            : -1;
        if (fromRecordingNow !== undefined) {
            const cand = state.timelineOffsetMs + Math.max(0, fromRecordingNow - state.startedAt);
            return prevTs >= 0 ? Math.max(prevTs + 100, cand) : cand;
        }
        return prevTs >= 0 ? (prevTs + 1000) : 0;
    }

    function currentTargetCaptureWidth() {
        return state.frames.length >= HIGH_COUNT_THRESHOLD ? HIGH_COUNT_CAPTURE_WIDTH : MAX_CAPTURE_WIDTH;
    }

    async function waitForDecodedVideoFrame(vid, minFrames = 2, timeoutMs = 1500) {
        if (!vid) return false;
        const waitReady = () => new Promise((resolve) => {
            if (vid.readyState >= 2 && (vid.videoWidth || 0) >= 16) {
                resolve(true);
                return;
            }
            let settled = false;
            const done = (ok) => {
                if (settled) return;
                settled = true;
                clearTimeout(t);
                if (typeof vid.removeEventListener === 'function') {
                    vid.removeEventListener('loadeddata', onReady);
                    vid.removeEventListener('playing', onReady);
                }
                resolve(ok);
            };
            const onReady = () => {
                if (vid.readyState >= 2 && (vid.videoWidth || 0) >= 16) done(true);
            };
            const t = setTimeout(() => done(vid.readyState >= 2 && (vid.videoWidth || 0) >= 16), timeoutMs);
            if (typeof vid.addEventListener === 'function') {
                vid.addEventListener('loadeddata', onReady);
                vid.addEventListener('playing', onReady);
            }
        });
        await waitReady();
        if (typeof vid.requestVideoFrameCallback === 'function') {
            let count = 0;
            await new Promise((resolve) => {
                let settled = false;
                const finish = () => {
                    if (settled) return;
                    settled = true;
                    clearTimeout(timer);
                    resolve();
                };
                const timer = setTimeout(finish, Math.min(timeoutMs, 1200));
                const onFrame = () => {
                    if (settled) return;
                    count += 1;
                    if (count >= minFrames) finish();
                    else vid.requestVideoFrameCallback(onFrame);
                };
                vid.requestVideoFrameCallback(onFrame);
            });
        } else {
            await new Promise((r) => setTimeout(r, 250));
        }
        return (vid.videoWidth || 0) >= 16 && (vid.videoHeight || 0) >= 16;
    }

    function isOpen() {
        const modal = document.getElementById('modal-screen-learn');
        return Boolean(modal && modal.classList && modal.classList.contains('open'));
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

                <div class="sl-meta-grid" style="display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:0.65rem;">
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
                    <div style="display:flex; align-items:center; gap:0.45rem; flex-wrap:wrap;">
                        <button type="button" id="sl-btn-start" class="btn-send" style="padding:0.4rem 0.85rem; font-size:0.79rem; background:#f43f5e; color:#fff;" data-on-click="window.HermesScreenLearn.startRecording()">🔴 Aufnahme starten</button>
                        <button type="button" id="sl-btn-stop" class="btn-outline" style="display:none; padding:0.4rem 0.85rem; font-size:0.79rem; border-color:#f43f5e; color:#fb7185; font-weight:700;" data-on-click="window.HermesScreenLearn.stopRecording()">■ Aufnahme stoppen</button>
                        <button type="button" id="sl-btn-photo" class="btn-outline" style="padding:0.4rem 0.78rem; font-size:0.76rem; border-color:var(--accent); color:var(--accent);" data-on-click="window.HermesScreenLearn.capturePhotoOrSnap()" title="Einzelnen Screenshot aufnehmen (oder während Aufnahme aktuellen Frame merken · Strg+Shift+S)">📷 Foto</button>
                        <button type="button" id="sl-btn-upload" class="btn-outline" style="padding:0.4rem 0.75rem; font-size:0.76rem;" data-on-click="window.HermesScreenLearn.triggerFileUpload()" title="Screenshots / Bilder von Festplatte einfügen (oder Strg+V / Drag &amp; Drop)">🖼️ Bilder einfügen</button>
                        <input type="file" id="sl-file-input" accept="image/png,image/jpeg,image/webp,image/bmp,image/gif" multiple style="display:none;" data-on-change="window.HermesScreenLearn.onFilesSelected(event)">
                        <label style="display:inline-flex; align-items:center; gap:5px; font-size:0.75rem; color:var(--text-secondary); cursor:pointer;">
                            <input id="sl-mic-toggle" type="checkbox" checked> 🎙️ Mikrofon (STT)
                        </label>
                    </div>
                    <div style="display:flex; align-items:center; gap:0.5rem;">
                        <span id="sl-status-pill" style="font-size:0.73rem; font-family:monospace; color:var(--text-secondary);">Bereit · 0/${MAX_FRAMES} Bilder</span>
                        <button type="button" id="sl-btn-clear" class="btn-outline" style="font-size:0.72rem; padding:2px 8px;" data-on-click="window.HermesScreenLearn.clearFrames()">🗑️ Leeren</button>
                    </div>
                </div>

                <div style="flex:1; overflow-y:auto; display:flex; flex-direction:column; gap:0.65rem; min-height:220px;">
                    <div>
                        <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; margin-bottom:0.35rem; flex-wrap:wrap;">
                            <div style="font-size:0.73rem; font-weight:700; color:var(--text-secondary);">Aufgenommene / eingefügte Screenshots (Drag &amp; Drop oder Strg+V · sensible Frames mit ✕ entfernen)</div>
                            <span id="sl-vlm-hint" style="display:none; font-size:0.69rem; color:#fbbf24;">ℹ️ &gt;20 Bilder: ab Bild 21 wird auf 1024 px skaliert (für lokale VLMs mind. 64k Kontext empfohlen).</span>
                        </div>
                        <div id="sl-frames-strip" data-on-dragover="window.HermesScreenLearn.onDragOver(event)" data-on-dragleave="window.HermesScreenLearn.onDragLeave(event)" data-on-drop="window.HermesScreenLearn.onDropFiles(event)" style="display:flex; gap:0.5rem; overflow-x:auto; padding:0.4rem; min-height:92px; border:1px dashed var(--border); border-radius:8px; align-items:center;">
                            <span style="font-size:0.76rem; color:var(--text-secondary); padding:0 0.5rem;">Noch keine Bilder — klicke „🔴 Aufnahme starten“, „📷 Foto“, „🖼️ Bilder einfügen“ oder nutze Drag &amp; Drop / Strg+V.</span>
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
            const elapsed = formatMmSs(state.timelineOffsetMs + Math.max(0, Date.now() - state.startedAt));
            statusEl.style.color = '#fb7185';
            statusEl.textContent = `● REC ${elapsed} · ${state.frames.length}/${MAX_FRAMES} Bilder`;
        } else if (state.analyzing) {
            statusEl.style.color = 'var(--accent)';
            statusEl.textContent = `⏳ Vision-Modell analysiert ${state.frames.length} Bilder…`;
        } else {
            statusEl.style.color = 'var(--text-secondary)';
            statusEl.textContent = `Bereit · ${state.frames.length}/${MAX_FRAMES} Bilder`;
        }
    }

    function updateUiState(opts) {
        const o = opts || {};
        const btnStart = document.getElementById('sl-btn-start');
        const btnStop = document.getElementById('sl-btn-stop');
        const btnPhoto = document.getElementById('sl-btn-photo');
        const btnUpload = document.getElementById('sl-btn-upload');
        const btnAnalyze = document.getElementById('sl-btn-analyze');
        const btnSave = document.getElementById('sl-btn-save');
        const vlmHint = document.getElementById('sl-vlm-hint');
        const strip = document.getElementById('sl-frames-strip');
        const composerBtn = document.getElementById('btn-screen-learn');

        if (btnStart) {
            btnStart.style.display = state.recording ? 'none' : 'inline-flex';
            btnStart.disabled = state.starting || state.capturingPhoto || state.frames.length >= MAX_FRAMES;
        }
        if (btnStop) btnStop.style.display = state.recording ? 'inline-flex' : 'none';
        if (btnPhoto) {
            btnPhoto.style.display = 'inline-flex';
            btnPhoto.disabled = state.starting || state.capturingPhoto || state.analyzing || state.frames.length >= MAX_FRAMES;
            btnPhoto.textContent = state.recording ? '📸 Frame merken' : (state.capturingPhoto ? '📷 Foto…' : '📷 Foto');
        }
        if (btnUpload) {
            btnUpload.disabled = state.analyzing || state.frames.length >= MAX_FRAMES;
        }
        if (vlmHint) {
            vlmHint.style.display = state.frames.length > HIGH_COUNT_THRESHOLD ? 'inline' : 'none';
        }
        if (composerBtn) composerBtn.classList.toggle('is-recording', state.recording);

        updateTimerDisplay();
        if (btnAnalyze) {
            btnAnalyze.disabled = state.recording || state.starting || state.capturingPhoto || state.analyzing || state.frames.length === 0;
            btnAnalyze.textContent = state.analyzing ? '⏳ Analysiere…' : '✨ Skill aus Aufnahme generieren';
        }
        if (btnSave) {
            btnSave.style.display = state.draftContent ? 'inline-flex' : 'none';
            const verdictLow = String(state.draftGuardVerdict || '').trim().toLowerCase();
            btnSave.disabled = (verdictLow === 'danger' || verdictLow === 'dangerous');
        }
        if (strip && (state.framesVersion !== state.lastRenderedVersion || o.forceStrip)) {
            const prevScrollLeft = typeof strip.scrollLeft === 'number' ? strip.scrollLeft : 0;
            state.lastRenderedVersion = state.framesVersion;
            if (state.frames.length === 0) {
                strip.innerHTML = `<span style="font-size:0.76rem; color:var(--text-secondary); padding:0 0.5rem;">Noch keine Bilder — klicke „🔴 Aufnahme starten“, „📷 Foto“, „🖼️ Bilder einfügen“ oder nutze Drag &amp; Drop / Strg+V.</span>`;
            } else {
                const lastIdx = state.frames.length - 1;
                strip.innerHTML = state.frames.map((f, idx) => {
                    const isLatest = idx === lastIdx;
                    const tag = f.source === 'photo'
                        ? '📷 Foto'
                        : (f.source === 'paste' || f.source === 'drop' || f.source === 'upload'
                            ? '🖼️ Bild'
                            : formatMmSs(f.timestamp_ms));
                    return `
                    <div class="sl-frame-card ${isLatest ? 'is-latest' : ''}" style="position:relative; flex-shrink:0; width:136px; border:${isLatest ? '2px solid var(--accent)' : '1px solid var(--border)'}; border-radius:6px; overflow:hidden; background:var(--bg-card);">
                        ${isLatest ? '<span class="sl-latest-badge">NEU</span>' : ''}
                        <img src="${esc(f.data_url)}" alt="Frame ${idx + 1}" style="width:136px; height:76px; object-fit:cover; display:block;">
                        <div style="display:flex; justify-content:space-between; align-items:center; padding:2px 5px; font-size:0.65rem; font-family:monospace; color:var(--text-secondary);">
                            <span>#${idx + 1} · ${tag}</span>
                            <button type="button" style="background:none; border:none; color:#f87171; cursor:pointer; font-size:0.72rem; padding:0 2px;" data-frame-idx="${idx}" data-on-click="window.HermesScreenLearn.removeFrame(Number(this.dataset.frameIdx))" title="Bild entfernen">✕</button>
                        </div>
                    </div>
                `;
                }).join('');
                if (o.scrollToLatest) {
                    const scrollEnd = () => {
                        if (typeof strip.scrollWidth === 'number') strip.scrollLeft = strip.scrollWidth;
                    };
                    scrollEnd();
                    if (typeof requestAnimationFrame === 'function') {
                        requestAnimationFrame(scrollEnd);
                    }
                } else if (o.preserveScroll) {
                    strip.scrollLeft = prevScrollLeft;
                }
            }
        }
    }

    function appendFrameEntry(entry) {
        if (state.frames.length >= MAX_FRAMES) return false;
        state.frames.push(entry);
        state.framesVersion += 1;
        updateUiState({ scrollToLatest: true });
        return true;
    }

    function sampleCurrentVideoFrame(forceCapture, opts) {
        const allowBlank = Boolean(opts && opts.allowBlank);
        if (!state.recording || !state.videoEl || state.frames.length >= MAX_FRAMES) {
            if (state.frames.length >= MAX_FRAMES && state.recording) {
                notice(`ℹ️ Maximum von ${MAX_FRAMES} Bildern erreicht — Aufnahme wird beendet.`);
                stopRecording();
            }
            return false;
        }
        const vid = state.videoEl;
        const vw = vid.videoWidth || 0;
        const vh = vid.videoHeight || 0;
        if ((typeof vid.readyState === 'number' && vid.readyState < 2) || vw < 16 || vh < 16) return false;

        // 1. Schneller 64x36 Pixel-Diff-Vergleich + Leerframe-Filter (DWM blau/schwarz)
        const diffCanvas = document.createElement('canvas');
        diffCanvas.width = DIFF_WIDTH;
        diffCanvas.height = DIFF_HEIGHT;
        const diffCtx = diffCanvas.getContext('2d');
        if (!diffCtx) return false;
        diffCtx.drawImage(vid, 0, 0, DIFF_WIDTH, DIFF_HEIGHT);
        const curRgba = diffCtx.getImageData(0, 0, DIFF_WIDTH, DIFF_HEIGHT).data;
        if (!allowBlank && isUniformBlankFrame(curRgba)) {
            return false;
        }

        const now = Date.now();
        const elapsedSinceLast = now - state.lastCapturedAt;
        const mad = computeFrameDiffMad(state.lastDiffRgba, curRgba);
        if (!forceCapture && state.frames.length > 0 && mad < DIFF_MAD_THRESHOLD && elapsedSinceLast < HEARTBEAT_MS) {
            return false;
        }

        // 2. Skalierter JPEG-Keyframe für das Vision-Modell (1280px, ab 20 Bildern 1024px)
        const targetW = currentTargetCaptureWidth();
        const scale = vw > targetW ? (targetW / vw) : 1;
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
        appendFrameEntry({
            data_url: dataUrl,
            timestamp_ms: nextMonotonicTimestampMs(now),
            note: forceCapture ? 'Manuell markierter Schritt' : null,
            source: 'record',
        });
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
            state.timelineOffsetMs = state.frames.length > 0
                ? ((Number(state.frames[state.frames.length - 1].timestamp_ms) || 0) + 1000)
                : 0;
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
            // Auf echte decodierte Video-Frames warten (verhindert DWM-blaues Leerframe + 00:00-Reset)
            waitForDecodedVideoFrame(vid, 2, 1500).then(() => {
                if (state.recording && myGen === state.sessionGen) {
                    sampleCurrentVideoFrame(true, { allowBlank: false });
                }
            });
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
        if (sampleCurrentVideoFrame(true, { allowBlank: true })) {
            notice(`📸 Frame #${state.frames.length} gemerkt.`);
        }
    }

    async function captureSinglePhoto() {
        if (state.capturingPhoto || state.starting) return false;
        ensureModal();
        if (state.frames.length >= MAX_FRAMES) {
            notice(`ℹ️ Maximum von ${MAX_FRAMES} Bildern erreicht.`);
            return false;
        }
        if (!navigator.mediaDevices || typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
            notice('⚠️ Bildschirmfoto (getDisplayMedia) wird von dieser WebView-Umgebung nicht unterstützt.');
            return false;
        }
        state.capturingPhoto = true;
        updateUiState();
        let stream = null;
        let vid = null;
        try {
            stream = await navigator.mediaDevices.getDisplayMedia({
                video: { frameRate: { ideal: 5 } },
                audio: false,
            });
            vid = document.createElement('video');
            vid.muted = true;
            vid.playsInline = true;
            vid.srcObject = stream;
            await vid.play();
            await waitForDecodedVideoFrame(vid, 2, 1500);
            const vw = vid.videoWidth || 0;
            const vh = vid.videoHeight || 0;
            if (vw < 16 || vh < 16) {
                notice('⚠️ Kein gültiges Bildschirmbild empfangen.');
                return false;
            }
            const targetW = currentTargetCaptureWidth();
            const scale = vw > targetW ? (targetW / vw) : 1;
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
            appendFrameEntry({
                data_url: dataUrl,
                timestamp_ms: nextMonotonicTimestampMs(),
                note: 'Einzelfoto-Screenshot',
                source: 'photo',
            });
            notice(`📷 Foto #${state.frames.length} aufgenommen.`);
            return true;
        } catch (e) {
            if (e && e.name === 'NotAllowedError') {
                notice('ℹ️ Foto-Aufnahme abgebrochen.');
            } else {
                notice(`⚠️ Foto fehlgeschlagen: ${(e && e.message) || e}`);
            }
            return false;
        } finally {
            if (vid) {
                try { vid.pause(); vid.srcObject = null; } catch {}
            }
            if (stream) {
                stream.getTracks().forEach(t => { try { t.stop(); } catch {} });
            }
            state.capturingPhoto = false;
            updateUiState();
        }
    }

    function capturePhotoOrSnap() {
        if (state.recording) {
            captureManualFrame();
            return;
        }
        captureSinglePhoto();
    }

    function triggerFileUpload() {
        ensureModal();
        const inp = document.getElementById('sl-file-input');
        if (inp) {
            inp.value = '';
            inp.click();
        }
    }

    const MAX_UPLOAD_FILE_BYTES = 20 * 1024 * 1024;
    const MAX_FRAME_DATA_URL_CHARS = 2 * 1024 * 1024;
    const MAX_TOTAL_FRAMES_BYTES = 24 * 1024 * 1024;

    function currentFramesTotalBytes() {
        return state.frames.reduce((acc, f) => acc + String((f && f.data_url) || '').length, 0);
    }

    async function normalizeImageFileToDataUrl(file) {
        if (file && typeof file.size === 'number' && file.size > MAX_UPLOAD_FILE_BYTES) {
            throw new Error('Bilddatei überschreitet 20 MiB');
        }
        const rawDataUrl = await new Promise((resolve, reject) => {
            const fr = new FileReader();
            fr.onload = () => resolve(String(fr.result || ''));
            fr.onerror = () => reject(new Error('Bilddatei konnte nicht gelesen werden'));
            fr.readAsDataURL(file);
        });
        if (/^data:image\/svg\+xml/i.test(rawDataUrl)) {
            throw new Error('SVG-Dateien werden aus Sicherheitsgründen nicht unterstützt');
        }
        // In Headless/Node-Umgebungen ohne Image-Decoder unverändert durchreichen, falls bereits JPEG/PNG/WebP
        if (typeof Image !== 'function') {
            if (/^data:image\/(?:jpeg|png|webp);base64,/i.test(rawDataUrl)) return rawDataUrl;
            throw new Error('Bildformat nicht unterstützt');
        }
        return await new Promise((resolve, reject) => {
            const img = new Image();
            img.onload = () => {
                try {
                    const iw = img.naturalWidth || img.width || 0;
                    const ih = img.naturalHeight || img.height || 0;
                    if (iw < 4 || ih < 4) {
                        reject(new Error('Ungültige Bildabmessungen'));
                        return;
                    }
                    const targetW = currentTargetCaptureWidth();
                    const scale = iw > targetW ? (targetW / iw) : 1;
                    const cw = Math.max(4, Math.round(iw * scale));
                    const ch = Math.max(4, Math.round(ih * scale));
                    const canvas = document.createElement('canvas');
                    canvas.width = cw;
                    canvas.height = ch;
                    const ctx = canvas.getContext('2d');
                    if (!ctx) {
                        if (/^data:image\/(?:jpeg|png|webp);base64,/i.test(rawDataUrl)) {
                            resolve(rawDataUrl);
                        } else {
                            reject(new Error('Canvas nicht verfügbar'));
                        }
                        return;
                    }
                    ctx.drawImage(img, 0, 0, cw, ch);
                    const out = canvas.toDataURL('image/jpeg', 0.78);
                    resolve(out && /^data:image\/(?:jpeg|png|webp);base64,/i.test(out) ? out : rawDataUrl);
                } catch (err) {
                    reject(err);
                }
            };
            img.onerror = () => reject(new Error('Bild konnte nicht dekodiert werden'));
            img.src = rawDataUrl;
        });
    }

    async function ingestImageFiles(fileList, sourceLabel) {
        ensureModal();
        const all = Array.from(fileList || []).filter(Boolean);
        const images = all.filter(f => {
            const type = String(f.type || '').toLowerCase();
            const name = String(f.name || '').toLowerCase();
            if (type === 'image/svg+xml' || /\.svg$/i.test(name)) return false;
            return type.startsWith('image/') || /\.(?:png|jpe?g|webp|bmp|gif)$/i.test(name);
        });
        if (images.length === 0) {
            notice('ℹ️ Bitte Bilddateien (PNG, JPG, WebP) einfügen.');
            return 0;
        }
        const remaining = MAX_FRAMES - state.frames.length;
        if (remaining <= 0) {
            notice(`ℹ️ Maximum von ${MAX_FRAMES} Bildern erreicht.`);
            return 0;
        }
        const batch = images.slice(0, remaining);
        const srcTag = sourceLabel || 'upload';
        let added = 0;
        let budgetHit = false;
        for (const file of batch) {
            try {
                const dataUrl = await normalizeImageFileToDataUrl(file);
                if (dataUrl.length > MAX_FRAME_DATA_URL_CHARS) continue;
                if (currentFramesTotalBytes() + dataUrl.length > MAX_TOTAL_FRAMES_BYTES) {
                    budgetHit = true;
                    break;
                }
                if (appendFrameEntry({
                    data_url: dataUrl,
                    timestamp_ms: nextMonotonicTimestampMs(),
                    note: file.name ? `Screenshot: ${file.name}` : 'Eingefügter Screenshot',
                    source: srcTag,
                })) {
                    added += 1;
                }
            } catch (_) {
                /* einzelnes korruptes/zu großes Bild überspringen */
            }
        }
        if (added > 0) {
            const clipped = budgetHit
                ? ' (24-MiB-Gesamtbudget erreicht)'
                : (images.length > batch.length ? ` (Limit ${MAX_FRAMES} erreicht)` : '');
            notice(`🖼️ ${added} Screenshot(s) hinzugefügt${clipped}.`);
        } else if (budgetHit) {
            notice('⚠️ Gesamtbudget (24 MiB) erreicht — entferne einzelne Bilder vor dem Hinzufügen.');
        } else {
            notice('⚠️ Eingefügte Bilder konnten nicht verarbeitet werden.');
        }
        return added;
    }

    function onFilesSelected(ev) {
        const files = ev && ev.target && ev.target.files ? ev.target.files : [];
        if (files.length > 0) ingestImageFiles(files, 'upload');
        if (ev && ev.target) ev.target.value = '';
    }

    function onDragOver(ev) {
        if (ev) {
            ev.preventDefault();
            if (ev.dataTransfer) ev.dataTransfer.dropEffect = 'copy';
        }
        const strip = document.getElementById('sl-frames-strip');
        if (strip) strip.classList.add('sl-drop-active');
    }

    function onDragLeave(ev) {
        const strip = document.getElementById('sl-frames-strip');
        if (strip && (!ev || !ev.relatedTarget || !strip.contains(ev.relatedTarget))) {
            strip.classList.remove('sl-drop-active');
        }
    }

    function onDropFiles(ev) {
        if (ev) {
            ev.preventDefault();
            ev.stopPropagation();
        }
        const strip = document.getElementById('sl-frames-strip');
        if (strip) strip.classList.remove('sl-drop-active');
        const files = ev && ev.dataTransfer && ev.dataTransfer.files ? ev.dataTransfer.files : [];
        if (files.length > 0) ingestImageFiles(files, 'drop');
    }

    function removeFrame(idx) {
        if (idx >= 0 && idx < state.frames.length) {
            state.frames.splice(idx, 1);
            state.framesVersion += 1;
            updateUiState({ preserveScroll: true });
        }
    }

    function clearFrames() {
        if (state.recording) return;
        state.frames = [];
        state.framesVersion += 1;
        state.timelineOffsetMs = 0;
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
        updateUiState({ forceStrip: true });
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
        MAX_FRAMES,
        isOpen,
        openModal,
        closeModal,
        startRecording,
        stopRecording,
        captureManualFrame,
        captureSinglePhoto,
        capturePhotoOrSnap,
        triggerFileUpload,
        onFilesSelected,
        onDragOver,
        onDragLeave,
        onDropFiles,
        ingestImageFiles,
        removeFrame,
        clearFrames,
        analyzeRecording,
        onDraftEdited,
        saveLearnedSkill,
        computeFrameDiffMad,
        isUniformBlankFrame,
        updateUiState,
        _state: state,
    };
})(typeof window !== 'undefined' ? window : globalThis);
