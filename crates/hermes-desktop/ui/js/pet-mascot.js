/**
 * Rainbow Hermes Desktop Pet Mascot Renderer
 *
 * Pure JS + inline SVG generator for the 4 custom sitting-cat companions:
 * Kira (Jet Black), Jule (Tuxedo), Luna (Lynx-Point Siamese), Darcy (Brown Tabby).
 * Safe for both browser globals (window.HermesPetMascot) and Node tests.
 */
(function (global) {
    'use strict';

    const MOODS = {
        idle: { label: 'Bereit', isRunning: false, badge: '', fx: '', defaultSpeech: 'Bereit für Aufgaben! 🚀', autoIdleMs: 0 },
        thinking: { label: 'Denkt…', isRunning: true, badge: '💭', fx: '💭', defaultSpeech: 'Ich überlege… 🤔', autoIdleMs: 0 },
        streaming: { label: 'Schreibt…', isRunning: true, badge: '✍️', fx: '✨', defaultSpeech: 'Schreibt Antwort… ✍️', autoIdleMs: 0 },
        working: { label: 'Arbeitet…', isRunning: true, badge: '⚙️', fx: '⚙️', defaultSpeech: 'Arbeitet… ⚙️', autoIdleMs: 0 },
        waiting: { label: 'Freigabe…', isRunning: true, badge: '⏸️', fx: '⏸️', defaultSpeech: 'Freigabe nötig!', autoIdleMs: 0 },
        success: { label: 'Fertig!', isRunning: false, badge: '✅', fx: '✨', defaultSpeech: 'Erledigt! ✨', autoIdleMs: 3200 },
        error: { label: 'Fehler', isRunning: false, badge: '⚠️', fx: '⚠️', defaultSpeech: 'Ohje, ein Fehler!', autoIdleMs: 4200 },
    };

    function normalizeMood(rawMood) {
        const mood = String(rawMood || 'idle').trim().toLowerCase();
        if (Object.prototype.hasOwnProperty.call(MOODS, mood)) return mood;
        if (mood === 'running' || mood === 'tool' || mood === 'tools') return 'working';
        if (mood === 'approval' || mood === 'paused') return 'waiting';
        if (mood === 'done' || mood === 'ready') return 'success';
        if (mood === 'failed' || mood === 'fail') return 'error';
        return 'idle';
    }

    function shouldShowSpeechBubble(rawMood) {
        const norm = normalizeMood(rawMood);
        return norm === 'success' || norm === 'waiting';
    }

    function formatStatusLabel(mood, customText) {
        const norm = normalizeMood(mood);
        const cfg = MOODS[norm] || MOODS.idle;
        const raw = customText ? String(customText).trim() : '';
        if (!raw) return cfg.label;
        if (norm === 'streaming' && /^schreibt\b/i.test(raw)) return cfg.label;
        const toolMatch = raw.match(/führe\s+([^\s…]+)\s+aus/i);
        if (toolMatch && toolMatch[1]) {
            return toolMatch[1];
        }
        return raw.length > 26 ? `${raw.slice(0, 25)}…` : raw;
    }

    function renderCheeks(color) {
        return (
            `<ellipse class="pet-cheek" cx="31.5" cy="45.5" rx="4.0" ry="2.2" fill="${color}" opacity="0.22" />` +
            `<ellipse class="pet-cheek" cx="72.5" cy="45.5" rx="4.0" ry="2.2" fill="${color}" opacity="0.22" />`
        );
    }

    function renderWhiskers(color, opacity) {
        const op = opacity != null ? opacity : 0.78;
        return (
            `<g stroke="${color}" stroke-width="1.15" stroke-linecap="round" fill="none" opacity="${op}">` +
                '<path d="M 39 45 Q 26 42 15 41" />' +
                '<path d="M 38.5 47.5 Q 26 47.5 14 49" />' +
                '<path d="M 39.5 49.8 Q 28 52 17 55" />' +
                '<path d="M 65 45 Q 78 42 89 41" />' +
                '<path d="M 65.5 47.5 Q 78 47.5 90 49" />' +
                '<path d="M 64.5 49.8 Q 76 52 87 55" />' +
            '</g>'
        );
    }

    /**
     * Renders all 7 mood face layers for an anatomically feline sitting cat
     * (head centered around x=52, y=39 in 112x112 viewBox).
     */
    function renderCatMoodFaces(opts) {
        const irisLeft = opts.iris || '#84cc16';
        const irisDarkLeft = opts.irisDark || '#4d7c0f';
        const irisRight = opts.irisRight || irisLeft;
        const irisDarkRight = opts.irisDarkRight || irisDarkLeft;
        const stroke = opts.stroke || '#0f172a';
        const eyeOutline = opts.eyeOutline || stroke;
        const nose = opts.nose || '#f472b6';
        const noseOutline = opts.noseOutline || null;
        const noseHighlight = !!opts.noseHighlight;
        const cheek = opts.cheek || '#fb7185';
        const muzzlePadLeft = opts.muzzlePadLeft || opts.muzzlePad || null;
        const muzzlePadRight = opts.muzzlePadRight || opts.muzzlePad || null;
        const whiskerColor = opts.whiskerColor || '#e2e8f0';
        const whiskerOpacity = opts.whiskerOpacity != null ? opts.whiskerOpacity : 0.78;
        const freckles = !!opts.freckles;
        const defaultPupilRx = opts.pupilRx || 1.55;

        const muzzlePadsMarkup =
            (muzzlePadLeft ? `<ellipse cx="47.2" cy="46.8" rx="5.2" ry="3.5" fill="${muzzlePadLeft}" />` : '') +
            (muzzlePadRight ? `<ellipse cx="56.8" cy="46.8" rx="5.2" ry="3.5" fill="${muzzlePadRight}" />` : '');

        // Clear 2x3 horizontal rows of dark whisker-pad freckle dashes/dots (Luna)
        const freckleMarkup = freckles
            ? (
                `<g fill="${eyeOutline}" opacity="0.78">` +
                    '<circle cx="44.2" cy="45.8" r="0.65" />' +
                    '<circle cx="46.4" cy="45.9" r="0.65" />' +
                    '<circle cx="48.6" cy="46.0" r="0.65" />' +
                    '<circle cx="44.7" cy="47.5" r="0.62" />' +
                    '<circle cx="46.9" cy="47.6" r="0.62" />' +
                    '<circle cx="49.0" cy="47.6" r="0.62" />' +
                    '<circle cx="55.4" cy="46.0" r="0.65" />' +
                    '<circle cx="57.6" cy="45.9" r="0.65" />' +
                    '<circle cx="59.8" cy="45.8" r="0.65" />' +
                    '<circle cx="55.0" cy="47.6" r="0.62" />' +
                    '<circle cx="57.1" cy="47.6" r="0.62" />' +
                    '<circle cx="59.3" cy="47.5" r="0.62" />' +
                '</g>'
            )
            : '';

        const noseStrokeAttr = noseOutline
            ? ` stroke="${noseOutline}" stroke-width="0.9" stroke-linejoin="round"`
            : '';

        const noseHighlightMarkup = noseHighlight
            ? '<path d="M 50.6 44.0 L 53.4 44.0" stroke="#94a3b8" stroke-width="0.7" stroke-linecap="round" opacity="0.55" />'
            : '';

        const catNoseAndMouth = (mouthPath) => (
            muzzlePadsMarkup +
            freckleMarkup +
            `<path d="M 49.4 43.5 Q 52 42.6 54.6 43.5 L 52.4 46.1 Q 52 46.6 51.6 46.1 Z" fill="${nose}"${noseStrokeAttr} />` +
            noseHighlightMarkup +
            `<line x1="52" y1="46.1" x2="52" y2="47.6" stroke="${stroke}" stroke-width="1.2" stroke-linecap="round" />` +
            `<path d="${mouthPath}" stroke="${stroke}" stroke-width="1.4" fill="none" stroke-linecap="round" stroke-linejoin="round" />`
        );

        const almondEye = (cx, cy, irisColor, darkIrisColor, pupilScaleX, lookDx, lookDy) => {
            const dx = lookDx || 0;
            const dy = lookDy || 0;
            const px = cx + dx;
            const py = cy + dy;
            const rx = pupilScaleX || defaultPupilRx;
            return (
                `<path d="M ${cx - 6.3} ${cy + 0.4} Q ${cx} ${cy - 6.0} ${cx + 6.3} ${cy + 0.4} Q ${cx} ${cy + 5.8} ${cx - 6.3} ${cy + 0.4} Z" fill="${irisColor}" stroke="${eyeOutline}" stroke-width="1.35" stroke-linejoin="round" />` +
                `<ellipse cx="${px}" cy="${py}" rx="4.0" ry="3.7" fill="none" stroke="${darkIrisColor}" stroke-width="0.9" opacity="0.65" />` +
                `<ellipse cx="${px}" cy="${py}" rx="${rx}" ry="3.5" fill="#090d16" />` +
                `<circle cx="${px - 1.5}" cy="${py - 1.5}" r="1.25" fill="#ffffff" />` +
                `<circle cx="${px + 1.3}" cy="${py + 1.1}" r="0.55" fill="#ffffff" opacity="0.85" />`
            );
        };

        const neutralMuzzle = catNoseAndMouth('M 47.4 47.6 Q 49.8 49.9 52 47.5 Q 54.2 49.9 56.6 47.6');

        return (
            // 1. Idle: calm almond feline eyes with vertical slit pupils + gentle blink
            '<g class="pet-face pet-face-idle">' +
                renderCheeks(cheek) +
                '<g class="pet-blink">' +
                    almondEye(41, 37.5, irisLeft, irisDarkLeft, defaultPupilRx, 0, 0) +
                    almondEye(63, 37.5, irisRight, irisDarkRight, defaultPupilRx, 0, 0) +
                '</g>' +
                neutralMuzzle +
                renderWhiskers(whiskerColor, whiskerOpacity) +
            '</g>' +

            // 2. Thinking: curious sideways glance & tilted brow
            '<g class="pet-face pet-face-thinking">' +
                renderCheeks(cheek) +
                `<path d="M 35 32.5 Q 41 30.8 46.5 32.5" stroke="${stroke}" stroke-width="1.45" fill="none" stroke-linecap="round" />` +
                `<path d="M 57.5 31.8 Q 63 29.5 68.5 31.8" stroke="${stroke}" stroke-width="1.45" fill="none" stroke-linecap="round" />` +
                almondEye(41, 38, irisLeft, irisDarkLeft, Math.max(1.35, defaultPupilRx - 0.15), 1.4, -0.5) +
                almondEye(63, 38, irisRight, irisDarkRight, Math.max(1.35, defaultPupilRx - 0.15), 1.4, -0.5) +
                catNoseAndMouth('M 48.5 47.9 Q 52 49.3 55.5 47.6') +
                renderWhiskers(whiskerColor, whiskerOpacity) +
            '</g>' +

            // 3. Streaming: happy purring closed-eye arcs + smiling ω mouth
            '<g class="pet-face pet-face-streaming">' +
                renderCheeks(cheek) +
                `<path d="M 35.5 38.2 Q 41 33.2 46.5 38.2" stroke="${stroke}" stroke-width="2.0" fill="none" stroke-linecap="round" />` +
                `<path d="M 57.5 38.2 Q 63 33.2 68.5 38.2" stroke="${stroke}" stroke-width="2.0" fill="none" stroke-linecap="round" />` +
                catNoseAndMouth('M 46.8 47.4 Q 49.5 50.5 52 47.4 Q 54.5 50.5 57.2 47.4') +
                renderWhiskers(whiskerColor, Math.min(0.88, whiskerOpacity + 0.06)) +
            '</g>' +

            // 4. Working: focused narrowed predator cat eyes
            '<g class="pet-face pet-face-working">' +
                renderCheeks(cheek) +
                `<path d="M 34.5 34.2 L 47.2 36.2" stroke="${stroke}" stroke-width="1.7" fill="none" stroke-linecap="round" />` +
                `<path d="M 69.5 34.2 L 56.8 36.2" stroke="${stroke}" stroke-width="1.7" fill="none" stroke-linecap="round" />` +
                `<path d="M 35.5 38.5 Q 41 35.2 46.5 38.5 Q 41 42.2 35.5 38.5 Z" fill="${irisLeft}" stroke="${eyeOutline}" stroke-width="1.2" />` +
                `<ellipse cx="41" cy="38.5" rx="1.25" ry="2.7" fill="#090d16" />` +
                `<circle cx="39.8" cy="37.4" r="0.95" fill="#ffffff" />` +
                `<path d="M 57.5 38.5 Q 63 35.2 68.5 38.5 Q 63 42.2 57.5 38.5 Z" fill="${irisRight}" stroke="${eyeOutline}" stroke-width="1.2" />` +
                `<ellipse cx="63" cy="38.5" rx="1.25" ry="2.7" fill="#090d16" />` +
                `<circle cx="61.8" cy="37.4" r="0.95" fill="#ffffff" />` +
                catNoseAndMouth('M 48.2 48.1 L 55.8 48.1') +
                renderWhiskers(whiskerColor, whiskerOpacity) +
            '</g>' +

            // 5. Waiting: wide dilated pleading "Puss in Boots" cat eyes
            '<g class="pet-face pet-face-waiting">' +
                renderCheeks(cheek) +
                almondEye(41, 37.5, irisLeft, irisDarkLeft, 3.1, 0, -0.4) +
                almondEye(63, 37.5, irisRight, irisDarkRight, 3.1, 0, -0.4) +
                catNoseAndMouth('M 49.5 48.1 Q 52 50.6 54.5 48.1') +
                renderWhiskers(whiskerColor, whiskerOpacity) +
            '</g>' +

            // 6. Success: blissful happy ^ ^ squint
            '<g class="pet-face pet-face-success">' +
                renderCheeks(cheek) +
                `<path d="M 35.5 39.2 L 41 33.8 L 46.5 39.2" stroke="${stroke}" stroke-width="2.0" fill="none" stroke-linecap="round" stroke-linejoin="round" />` +
                `<path d="M 57.5 39.2 L 63 33.8 L 68.5 39.2" stroke="${stroke}" stroke-width="2.0" fill="none" stroke-linecap="round" stroke-linejoin="round" />` +
                catNoseAndMouth('M 46.6 47.2 Q 49.4 50.6 52 47.2 Q 54.6 50.6 57.4 47.2') +
                renderWhiskers(whiskerColor, Math.min(0.88, whiskerOpacity + 0.06)) +
            '</g>' +

            // 7. Error: startled > < cat squint + grumpy frown
            '<g class="pet-face pet-face-error">' +
                renderCheeks(cheek) +
                `<path d="M 35.5 34.5 L 45.5 38 L 35.5 41.5" stroke="${stroke}" stroke-width="2.0" fill="none" stroke-linecap="round" stroke-linejoin="round" />` +
                `<path d="M 68.5 34.5 L 58.5 38 L 68.5 41.5" stroke="${stroke}" stroke-width="2.0" fill="none" stroke-linecap="round" stroke-linejoin="round" />` +
                catNoseAndMouth('M 47.6 49.8 Q 52 46.8 56.4 49.8') +
                renderWhiskers(whiskerColor, Math.max(0.55, whiskerOpacity - 0.08)) +
            '</g>'
        );
    }

    /**
     * Shared anatomical sitting-cat silhouette:
     * - Ground shadow
     * - Sweeping S-curved tail (.pet-tail)
     * - Sitting haunches + chest ruff + front legs & paws (.pet-body)
     * - Feline head with cheek tufts + tilted pointed ears (.pet-ear-l / .pet-ear-r)
     */
    function renderSittingCatShell(cfg) {
        const coat = cfg.coat;
        const coatShade = cfg.coatShade;
        const earColor = cfg.earColor || coat;
        const earRimColor = cfg.earRimColor || null;
        const innerEar = cfg.innerEar;
        const pawColor = cfg.pawColor || coat;
        const toeStroke = cfg.toeStroke || 'rgba(15,23,42,0.28)';
        const earTipY = cfg.earTipY != null ? cfg.earTipY : 8.5;
        const earTipXOffset = cfg.earTipY != null && cfg.earTipY < 7 ? 20.5 : 22;
        const earTipRightX = 104 - earTipXOffset;
        const earRimAttr = earRimColor ? ` stroke="${earRimColor}" stroke-width="1.1" stroke-linejoin="round"` : '';
        const fluffy = !!cfg.fluffyCheeks;
        const haunchPath = fluffy
            ? 'M 29 95 C 24 80, 29 64, 40 55.5 L 64 55.5 C 75 64, 80 80, 75 95 C 72 100, 32 100, 29 95 Z'
            : 'M 31 95 C 26 81, 31 65, 41 56 L 63 56 C 73 65, 78 81, 73 95 C 70 100, 34 100, 31 95 Z';
        const headPath = fluffy
            ? 'M 26.2 41 C 24.5 31 31.5 20 52 20 C 72.5 20 79.5 31 77.8 41 C 79 45.8 74.8 51.2 69 53.5 C 62 56.8 42 56.8 35 53.5 C 29.2 51.2 25 45.8 26.2 41 Z'
            : 'M 27.5 41 C 25.5 31 32 20 52 20 C 72 20 78.5 31 76.5 41 C 77.5 45.5 73.5 50.5 68 53 C 62 56.5 42 56.5 36 53 C 30.5 50.5 26.5 45.5 27.5 41 Z';
        const tailExtra = cfg.tailExtra || '';
        const bodyMarkings = cfg.bodyMarkings || '';
        const headMarkings = cfg.headMarkings || '';
        const faceMarkup = cfg.faceMarkup;

        return (
            // Ground shadow
            '<ellipse cx="52" cy="103.5" rx="28" ry="4.4" fill="rgba(0,0,0,0.24)" />' +

            // Sweeping S-curved cat tail (behind haunches)
            '<g class="pet-tail">' +
                `<path d="M 68 92 C 88 92, 98 78, 92 60 C 88 49, 97 41, 100 48" stroke="${coat}" stroke-width="8.5" stroke-linecap="round" fill="none" />` +
                `<path d="M 69 92 C 87 91.5, 96.5 78, 91.5 62" stroke="${coatShade}" stroke-width="3" stroke-linecap="round" fill="none" opacity="0.35" />` +
                tailExtra +
            '</g>' +

            // Sitting cat body, haunches, chest ruff, front legs & paws
            '<g class="pet-body">' +
                // Sitting haunches & torso
                `<path d="${haunchPath}" fill="${coat}" />` +
                // Subtle hind-leg curves
                `<path d="M 31 89 Q 30 76 38 72" stroke="${coatShade}" stroke-width="1.6" fill="none" stroke-linecap="round" opacity="0.45" />` +
                `<path d="M 73 89 Q 74 76 66 72" stroke="${coatShade}" stroke-width="1.6" fill="none" stroke-linecap="round" opacity="0.45" />` +
                // Species-specific chest bib / tabby body stripes
                bodyMarkings +
                // Front legs
                `<path d="M 40 69 L 40 93 Q 40 96 44 96 Q 48.5 96 48.5 93 L 48.5 71" fill="${coat}" />` +
                `<path d="M 55.5 71 L 55.5 93 Q 55.5 96 60 96 Q 64 96 64 93 L 64 69" fill="${coat}" />` +
                // Subtle leg separation shadow
                `<line x1="52" y1="73" x2="52" y2="95" stroke="${coatShade}" stroke-width="1.3" opacity="0.42" stroke-linecap="round" />` +
                // Front paws
                `<ellipse cx="43.8" cy="96.5" rx="6.2" ry="4.0" fill="${pawColor}" />` +
                `<ellipse cx="60.2" cy="96.5" rx="6.2" ry="4.0" fill="${pawColor}" />` +
                // Toe lines on front paws
                `<path d="M 41.8 94.8 L 41.6 98.5 M 45.6 94.8 L 45.8 98.5" stroke="${toeStroke}" stroke-width="1.15" stroke-linecap="round" />` +
                `<path d="M 58.2 94.8 L 58.0 98.5 M 62.0 94.8 L 62.2 98.5" stroke="${toeStroke}" stroke-width="1.15" stroke-linecap="round" />` +

                // Left pointed cat ear
                '<g class="pet-ear-l">' +
                    `<path d="M 28.5 33 L ${earTipXOffset} ${earTipY + 1.5} Q ${earTipXOffset} ${earTipY - 2.5} ${earTipXOffset + 4.5} ${earTipY} L 42.5 22 Z" fill="${earColor}"${earRimAttr} />` +
                    `<path d="M 29.5 29.5 L ${earTipXOffset + 3} ${earTipY + 5} L 39 22 Z" fill="${innerEar}" opacity="0.82" />` +
                '</g>' +

                // Right pointed cat ear
                '<g class="pet-ear-r">' +
                    `<path d="M 75.5 33 L ${earTipRightX} ${earTipY + 1.5} Q ${earTipRightX} ${earTipY - 2.5} ${earTipRightX - 4.5} ${earTipY} L 61.5 22 Z" fill="${earColor}"${earRimAttr} />` +
                    `<path d="M 74.5 29.5 L ${earTipRightX - 3} ${earTipY + 5} L 65 22 Z" fill="${innerEar}" opacity="0.82" />` +
                '</g>' +

                // Feline head with cheek fluff & tapered chin
                `<path d="${headPath}" fill="${coat}" />` +
                // Subtle cheek-fluff tufts
                `<path d="M 27.2 41 L 24.2 43.4 L 28.0 46.2" fill="${coat}" />` +
                `<path d="M 76.8 41 L 79.8 43.4 L 76.0 46.2" fill="${coat}" />` +

                // Species-specific head markings (M-tabby, tuxedo muzzle, etc.)
                headMarkings +

                // Mood face layers
                faceMarkup +
            '</g>'
        );
    }

    const SPECIES = {
        kira: {
            id: 'kira',
            name: 'Kira',
            subtitle: 'Schwarze Katze',
            accent: '#a3e635',
            render() {
                return renderSittingCatShell({
                    coat: '#1a181c',
                    coatShade: '#09080c',
                    innerEar: '#5b434d',
                    pawColor: '#1a181c',
                    toeStroke: 'rgba(148,163,184,0.34)',
                    tailExtra:
                        // 100% solid black S-tail with subtle warm espresso fur highlight
                        '<path d="M 73 91 C 89 90, 96 77, 91 61" stroke="#2d2524" stroke-width="1.8" stroke-linecap="round" fill="none" opacity="0.55" />',
                    bodyMarkings:
                        // Crisp white chest medallion right below throat (Photos 3 & 6)
                        '<path d="M 45.5 60.5 Q 52 58.8 58.5 60.5 Q 60 66.5 52 69.5 Q 44 66.5 45.5 60.5 Z" fill="#f8fafc" />' +
                        '<path d="M 48 63 L 50 65.2 M 56 63 L 54 65.2" stroke="#e2e8f0" stroke-width="0.95" stroke-linecap="round" />',
                    headMarkings:
                        // Subtle warm espresso-black forehead sheen
                        '<ellipse cx="52" cy="27" rx="14" ry="4.5" fill="#2d2524" opacity="0.45" />',
                    faceMarkup: renderCatMoodFaces({
                        iris: '#edf296',
                        irisDark: '#9ca832',
                        eyeOutline: '#09090d',
                        stroke: '#d6d3d1',
                        nose: '#38353e',
                        noseHighlight: true,
                        cheek: '#fb7185',
                        whiskerColor: '#cbd5e1',
                        whiskerOpacity: 0.68,
                    }),
                });
            },
        },

        jule: {
            id: 'jule',
            name: 'Jule',
            subtitle: 'Schwarz-weiße Tuxedo',
            accent: '#38bdf8',
            render() {
                return renderSittingCatShell({
                    coat: '#1b191d',
                    coatShade: '#0a090d',
                    innerEar: '#9f6b7a',
                    pawColor: '#f8fafc',
                    toeStroke: 'rgba(100,116,139,0.45)',
                    tailExtra:
                        // Solid black S-tail (Photo 1: black tail with no white tip)
                        '<path d="M 73 91 C 89 90, 96 77, 91 61" stroke="#2c2930" stroke-width="1.7" stroke-linecap="round" fill="none" opacity="0.5" />',
                    bodyMarkings:
                        // Broad plush pure-white tuxedo chest bib & belly
                        '<path d="M 39.5 56 Q 52 54 64.5 56 Q 68.5 70 61.5 85 Q 52 90 42.5 85 Q 35.5 70 39.5 56 Z" fill="#f8fafc" />' +
                        // White front mittens/paws
                        '<path d="M 40 88.5 L 48.5 88.5 L 48.5 96 L 40 96 Z" fill="#f8fafc" />' +
                        '<path d="M 55.5 88.5 L 64 88.5 L 64 96 L 55.5 96 Z" fill="#f8fafc" />',
                    headMarkings:
                        // Smaller, crisp white muzzle & chin patch centered around nose/mouth (Photo 1)
                        '<path d="M 52 41.2 C 47.5 42.5, 41 44.8, 39.2 48.6 C 41.2 53.6, 46.5 56.0, 52 56.0 C 57.5 56.0, 62.8 53.6, 64.8 48.6 C 63 44.8, 56.5 42.5, 52 41.2 Z" fill="#f8fafc" />' +
                        // Dramatic white eyebrow whiskers arching up above the eyes (Photo 1)
                        '<path d="M 40.5 31.2 Q 36.5 23.5 31.5 22.5" stroke="#f8fafc" stroke-width="1.3" stroke-linecap="round" fill="none" opacity="0.92" />' +
                        '<path d="M 42.2 31.0 Q 39.5 25.0 36.2 23.8" stroke="#f8fafc" stroke-width="1.05" stroke-linecap="round" fill="none" opacity="0.82" />' +
                        '<path d="M 63.5 31.2 Q 67.5 23.5 72.5 22.5" stroke="#f8fafc" stroke-width="1.3" stroke-linecap="round" fill="none" opacity="0.92" />' +
                        '<path d="M 61.8 31.0 Q 64.5 25.0 67.8 23.8" stroke="#f8fafc" stroke-width="1.05" stroke-linecap="round" fill="none" opacity="0.82" />',
                    faceMarkup: renderCatMoodFaces({
                        iris: '#d4dc5c',
                        irisDark: '#7c8a24',
                        stroke: '#0f172a',
                        nose: '#f497b6',
                        cheek: '#fda4af',
                        whiskerColor: '#f8fafc',
                        whiskerOpacity: 0.85,
                    }),
                });
            },
        },

        luna: {
            id: 'luna',
            name: 'Luna',
            subtitle: 'Siam-Tabby',
            accent: '#3b82f6',
            render() {
                return renderSittingCatShell({
                    coat: '#ece3d4',
                    coatShade: '#cbbba8',
                    earColor: '#6b5f55',
                    earRimColor: '#3d352f',
                    earTipY: 4,
                    innerEar: '#e3d1c4',
                    pawColor: '#bfb0a0',
                    toeStroke: 'rgba(63,55,48,0.45)',
                    tailExtra:
                        // Lynx-point ringed taupe-striped S-tail with dark tip
                        '<path d="M 78 88 L 83 82.5 M 87.5 80 L 94 76.5 M 91 69 L 96 66.5 M 91 58 L 95.5 56" stroke="#4f443b" stroke-width="3.2" stroke-linecap="round" fill="none" opacity="0.88" />' +
                        '<path d="M 96 45 C 98.5 43, 100.5 45.8, 99.6 49" stroke="#4f443b" stroke-width="7.8" stroke-linecap="round" fill="none" />',
                    bodyMarkings:
                        // Plush creamy-white chest ruff
                        '<path d="M 41.5 57 Q 52 62.5 62.5 57 Q 63.5 72.5 52 78 Q 40.5 72.5 41.5 57 Z" fill="#f6f0e7" />' +
                        // Clearly striped taupe-brown front legs down to paws (Photos 4 & 5)
                        '<path d="M 40.3 73 L 48.2 73 M 40.3 78 L 48.2 78 M 40.3 83 L 48.2 83 M 40.3 88 L 48.2 88 M 40.5 92.5 L 48 92.5" stroke="#5c4f44" stroke-width="1.85" stroke-linecap="round" opacity="0.82" />' +
                        '<path d="M 55.8 73 L 63.7 73 M 55.8 78 L 63.7 78 M 55.8 83 L 63.7 83 M 55.8 88 L 63.7 88 M 56 92.5 L 63.5 92.5" stroke="#5c4f44" stroke-width="1.85" stroke-linecap="round" opacity="0.82" />' +
                        // Soft haunch tabby bands
                        '<path d="M 32 74 Q 37 73 39 76.5 M 31 82 Q 36 81 39 84.5" stroke="#7d6e60" stroke-width="1.9" stroke-linecap="round" fill="none" opacity="0.65" />' +
                        '<path d="M 72 74 Q 67 73 65 76.5 M 73 82 Q 68 81 65 84.5" stroke="#7d6e60" stroke-width="1.9" stroke-linecap="round" fill="none" opacity="0.65" />',
                    headMarkings:
                        // Lynx-point taupe forehead mask + vertical tabby M stripes
                        '<ellipse cx="52" cy="33.5" rx="20" ry="11.5" fill="#d9ccbc" opacity="0.72" />' +
                        '<path d="M 44.5 29.5 L 47.8 23.5 L 52 28.5 L 56.2 23.5 L 59.5 29.5" stroke="#3f3730" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round" />' +
                        '<line x1="52" y1="21.5" x2="52" y2="27.5" stroke="#3f3730" stroke-width="1.5" stroke-linecap="round" />' +
                        // Warm toasted-tan nose bridge (Photos 4 & 5)
                        '<path d="M 49.6 35.5 L 54.4 35.5 L 53.6 43.2 L 50.4 43.2 Z" fill="#b59679" opacity="0.78" />' +
                        // Bold twin dark cheek stripes sweeping back from eye corners
                        '<path d="M 28.5 38.2 L 35.8 39.6 M 28 42.6 L 35.5 43.0" stroke="#453c34" stroke-width="1.55" stroke-linecap="round" opacity="0.85" />' +
                        '<path d="M 75.5 38.2 L 68.2 39.6 M 76 42.6 L 68.5 43.0" stroke="#453c34" stroke-width="1.55" stroke-linecap="round" opacity="0.85" />',
                    faceMarkup: renderCatMoodFaces({
                        iris: '#6093cc',
                        irisDark: '#264d80',
                        eyeOutline: '#2a221d',
                        stroke: '#2a221d',
                        pupilRx: 2.15,
                        nose: '#c47d70',
                        noseOutline: '#332a24',
                        cheek: '#fda4af',
                        muzzlePad: '#faf6f0',
                        whiskerColor: '#ffffff',
                        whiskerOpacity: 0.85,
                        freckles: true,
                    }),
                });
            },
        },

        darcy: {
            id: 'darcy',
            name: 'Darcy',
            subtitle: 'Braun-grauer Tiger',
            accent: '#f59e0b',
            render() {
                return renderSittingCatShell({
                    coat: '#635241',
                    coatShade: '#362b21',
                    innerEar: '#c8b398',
                    pawColor: '#f8fafc',
                    toeStroke: 'rgba(100,116,139,0.42)',
                    fluffyCheeks: true,
                    tailExtra:
                        // Bold dark charcoal tabby tail rings & black tail tip
                        '<path d="M 78 88 L 83 82 M 88 79 L 94 76 M 91 68 L 96 66 M 91 57 L 95 55" stroke="#221b15" stroke-width="3.5" stroke-linecap="round" fill="none" />' +
                        '<path d="M 96.5 45.2 C 98.8 43.2, 100.5 46, 99.6 49.2" stroke="#1c1611" stroke-width="7.6" stroke-linecap="round" fill="none" />',
                    bodyMarkings:
                        // Large, super fluffy pure-white triangular chest bib (Photo 7)
                        '<path d="M 39 56 Q 52 54.5 65 56 Q 68.5 70 60.5 84 Q 52 88.5 43.5 84 Q 35.5 70 39 56 Z" fill="#f8fafc" />' +
                        // Bold charcoal-black mackerel tabby stripes on flanks & front legs
                        '<path d="M 30 71 Q 36 70 39 74.5 M 29 79.5 Q 35.5 78.5 39 83" stroke="#221b15" stroke-width="2.4" stroke-linecap="round" fill="none" />' +
                        '<path d="M 74 71 Q 68 70 65 74.5 M 75 79.5 Q 68.5 78.5 65 83" stroke="#221b15" stroke-width="2.4" stroke-linecap="round" fill="none" />' +
                        '<path d="M 40.3 75.5 L 48.2 75.5 M 40.3 81.5 L 48.2 81.5 M 55.8 75.5 L 63.7 75.5 M 55.8 81.5 L 63.7 81.5" stroke="#221b15" stroke-width="2.1" stroke-linecap="round" />' +
                        // Crisp pure-white front paw socks/mittens
                        '<path d="M 40 89 L 48.5 89 L 48.5 96 L 40 96 Z" fill="#f8fafc" />' +
                        '<path d="M 55.5 89 L 64 89 L 64 96 L 55.5 96 Z" fill="#f8fafc" />',
                    headMarkings:
                        // Bold charcoal tabby forehead "M" + cheek stripes
                        '<path d="M 43.5 29.5 L 47.5 23.5 L 52 28.5 L 56.5 23.5 L 60.5 29.5" stroke="#221b15" stroke-width="2.1" fill="none" stroke-linecap="round" stroke-linejoin="round" />' +
                        '<line x1="52" y1="21.5" x2="52" y2="27.5" stroke="#221b15" stroke-width="1.85" stroke-linecap="round" />' +
                        '<path d="M 27.5 38.5 L 35.2 40 M 27 42.8 L 35 43.2" stroke="#221b15" stroke-width="1.75" stroke-linecap="round" />' +
                        '<path d="M 76.5 38.5 L 68.8 40 M 77 42.8 L 69 43.2" stroke="#221b15" stroke-width="1.75" stroke-linecap="round" />' +
                        // Warm golden-ochre nose bridge & left-muzzle warmth (Photo 7)
                        '<path d="M 49.2 35.5 L 53.8 35.5 L 52.8 43.4 L 48.8 43.4 Z" fill="#9e7e56" opacity="0.72" />' +
                        // Asymmetrical white patch on viewer's right muzzle/nose side + small white chin tuck (Photo 7)
                        '<path d="M 52.8 41.2 Q 61.5 41.8 66.2 47.2 Q 65.2 54.8 54.5 55.6 Q 51.5 55.6 51.5 52.2 Z" fill="#f8fafc" />' +
                        '<path d="M 47.5 51.5 Q 52 55.8 56.5 54.5 Q 52 56.4 47.5 54.2 Z" fill="#f8fafc" />',
                    faceMarkup: renderCatMoodFaces({
                        iris: '#c9de84',
                        irisDark: '#6b8032',
                        irisRight: '#a9d8b5',
                        irisDarkRight: '#4f7d5b',
                        eyeOutline: '#1c1611',
                        stroke: '#1c1611',
                        nose: '#8e4b3f',
                        noseOutline: '#261b15',
                        cheek: '#fb7185',
                        muzzlePadLeft: '#a6845c',
                        muzzlePadRight: '#f8fafc',
                        whiskerColor: '#f8fafc',
                        whiskerOpacity: 0.82,
                    }),
                });
            },
        },
    };

    function getSpecies(id) {
        const key = String(id || '').trim().toLowerCase();
        return SPECIES[key] || SPECIES.kira;
    }

    function renderSvg(speciesId, opts) {
        const spec = getSpecies(speciesId);
        const options = opts || {};
        const extraClass = options.className ? ` ${options.className}` : '';
        const label = options.label || `${spec.name} (${spec.subtitle})`;
        return (
            `<svg class="pet-svg pet-species-${spec.id}${extraClass}" viewBox="0 0 112 112" ` +
            `role="img" aria-label="${label}" xmlns="http://www.w3.org/2000/svg">` +
            spec.render() +
            '</svg>'
        );
    }

    function applyToDom(doc, opts) {
        const options = opts || {};
        const mood = normalizeMood(options.mood);
        const cfg = MOODS[mood] || MOODS.idle;
        const statusText = formatStatusLabel(mood, options.detailText);

        if (doc && typeof doc.getElementById === 'function') {
            const container = doc.getElementById('desktop-pet-container');
            if (container && typeof container.setAttribute === 'function') {
                container.setAttribute('data-pet-mood', mood);
                container.setAttribute('data-pet-running', cfg.isRunning ? 'true' : 'false');
                if (options.species) {
                    const spec = getSpecies(options.species);
                    container.setAttribute('data-pet-species', spec.id);
                }
            }

            const dot = doc.getElementById('pet-mood-dot');
            if (dot && dot.classList && typeof dot.classList.toggle === 'function') {
                dot.classList.toggle('pet-mood-dot-live', !!cfg.isRunning);
            }

            const pill = doc.getElementById('pet-status-pill');
            if (pill) {
                pill.textContent = statusText;
            }

            const fx = doc.getElementById('pet-fx-badge');
            if (fx) {
                fx.textContent = cfg.fx || '';
                if (fx.style) {
                    fx.style.display = cfg.fx ? 'flex' : 'none';
                }
            }
        }

        return {
            mood,
            isRunning: !!cfg.isRunning,
            statusText,
            fx: cfg.fx || '',
        };
    }

    global.HermesPetMascot = {
        SPECIES,
        MOODS,
        normalizeMood,
        shouldShowSpeechBubble,
        formatStatusLabel,
        getSpecies,
        renderSvg,
        applyToDom,
    };
})(typeof window !== 'undefined' ? window : globalThis);
