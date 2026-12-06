// Draggable Desktop Pet Controller with Viewport Clamping, Quadrant Bubble Placement & Persistence
// Mirrors Original components/pet/floating-pet.tsx (Pointer Capture drag, resize reclamp, upright bubble)
(function (global) {
    'use strict';

    const STORAGE_KEY = 'hermes.pet.position';
    const DRAG_THRESHOLD_PX = 5;
    const EDGE_MARGIN_PX = 8;
    const BOTTOM_STATUSBAR_RESERVE_PX = 34;

    let dragState = null;
    let suppressNextClick = false;
    let currentPos = null; // { x, y } once positioned; null = default bottom-right anchor
    let initialized = false;
    let saveConfigTimer = null;

    function getContainer() {
        return typeof document !== 'undefined' ? document.getElementById('desktop-pet-container') : null;
    }

    function getBubble() {
        return typeof document !== 'undefined' ? document.getElementById('pet-speech-bubble') : null;
    }

    function getBubbleTail() {
        return typeof document !== 'undefined' ? document.getElementById('pet-speech-tail') : null;
    }

    function clampPoint(x, y, rectW, rectH) {
        const vw = Math.max(320, global.innerWidth || 1024);
        const vh = Math.max(240, global.innerHeight || 768);
        const w = Math.max(40, rectW || 96);
        const h = Math.max(40, rectH || 110);
        const maxX = Math.max(EDGE_MARGIN_PX, vw - w - EDGE_MARGIN_PX);
        const maxY = Math.max(EDGE_MARGIN_PX, vh - h - BOTTOM_STATUSBAR_RESERVE_PX);
        return {
            x: Math.round(Math.min(maxX, Math.max(EDGE_MARGIN_PX, x))),
            y: Math.round(Math.min(maxY, Math.max(EDGE_MARGIN_PX, y)))
        };
    }

    function updateSettingsReadout() {
        if (typeof document === 'undefined') return;
        const lbl = document.getElementById('pet-position-readout');
        if (!lbl) return;
        if (currentPos) {
            lbl.textContent = `Frei platziert (${currentPos.x}px, ${currentPos.y}px)`;
        } else {
            lbl.textContent = 'Standard-Position (unten rechts)';
        }
    }

    function updateBubblePlacement() {
        const el = getContainer();
        const bubble = getBubble();
        if (!el || !bubble) return;
        const rect = el.getBoundingClientRect();
        if (!rect || (rect.width === 0 && rect.height === 0)) return;

        const tail = getBubbleTail();
        const vw = global.innerWidth || 1024;
        const centerX = rect.left + rect.width / 2;
        const nearLeft = centerX < vw / 2;
        const nearTop = rect.top < 115;

        if (nearLeft) {
            bubble.style.left = '0';
            bubble.style.right = 'auto';
            if (tail) {
                tail.style.left = '22px';
                tail.style.right = 'auto';
            }
        } else {
            bubble.style.right = '0';
            bubble.style.left = 'auto';
            if (tail) {
                tail.style.right = '22px';
                tail.style.left = 'auto';
            }
        }

        if (nearTop) {
            bubble.style.top = 'calc(100% + 10px)';
            bubble.style.bottom = 'auto';
            if (tail) {
                tail.style.top = '-6px';
                tail.style.bottom = 'auto';
                tail.style.borderTop = 'none';
                tail.style.borderBottom = '6px solid var(--accent)';
            }
        } else {
            bubble.style.bottom = 'calc(100% + 8px)';
            bubble.style.top = 'auto';
            if (tail) {
                tail.style.bottom = '-6px';
                tail.style.top = 'auto';
                tail.style.borderBottom = 'none';
                tail.style.borderTop = '6px solid var(--accent)';
            }
        }
    }

    function applyDomPosition(point) {
        const el = getContainer();
        if (!el || !point) return;
        el.classList.add('pet-positioned');
        el.style.right = 'auto';
        el.style.bottom = 'auto';
        el.style.left = `${point.x}px`;
        el.style.top = `${point.y}px`;
        el.style.transformOrigin = 'top left';
        currentPos = { x: point.x, y: point.y };
        updateBubblePlacement();
        updateSettingsReadout();
    }

    function persistPosition(point, persistDb) {
        const payload = point ? JSON.stringify({ x: point.x, y: point.y }) : '';
        try {
            if (point) localStorage.setItem(STORAGE_KEY, payload);
            else localStorage.removeItem(STORAGE_KEY);
        } catch {}

        if (persistDb !== false && typeof global.saveConfigField === 'function') {
            if (saveConfigTimer) clearTimeout(saveConfigTimer);
            saveConfigTimer = setTimeout(() => {
                global.saveConfigField('pet.position', payload, { silent: true });
            }, 220);
        }
    }

    function parsePositionString(raw) {
        if (!raw) return null;
        if (typeof raw === 'object' && Number.isFinite(raw.x) && Number.isFinite(raw.y)) {
            return { x: raw.x, y: raw.y };
        }
        const s = String(raw).trim();
        if (!s) return null;
        try {
            const parsed = JSON.parse(s);
            if (parsed && Number.isFinite(Number(parsed.x)) && Number.isFinite(Number(parsed.y))) {
                return { x: Number(parsed.x), y: Number(parsed.y) };
            }
        } catch {}
        return null;
    }

    function reclampCurrent() {
        const el = getContainer();
        if (!el || !currentPos || el.style.display === 'none') {
            updateBubblePlacement();
            return;
        }
        const rect = el.getBoundingClientRect();
        const clamped = clampPoint(currentPos.x, currentPos.y, rect.width, rect.height);
        if (clamped.x !== currentPos.x || clamped.y !== currentPos.y) {
            applyDomPosition(clamped);
            persistPosition(clamped, false);
        } else {
            updateBubblePlacement();
        }
    }

    function restoreFromConfig(configVal) {
        const el = getContainer();
        if (!el) return false;
        let pt = parsePositionString(configVal);
        if (!pt) {
            try { pt = parsePositionString(localStorage.getItem(STORAGE_KEY)); } catch {}
        }
        if (!pt) return false;

        // Apply temporarily to measure scaled rect, then clamp cleanly inside current viewport
        applyDomPosition(pt);
        const rect = el.getBoundingClientRect();
        const clamped = clampPoint(pt.x, pt.y, rect.width, rect.height);
        applyDomPosition(clamped);
        return true;
    }

    function reset() {
        const el = getContainer();
        currentPos = null;
        suppressNextClick = false;
        if (el) {
            el.classList.remove('pet-positioned');
            el.style.left = '';
            el.style.top = '';
            el.style.right = '24px';
            el.style.bottom = '36px';
            el.style.transformOrigin = 'bottom right';
            el.style.cursor = 'grab';
        }
        persistPosition(null, true);
        updateBubblePlacement();
        updateSettingsReadout();
        if (typeof global.showButterbarNotice === 'function') {
            global.showButterbarNotice('📍 Begleiter-Position auf Standard (unten rechts) zurückgesetzt.');
        }
    }

    function onPointerDown(e) {
        if (e.button !== undefined && e.button !== 0) return;
        const target = e.target;
        if (target && target.closest && target.closest('button, a, input, select')) {
            return;
        }
        const el = getContainer();
        if (!el) return;
        const rect = el.getBoundingClientRect();
        dragState = {
            pointerId: e.pointerId,
            startX: e.clientX,
            startY: e.clientY,
            offsetX: e.clientX - rect.left,
            offsetY: e.clientY - rect.top,
            rectW: rect.width,
            rectH: rect.height,
            moved: false,
            lastPoint: { x: Math.round(rect.left), y: Math.round(rect.top) }
        };
        el.style.cursor = 'grabbing';
    }

    function onPointerMove(e) {
        if (!dragState) return;
        if (dragState.pointerId !== undefined && e.pointerId !== undefined && e.pointerId !== dragState.pointerId) return;
        const el = getContainer();
        if (!el) return;

        const dx = e.clientX - dragState.startX;
        const dy = e.clientY - dragState.startY;
        if (!dragState.moved && Math.hypot(dx, dy) > DRAG_THRESHOLD_PX) {
            dragState.moved = true;
            el.classList.add('pet-dragging');
            if (typeof el.setPointerCapture === 'function' && dragState.pointerId !== undefined) {
                try { el.setPointerCapture(dragState.pointerId); } catch {}
            }
        }
        if (!dragState.moved) return;

        const next = clampPoint(
            e.clientX - dragState.offsetX,
            e.clientY - dragState.offsetY,
            dragState.rectW,
            dragState.rectH
        );
        dragState.lastPoint = next;
        applyDomPosition(next);
    }

    function finishDrag(e) {
        if (!dragState) return;
        const el = getContainer();
        const moved = dragState.moved;
        const committed = dragState.lastPoint;
        if (el) {
            el.style.cursor = 'grab';
            el.classList.remove('pet-dragging');
            if (typeof el.releasePointerCapture === 'function' && dragState.pointerId !== undefined) {
                try { el.releasePointerCapture(dragState.pointerId); } catch {}
            }
        }
        dragState = null;

        if (moved) {
            suppressNextClick = true;
            setTimeout(() => { suppressNextClick = false; }, 120);
            applyDomPosition(committed);
            persistPosition(committed, true);
        }
    }

    function init() {
        const el = getContainer();
        if (!el) return;
        if (!initialized) {
            initialized = true;
            el.style.touchAction = 'none';
            el.style.cursor = 'grab';
            el.addEventListener('pointerdown', onPointerDown);
            el.addEventListener('pointermove', onPointerMove);
            el.addEventListener('pointerup', finishDrag);
            el.addEventListener('pointercancel', finishDrag);
            el.addEventListener('lostpointercapture', finishDrag);
            el.addEventListener('click', (e) => {
                if (suppressNextClick) {
                    suppressNextClick = false;
                    e.stopPropagation();
                    e.preventDefault();
                }
            }, true);
            if (typeof global.addEventListener === 'function') {
                global.addEventListener('resize', reclampCurrent);
            }
        }

        // Restore localStorage position immediately if present (SQLite config will also call restoreFromConfig when loaded)
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            if (raw && !currentPos) {
                restoreFromConfig(raw);
            }
        } catch {}
        reclampCurrent();
        updateSettingsReadout();
    }

    global.HermesPetDrag = {
        init,
        reset,
        reclamp: reclampCurrent,
        restoreFromConfig,
        updateBubblePlacement,
        updateSettingsReadout,
        getPosition: () => (currentPos ? { positioned: true, x: currentPos.x, y: currentPos.y } : null)
    };

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', init);
        } else {
            init();
        }
    }
})(typeof window !== 'undefined' ? window : globalThis);
