// Timeline-Rail + Scroll-to-Bottom-Pfeil ganz unten an der Chat-Scrollleiste
(function () {
    let _scrollBound = false;
    let _scrollBtn = null;

    function ensureScrollBottomControl(chatArea) {
        if (!chatArea) return null;
        const host = document.getElementById('chat-split-container') || chatArea.parentElement;
        if (!host) return null;
        if (!_scrollBtn || !host.contains(_scrollBtn)) {
            _scrollBtn = document.getElementById('hermes-scroll-bottom-btn');
            if (!_scrollBtn) {
                _scrollBtn = document.createElement('button');
                _scrollBtn.id = 'hermes-scroll-bottom-btn';
                _scrollBtn.type = 'button';
                _scrollBtn.className = 'h-scroll-bottom-btn';
                _scrollBtn.textContent = '↓';
                _scrollBtn.title = 'Nach unten zu aktuellen Nachrichten scrollen';
                _scrollBtn.setAttribute('aria-label', 'Nach unten zu aktuellen Nachrichten scrollen');
                _scrollBtn.addEventListener('click', () => {
                    const area = document.getElementById('chat-messages');
                    if (!area) return;
                    area.scrollTo({ top: area.scrollHeight, behavior: 'smooth' });
                    _scrollBtn.classList.remove('has-new');
                });
                host.appendChild(_scrollBtn);
            }
        }
        if (!_scrollBound) {
            _scrollBound = true;
            chatArea.addEventListener('scroll', () => updateScrollBottomButton(false), { passive: true });
            window.addEventListener('resize', () => updateScrollBottomButton(false), { passive: true });
        }
        return _scrollBtn;
    }

    function updateScrollBottomButton(markNew) {
        const chatArea = document.getElementById('chat-messages');
        if (!chatArea) return;
        const btn = ensureScrollBottomControl(chatArea);
        if (!btn) return;
        const distFromBottom = chatArea.scrollHeight - chatArea.scrollTop - chatArea.clientHeight;
        const isLongHistory = chatArea.scrollHeight > chatArea.clientHeight + 160;
        if (isLongHistory && distFromBottom > 120) {
            btn.classList.add('is-visible');
            if (markNew) btn.classList.add('has-new');
        } else if (distFromBottom <= 80 || !isLongHistory) {
            btn.classList.remove('is-visible', 'has-new');
        }
    }

    function updateTimelineRail(messages) {
        const chatArea = document.getElementById('chat-messages');
        if (!chatArea) return;
        ensureScrollBottomControl(chatArea);
        let rail = document.getElementById('hermes-timeline-rail');
        if (!rail) {
            rail = document.createElement('div');
            rail.id = 'hermes-timeline-rail';
            rail.className = 'h-timeline-rail';
            chatArea.parentElement?.appendChild(rail);
        }
        const list = Array.isArray(messages) ? messages : [];
        if (list.length < 3) {
            rail.style.display = 'none';
            updateScrollBottomButton(false);
            return;
        }
        rail.style.display = 'flex';
        rail.innerHTML = '';
        const msgEls = chatArea.querySelectorAll('.msg-bubble');
        list.forEach((m, idx) => {
            const dot = document.createElement('button');
            dot.type = 'button';
            const isUser = m.role === 'user';
            dot.className = `h-timeline-dot ${isUser ? 'is-user' : 'is-assistant'}`;
            const preview = String(m.text || '').replace(/\s+/g, ' ').trim().slice(0, 60);
            dot.title = `${isUser ? 'Du' : 'Hermes'} (#${idx + 1}): ${preview || '…'}`;
            dot.addEventListener('click', () => {
                const target = msgEls[idx];
                if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            });
            rail.appendChild(dot);
        });
        updateScrollBottomButton(true);
    }

    if (typeof document !== 'undefined') {
        const init = () => {
            const area = document.getElementById('chat-messages');
            if (area) {
                ensureScrollBottomControl(area);
                updateScrollBottomButton(false);
            }
        };
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', init);
        } else {
            init();
        }
    }

    window.HermesTimeline = { updateTimelineRail, updateScrollBottomButton };
})();
