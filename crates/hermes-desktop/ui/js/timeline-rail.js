// Timeline-Rail (inspiriert von apps/desktop/src/components/assistant-ui/thread/timeline-rail.tsx)
(function () {
    function updateTimelineRail(messages) {
        const chatArea = document.getElementById('chat-messages');
        if (!chatArea) return;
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
    }

    window.HermesTimeline = { updateTimelineRail };
})();
