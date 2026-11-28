// Ergänzt THEMES non-destruktiv um die Original-Presets (nous, nous-alt) aus @hermes/shared/theme-presets.ts
(function () {
    if (typeof window === 'undefined') return;
    window.addEventListener('DOMContentLoaded', () => {
        if (typeof THEMES === 'object' && THEMES) {
            if (!THEMES.nous) {
                THEMES.nous = {
                    name: 'Nous Dark (Original)',
                    desc: 'Das originale Nous-Research-Design mit tiefem Schiefer und elektrischem Blau.',
                    vars: {
                        '--bg-main': '#0b0e14',
                        '--bg-sidebar': '#0f131b',
                        '--bg-card': '#161b26',
                        '--bg-input': '#0d1017',
                        '--border': '#252d3d',
                        '--accent': '#3b82f6',
                        '--accent-hover': '#2563eb',
                        '--accent-dim': 'rgba(59, 130, 246, 0.16)',
                        '--text-primary': '#f1f5f9',
                        '--text-secondary': '#94a3b8',
                        '--midground': '#3b82f6',
                        '--composer-ring': '#3b82f6'
                    }
                };
            }
            if (!THEMES['nous-alt']) {
                THEMES['nous-alt'] = {
                    name: 'Nous Alt Cobalt (Original)',
                    desc: 'First-Party Kobalt-Blau (#0053FD / #1540B1) aus dem Original-Hermes.',
                    vars: {
                        '--bg-main': '#090d16',
                        '--bg-sidebar': '#0d1424',
                        '--bg-card': '#131d33',
                        '--bg-input': '#070b12',
                        '--border': '#1e2e4f',
                        '--accent': '#0053FD',
                        '--accent-hover': '#1540B1',
                        '--accent-dim': 'rgba(0, 83, 253, 0.18)',
                        '--text-primary': '#f8fafc',
                        '--text-secondary': '#93a8cf',
                        '--midground': '#0053FD',
                        '--composer-ring': '#0053FD'
                    }
                };
            }
        }
    });
})();
