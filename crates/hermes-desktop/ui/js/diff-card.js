// Unified Diff Renderer & ChangedFilesCard (inspiriert von apps/desktop/src/components/chat/syntax-diff.tsx & changed-files-card.tsx)
(function () {
    function esc(s) {
        return String(s ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/`/g, '&#96;');
    }

    function countDiffStats(diffText) {
        let added = 0;
        let removed = 0;
        const lines = String(diffText || '').split('\n');
        for (const line of lines) {
            if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff --git')) continue;
            if (line.startsWith('+')) added++;
            else if (line.startsWith('-')) removed++;
        }
        return { added, removed };
    }

    function renderDiffLinesHtml(diffText) {
        const lines = String(diffText || '').split('\n');
        return lines.map((line) => {
            let cls = 'h-diff-ctx';
            if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff --git')) {
                cls = 'h-diff-meta';
            } else if (line.startsWith('@@')) {
                cls = 'h-diff-hunk';
            } else if (line.startsWith('+')) {
                cls = 'h-diff-add';
            } else if (line.startsWith('-')) {
                cls = 'h-diff-del';
            }
            return `<div class="h-diff-line ${cls}">${esc(line) || '&nbsp;'}</div>`;
        }).join('');
    }

    function extractFileChanges(msg) {
        const changes = [];
        const seen = new Set();

        // 1. Aus Tool-Calls (write_file, edit_file, patch_file, create_file, delete_file)
        if (Array.isArray(msg.toolCalls)) {
            for (const tc of msg.toolCalls) {
                const name = String(tc.name || tc.tool || '').toLowerCase();
                if (!/(write_file|edit_file|patch_file|create_file|delete_file|replace_file)/.test(name)) continue;
                let path = '';
                let diffText = '';
                try {
                    const args = typeof tc.args === 'string' ? JSON.parse(tc.args) : (tc.args || tc.input || {});
                    path = args.path || args.file_path || args.Path || args.target_file || '';
                    if (args.diff || args.patch) {
                        diffText = String(args.diff || args.patch);
                    } else if (args.old_text != null && args.new_text != null) {
                        const oldL = String(args.old_text).split('\n').map(l => '-' + l).join('\n');
                        const newL = String(args.new_text).split('\n').map(l => '+' + l).join('\n');
                        diffText = oldL + '\n' + newL;
                    } else if (args.Target != null && args.Replacement != null) {
                        const oldL = String(args.Target).split('\n').map(l => '-' + l).join('\n');
                        const newL = String(args.Replacement).split('\n').map(l => '+' + l).join('\n');
                        diffText = oldL + '\n' + newL;
                    }
                } catch (_) {}
                if (path && !seen.has(path + ':' + name)) {
                    seen.add(path + ':' + name);
                    const stats = countDiffStats(diffText);
                    changes.push({ path, action: name, diffText, added: stats.added, removed: stats.removed });
                }
            }
        }

        // 2. Aus ```diff / ```patch Codeblöcken im Assistant-Text
        const text = String(msg.text || '');
        const diffBlockRe = /```(?:diff|patch)\s*\n([\s\S]*?)```/g;
        let m;
        let idx = 0;
        while ((m = diffBlockRe.exec(text)) !== null) {
            idx++;
            const block = m[1];
            const fileMatch = block.match(/^(?:\+\+\+|---)\s+(?:[ab]\/)?([^\s\n]+)/m);
            const path = fileMatch ? fileMatch[1] : `diff-${idx}.patch`;
            if (!seen.has(path + ':diff')) {
                seen.add(path + ':diff');
                const stats = countDiffStats(block);
                changes.push({ path, action: 'diff', diffText: block, added: stats.added, removed: stats.removed });
            }
        }
        return changes;
    }

    function buildChangedFilesCard(msg) {
        const changes = extractFileChanges(msg);
        if (changes.length === 0) return '';
        const totalAdd = changes.reduce((s, c) => s + c.added, 0);
        const totalDel = changes.reduce((s, c) => s + c.removed, 0);
        const rows = changes.map((c) => {
            const badge = (c.added || c.removed)
                ? `<span class="h-diff-stats"><span class="h-stat-add">+${c.added}</span> <span class="h-stat-del">-${c.removed}</span></span>`
                : `<span class="h-diff-action">${esc(c.action)}</span>`;
            const body = c.diffText
                ? `<div class="h-diff-code">${renderDiffLinesHtml(c.diffText)}</div>`
                : '';
            return `<details class="h-changed-file">
                <summary class="h-changed-file-summary">
                    <span class="h-changed-file-path">📄 ${esc(c.path)}</span>
                    ${badge}
                </summary>
                ${body}
            </details>`;
        }).join('');

        return `<div class="h-changed-files-card">
            <div class="h-changed-files-header">
                <span>📝 ${changes.length} geänderte Datei${changes.length === 1 ? '' : 'en'}</span>
                ${(totalAdd || totalDel) ? `<span class="h-diff-stats"><span class="h-stat-add">+${totalAdd}</span> <span class="h-stat-del">-${totalDel}</span></span>` : ''}
            </div>
            <div class="h-changed-files-list">${rows}</div>
        </div>`;
    }

    window.HermesDiff = {
        countDiffStats,
        renderDiffLinesHtml,
        extractFileChanges,
        buildChangedFilesCard
    };
})();
