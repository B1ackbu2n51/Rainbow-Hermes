// ============================================================================
// Hermes Desktop — Modular Artifacts Gallery & Live Right-Rail Preview Engine
// ============================================================================
(function () {
    'use strict';

    const state = {
        registry: [],       // { id, key, title, kind, lang, code, sourceUrl, version, timestamp }
        versionsByKey: {},  // key -> [entryId, ...]
        activeId: null,
        viewMode: 'rendered', // 'rendered' | 'source'
        remoteUrl: null,
        localError: null,
        snapshotTimer: null,
        lastFileRead: null, // { path, content, mtime_ms }
        sandboxDrawerOpen: false,
    };

    function esc(s) {
        return String(s ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/`/g, '&#96;');
    }

    const stagedHtmlUrlCache = new Map();

    // Stages artifact HTML via Gateway `/api/artifacts/preview-stage` so `<iframe sandbox="allow-scripts">`
    // runs under its own isolated opaque-origin CSP (inline Canvas/Voxel-Cat/Chart scripts work while
    // parent Desktop UI keeps strict `script-src 'self'` without `'unsafe-inline'`, and iframe stays
    // opaque `null`-origin with `connect-src 'none'`).
    function hashPreviewHtmlKey(str) {
        let h1 = 0x811c9dc5;
        let h2 = 5381;
        for (let i = 0; i < str.length; i++) {
            const c = str.charCodeAt(i);
            h1 ^= c;
            h1 = Math.imul(h1, 0x01000193) >>> 0;
            h2 = (((h2 << 5) + h2) ^ c) >>> 0;
        }
        return `${str.length}:${h1.toString(16)}:${h2.toString(16)}`;
    }

    async function mountSandboxedHtmlFrame(ifr, rawHtml) {
        if (!ifr) return;
        const html = String(rawHtml || '');
        const key = hashPreviewHtmlKey(html);
        const cachedUrl = stagedHtmlUrlCache.get(key);
        if (cachedUrl) {
            ifr.removeAttribute('srcdoc');
            ifr.src = cachedUrl;
            return;
        }
        if (typeof fetch === 'function') {
            try {
                const base = typeof API_BASE === 'string' ? API_BASE : '';
                const res = await fetch(`${base}/api/artifacts/preview-stage`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ content: html }),
                });
                if (res && res.ok) {
                    const data = await res.json().catch(() => null);
                    if (data && data.ok && data.url) {
                        const finalUrl = `${base}${data.url}`;
                        if (stagedHtmlUrlCache.size > 24) {
                            const firstKey = stagedHtmlUrlCache.keys().next().value;
                            if (firstKey !== undefined) stagedHtmlUrlCache.delete(firstKey);
                        }
                        stagedHtmlUrlCache.set(key, finalUrl);
                        ifr.removeAttribute('srcdoc');
                        ifr.src = finalUrl;
                        return;
                    }
                }
            } catch (_) {}
        }
        // Fallback for offline/unit-test environments without a live Gateway server
        ifr.srcdoc = html;
    }

    function detectKind(lang, code) {
        const l = (lang || '').toLowerCase().trim();
        const trimmed = (code || '').trim();
        if (l === 'html' || l === 'htm' || /^<!doctype html|<html[\s>]/i.test(trimmed)) {
            return 'html';
        }
        if (l === 'svg' || (/^<svg[\s>]/i.test(trimmed) && /<\/svg>\s*$/i.test(trimmed))) {
            return 'svg';
        }
        if (l === 'mermaid') {
            return 'mermaid';
        }
        const lines = trimmed ? trimmed.split(/\r?\n/).length : 0;
        if (lines >= 48 || trimmed.length >= 3000) {
            if (l === 'md' || l === 'markdown') return 'markdown';
            return 'code';
        }
        return null;
    }

    function deriveKeyAndTitle(kind, lang, code) {
        const trimmed = (code || '').trim();
        let title = null;
        if (kind === 'html') {
            const m = trimmed.match(/<title>([^<]{1,80})<\/title>/i);
            if (m) title = m[1].trim();
        } else if (kind === 'markdown') {
            const m = trimmed.match(/^#\s+(.{1,80})/m);
            if (m) title = m[1].trim();
        }
        if (!title) {
            const labels = {
                html: 'HTML-Vorschau',
                svg: 'SVG-Grafik',
                mermaid: 'Mermaid-Diagramm',
                markdown: 'Markdown-Dokument',
                code: (lang ? lang.toUpperCase() + '-Artefakt' : 'Code-Artefakt'),
            };
            title = labels[kind] || 'Artefakt';
        }
        const key = `${kind}:${(lang || '').toLowerCase()}:${title.toLowerCase().replace(/[^a-z0-9äöüß]+/gi, '-').slice(0, 48)}`;
        return { key, title };
    }

    const _persistedArtifactKeys = new Set();

    async function persistGeneratedArtifact(entry) {
        if (!entry || window.__HERMES_AUX_WIN) return;
        if (!['html', 'svg', 'mermaid'].includes(entry.kind)) return;
        const fingerprint = `${entry.kind}:${entry.title}:${(entry.code || '').length}:${(entry.code || '').slice(0, 64)}`;
        if (_persistedArtifactKeys.has(fingerprint)) return;
        _persistedArtifactKeys.add(fingerprint);
        try {
            const base = typeof API_BASE !== 'undefined' ? API_BASE : '';
            const ext = entry.kind === 'mermaid' ? 'mmd' : entry.kind;
            await fetch(`${base}/api/artifacts/save`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    title: entry.title || 'HTML-Vorschau',
                    kind: entry.kind,
                    ext,
                    content: entry.code || '',
                }),
            });
        } catch (_) {
            _persistedArtifactKeys.delete(fingerprint);
        }
    }

    function registerArtifact(lang, code) {
        const kind = detectKind(lang, code);
        if (!kind) return null;

        const { key, title } = deriveKeyAndTitle(kind, lang, code);
        const existingIds = state.versionsByKey[key] || [];
        // Identischen letzten Stand nicht doppelt versionieren
        if (existingIds.length > 0) {
            const last = state.registry.find(e => e.id === existingIds[existingIds.length - 1]);
            if (last && last.code === code) return last;
        }

        const version = existingIds.length + 1;
        const id = `art-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
        const entry = {
            id,
            key,
            title,
            kind,
            lang: (lang || kind).toLowerCase(),
            code,
            version,
            timestamp: Date.now(),
        };
        state.registry.push(entry);
        state.versionsByKey[key] = [...existingIds, id];
        state.activeId = id;
        state.remoteUrl = null;
        persistGeneratedArtifact(entry);
        return entry;
    }

    function getActiveEntry() {
        if (state.activeId) {
            const hit = state.registry.find(e => e.id === state.activeId);
            if (hit) return hit;
        }
        return state.registry.length ? state.registry[state.registry.length - 1] : null;
    }

    function syncPreviewSnapshot(payload) {
        if (state.snapshotTimer) clearTimeout(state.snapshotTimer);
        state.snapshotTimer = setTimeout(async () => {
            try {
                const base = typeof API_BASE !== 'undefined' ? API_BASE : '';
                await fetch(`${base}/api/preview/snapshot`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload),
                });
            } catch (_) { /* best effort sync */ }
        }, 120);
    }

    function decorateMessageCodeBlocks(container) {
        if (!container) return;
        const pres = container.querySelectorAll('pre');
        pres.forEach((pre) => {
            if (pre.dataset.hermesArtChecked === '1') return;
            pre.dataset.hermesArtChecked = '1';
            const codeEl = pre.querySelector('code');
            if (!codeEl) return;
            const rawText = codeEl.textContent || '';
            const cls = codeEl.className || '';
            const m = cls.match(/language-([^\s]+)/i);
            const lang = m ? m[1] : '';

            const entry = registerArtifact(lang, rawText);
            if (!entry) return;

            const icon = entry.kind === 'html' ? '🌐' : (entry.kind === 'svg' ? '🎨' : (entry.kind === 'mermaid' ? '📊' : '📄'));
            const card = document.createElement('div');
            card.className = 'hermes-artifact-card';
            card.style.cssText = 'display:flex; align-items:center; justify-content:space-between; gap:0.5rem; margin:0.4rem 0 0.75rem 0; padding:0.5rem 0.75rem; background:rgba(56,189,248,0.08); border:1px solid rgba(56,189,248,0.3); border-radius:8px; font-size:0.78rem;';
            card.innerHTML = `
                <div style="display:flex; align-items:center; gap:0.5rem; min-width:0;">
                    <span style="font-size:1rem;">${icon}</span>
                    <div style="min-width:0;">
                        <div style="font-weight:700; color:var(--text-primary); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${esc(entry.title)}</div>
                        <div style="font-size:0.68rem; color:var(--text-secondary);">${esc(entry.kind.toUpperCase())} • v${entry.version} • ${rawText.split(/\r?\n/).length} Zeilen</div>
                    </div>
                </div>
                <div style="display:flex; gap:0.35rem; flex-shrink:0;">
                    <button type="button" class="btn-send" style="padding:3px 10px; font-size:0.74rem;" data-art-open="${esc(entry.id)}">🖥️ Vorschau</button>
                    <button type="button" class="btn-outline" style="padding:3px 8px; font-size:0.74rem;" data-art-copy="${esc(entry.id)}" title="Inhalt kopieren">📋</button>
                </div>
            `;
            card.querySelector('[data-art-open]').onclick = () => openArtifactInSidePreview(entry.id);
            card.querySelector('[data-art-copy]').onclick = () => {
                if (typeof copyToClipboard === 'function') copyToClipboard(entry.code);
            };
            pre.insertAdjacentElement('afterend', card);
        });
    }

    let _rawSeq = 0;

    function isHttpUrl(raw) {
        return /^https?:\/\//i.test(String(raw || '').trim());
    }

    function basenameOfPath(raw) {
        const clean = String(raw || '').split(/[?#]/)[0].trim();
        const parts = clean.split(/[\\/]/).filter(Boolean);
        return parts.length ? parts[parts.length - 1] : clean;
    }

    function inferPreviewMeta(urlOrTitle, explicitKind, explicitLang, text) {
        const clean = String(urlOrTitle || '').split(/[?#]/)[0].trim().toLowerCase();
        const dotIdx = clean.lastIndexOf('.');
        const ext = dotIdx >= 0 ? clean.slice(dotIdx + 1) : '';
        let lang = (explicitLang || '').trim().toLowerCase() || ext || 'text';
        let kind = (explicitKind || '').trim().toLowerCase();
        if (!kind) {
            if (ext === 'html' || ext === 'htm') {
                kind = 'html';
                lang = 'html';
            } else if (ext === 'svg') {
                kind = 'svg';
                lang = 'svg';
            } else if (ext === 'md' || ext === 'markdown') {
                kind = 'markdown';
                lang = 'markdown';
            } else if (ext === 'mmd' || ext === 'mermaid') {
                kind = 'mermaid';
                lang = 'mermaid';
            } else {
                kind = detectKind(lang, text || '') || 'code';
            }
        }
        return { kind, lang };
    }

    function upsertExternalEntry({ key, title, kind, lang, code, sourceUrl, sessionId }) {
        const list = state.versionsByKey[key] || [];
        const latestId = list.length ? list[list.length - 1] : null;
        const latest = latestId ? state.registry.find((r) => r.id === latestId) : null;
        if (latest && latest.code === code && latest.kind === kind && latest.title === title) {
            latest.sourceUrl = sourceUrl || latest.sourceUrl || '';
            if (sessionId) latest.sessionId = sessionId;
            return latest;
        }
        _rawSeq += 1;
        const id = `ext-${Date.now().toString(36)}-${_rawSeq}`;
        const entry = {
            id,
            key,
            title: title || 'Vorschau',
            kind: kind || 'code',
            lang: lang || 'text',
            code: code || '',
            sourceUrl: sourceUrl || '',
            sessionId: sessionId || '',
            version: list.length + 1,
            timestamp: Date.now(),
        };
        state.registry.push(entry);
        list.push(id);
        state.versionsByKey[key] = list;
        return entry;
    }

    async function loadLocalPreviewTarget(cleanUrl, opts = {}) {
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        let loadedContent = null;
        let loadedLang = opts.lang || '';
        let loadedKind = opts.kind || '';
        let loadedTitle = opts.title || '';

        if (typeof fetch === 'function') {
            try {
                const sid = (opts && opts.sessionId)
                    || (typeof currentLiveSessionId === 'function' ? currentLiveSessionId() : '')
                    || (typeof window !== 'undefined' && window.__activeSessionId ? window.__activeSessionId : '');
                const sidParam = sid ? `&session_id=${encodeURIComponent(sid)}` : '';
                const isHtmlFile = /\.html?(?:[?#].*)?$/i.test(String(cleanUrl || '').trim());
                const bundleParam = isHtmlFile ? '&bundle_preview=1' : '';
                const res = await fetch(`${base}/api/files/read?path=${encodeURIComponent(cleanUrl)}${sidParam}${bundleParam}`);
                if (res && res.ok) {
                    const data = await res.json();
                    if (data && data.ok && typeof data.content === 'string') {
                        loadedContent = data.content;
                    }
                }
            } catch (_) {}

            if (loadedContent === null) {
                try {
                    const snapRes = await fetch(`${base}/api/preview/snapshot`);
                    if (snapRes && snapRes.ok) {
                        const snapData = await snapRes.json();
                        const snap = snapData && (snapData.snapshot || snapData);
                        if (snap && typeof snap.content === 'string' && snap.content && (!snap.url || snap.url === cleanUrl)) {
                            loadedContent = snap.content;
                            loadedLang = loadedLang || snap.language || '';
                            loadedTitle = loadedTitle || snap.title || '';
                        }
                    }
                } catch (_) {}
            }
        }

        if (state.remoteUrl !== cleanUrl) return;
        if (loadedContent !== null) {
            state.localError = null;
            openRawInSidePreview({
                title: loadedTitle || basenameOfPath(cleanUrl),
                kind: loadedKind,
                lang: loadedLang,
                code: loadedContent,
                url: cleanUrl,
                sourceUrl: cleanUrl,
                sessionId: opts.sessionId || '',
                _localLoaded: true,
            });
        } else {
            state.localError = `Lokale Datei konnte nicht geladen werden: ${cleanUrl}`;
            renderSidePreviewPane(document.getElementById('side-tools-content'));
        }
    }

    function openArtifactInSidePreview(entryId) {
        if (entryId) {
            state.activeId = entryId;
            state.remoteUrl = null;
            state.localError = null;
        }
        const pane = document.getElementById('pane-side-tools');
        if (pane) pane.style.display = 'flex';
        const resizer = document.getElementById('resizer-side-tools');
        if (resizer) resizer.style.display = 'block';
        if (typeof switchSideToolTab === 'function') {
            switchSideToolTab('preview');
        } else {
            renderSidePreviewPane(document.getElementById('side-tools-content'));
        }
    }

    function openRawInSidePreview({ title, kind, lang, code, content, url, sourceUrl, sessionId, _localLoaded } = {}) {
        const cleanUrl = (url || '').trim();
        const rawCode = code !== undefined ? code : content;
        const hasInlineContent = typeof rawCode === 'string' && (rawCode.length > 0 || Boolean(_localLoaded));

        if (cleanUrl && isHttpUrl(cleanUrl)) {
            state.remoteUrl = cleanUrl;
            state.localError = null;
            openArtifactInSidePreview(null);
            return;
        }

        if (cleanUrl && !hasInlineContent) {
            state.remoteUrl = cleanUrl;
            state.localError = null;
            openArtifactInSidePreview(null);
            if (!_localLoaded) {
                void loadLocalPreviewTarget(cleanUrl, { title, kind, lang, sessionId });
            }
            return;
        }

        const text = typeof rawCode === 'string' ? rawCode : '';
        const meta = inferPreviewMeta(cleanUrl || title, kind, lang, text);
        const resolvedTitle = (title && title !== cleanUrl) ? title : (basenameOfPath(cleanUrl) || title || 'Vorschau');
        const entry = upsertExternalEntry({
            key: `ext:${sessionId ? `${sessionId}:` : ''}${cleanUrl || resolvedTitle || 'preview'}`,
            title: resolvedTitle,
            kind: meta.kind,
            lang: meta.lang,
            code: text,
            sourceUrl: sourceUrl || cleanUrl || '',
            sessionId: sessionId || '',
        });
        state.remoteUrl = null;
        state.localError = null;
        state.viewMode = 'rendered';
        openArtifactInSidePreview(entry.id);
    }

    function renderSidePreviewPane(container) {
        if (!container) return;
        const entry = getActiveEntry();
        const remoteUrl = state.remoteUrl;

        if (!entry && !remoteUrl) {
            container.innerHTML = `
                <div style="display:flex; flex-direction:column; gap:0.75rem;">
                    <div style="padding:1.25rem; text-align:center; color:var(--text-secondary); background:var(--bg-sidebar); border:1px dashed var(--border); border-radius:8px;">
                        <div style="font-size:1.5rem; margin-bottom:0.4rem;">🌐</div>
                        <div style="font-weight:700; color:var(--text-primary); margin-bottom:0.3rem;">Live Vorschau bereit</div>
                        <div style="font-size:0.75rem; line-height:1.45; margin-bottom:0.75rem;">
                            Generierte HTML-, SVG-, Diagramm- oder Code-Artefakte aus dem Chat sowie Dateien aus dem isolierten <code>/sandbox</code>-Ordner erscheinen hier isoliert im Iframe.
                        </div>
                        <div style="display:flex; gap:0.4rem; justify-content:center; flex-wrap:wrap;">
                            <button class="btn-outline" style="font-size:0.72rem; padding:3px 10px;" data-on-click="window.HermesArtifacts.loadSampleSandbox()">🧪 Sandbox testen</button>
                            <button class="btn-outline" style="font-size:0.72rem; padding:3px 10px;" data-on-click="window.HermesArtifacts.refreshSandboxFiles()">↻ /sandbox laden</button>
                        </div>
                    </div>
                    <div id="preview-sandbox-files-box" style="background:var(--bg-sidebar); border:1px solid var(--border); border-radius:8px; padding:0.65rem;"></div>
                </div>
            `;
            void refreshSandboxFiles();
            syncPreviewSnapshot({ open: true, active_view: 'preview', title: 'Bereit', url: '', content: '' });
            return;
        }

        // URL-Vorschau (von desktop_preview tool oder URL-Leiste)
        if (remoteUrl) {
            const isLocal = !isHttpUrl(remoteUrl);
            container.innerHTML = `
                <div style="display:flex; flex-direction:column; height:100%; gap:0.5rem;">
                    <div style="display:flex; gap:0.35rem; align-items:center;">
                        <input type="text" id="preview-url-input" class="input-text" value="${esc(remoteUrl)}" style="flex:1; font-family:monospace; font-size:0.75rem; padding:4px 8px;">
                        <button class="btn-outline" style="font-size:0.72rem; padding:3px 8px;" data-on-click="window.HermesArtifacts.navigateUrl(document.getElementById('preview-url-input').value)">↻</button>
                        <button class="btn-outline" style="font-size:0.72rem; padding:3px 8px;" data-on-click="window.HermesArtifacts.clearPreview()">✕</button>
                    </div>
                    ${isLocal
                        ? `<div style="font-size:0.75rem; color:${state.localError ? '#f87171' : '#94a3b8'}; padding:0.5rem; border:1px dashed var(--border); border-radius:6px;">${state.localError ? esc(state.localError) : `⏳ Lade lokale Datei: <code>${esc(remoteUrl)}</code>`}</div>`
                        : `<iframe id="artifact-sandbox-iframe" src="${esc(remoteUrl)}" sandbox="allow-scripts allow-forms" style="flex:1; min-height:340px; width:100%; border:1px solid var(--border); border-radius:6px; background:#ffffff;"></iframe>`
                    }
                </div>
            `;
            syncPreviewSnapshot({ open: true, active_view: 'preview', title: basenameOfPath(remoteUrl) || remoteUrl, url: remoteUrl, content: '' });
            return;
        }

        const versions = state.versionsByKey[entry.key] || [entry.id];
        const vIdx = Math.max(0, versions.indexOf(entry.id));
        const hasPrev = vIdx > 0;
        const hasNext = vIdx < versions.length - 1;

        let bodyHtml = '';
        if (state.viewMode === 'source') {
            let highlighted = esc(entry.code);
            if (typeof hljs !== 'undefined' && entry.lang) {
                try { highlighted = hljs.highlight(entry.code, { language: entry.lang, ignoreIllegals: true }).value; } catch (_) {}
            }
            bodyHtml = `<pre style="flex:1; margin:0; overflow:auto; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.75rem; font-family:'JetBrains Mono', Consolas, monospace; font-size:0.75rem; line-height:1.45; color:var(--text-primary);"><code>${highlighted}</code></pre>`;
        } else if (entry.kind === 'html' || entry.kind === 'mermaid') {
            bodyHtml = `<iframe id="artifact-sandbox-iframe" sandbox="allow-scripts" style="flex:1; min-height:360px; width:100%; border:1px solid var(--border); border-radius:6px; background:${entry.kind === 'mermaid' ? 'var(--bg-card)' : '#ffffff'};"></iframe>`;
        } else if (entry.kind === 'svg') {
            const safeSvg = (typeof DOMPurify !== 'undefined')
                ? DOMPurify.sanitize(entry.code, { USE_PROFILES: { svg: true, svgFilters: true }, ALLOW_DATA_ATTR: false })
                : '<div style="color:#ef4444;">DOMPurify fehlt — SVG aus Sicherheitsgründen nicht gerendert.</div>';
            bodyHtml = `<div style="flex:1; overflow:auto; display:flex; align-items:center; justify-content:center; padding:1rem; background:var(--bg-card); border:1px solid var(--border); border-radius:6px;">${safeSvg}</div>`;
        } else if (entry.kind === 'markdown' && typeof renderMarkdown === 'function') {
            bodyHtml = `<div class="md-content" style="flex:1; overflow:auto; padding:0.75rem; background:var(--bg-card); border:1px solid var(--border); border-radius:6px;">${renderMarkdown(entry.code)}</div>`;
        } else {
            let highlighted = esc(entry.code);
            if (typeof hljs !== 'undefined') {
                try { highlighted = hljs.highlightAuto(entry.code).value; } catch (_) {}
            }
            bodyHtml = `<pre style="flex:1; margin:0; overflow:auto; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.75rem; font-family:'JetBrains Mono', Consolas, monospace; font-size:0.75rem; line-height:1.45; color:var(--text-primary);"><code>${highlighted}</code></pre>`;
        }

        const switcherHtml = state.registry.length > 1
            ? `<div style="display:flex; gap:4px; overflow-x:auto; padding-bottom:4px; border-bottom:1px solid rgba(148,163,184,0.18); flex-shrink:0;">${state.registry.slice(-6).map((item) => {
                const isAct = item.id === entry.id;
                return `<button type="button" class="btn-outline ${isAct ? 'active' : ''}" style="font-size:0.68rem; padding:2px 8px; white-space:nowrap; ${isAct ? 'border-color:var(--accent);color:var(--accent);' : ''}" data-artifact-id="${esc(item.id)}" data-on-click="window.HermesArtifacts.openArtifactInSidePreview(this.dataset.artifactId)" title="${esc(item.title)}">${esc(item.title)}</button>`;
            }).join('')}</div>`
            : '';

        const isSandboxSource = /^[/\\]sandbox[/\\]/i.test(String(entry.sourceUrl || ''));
        const sandboxRelPath = isSandboxSource
            ? String(entry.sourceUrl || '').replace(/^[/\\]sandbox[/\\]/i, '')
            : '';

        container.innerHTML = `
            <div style="display:flex; flex-direction:column; height:100%; gap:0.5rem;">
                ${switcherHtml}
                <div style="display:flex; justify-content:space-between; align-items:center; gap:0.35rem; flex-wrap:wrap; border-bottom:1px solid var(--border); padding-bottom:0.4rem;">
                    <div style="min-width:0; display:flex; align-items:center; gap:0.4rem;">
                        <strong style="font-size:0.8rem; color:var(--text-primary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(entry.title)}">${esc(entry.title)}</strong>
                        ${versions.length > 1 ? `
                            <span style="display:inline-flex; align-items:center; gap:2px; font-size:0.68rem; color:var(--text-secondary); background:var(--bg-card); padding:1px 5px; border-radius:4px; border:1px solid var(--border);">
                                <button class="btn-outline" style="padding:0 4px; border:none; ${hasPrev ? '' : 'opacity:0.35;pointer-events:none;'}" data-on-click="window.HermesArtifacts.stepVersion(-1)">‹</button>
                                <span>v${vIdx + 1}/${versions.length}</span>
                                <button class="btn-outline" style="padding:0 4px; border:none; ${hasNext ? '' : 'opacity:0.35;pointer-events:none;'}" data-on-click="window.HermesArtifacts.stepVersion(1)">›</button>
                            </span>
                        ` : ''}
                    </div>
                    <div style="display:flex; gap:0.25rem; flex-wrap:wrap;">
                        <button type="button" class="btn-outline ${state.sandboxDrawerOpen ? 'active' : ''}" style="font-size:0.68rem; padding:2px 7px; ${state.sandboxDrawerOpen ? 'border-color:#22d3ee; color:#22d3ee;' : ''}" data-on-click="window.HermesArtifacts.toggleSandboxDrawer()" title="Dateien in /sandbox dieser Session ein-/ausblenden">🧪 /sandbox</button>
                        <button class="btn-outline ${state.viewMode === 'rendered' ? 'active' : ''}" style="font-size:0.68rem; padding:2px 7px;" data-on-click="window.HermesArtifacts.setViewMode('rendered')">Vorschau</button>
                        <button class="btn-outline ${state.viewMode === 'source' ? 'active' : ''}" style="font-size:0.68rem; padding:2px 7px;" data-on-click="window.HermesArtifacts.setViewMode('source')">Code</button>
                        ${isSandboxSource
                            ? `<button type="button" class="btn-outline" style="font-size:0.68rem; padding:2px 7px; border-color:#a855f7; color:#c084fc;" data-sb-rel="${esc(sandboxRelPath)}" data-sb-title="${esc(entry.title)}" data-sb-sid="${esc(entry.sessionId || '')}" data-on-click="window.HermesArtifacts.saveSandboxFileToArtifact(this.dataset.sbRel, this.dataset.sbTitle, this.dataset.sbSid)" title="Diese Sandbox-Datei dauerhaft in Artefakte übernehmen">📌 Artefakt</button>`
                            : `<button type="button" class="btn-outline" style="font-size:0.68rem; padding:2px 7px;" data-on-click="window.HermesArtifacts.saveActiveToArtifact()" title="Aktuelle Vorschau als Artefakt speichern">📌 Artefakt</button>`
                        }
                        ${isSandboxSource ? `<button type="button" class="btn-outline" style="font-size:0.68rem; padding:2px 7px; border-color:#38bdf8; color:#38bdf8;" data-sb-rel="${esc(sandboxRelPath)}" data-sb-sid="${esc(entry.sessionId || '')}" data-on-click="window.HermesArtifacts.promoteSandboxFile(this.dataset.sbRel, false, this.dataset.sbSid)" title="Sandbox-Datei bewusst ins aktive Projektverzeichnis übernehmen">📂 Projekt</button>` : ''}
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="window.HermesArtifacts.copyActive()" title="Kopieren">📋</button>
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="window.HermesArtifacts.downloadActive()" title="Herunterladen">⬇️</button>
                        ${entry.kind === 'html' ? `<button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="window.HermesArtifacts.openActiveInBrowser()" title="Im Browser öffnen">🌐</button>` : ''}
                        ${entry.sourceUrl ? `<button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="window.HermesArtifacts.reloadActive()" title="Neu laden">↻</button>` : ''}
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="window.HermesArtifacts.clearPreview()" title="Schließen">✕</button>
                    </div>
                </div>
                ${state.sandboxDrawerOpen ? `<div id="preview-sandbox-files-box" style="background:var(--bg-sidebar); border:1px solid var(--border); border-radius:8px; padding:0.55rem; flex-shrink:0;"></div>` : ''}
                ${bodyHtml}
            </div>
        `;
        if (state.sandboxDrawerOpen) {
            void refreshSandboxFiles();
        }

        if (state.viewMode === 'rendered' && (entry.kind === 'html' || entry.kind === 'mermaid')) {
            const ifr = document.getElementById('artifact-sandbox-iframe');
            if (ifr) {
                const payloadHtml = entry.kind === 'mermaid'
                    ? buildMermaidPreviewHtml(entry.code)
                    : injectThemeVarsIntoHtml(entry.code);
                void mountSandboxedHtmlFrame(ifr, payloadHtml);
            }
        }
        syncPreviewSnapshot({
            open: true,
            active_view: 'preview',
            title: entry.title,
            language: entry.lang,
            url: entry.sourceUrl || '',
            content: entry.code,
        });
    }

    function navigateUrl(url) {
        if (!url) return;
        const clean = url.trim();
        openRawInSidePreview({ url: clean });
    }

    function reloadActive() {
        const entry = getActiveEntry();
        if (entry && entry.sourceUrl) {
            navigateUrl(entry.sourceUrl);
        }
    }

    function buildMermaidPreviewHtml(code) {
        const isDark = (typeof document !== 'undefined' && document.documentElement)
            ? document.documentElement.getAttribute('data-theme-mode') !== 'light'
            : true;
        const safeJson = JSON.stringify(String(code || ''))
            .replace(/</g, '\\u003c')
            .replace(/>/g, '\\u003e')
            .replace(/&/g, '\\u0026')
            .replace(/\u2028/g, '\\u2028')
            .replace(/\u2029/g, '\\u2029');
        const bg = isDark ? '#0f172a' : '#ffffff';
        const fg = isDark ? '#e2e8f0' : '#0f172a';
        const mTheme = isDark ? 'dark' : 'default';
        const sOpen = '<' + 'script';
        const sClose = '</' + 'script>';
        return `<!DOCTYPE html><html><head><meta charset="utf-8"><style>html,body{margin:0;padding:14px;background:${bg};color:${fg};font-family:system-ui,-apple-system,sans-serif;min-height:100vh;box-sizing:border-box;}#m-stage{display:flex;align-items:center;justify-content:center;min-height:calc(100vh - 28px);}#m-stage svg{max-width:100%;height:auto;}.m-err{padding:12px;border:1px solid #ef4444;border-radius:8px;background:rgba(239,68,68,0.12);color:#fca5a5;font-family:monospace;font-size:12px;white-space:pre-wrap;max-width:100%;overflow:auto;}</style>${sOpen} src="/api/artifacts/preview-libs/mermaid.min.js">${sClose}</head><body><div id="m-stage">⏳ Rendere Mermaid-Diagramm…</div>${sOpen}>(async function(){const stage=document.getElementById('m-stage');const src=${safeJson};try{if(typeof mermaid==='undefined')throw new Error('Mermaid Offline-Bundle nicht geladen.');mermaid.initialize({startOnLoad:false,securityLevel:'strict',theme:'${mTheme}'});const out=await mermaid.render('hermes_mmd_' + Date.now(), src);stage.innerHTML=out&&out.svg?out.svg:'<div class="m-err">Leeres Mermaid-Diagramm</div>';}catch(e){const d=document.createElement('div');d.className='m-err';d.textContent='Mermaid-Renderfehler: '+(e&&e.message?e.message:String(e))+'\\n\\n'+src;stage.innerHTML='';stage.appendChild(d);}})();${sClose}</body></html>`;
    }

    function loadSampleSandbox() {
        const sOpen = '<' + 'script>';
        const sClose = '</' + 'script>';
        openRawInSidePreview({
            title: 'Live HTML Sandbox',
            kind: 'html',
            lang: 'html',
            code: `<!DOCTYPE html><html><head><meta charset="utf-8"><style>body{font-family:sans-serif;padding:1.5rem;text-align:center;background:#0f172a;color:#f8fafc;}h2{color:#38bdf8;}button{background:#38bdf8;border:none;padding:8px 16px;border-radius:6px;color:#041019;font-weight:bold;cursor:pointer;margin-top:10px;}</style></head><body><h2>🎨 Live HTML Sandbox</h2><p>Vollständig isoliert im Iframe (ohne Same-Origin-Zugriff).</p><button id="sb-demo-btn" type="button">Interaktion testen</button><div id="out" style="margin-top:10px;color:#22c55e;"></div>${sOpen}document.getElementById('sb-demo-btn').addEventListener('click',function(){document.getElementById('out').innerText='Sandbox-JS aktiv!';});${sClose}</body></html>`,
        });
    }

    function stepVersion(delta) {
        const entry = getActiveEntry();
        if (!entry) return;
        const versions = state.versionsByKey[entry.key] || [];
        const idx = versions.indexOf(entry.id);
        const nextIdx = idx + delta;
        if (nextIdx >= 0 && nextIdx < versions.length) {
            state.activeId = versions[nextIdx];
            renderSidePreviewPane(document.getElementById('side-tools-content'));
        }
    }

    function setViewMode(mode) {
        state.viewMode = mode === 'source' ? 'source' : 'rendered';
        renderSidePreviewPane(document.getElementById('side-tools-content'));
    }

    function clearPreview() {
        state.activeId = null;
        state.remoteUrl = null;
        syncPreviewSnapshot({ open: false, url: '' });
        renderSidePreviewPane(document.getElementById('side-tools-content'));
    }

    function triggerDownload(filename, textOrDataUrl) {
        const a = document.createElement('a');
        if (String(textOrDataUrl).startsWith('data:')) {
            a.href = textOrDataUrl;
        } else {
            const blob = new Blob([textOrDataUrl || ''], { type: 'text/plain;charset=utf-8' });
            a.href = URL.createObjectURL(blob);
            setTimeout(() => URL.revokeObjectURL(a.href), 5000);
        }
        a.download = filename || 'artifact.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    function copyActive() {
        const entry = getActiveEntry();
        if (entry && typeof copyToClipboard === 'function') copyToClipboard(entry.code);
    }

    function downloadActive() {
        const entry = getActiveEntry();
        if (!entry) return;
        const ext = entry.kind === 'html' ? 'html' : (entry.kind === 'svg' ? 'svg' : (entry.kind === 'markdown' ? 'md' : (entry.lang || 'txt')));
        triggerDownload(`${entry.title.replace(/[^a-z0-9._-]+/gi, '_')}.${ext}`, entry.code);
    }

    async function openActiveInBrowser() {
        const entry = getActiveEntry();
        if (!entry || entry.kind !== 'html') return;
        try {
            const base = typeof API_BASE !== 'undefined' ? API_BASE : '';
            const res = await fetch(`${base}/api/artifacts/open-html`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ content: entry.code }),
            });
            const data = await res.json();
            if (data.success && typeof showButterbarNotice === 'function') {
                showButterbarNotice(`🌐 Im Browser geöffnet (${data.path})`);
            }
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`Fehler: ${e.message}`);
        }
    }

    // Inline Workspace Editor (für Explorer-Tab #tab-files)
    async function renderWorkspaceFilePreview(container, path, data) {
        state.lastFileRead = { path, content: data.content || '', mtime_ms: data.mtime_ms || null };
        const fileContent = state.lastFileRead.content;
        const lines = fileContent.split('\n');
        const sizeStr = fileContent.length > 1024 ? Math.round(fileContent.length / 1024) + ' KB' : fileContent.length + ' B';
        const linesNumberedHtml = lines.map((l, i) =>
            `<div style="display:flex; line-height:1.45;"><span style="color:#475569; width:36px; user-select:none; text-align:right; padding-right:10px; flex-shrink:0;">${i + 1}</span><span style="white-space:pre-wrap; word-break:break-all;">${esc(l)}</span></div>`
        ).join('');

        container.innerHTML = `
            <div style="display:flex; flex-direction:column; height:100%;">
                <div style="display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:0.4rem; margin-bottom:0.5rem; gap:0.35rem;">
                    <div style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                        <span style="font-weight:700; color:var(--accent); font-size:0.8rem;" title="${esc(path)}">📄 ${esc(path.split(/[\\/]/).pop() || path)}</span>
                        <span style="font-size:0.68rem; color:#64748b; margin-left:4px;">(${lines.length} Z., ${sizeStr})</span>
                    </div>
                    <div style="display:flex; gap:4px; flex-shrink:0;">
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" id="ws-edit-toggle-btn" data-on-click="window.HermesArtifacts.toggleWorkspaceEdit()">✏️ Bearbeiten</button>
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="window.HermesArtifacts.copyWorkspaceFile()" title="Inhalt kopieren">📋</button>
                        <button class="btn-outline" style="font-size:0.68rem; padding:2px 6px;" data-on-click="switchSideToolTab('files')" title="Zurück">✕</button>
                    </div>
                </div>
                <div id="ws-file-view-body" style="flex:1; overflow-y:auto; overflow-x:hidden; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.5rem; font-family:monospace; font-size:0.75rem; color:var(--text-primary);">
                    ${linesNumberedHtml}
                </div>
                <div id="ws-file-edit-wrap" style="display:none; flex:1; flex-direction:column; gap:0.4rem;">
                    <textarea id="ws-file-editor-ta" style="flex:1; width:100%; min-height:240px; background:var(--bg-input); border:1px solid #38bdf8; border-radius:6px; padding:0.6rem; color:var(--text-primary); font-family:'JetBrains Mono', Consolas, monospace; font-size:0.78rem; resize:none; outline:none;"></textarea>
                    <div style="display:flex; justify-content:flex-end; gap:0.4rem;">
                        <button class="btn-outline" style="font-size:0.72rem; padding:3px 8px;" data-on-click="window.HermesArtifacts.toggleWorkspaceEdit(false)">Abbrechen</button>
                        <button class="btn-send" style="font-size:0.72rem; padding:3px 10px;" data-on-click="window.HermesArtifacts.saveWorkspaceFile()">💾 Speichern</button>
                    </div>
                </div>
            </div>
        `;
    }

    function toggleWorkspaceEdit(forceEdit) {
        const viewEl = document.getElementById('ws-file-view-body');
        const editEl = document.getElementById('ws-file-edit-wrap');
        const ta = document.getElementById('ws-file-editor-ta');
        if (!viewEl || !editEl || !ta) return;
        const nextEdit = forceEdit !== undefined ? forceEdit : editEl.style.display === 'none';
        if (nextEdit) {
            ta.value = state.lastFileRead ? state.lastFileRead.content : '';
            viewEl.style.display = 'none';
            editEl.style.display = 'flex';
            ta.focus();
        } else {
            editEl.style.display = 'none';
            viewEl.style.display = 'block';
        }
    }

    async function saveWorkspaceFile() {
        const ta = document.getElementById('ws-file-editor-ta');
        if (!ta || !state.lastFileRead) return;
        const base = typeof API_BASE !== 'undefined' ? API_BASE : '';
        try {
            const res = await fetch(`${base}/api/files/write`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    path: state.lastFileRead.path,
                    content: ta.value,
                    expected_mtime_ms: state.lastFileRead.mtime_ms,
                    session_id: (typeof window !== 'undefined' && window.__activeSessionId) ? window.__activeSessionId : undefined,
                }),
            });
            const data = await res.json();
            if (!data.ok) {
                if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠️ ${data.error}`);
                return;
            }
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`✔ Datei gespeichert: ${state.lastFileRead.path}`);
            if (typeof previewFile === 'function') previewFile(state.lastFileRead.path);
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`Fehler: ${e.message}`);
        }
    }

    function copyWorkspaceFile() {
        if (state.lastFileRead && typeof copyToClipboard === 'function') {
            copyToClipboard(state.lastFileRead.content);
        }
    }

    // Artefakt-Kategorien + Counts + Lightbox + Safe Rendering für #view-artifacts
    function updateArtifactSidebarCounts(list, sandboxCount) {
        const counts = {
            all: list.length,
            markdown: list.filter(a => a.kind === 'markdown').length,
            code: list.filter(a => a.kind === 'code').length,
            images: list.filter(a => a.kind === 'images').length,
            documents: list.filter(a => a.kind === 'documents').length,
            links: list.filter(a => a.kind === 'links').length,
        };
        const labels = {
            all: '📦 Alle Artefakte',
            markdown: '📝 Berichte & Pläne',
            code: '💻 Generierter Code',
            images: '🖼️ Bilder & Grafiken',
            documents: '📄 Dokumente (PDF)',
            links: '🔗 Links & URLs',
        };
        Object.keys(labels).forEach(k => {
            const el = document.getElementById(`arttab-${k}`);
            if (el) el.innerText = `${labels[k]} (${counts[k] ?? 0})`;
        });
        if (typeof sandboxCount === 'number') {
            const sbEl = document.getElementById('arttab-sandbox');
            const sbLbl = (typeof t === 'function' ? t('art_sandbox') : '') || 'Sandbox-Dateien';
            if (sbEl) sbEl.innerText = `🧪 ${sbLbl} (${sandboxCount})`;
        }
    }

    function openImageLightbox(src, title) {
        let ov = document.getElementById('hermes-img-lightbox');
        if (!ov) {
            ov = document.createElement('div');
            ov.id = 'hermes-img-lightbox';
            ov.style.cssText = 'position:fixed;inset:0;background:rgba(2,6,23,0.92);z-index:99999;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:1.5rem;';
            ov.onclick = (e) => { if (e.target === ov) ov.style.display = 'none'; };
            ov.innerHTML = `
                <div style="display:flex;justify-content:space-between;align-items:center;width:100%;max-width:1100px;margin-bottom:0.75rem;color:#f8fafc;">
                    <strong id="hermes-lb-title"></strong>
                    <button class="btn-outline" data-on-click="document.getElementById('hermes-img-lightbox').style.display='none'">✕ Schließen</button>
                </div>
                <img id="hermes-lb-img" style="max-width:92vw;max-height:82vh;border-radius:8px;border:1px solid #334155;box-shadow:0 20px 50px rgba(0,0,0,0.8);" alt="Zoom">
            `;
            document.body.appendChild(ov);
        }
        document.getElementById('hermes-lb-title').innerText = title || 'Bild';
        document.getElementById('hermes-lb-img').src = src;
        ov.style.display = 'flex';
    }

    async function renderSelectedArtifact(pane, item) {
        if (!pane || !item) return;

        // Externe Links ohne lokale Datei direkt rendern
        if (item.url && !item.path.match(/^[a-zA-Z]:[\\/]|^\//)) {
            pane.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:1rem; padding-bottom:0.75rem; border-bottom:1px solid var(--border); flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <div style="font-size:1.1rem; font-weight:700; color:var(--text-primary); margin-bottom:0.2rem;">🔗 ${esc(item.name)}</div>
                        <div style="font-family:monospace; font-size:0.75rem; color:var(--accent); word-break:break-all;">${esc(item.url)}</div>
                    </div>
                    <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
                        ${item.session_id ? `<button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-link-sess-btn">💬 Session: ${esc(item.session_title || item.session_id)}</button>` : ''}
                        <button type="button" class="btn-send" style="font-size:0.74rem; padding:4px 10px;" id="art-link-side-btn">🖥️ Im Preview-Panel öffnen</button>
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-link-copy-btn">📋 URL kopieren</button>
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px; color:var(--danger);" id="art-link-del-btn" title="Link-Artefakt entfernen">🗑️ Löschen</button>
                    </div>
                </div>
                <div class="card" style="padding:1rem;">
                    <p style="font-size:0.84rem; color:var(--text-secondary); margin-bottom:0.75rem;">Gefunden in Konversations-Verlauf (${esc(item.modified)}).</p>
                    <a href="${esc(item.url)}" target="_blank" rel="noopener noreferrer" class="btn-outline" style="display:inline-block; text-decoration:none; padding:6px 12px; font-size:0.8rem;">↗️ Extern im Browser öffnen</a>
                </div>
            `;
            const sessBtn = document.getElementById('art-link-sess-btn');
            if (sessBtn) sessBtn.onclick = () => jumpToSession(item.session_id);
            const sideBtn = document.getElementById('art-link-side-btn');
            if (sideBtn) sideBtn.onclick = () => openRawInSidePreview({ url: item.url, title: item.name });
            const copyBtn = document.getElementById('art-link-copy-btn');
            if (copyBtn) copyBtn.onclick = () => { if (typeof copyToClipboard === 'function') copyToClipboard(item.url); };
            const delBtn = document.getElementById('art-link-del-btn');
            if (delBtn) delBtn.onclick = () => { if (typeof deleteArtifactItem === 'function') deleteArtifactItem(item.url || item.path); };
            return;
        }

        pane.innerHTML = `<div style="color:var(--text-secondary); font-size:0.8rem;">Lade Vorschau für ${esc(item.name)}...</div>`;
        try {
            const base = typeof API_BASE !== 'undefined' ? API_BASE : '';
            const res = await fetch(`${base}/api/artifacts/read?path=${encodeURIComponent(item.path)}`);
            const data = await res.json();
            if (data.success === false) throw new Error(data.error || 'Lesefehler');
            const content = data.content || '';
            const lowerName = (item.name || '').toLowerCase();

            let previewHtml = '';
            if (item.kind === 'images' && lowerName.endsWith('.svg') && !content.startsWith('data:')) {
                const safeSvg = (typeof DOMPurify !== 'undefined')
                    ? DOMPurify.sanitize(content, { USE_PROFILES: { svg: true, svgFilters: true }, ALLOW_DATA_ATTR: false })
                    : '<div style="color:#ef4444;">DOMPurify fehlt — SVG blockiert.</div>';
                previewHtml = `
                    <div style="text-align:center; padding:1rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; margin-bottom:0.75rem;">
                        ${safeSvg}
                    </div>
                    <details style="font-size:0.75rem; color:var(--text-secondary);">
                        <summary style="cursor:pointer; margin-bottom:0.4rem;">SVG XML Source anzeigen</summary>
                        <pre style="white-space:pre-wrap; background:var(--bg-input); padding:0.75rem; border-radius:6px; border:1px solid var(--border); color:var(--text-secondary); overflow:auto;">${esc(content)}</pre>
                    </details>
                `;
            } else if (item.kind === 'images') {
                const src = content.startsWith('data:') ? content : '';
                previewHtml = src
                    ? `<div style="text-align:center; padding:1rem;"><img src="${esc(src)}" style="max-width:100%; max-height:480px; border-radius:8px; border:1px solid var(--border); cursor:zoom-in;" alt="${esc(item.name)}" title="Klicken zum Vergrößern" data-item-name="${esc(item.name)}" data-on-click="window.HermesArtifacts.openImageLightbox(this.src, this.dataset.itemName)"></div>`
                    : `<div style="color:#f59e0b; font-size:0.82rem;">Bildinhalt konnte nicht als Base64 dekodiert werden.</div>`;
            } else if (item.kind === 'documents' && lowerName.endsWith('.pdf') && content.startsWith('data:application/pdf')) {
                previewHtml = `<iframe src="${content}" style="width:100%; height:520px; border:1px solid var(--border); border-radius:8px; background:var(--bg-sidebar);"></iframe>`;
            } else if (item.kind === 'markdown') {
                const rendered = (typeof renderMarkdown === 'function')
                    ? renderMarkdown(content)
                    : `<pre style="white-space:pre-wrap;">${esc(content)}</pre>`;
                previewHtml = `<div class="md-content" style="line-height:1.6; font-size:0.86rem; color:var(--text-secondary); background:var(--bg-card); border:1px solid var(--border); border-radius:8px; padding:1rem;">${rendered}</div>`;
            } else if ((lowerName.endsWith('.html') || lowerName.endsWith('.htm')) && content) {
                previewHtml = `
                    <iframe id="artifacts-html-frame" sandbox="allow-scripts" style="width:100%; height:440px; border:1px solid var(--border); border-radius:8px; background:#ffffff; margin-bottom:0.75rem;"></iframe>
                    <details style="font-size:0.75rem; color:var(--text-secondary);">
                        <summary style="cursor:pointer;">HTML Source anzeigen</summary>
                        <pre style="white-space:pre-wrap; background:var(--bg-input); padding:0.75rem; border-radius:6px; border:1px solid var(--border); color:var(--text-secondary); overflow:auto;">${esc(content)}</pre>
                    </details>
                `;
            } else if (item.kind === 'code') {
                let codeHtml = esc(content);
                if (typeof hljs !== 'undefined') {
                    try { codeHtml = hljs.highlightAuto(content).value; } catch (_) {}
                }
                previewHtml = `<pre style="white-space:pre-wrap; font-family:'JetBrains Mono', Consolas, monospace; font-size:0.8rem; color:var(--text-secondary); background:var(--bg-input); padding:1rem; border-radius:6px; border:1px solid var(--border); line-height:1.45; overflow-x:auto;"><code>${codeHtml}</code></pre>`;
            } else {
                previewHtml = `<pre style="white-space:pre-wrap; font-family:monospace; font-size:0.8rem; color:var(--text-secondary);">${esc(content)}</pre>`;
            }

            const isHtmlFile = lowerName.endsWith('.html') || lowerName.endsWith('.htm');
            pane.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:1rem; padding-bottom:0.75rem; border-bottom:1px solid var(--border); flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <div style="font-size:1.1rem; font-weight:700; color:var(--text-primary); margin-bottom:0.2rem;">${esc(item.name)}</div>
                        <div style="font-family:monospace; font-size:0.75rem; color:var(--accent); word-break:break-all;">${esc(item.path)}</div>
                    </div>
                    <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
                        ${item.session_id ? `<button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-sess-btn">💬 Session: ${esc(item.session_title || item.session_id)}</button>` : ''}
                        ${isHtmlFile ? `<button type="button" class="btn-send" style="font-size:0.74rem; padding:4px 10px;" id="art-browser-btn">🌐 Im Browser öffnen</button>` : ''}
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-side-btn">🖥️ Side-Preview</button>
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-dl-btn">⬇️ Download</button>
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-copy-path-btn">📋 Pfad</button>
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px;" id="art-open-sys-btn">📂 System</button>
                        <button type="button" class="btn-outline" style="font-size:0.74rem; padding:4px 8px; color:var(--danger);" id="art-delete-btn" title="Artefakt löschen">🗑️ Löschen</button>
                    </div>
                </div>
                <div>${previewHtml}</div>
            `;

            const ifr = document.getElementById('artifacts-html-frame');
            if (ifr) void mountSandboxedHtmlFrame(ifr, injectThemeVarsIntoHtml(content));
            const sessBtn = document.getElementById('art-sess-btn');
            if (sessBtn) sessBtn.onclick = () => jumpToSession(item.session_id);
            const browserBtn = document.getElementById('art-browser-btn');
            if (browserBtn) {
                browserBtn.onclick = async () => {
                    try {
                        const resB = await fetch(`${base}/api/artifacts/open-html`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ content }),
                        });
                        const dB = await resB.json();
                        if (dB.success && typeof showButterbarNotice === 'function') {
                            showButterbarNotice(`🌐 Im Browser geöffnet (${dB.path})`);
                        }
                    } catch (e) {
                        if (typeof showButterbarNotice === 'function') showButterbarNotice(`Fehler: ${e.message}`);
                    }
                };
            }
            const dlBtn = document.getElementById('art-dl-btn');
            if (dlBtn) dlBtn.onclick = () => triggerDownload(item.name, content);
            const copyPathBtn = document.getElementById('art-copy-path-btn');
            if (copyPathBtn) copyPathBtn.onclick = () => { if (typeof copyToClipboard === 'function') copyToClipboard(item.path); };
            const openSysBtn = document.getElementById('art-open-sys-btn');
            if (openSysBtn) openSysBtn.onclick = () => { if (typeof openArtifactExternal === 'function') openArtifactExternal(item.path); };
            const delBtn = document.getElementById('art-delete-btn');
            if (delBtn) delBtn.onclick = () => { if (typeof deleteArtifactItem === 'function') deleteArtifactItem(item.path); };
            const sideBtn = document.getElementById('art-side-btn');
            if (sideBtn) {
                sideBtn.onclick = () => {
                    const sideKind = isHtmlFile
                        ? 'html'
                        : (lowerName.endsWith('.svg') ? 'svg' : item.kind);
                    openRawInSidePreview({ title: item.name, kind: sideKind, lang: lowerName.split('.').pop(), code: content });
                };
            }
        } catch (err) {
            pane.innerHTML = `<div style="color:var(--danger); font-size:0.82rem;">Fehler beim Laden des Artefakts: ${esc(err.message)}</div>`;
        }
    }

    const inlinePreviewCache = new Map();

    function parsePreviewAttrs(raw) {
        const attrs = {};
        const re = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'}]+))/g;
        let m;
        while ((m = re.exec(String(raw || ''))) !== null) {
            attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
        }
        return attrs;
    }

    function preprocessMarkdownDirectives(mdText) {
        const src = String(mdText || '');
        if (!src.includes('::preview{') && !src.includes('MEDIA:')) return src;
        const lines = src.split(/\r?\n/);
        let inFence = false;
        const out = [];
        for (const line of lines) {
            const trimmed = line.trim();
            if (/^(`{3,}|~{3,})/.test(trimmed)) {
                inFence = !inFence;
                out.push(line);
                continue;
            }
            if (!inFence) {
                const pv = trimmed.match(/^::preview\{([^}\r\n]+)\}$/);
                if (pv) {
                    const attrs = parsePreviewAttrs(pv[1]);
                    const target = (attrs.file || attrs.path || attrs.url || attrs.src || '').trim();
                    if (target) {
                        const title = (attrs.title || attrs.label || '').trim();
                        const height = (attrs.height || '').trim();
                        const kind = (attrs.kind || '').trim();
                        out.push(
                            `<div class="hermes-inline-preview" data-preview-target="${esc(target)}" data-preview-title="${esc(title)}" data-preview-height="${esc(height)}" data-preview-kind="${esc(kind)}"></div>`
                        );
                        continue;
                    }
                }
                const med = trimmed.match(/^MEDIA:([^\r\n]+)$/);
                if (med) {
                    const target = med[1].trim().replace(/^["']|["']$/g, '');
                    if (target) {
                        out.push(`<div class="hermes-inline-media" data-media-target="${esc(target)}"></div>`);
                        continue;
                    }
                }
            }
            out.push(line);
        }
        return out.join('\n');
    }

    function injectThemeVarsIntoHtml(html) {
        const src = String(html || '');
        const styleTag = `<style data-hermes-host-vars>:root{--foreground:#e2e8f0;--muted-foreground:#94a3b8;--accent:#38bdf8;--border:rgba(148,163,184,0.22);--card:rgba(15,23,42,0.65);}</style>`;
        if (/<head[\s>]/i.test(src)) {
            return src.replace(/<head([^>]*)>/i, `<head$1>${styleTag}`);
        }
        if (/<html[\s>]/i.test(src)) {
            return src.replace(/<html([^>]*)>/i, `<html$1><head>${styleTag}</head>`);
        }
        if (/^<!doctype[^>]*>/i.test(src)) {
            return src.replace(/^(<!doctype[^>]*>)/i, `$1${styleTag}`);
        }
        return `${styleTag}${src}`;
    }

    function inlinePreviewCacheKey(target) {
        const sid = activeSessionIdForSandbox();
        return sid ? `${sid}::${target}` : String(target || '');
    }

    function renderInlinePreviewElement(el, target, title, heightPx) {
        const name = basenameOfPath(target) || target;
        const displayTitle = title || name;
        const lowerName = name.toLowerCase();
        const isRemote = isHttpUrl(target);
        const isHtml = isRemote || lowerName.endsWith('.html') || lowerName.endsWith('.htm');
        const isSvg = lowerName.endsWith('.svg');
        const icon = isHtml ? '🌐' : (isSvg ? '🎨' : '📄');
        const cacheKey = inlinePreviewCacheKey(target);
        const cached = inlinePreviewCache.get(cacheKey);
        const collapsed = el.dataset.collapsed === '1';

        let bodyHtml = '';
        if (collapsed) {
            bodyHtml = '';
        } else if (isRemote) {
            bodyHtml = `<iframe class="hermes-inline-preview-frame" src="${esc(target)}" sandbox="allow-scripts allow-forms" style="height:${heightPx}px;"></iframe>`;
        } else if (cached && cached.status === 'ok') {
            if (isSvg && !cached.content.startsWith('data:')) {
                const safeSvg = (typeof DOMPurify !== 'undefined')
                    ? DOMPurify.sanitize(cached.content, { USE_PROFILES: { svg: true, svgFilters: true }, ALLOW_DATA_ATTR: false })
                    : esc(cached.content);
                bodyHtml = `<div class="hermes-inline-preview-svg">${safeSvg}</div>`;
            } else if (isHtml) {
                bodyHtml = `<iframe class="hermes-inline-preview-frame" sandbox="allow-scripts" style="height:${heightPx}px;"></iframe>`;
            } else {
                bodyHtml = `<pre class="hermes-inline-preview-code">${esc(cached.content.slice(0, 20000))}</pre>`;
            }
        } else if (cached && cached.status === 'error') {
            bodyHtml = `<div class="hermes-inline-preview-status error">⚠️ Vorschau konnte nicht geladen werden: ${esc(cached.error || 'Datei nicht gefunden')}</div>`;
        } else {
            bodyHtml = `<div class="hermes-inline-preview-status">⏳ Lade interaktive Vorschau (<code>${esc(name)}</code>)…</div>`;
        }

        el.innerHTML = `
            <div class="hermes-inline-preview-header">
                <div class="hermes-inline-preview-meta">
                    <span>${icon}</span>
                    <div style="min-width:0;">
                        <div class="hermes-inline-preview-title">${esc(displayTitle)}</div>
                        <div class="hermes-inline-preview-path" title="${esc(target)}">${esc(target)}</div>
                    </div>
                </div>
                <div class="hermes-inline-preview-actions">
                    <button type="button" class="btn-send" style="padding:2px 9px; font-size:0.72rem;" data-inline-side>🖥️ Side-Preview</button>
                    ${isHtml && cached && cached.status === 'ok' ? `<button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-inline-browser title="Im System-Browser öffnen">🌐 Browser</button>` : ''}
                    ${!isRemote ? `<button type="button" class="btn-outline" style="padding:2px 7px; font-size:0.72rem;" data-inline-reload title="Neu laden">↻</button>` : ''}
                    <button type="button" class="btn-outline" style="padding:2px 7px; font-size:0.72rem;" data-inline-toggle title="Ein-/Ausklappen">${collapsed ? '▸' : '▾'}</button>
                </div>
            </div>
            ${bodyHtml}
        `;

        if (!collapsed && !isRemote && isHtml && cached && cached.status === 'ok') {
            const ifr = el.querySelector('.hermes-inline-preview-frame');
            if (ifr) void mountSandboxedHtmlFrame(ifr, injectThemeVarsIntoHtml(cached.content));
        }

        const sideBtn = el.querySelector('[data-inline-side]');
        if (sideBtn) {
            sideBtn.onclick = () => openRawInSidePreview({
                url: target,
                title: displayTitle,
                code: (cached && cached.status === 'ok') ? cached.content : undefined,
                _localLoaded: Boolean(cached && cached.status === 'ok'),
            });
        }
        const browserBtn = el.querySelector('[data-inline-browser]');
        if (browserBtn && cached && cached.status === 'ok') {
            browserBtn.onclick = async () => {
                const base = typeof API_BASE === 'string' ? API_BASE : '';
                try {
                    const resB = await fetch(`${base}/api/artifacts/open-html`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ content: cached.content }),
                    });
                    const dB = await resB.json();
                    if (dB && dB.success && typeof showButterbarNotice === 'function') {
                        showButterbarNotice(`🌐 Im Browser geöffnet (${dB.path})`);
                    }
                } catch (_) {}
            };
        }
        const reloadBtn = el.querySelector('[data-inline-reload]');
        if (reloadBtn) {
            reloadBtn.onclick = () => {
                inlinePreviewCache.delete(inlinePreviewCacheKey(target));
                delete el.dataset.hermesPreviewBound;
                void hydrateInlinePreview(el, target, title, heightPx);
            };
        }
        const toggleBtn = el.querySelector('[data-inline-toggle]');
        if (toggleBtn) {
            toggleBtn.onclick = () => {
                el.dataset.collapsed = collapsed ? '0' : '1';
                renderInlinePreviewElement(el, target, title, heightPx);
            };
        }
    }

    async function hydrateInlinePreview(el, target, title, heightPx) {
        renderInlinePreviewElement(el, target, title, heightPx);
        if (isHttpUrl(target)) return;
        const sid = activeSessionIdForSandbox();
        const cacheKey = inlinePreviewCacheKey(target);
        const cached = inlinePreviewCache.get(cacheKey);
        if (cached && (cached.status === 'ok' || cached.status === 'loading')) return;

        inlinePreviewCache.set(cacheKey, { status: 'loading', content: '' });
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        try {
            if (typeof fetch !== 'function') throw new Error('fetch nicht verfügbar');
            const sidParam = sid ? `&session_id=${encodeURIComponent(sid)}` : '';
            const isHtmlFile = /\.html?(?:[?#].*)?$/i.test(String(target || '').trim());
            const bundleParam = isHtmlFile ? '&bundle_preview=1' : '';
            const res = await fetch(`${base}/api/files/read?path=${encodeURIComponent(target)}${sidParam}${bundleParam}`);
            const data = await res.json();
            if (res.ok && data && data.ok && typeof data.content === 'string') {
                inlinePreviewCache.set(cacheKey, { status: 'ok', content: data.content });
            } else {
                inlinePreviewCache.set(cacheKey, {
                    status: 'error',
                    content: '',
                    error: (data && data.error) ? data.error : `HTTP ${res.status}`,
                });
            }
        } catch (err) {
            inlinePreviewCache.set(cacheKey, {
                status: 'error',
                content: '',
                error: err && err.message ? err.message : 'Lesefehler',
            });
        }
        if (el.isConnected !== false) {
            renderInlinePreviewElement(el, target, title, heightPx);
        }
    }

    function decorateInlinePreviews(container) {
        if (!container || typeof container.querySelectorAll !== 'function') return;
        container.querySelectorAll('.hermes-inline-preview').forEach((el) => {
            const target = el.getAttribute('data-preview-target') || '';
            if (!target) return;
            const title = el.getAttribute('data-preview-title') || '';
            const rawH = parseInt(el.getAttribute('data-preview-height') || '', 10);
            const heightPx = Number.isFinite(rawH) && rawH >= 160 && rawH <= 1200 ? rawH : 440;
            if (el.dataset.hermesPreviewBound === target) return;
            el.dataset.hermesPreviewBound = target;
            void hydrateInlinePreview(el, target, title, heightPx);
        });

        container.querySelectorAll('.hermes-inline-media').forEach((el) => {
            const target = el.getAttribute('data-media-target') || '';
            if (!target || el.dataset.hermesMediaBound === target) return;
            el.dataset.hermesMediaBound = target;
            const name = basenameOfPath(target) || target;
            const isImg = /\.(png|jpe?g|webp|gif|svg)$/i.test(name);
            const icon = isImg ? '🖼️' : (/\.(mp3|wav|ogg|m4a)$/i.test(name) ? '🔊' : (/\.(mp4|webm)$/i.test(name) ? '🎬' : '📄'));
            el.innerHTML = `
                <div class="hermes-inline-preview-header">
                    <div class="hermes-inline-preview-meta">
                        <span>${icon}</span>
                        <div style="min-width:0;">
                            <div class="hermes-inline-preview-title">${esc(name)}</div>
                            <div class="hermes-inline-preview-path" title="${esc(target)}">${esc(target)}</div>
                        </div>
                    </div>
                    <div class="hermes-inline-preview-actions">
                        <button type="button" class="btn-send" style="padding:2px 9px; font-size:0.72rem;" data-media-side>🖥️ Vorschau</button>
                        <button type="button" class="btn-outline" style="padding:2px 8px; font-size:0.72rem;" data-media-open>📂 Öffnen</button>
                    </div>
                </div>
            `;
            const sideBtn = el.querySelector('[data-media-side]');
            if (sideBtn) sideBtn.onclick = () => openRawInSidePreview({ url: target, title: name });
            const openBtn = el.querySelector('[data-media-open]');
            if (openBtn) openBtn.onclick = () => { if (typeof openArtifactExternal === 'function') openArtifactExternal(target); };
        });
    }

    function jumpToSession(sessionId) {
        if (!sessionId) return;
        if (typeof switchNav === 'function') switchNav('chat');
        if (typeof selectSession === 'function') selectSession(sessionId);
    }

    function handleDesktopUiEvent(data) {
        if (!data || data.type !== 'desktop_ui') return;
        const ev = data.event;
        const payload = data.payload || {};
        if (ev === 'preview.open') {
            const url = payload.url || payload.target || '';
            openRawInSidePreview({
                url,
                title: payload.title || payload.label || basenameOfPath(url) || url,
                kind: payload.kind,
                lang: payload.language || payload.lang,
                content: payload.content,
            });
        } else if (ev === 'preview.close') {
            clearPreview();
            if (typeof closeSideToolsPane === 'function') closeSideToolsPane();
        } else if (ev === 'theme.apply' && payload && typeof payload === 'object') {
            Object.entries(payload).forEach(([k, v]) => {
                if (typeof v === 'string') {
                    const cssVar = k.startsWith('--') ? k : `--${k.replace(/_/g, '-')}`;
                    document.documentElement.style.setProperty(cssVar, v);
                }
            });
            if (typeof showButterbarNotice === 'function') showButterbarNotice('🎨 Desktop-Theme aktualisiert');
        } else if (ev === 'shell.menu') {
            window.dispatchEvent(new CustomEvent('hermes:native-menu', { detail: payload.action || '' }));
        } else if (ev === 'shell.deep_link') {
            window.dispatchEvent(new CustomEvent('hermes:deep-link', { detail: payload }));
        }
    }

    const subagentSandboxArtifactsByParent = new Map();

    function registerSubagentPreviewArtifact(ev) {
        if (!ev || !ev.url) return;
        const parentKey = String(ev.parent_session_id || activeSessionIdForSandbox() || 'default');
        const list = subagentSandboxArtifactsByParent.get(parentKey) || [];
        const entry = {
            session_id: String(ev.session_id || ''),
            url: String(ev.url || ''),
            label: String(ev.label || basenameOfPath(ev.url) || ev.url),
            rel_path: String(ev.url || '').replace(/^[/\\]sandbox[/\\]/i, ''),
            timestamp: ev.timestamp || new Date().toISOString(),
        };
        const dedup = list.filter((it) => !(it.session_id === entry.session_id && it.url === entry.url));
        dedup.unshift(entry);
        subagentSandboxArtifactsByParent.set(parentKey, dedup.slice(0, 30));
    }

    function activeSessionIdForSandbox() {
        if (typeof currentLiveSessionId === 'function') {
            const s = currentLiveSessionId();
            if (s) return s;
        }
        return (typeof window !== 'undefined' && window.__activeSessionId) ? window.__activeSessionId : '';
    }

    async function refreshSandboxFiles() {
        const box = document.getElementById('preview-sandbox-files-box');
        if (!box) return;
        const sid = activeSessionIdForSandbox();
        if (!sid) {
            box.innerHTML = `<div style="font-size:0.72rem; color:var(--text-secondary);">🧪 <strong>/sandbox</strong>: Kein aktiver Chat ausgewählt.</div>`;
            return;
        }
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        try {
            const res = await fetch(`${base}/api/sessions/${encodeURIComponent(sid)}/sandbox-files`, { cache: 'no-store' });
            const data = await res.json();
            const files = (data && data.ok && Array.isArray(data.files)) ? data.files : [];
            const subItems = subagentSandboxArtifactsByParent.get(sid) || [];
            if (files.length === 0 && subItems.length === 0) {
                box.innerHTML = `<div style="font-size:0.72rem; color:var(--text-secondary);">🧪 <strong>/sandbox</strong>: Noch keine Dateien in dieser Session erzeugt.</div>`;
                return;
            }
            const subHtml = subItems.map((sa) => {
                const vPath = esc(sa.url);
                const labelAttr = esc(sa.label);
                const relAttr = esc(sa.rel_path);
                const subSidAttr = esc(sa.session_id);
                const isSbRel = /^[/\\]sandbox[/\\]/i.test(sa.url);
                return `
                    <div style="display:flex; align-items:center; justify-content:space-between; gap:0.35rem; padding:0.3rem 0.45rem; border:1px dashed rgba(168,85,247,0.45); border-radius:6px; background:var(--bg-card); font-size:0.72rem;">
                        <span style="font-family:monospace; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${vPath}">🤖 ${labelAttr}</span>
                        <div style="display:flex; gap:0.2rem; flex-shrink:0;">
                            <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px;" data-sb-vpath="${vPath}" data-sb-name="${labelAttr}" data-sb-sid="${subSidAttr}" data-on-click="window.HermesArtifacts.openRawInSidePreview({ url: this.dataset.sbVpath, title: this.dataset.sbName, sessionId: this.dataset.sbSid })" title="Subagent-Vorschau isoliert öffnen">👁️</button>
                            <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px;" data-sb-vpath="${vPath}" data-sb-name="${labelAttr}" data-sb-sid="${subSidAttr}" data-on-click="window.HermesArtifacts.downloadSandboxFile(this.dataset.sbVpath, this.dataset.sbName, this.dataset.sbSid)" title="Herunterladen">⬇️</button>
                            ${isSbRel ? `<button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px; border-color:#38bdf8; color:#38bdf8;" data-sb-rel="${relAttr}" data-sb-sid="${subSidAttr}" data-on-click="window.HermesArtifacts.promoteSandboxFile(this.dataset.sbRel, false, this.dataset.sbSid)" title="Geprüfte Subagent-Datei ins Projekt übernehmen">📂 Projekt</button>` : ''}
                        </div>
                    </div>
                `;
            }).join('');
            box.innerHTML = `
                <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.45rem;">
                    <span style="font-size:0.74rem; font-weight:700; color:var(--text-primary);">🧪 Sandbox-Dateien (${files.length + subItems.length})</span>
                    <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px;" data-on-click="window.HermesArtifacts.refreshSandboxFiles()">↻</button>
                </div>
                <div style="display:flex; flex-direction:column; gap:0.3rem; max-height:220px; overflow-y:auto;">
                    ${subHtml}
                    ${files.map((f) => {
                        const sz = f.size >= 1024 ? `${Math.round(f.size / 1024)} KB` : `${f.size} B`;
                        const vPath = esc(f.virtual_path || `/sandbox/${f.rel_path}`);
                        const relAttr = esc(f.rel_path || f.name);
                        const nameAttr = esc(f.name || f.rel_path);
                        return `
                            <div style="display:flex; align-items:center; justify-content:space-between; gap:0.35rem; padding:0.3rem 0.45rem; border:1px solid var(--border); border-radius:6px; background:var(--bg-card); font-size:0.72rem;">
                                <span style="font-family:monospace; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${vPath}">📄 ${nameAttr} <span style="opacity:0.65;">(${sz})</span></span>
                                <div style="display:flex; gap:0.2rem; flex-shrink:0;">
                                    ${f.previewable ? `<button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px;" data-sb-vpath="${vPath}" data-sb-name="${nameAttr}" data-on-click="window.HermesArtifacts.openRawInSidePreview({ url: this.dataset.sbVpath, title: this.dataset.sbName })" title="Isoliert in Vorschau öffnen">👁️</button>` : ''}
                                    <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px; border-color:#a855f7; color:#c084fc;" data-sb-rel="${relAttr}" data-sb-name="${nameAttr}" data-on-click="window.HermesArtifacts.saveSandboxFileToArtifact(this.dataset.sbRel, this.dataset.sbName)" title="Dauerhaft in Artefakte übernehmen">📌</button>
                                    <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px;" data-sb-vpath="${vPath}" data-sb-name="${nameAttr}" data-on-click="window.HermesArtifacts.downloadSandboxFile(this.dataset.sbVpath, this.dataset.sbName)" title="Herunterladen">⬇️</button>
                                    <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 6px; border-color:#38bdf8; color:#38bdf8;" data-sb-rel="${relAttr}" data-on-click="window.HermesArtifacts.promoteSandboxFile(this.dataset.sbRel)" title="Geprüfte Datei bewusst ins aktive Projektverzeichnis übernehmen">📂</button>
                                    <button type="button" class="btn-outline" style="font-size:0.66rem; padding:1px 5px; color:#f87171;" data-sb-rel="${relAttr}" data-on-click="window.HermesArtifacts.deleteSandboxFile(this.dataset.sbRel)" title="Sandbox-Datei löschen">🗑️</button>
                                </div>
                            </div>
                        `;
                    }).join('')}
                </div>
            `;
        } catch (_) {
            box.innerHTML = `<div style="font-size:0.72rem; color:var(--text-secondary);">🧪 Sandbox-Dateien konnten nicht geladen werden.</div>`;
        }
    }

    function toggleSandboxDrawer() {
        state.sandboxDrawerOpen = !state.sandboxDrawerOpen;
        renderSidePreviewPane(document.getElementById('side-tools-content'));
    }

    async function saveActiveToArtifact() {
        const entry = getActiveEntry();
        if (!entry || !entry.code) return;
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        try {
            const ext = entry.kind === 'mermaid' ? 'mmd' : (entry.lang || entry.kind || 'txt');
            const res = await fetch(`${base}/api/artifacts/save`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    title: entry.title || 'Artefakt',
                    kind: entry.kind || 'code',
                    ext,
                    content: entry.code,
                }),
            });
            const data = await res.json();
            if (data && data.ok) {
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`📌 In Artefakte gespeichert: ${(data.artifact && data.artifact.name) || entry.title}`);
                }
            } else if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`⚠ ${(data && data.error) || 'Speichern fehlgeschlagen'}`);
            }
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ Fehler: ${e.message}`);
        }
    }

    async function saveSandboxFileToArtifact(relPath, title, explicitSessionId) {
        const sid = explicitSessionId || activeSessionIdForSandbox();
        if (!sid || !relPath) return false;
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        try {
            const res = await fetch(`${base}/api/sessions/${encodeURIComponent(sid)}/sandbox-files/to-artifact`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ rel_path: relPath, title: title || null }),
            });
            const data = await res.json();
            if (data && data.ok) {
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`📌 In Artefakte übernommen: ${(data.artifact && data.artifact.name) || relPath}`);
                }
                if (typeof reloadActiveArtifactsView === 'function' && document.getElementById('view-artifacts')?.classList.contains('active')) {
                    reloadActiveArtifactsView();
                }
                return true;
            }
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`⚠ ${(data && data.error) || 'Übernahme in Artefakte fehlgeschlagen'}`);
            }
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ Fehler: ${e.message}`);
        }
        return false;
    }

    async function deleteSandboxFile(relPath, explicitSessionId) {
        const sid = explicitSessionId || activeSessionIdForSandbox();
        if (!sid || !relPath) return false;
        const ok = typeof window.hermesConfirm === 'function'
            ? await window.hermesConfirm(
                `Sandbox-Datei „${relPath}“ dauerhaft löschen?`,
                { title: 'Sandbox-Datei löschen', okLabel: 'Löschen', danger: true }
            )
            : true;
        if (!ok) return false;
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        try {
            const res = await fetch(`${base}/api/sessions/${encodeURIComponent(sid)}/sandbox-files/delete`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ rel_path: relPath }),
            });
            const data = await res.json();
            if (data && data.ok) {
                if (typeof showToast === 'function') showToast(`🗑️ Sandbox-Datei gelöscht: ${relPath}`);
                void refreshSandboxFiles();
                return true;
            }
            if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`⚠ ${(data && data.error) || 'Löschen fehlgeschlagen'}`);
            }
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ Fehler: ${e.message}`);
        }
        return false;
    }

    async function downloadSandboxFile(virtualPath, filename, explicitSessionId) {
        const sid = explicitSessionId || activeSessionIdForSandbox();
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        const isSandboxRel = /^[/\\]sandbox[/\\]/i.test(String(virtualPath || ''));
        if (sid && isSandboxRel) {
            const cleanRel = String(virtualPath).replace(/^[/\\]sandbox[/\\]/i, '');
            try {
                const res = await fetch(`${base}/api/sessions/${encodeURIComponent(sid)}/sandbox-files/download?rel_path=${encodeURIComponent(cleanRel)}`);
                if (res.ok) {
                    const blob = await res.blob();
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = filename || basenameOfPath(cleanRel) || 'sandbox-file';
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 1500);
                    return;
                }
            } catch (_) { /* Fallback unten */ }
        }
        try {
            const sidParam = sid ? `&session_id=${encodeURIComponent(sid)}` : '';
            const res = await fetch(`${base}/api/files/read?path=${encodeURIComponent(virtualPath)}${sidParam}`);
            const data = await res.json();
            if (data && data.ok && typeof data.content === 'string') {
                triggerDownload(filename || basenameOfPath(virtualPath), data.content);
            } else if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`⚠ ${(data && data.error) || 'Download fehlgeschlagen'}`);
            }
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ Fehler: ${e.message}`);
        }
    }

    async function promoteSandboxFile(relPath, overwrite, explicitSessionId) {
        const sid = explicitSessionId || activeSessionIdForSandbox();
        if (!sid || !relPath) return;
        const base = typeof API_BASE === 'string' ? API_BASE : '';
        try {
            const res = await fetch(`${base}/api/sessions/${encodeURIComponent(sid)}/sandbox-files/promote`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ rel_path: relPath, overwrite: !!overwrite }),
            });
            const data = await res.json();
            if (data && data.ok) {
                if (typeof showButterbarNotice === 'function') {
                    showButterbarNotice(`✔ Ins Projekt übernommen: ${data.dest_rel || relPath}`);
                }
            } else if (data && data.exists && !overwrite) {
                const ok = typeof window.hermesConfirm === 'function'
                    ? await window.hermesConfirm(
                        `Datei „${relPath}“ existiert bereits im Projektverzeichnis.\n\nSoll die bestehende Projektdatei überschrieben werden?`,
                        { title: 'Projektdatei überschreiben?', okLabel: 'Überschreiben', danger: true }
                    )
                    : false;
                if (ok) return promoteSandboxFile(relPath, true, sid);
            } else if (typeof showButterbarNotice === 'function') {
                showButterbarNotice(`⚠ ${(data && data.error) || 'Übernahme fehlgeschlagen'}`);
            }
        } catch (e) {
            if (typeof showButterbarNotice === 'function') showButterbarNotice(`⚠ Fehler: ${e.message}`);
        }
    }

    window.HermesArtifacts = {
        state,
        detectKind,
        registerArtifact,
        registerSubagentPreviewArtifact,
        decorateMessageCodeBlocks,
        preprocessMarkdownDirectives,
        decorateInlinePreviews,
        openArtifactInSidePreview,
        openRawInSidePreview,
        renderSidePreviewPane,
        navigateUrl,
        reloadActive,
        loadSampleSandbox,
        refreshSandboxFiles,
        toggleSandboxDrawer,
        saveActiveToArtifact,
        saveSandboxFileToArtifact,
        deleteSandboxFile,
        downloadSandboxFile,
        promoteSandboxFile,
        mountSandboxedHtmlFrame,
        stepVersion,
        setViewMode,
        clearPreview,
        copyActive,
        downloadActive,
        openActiveInBrowser,
        renderWorkspaceFilePreview,
        toggleWorkspaceEdit,
        saveWorkspaceFile,
        copyWorkspaceFile,
        updateArtifactSidebarCounts,
        openImageLightbox,
        renderSelectedArtifact,
        jumpToSession,
        handleDesktopUiEvent,
    };
})();
