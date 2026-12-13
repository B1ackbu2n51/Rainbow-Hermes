// ============================================================================
// Hermes Desktop — Modular Capabilities Manager (Skills, Hub, Curator,
// Toolsets, MCP Server & Catalog, Desktop Plugins)
// ============================================================================
(function () {
    'use strict';

    const state = {
        skillsSubTab: 'local', // 'local' | 'hub' | 'curator'
        skillsFilter: '',
        skillsProvenance: 'all',
        skillsStatusFilter: 'all', // 'all' | 'active' | 'inactive'
        skillsKindFilter: 'all', // 'all' | 'group' | 'definition' | 'design' | 'workflow'
        skillsViewMode: (() => {
            try {
                return (typeof localStorage !== 'undefined' && localStorage.getItem('hermes_skills_view_mode') === 'grid') ? 'grid' : 'tree';
            } catch {
                return 'tree';
            }
        })(),
        skillsCollapsedGroups: Object.create(null),
        skillsSort: 'name', // 'name' | 'active_first' | 'inactive_first' | 'provenance'
        localSkills: [],
        hubSources: [],
        hubOfficial: [],
        hubSearchResults: null,
        curatorStatus: null,
        lastCuratorReview: null,
        editingSkill: null, // { name, path, provenance, editable, isNew }
        skillEditMode: false,

        toolsetsCatalog: [],
        toolsetsPresets: [],
        toolsetsActiveSchemaTokens: 0,
        toolsetsTotalActiveTools: 0,
        toolsetsFilter: '',
        toolsetsPendingSeq: {},
        toolsetsLastCommitted: {},
        toolsetsInFlight: 0,
        toolsetsNeedsResync: false,
        toolsetsMutationEpoch: 0,

        mcpSubTab: 'installed', // 'installed' | 'catalog'
        mcpServers: [],
        mcpCatalog: [],
        mcpFilter: '',
        mcpTransportFilter: 'all',
        mcpProbeResults: {},
        oauthPollers: {},

        pluginsSubTab: 'installed', // 'installed' | 'marketplace'
        pluginsData: { installed: [], marketplace: [] },
        pluginsFilter: '',
        pluginsCategoryFilter: 'all',

        skillsMount: null,
        toolsetsMount: null,
        mcpMount: null,
        pluginsMount: null,
    };

    function base() {
        return typeof API_BASE !== 'undefined' ? API_BASE : window.location.origin;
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

    function renderMdSafe(mdText) {
        if (typeof renderMarkdown === 'function') return renderMarkdown(mdText || '');
        if (window.marked && window.DOMPurify) {
            const raw = window.marked.parse(String(mdText || ''));
            if (typeof window.sanitizeHermesMarkdownHtml === 'function') {
                return window.sanitizeHermesMarkdownHtml(raw);
            }
            return window.DOMPurify.sanitize(raw, { ALLOW_DATA_ATTR: false });
        }
        return `<pre style="white-space:pre-wrap;">${esc(mdText || '')}</pre>`;
    }

    // ------------------------------------------------------------------------
    // Dynamic lightweight sub-modals (Catalog Env, MCP Tool Filter, Plugin Settings)
    // ------------------------------------------------------------------------
    function ensureOverlayModal() {
        let modal = document.getElementById('hermes-cap-overlay-modal');
        if (modal) return modal;
        modal = document.createElement('div');
        modal.id = 'hermes-cap-overlay-modal';
        modal.className = 'modal-backdrop';
        modal.onclick = (e) => {
            if (e.target === modal) modal.classList.remove('open');
        };
        modal.innerHTML = `
            <div class="palette-window" style="width: 580px; max-width:95vw; max-height:85vh; display:flex; flex-direction:column; padding: 1.4rem; background:var(--bg-card); border:1px solid var(--border); border-radius: 12px; box-shadow: 0 25px 50px rgba(0,0,0,0.75);">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.85rem;">
                    <h3 id="hermes-cap-overlay-title" style="margin:0; font-size:1.05rem; font-weight:700; color:var(--text-primary);">Dialog</h3>
                    <span style="cursor:pointer; color:var(--text-secondary); font-size:1.15rem;" data-on-click="document.getElementById('hermes-cap-overlay-modal').classList.remove('open')">✕</span>
                </div>
                <div id="hermes-cap-overlay-body" style="flex:1; overflow-y:auto; display:flex; flex-direction:column; gap:0.75rem;"></div>
            </div>
        `;
        document.body.appendChild(modal);
        return modal;
    }

    function openOverlay(title, bodyHtml) {
        const modal = ensureOverlayModal();
        const titleEl = document.getElementById('hermes-cap-overlay-title');
        const bodyEl = document.getElementById('hermes-cap-overlay-body');
        if (titleEl) titleEl.textContent = title;
        if (bodyEl) bodyEl.innerHTML = bodyHtml;
        modal.classList.add('open');
    }

    function closeOverlay() {
        const modal = document.getElementById('hermes-cap-overlay-modal');
        if (modal) modal.classList.remove('open');
    }

    // ========================================================================
    // A. SKILLS, SKILL EDITOR, SKILLS HUB & CURATOR
    // ========================================================================
    async function loadLocalSkills() {
        const res = await fetch(`${base()}/api/skills/list`);
        const data = await res.json();
        state.localSkills = Array.isArray(data.skills) ? data.skills : [];
        const badge = document.getElementById('skills-count-badge');
        if (badge) {
            const activeCount = state.localSkills.filter(s => s.enabled !== false).length;
            badge.textContent = `${state.localSkills.length} Skills (${activeCount} aktiv)`;
        }
        return state.localSkills;
    }

    function captureScrollChain(el) {
        const chain = [];
        let cur = el;
        while (cur && cur.nodeType === 1) {
            if (cur.scrollTop > 0) chain.push([cur, cur.scrollTop]);
            cur = cur.parentElement;
        }
        return chain;
    }

    function restoreScrollChain(chain) {
        if (!chain || !chain.length) return;
        const apply = () => {
            for (const [node, top] of chain) {
                node.scrollTop = top;
            }
        };
        apply();
        if (typeof requestAnimationFrame === 'function') requestAnimationFrame(apply);
    }

    async function renderSkillsTab(container) {
        container = container || state.skillsMount || document.getElementById('capabilities-body');
        if (!container) return;
        const scrollChain = captureScrollChain(container);
        state.skillsMount = container;
        if (!container.querySelector('#cap-skills-subbody')) {
            container.innerHTML = `<div style="padding:1rem; color:var(--text-secondary); font-size:0.85rem;">Lade Skills, Hub & Curator…</div>`;
        }
        try {
            await loadLocalSkills();
        } catch (e) {
            container.innerHTML = `<div class="cap-card" style="color:#f87171;">Fehler beim Laden der Skills: ${esc(e.message || e)}</div>`;
            return;
        }

        const subTabs = [
            { id: 'local', label: `📚 Lokale Skills (${state.localSkills.length})` },
            { id: 'hub', label: '🌐 Skills Hub & Suche' },
            { id: 'curator', label: '🧹 Skill Curator' },
        ];

        container.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.85rem;">
                <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:0.65rem;">
                    <div>
                        <h3 style="margin:0; font-size:1.05rem; color:var(--text-primary);">Fähigkeiten & Agent-Skills</h3>
                        <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:2px;">
                            Verwalte, bearbeite und prüfe aktive <code>SKILL.md</code>-Anleitungen, Hub-Pakete und Curator-Lifecycle.
                        </div>
                    </div>
                    <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
                        <button class="topbar-btn" style="background:rgba(56,189,248,0.16); border-color:rgba(56,189,248,0.55); color:var(--accent, #0284c7); font-weight:600;" data-on-click="window.HermesCapabilities.openNewSkillModal()">＋ Neuer Skill</button>
                        <button class="topbar-btn" style="background:rgba(168,85,247,0.15); border-color:rgba(168,85,247,0.45); color:#c084fc; font-weight:600;" data-on-click="window.HermesCapabilities.openNewGroupSkillModal()">📦 Neue Gruppe</button>
                        <button class="topbar-btn" style="background:rgba(244,63,94,0.15); border-color:rgba(244,63,94,0.45); color:#fb7185; font-weight:600;" data-on-click="if(window.HermesScreenLearn) window.HermesScreenLearn.openModal()">🎥 Aus Screenrecord lernen</button>
                        <button class="topbar-btn" data-on-click="if(typeof toggleSkillImportPanel==='function') toggleSkillImportPanel(); else window.HermesCapabilities.promptSkillImport();">📥 Importieren</button>
                    </div>
                </div>

                <div style="display:flex; gap:0.4rem; border-bottom:1px solid var(--border); padding-bottom:0.5rem; flex-wrap:wrap;">
                    ${subTabs.map(t => `
                        <button class="topbar-btn" style="${state.skillsSubTab === t.id ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);' : 'opacity:0.8;'}"
                            data-subtab-id="${esc(t.id)}" data-on-click="window.HermesCapabilities.switchSkillsSubTab(this.dataset.subtabId)">${esc(t.label)}</button>
                    `).join('')}
                </div>

                <div id="cap-skills-subbody"></div>
            </div>
        `;

        const subBody = document.getElementById('cap-skills-subbody');
        if (state.skillsSubTab === 'local') {
            renderLocalSkillsSubTab(subBody);
        } else if (state.skillsSubTab === 'hub') {
            await renderSkillsHubSubTab(subBody);
        } else if (state.skillsSubTab === 'curator') {
            await renderSkillsCuratorSubTab(subBody);
        }
        restoreScrollChain(scrollChain);
    }

    function renderSkillKindBadge(kind) {
        const k = String(kind || '').toLowerCase();
        if (k === 'group') {
            return `<span style="font-size:0.66rem; padding:1px 6px; border-radius:999px; border:1px solid rgba(168,85,247,0.45); background:rgba(168,85,247,0.14); color:#c084fc; white-space:nowrap;">📦 Gruppe</span>`;
        }
        if (k === 'definition') {
            return `<span style="font-size:0.66rem; padding:1px 6px; border-radius:999px; border:1px solid rgba(245,158,11,0.45); background:rgba(245,158,11,0.14); color:#fbbf24; white-space:nowrap;">📐 Definition</span>`;
        }
        if (k === 'design') {
            return `<span style="font-size:0.66rem; padding:1px 6px; border-radius:999px; border:1px solid rgba(236,72,153,0.45); background:rgba(236,72,153,0.14); color:#f472b6; white-space:nowrap;">🎨 Design</span>`;
        }
        return '';
    }

    function renderSkillCardHtml(s) {
        const isEnabled = s.enabled !== false;
        const prov = s.provenance || 'user';
        const provColors = {
            builtin: 'background:rgba(56,189,248,0.14); color:var(--accent); border-color:rgba(56,189,248,0.3);',
            bundled: 'background:rgba(56,189,248,0.14); color:var(--accent); border-color:rgba(56,189,248,0.3);',
            workspace: 'background:rgba(16,185,129,0.14); color:#34d399; border-color:rgba(16,185,129,0.3);',
            hub: 'background:rgba(168,85,247,0.14); color:#c084fc; border-color:rgba(168,85,247,0.3);',
            external: 'background:rgba(148,163,184,0.16); color:var(--text-secondary); border-color:rgba(148,163,184,0.35);',
            user: 'background:rgba(245,158,11,0.14); color:#fbbf24; border-color:rgba(245,158,11,0.3);',
        };
        const provStyle = provColors[prov] || provColors.user;
        const includes = Array.isArray(s.includes) ? s.includes.filter(Boolean) : [];
        const grp = s.group ? String(s.group) : '';
        return `
            <div class="cap-card" style="display:flex; flex-direction:column; gap:0.55rem; padding:0.85rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; opacity:${isEnabled ? '1' : '0.68'};">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
                    <div style="min-width:0;">
                        <div style="display:flex; align-items:center; gap:0.35rem; flex-wrap:wrap;">
                            <strong style="font-size:0.9rem; color:var(--text-primary);">${esc(s.name)}</strong>
                            ${renderSkillKindBadge(s.kind)}
                            <span style="font-size:0.66rem; padding:1px 6px; border-radius:999px; border:1px solid; ${provStyle}">${esc(prov)}</span>
                            ${includes.length > 0 ? `<span title="Lädt Sub-Skills automatisch mit: ${esc(includes.join(', '))}" style="font-size:0.66rem; padding:1px 6px; border-radius:999px; border:1px solid rgba(56,189,248,0.4); background:rgba(56,189,248,0.12); color:#38bdf8; white-space:nowrap;">🔗 +${includes.length} Sub-Skills</span>` : ''}
                        </div>
                        <div style="font-family:monospace; font-size:0.7rem; color:#64748b; margin-top:2px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(s.path || '')}">${grp ? `📁 ${esc(grp)} · ` : ''}${esc(s.rel_path || s.path || 'Lokaler Skill')}</div>
                    </div>
                    <label style="display:flex; align-items:center; gap:4px; cursor:pointer; font-size:0.74rem; color:${isEnabled ? '#10b981' : '#94a3b8'}; white-space:nowrap;">
                        <input type="checkbox" ${isEnabled ? 'checked' : ''} data-skill-name="${esc(s.name)}" data-on-change="window.HermesCapabilities.toggleSkill(this.dataset.skillName, this.checked)">
                        ${isEnabled ? 'Aktiv' : 'Aus'}
                    </label>
                </div>
                <div style="font-size:0.79rem; color:var(--text-secondary); line-height:1.4; flex:1;">${esc(s.description || 'Keine Beschreibung hinterlegt.')}</div>
                ${includes.length > 0 ? `<div style="display:flex; flex-wrap:wrap; gap:4px;">${includes.map(inc => `<button type="button" class="topbar-btn" style="font-size:0.66rem; padding:1px 6px;" data-skill-name="${esc(inc)}" data-on-click="window.HermesCapabilities.openSkillDetails(this.dataset.skillName, false)">↳ ${esc(inc)}</button>`).join('')}</div>` : ''}
                <div style="display:flex; gap:0.4rem; flex-wrap:wrap; padding-top:0.35rem; border-top:1px solid rgba(148,163,184,0.12);">
                    <button class="topbar-btn" style="font-size:0.74rem;" data-skill-name="${esc(s.name)}" data-on-click="window.HermesCapabilities.openSkillDetails(this.dataset.skillName, false)">👁️ Ansehen</button>
                    <button class="topbar-btn" style="font-size:0.74rem; border-color:rgba(56,189,248,0.45); color:var(--accent, #0284c7);" data-skill-name="${esc(s.name)}" data-on-click="window.HermesCapabilities.openSkillDetails(this.dataset.skillName, true)">✏️ Bearbeiten</button>
                    <button class="topbar-btn" style="font-size:0.74rem; color:#d97706;" data-skill-name="${esc(s.name)}" data-on-click="window.HermesCapabilities.deleteSkill(this.dataset.skillName, true)" title="In Curator-Archiv verschieben">📦</button>
                    <button class="topbar-btn" style="font-size:0.74rem; color:#ef4444;" data-skill-name="${esc(s.name)}" data-on-click="window.HermesCapabilities.deleteSkill(this.dataset.skillName, false)" title="Endgültig löschen">🗑️</button>
                </div>
            </div>
        `;
    }

    function buildSkillGroupTree(skills) {
        const root = { key: '', label: '', children: new Map(), skills: [] };
        for (const s of skills) {
            const rawGrp = String(s.group || '').trim().replace(/^\/+|\/+$/g, '');
            if (!rawGrp) {
                root.skills.push(s);
                continue;
            }
            const segs = rawGrp.split('/').filter(Boolean);
            let cur = root;
            let acc = '';
            for (const seg of segs) {
                acc = acc ? `${acc}/${seg}` : seg;
                if (!cur.children.has(seg)) {
                    cur.children.set(seg, { key: acc, label: seg, children: new Map(), skills: [] });
                }
                cur = cur.children.get(seg);
            }
            cur.skills.push(s);
        }
        return root;
    }

    function countTreeSkills(node) {
        let total = node.skills.length;
        let active = node.skills.filter(s => s.enabled !== false).length;
        for (const child of node.children.values()) {
            const c = countTreeSkills(child);
            total += c.total;
            active += c.active;
        }
        return { total, active };
    }

    function renderSkillGroupNodeHtml(node, depth) {
        const counts = countTreeSkills(node);
        const collapsed = !!state.skillsCollapsedGroups[node.key];
        const sortedChildren = Array.from(node.children.values()).sort((a, b) => a.label.localeCompare(b.label));
        const indentPx = Math.min(depth, 3) * 14;
        const allEnabled = counts.total > 0 && counts.active === counts.total;
        return `
            <div class="skill-group-node" data-group-key="${esc(node.key)}" style="margin-left:${indentPx}px; border:1px solid var(--border); border-radius:9px; background:var(--bg-card); overflow:hidden;">
                <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem; padding:0.52rem 0.75rem; background:rgba(148,163,184,0.06); border-bottom:${collapsed ? 'none' : '1px solid var(--border)'}; flex-wrap:wrap;">
                    <button type="button" style="background:none; border:none; color:var(--text-primary); cursor:pointer; display:flex; align-items:center; gap:0.4rem; font-weight:700; font-size:0.84rem; padding:0;"
                        data-group-key="${esc(node.key)}" data-on-click="window.HermesCapabilities.toggleSkillGroupCollapse(this.dataset.groupKey)">
                        <span style="font-size:0.72rem; color:var(--text-secondary);">${collapsed ? '▶' : '▼'}</span>
                        <span>📁 ${esc(node.label)}</span>
                        <span style="font-size:0.7rem; font-weight:500; color:var(--text-secondary); font-family:monospace;">(${counts.active}/${counts.total} aktiv)</span>
                    </button>
                    <div style="display:flex; gap:0.35rem; align-items:center; flex-wrap:wrap;">
                        <button type="button" class="topbar-btn" style="font-size:0.7rem; padding:2px 7px;" data-group-key="${esc(node.key)}" data-on-click="window.HermesCapabilities.openNewSkillModal({ group: this.dataset.groupKey })">＋ Sub-Skill</button>
                        <button type="button" class="topbar-btn" style="font-size:0.7rem; padding:2px 7px;" data-group-key="${esc(node.key)}" data-next-enabled="${allEnabled ? 'false' : 'true'}" data-on-click="window.HermesCapabilities.toggleSkillGroup(this.dataset.groupKey, this.dataset.nextEnabled === 'true')">${allEnabled ? '✕ Gruppe aus' : '✓ Gruppe an'}</button>
                    </div>
                </div>
                ${collapsed ? '' : `
                    <div style="padding:0.65rem; display:flex; flex-direction:column; gap:0.65rem;">
                        ${node.skills.length > 0 ? `
                            <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(290px, 1fr)); gap:0.65rem;">
                                ${node.skills.map(renderSkillCardHtml).join('')}
                            </div>
                        ` : ''}
                        ${sortedChildren.map(ch => renderSkillGroupNodeHtml(ch, depth + 1)).join('')}
                    </div>
                `}
            </div>
        `;
    }

    function renderLocalSkillsSubTab(subBody) {
        if (!subBody) return;
        const filterText = (state.skillsFilter || '').toLowerCase();
        const provFilter = state.skillsProvenance || 'all';
        const statusFilter = state.skillsStatusFilter || 'all';
        const kindFilter = state.skillsKindFilter || 'all';
        const viewMode = state.skillsViewMode === 'grid' ? 'grid' : 'tree';
        const sortMode = state.skillsSort || 'name';

        const totalCount = state.localSkills.length;
        const enabledCount = state.localSkills.filter(s => s.enabled !== false).length;
        const disabledCount = totalCount - enabledCount;
        const badge = document.getElementById('skills-count-badge');
        if (badge) badge.textContent = `${totalCount} Skills (${enabledCount} aktiv)`;

        const filtered = state.localSkills.filter(s => {
            const isEnabled = s.enabled !== false;
            if (statusFilter === 'active' && !isEnabled) return false;
            if (statusFilter === 'inactive' && isEnabled) return false;
            const p = (s.provenance || 'user').toLowerCase();
            if (provFilter !== 'all' && p !== provFilter) return false;
            const k = String(s.kind || 'workflow').toLowerCase();
            if (kindFilter !== 'all' && k !== kindFilter) return false;
            if (filterText) {
                const hay = `${s.name || ''} ${s.description || ''} ${s.group || ''} ${s.kind || ''} ${(s.includes || []).join(' ')} ${s.path || ''} ${p}`.toLowerCase();
                if (!hay.includes(filterText)) return false;
            }
            return true;
        });

        filtered.sort((a, b) => {
            const aEn = a.enabled !== false ? 1 : 0;
            const bEn = b.enabled !== false ? 1 : 0;
            if (sortMode === 'active_first' && aEn !== bEn) return bEn - aEn;
            if (sortMode === 'inactive_first' && aEn !== bEn) return aEn - bEn;
            if (sortMode === 'provenance') {
                const pa = String(a.provenance || 'user').localeCompare(String(b.provenance || 'user'));
                if (pa !== 0) return pa;
            }
            return String(a.name || '').localeCompare(String(b.name || ''), undefined, { sensitivity: 'base' });
        });

        const provenances = ['all', 'hub', 'bundled', 'external', 'builtin', 'workspace', 'user'];
        const hasAnyFilter = Boolean(filterText || provFilter !== 'all' || statusFilter !== 'all' || kindFilter !== 'all');
        const statusPills = [
            { id: 'all', label: `Alle (${totalCount})` },
            { id: 'active', label: `✓ Aktiv (${enabledCount})` },
            { id: 'inactive', label: `○ Inaktiv (${disabledCount})` },
        ];
        const kindPills = [
            { id: 'all', label: 'Alle Typen' },
            { id: 'group', label: '📦 Gruppen' },
            { id: 'definition', label: '📐 Definition' },
            { id: 'design', label: '🎨 Design' },
            { id: 'workflow', label: '⚙️ Workflow' },
        ];

        let skillsContentHtml = '';
        if (filtered.length === 0) {
            skillsContentHtml = `
                <div class="cap-card" style="text-align:center; padding:1.5rem; color:var(--text-secondary);">
                    Keine Skills für diesen Filter gefunden. Lege mit „＋ Neuer Skill“ oder „📦 Neue Gruppe“ eine neue <code>SKILL.md</code> an oder setze den Filter zurück.
                </div>
            `;
        } else if (viewMode === 'tree') {
            const tree = buildSkillGroupTree(filtered);
            const sortedGroups = Array.from(tree.children.values()).sort((a, b) => a.label.localeCompare(b.label));
            const parts = [];
            for (const grpNode of sortedGroups) {
                parts.push(renderSkillGroupNodeHtml(grpNode, 0));
            }
            if (tree.skills.length > 0) {
                parts.push(`
                    <div class="skill-group-node" style="border:1px solid var(--border); border-radius:9px; background:var(--bg-card); overflow:hidden;">
                        <div style="display:flex; align-items:center; justify-content:space-between; padding:0.5rem 0.75rem; background:rgba(148,163,184,0.05); border-bottom:1px solid var(--border);">
                            <span style="font-weight:700; font-size:0.82rem; color:var(--text-secondary);">📄 Allgemeine Skills (ohne Gruppe · ${tree.skills.length})</span>
                        </div>
                        <div style="padding:0.65rem; display:grid; grid-template-columns:repeat(auto-fill, minmax(290px, 1fr)); gap:0.65rem;">
                            ${tree.skills.map(renderSkillCardHtml).join('')}
                        </div>
                    </div>
                `);
            }
            skillsContentHtml = `<div style="display:flex; flex-direction:column; gap:0.75rem;">${parts.join('')}</div>`;
        } else {
            skillsContentHtml = `
                <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(300px, 1fr)); gap:0.75rem;">
                    ${filtered.map(renderSkillCardHtml).join('')}
                </div>
            `;
        }

        subBody.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.75rem;">
                <div style="display:flex; flex-wrap:wrap; gap:0.5rem; align-items:center; justify-content:space-between;">
                    <div style="display:flex; gap:0.45rem; flex:1; min-width:240px; align-items:center; flex-wrap:wrap;">
                        <input id="cap-skills-search" type="text" placeholder="Skills filtern (Name, Gruppe, Typ, Sub-Skill, Pfad)…" value="${esc(state.skillsFilter)}"
                            style="flex:1; min-width:190px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.7rem; color:var(--text-primary); font-size:0.82rem;">
                        <select id="cap-skills-prov" style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.6rem; color:var(--text-primary); font-size:0.8rem;">
                            ${provenances.map(p => `<option value="${p}" ${provFilter === p ? 'selected' : ''}>Quelle: ${p === 'all' ? 'Alle' : p}</option>`).join('')}
                        </select>
                        <select id="cap-skills-sort" style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.6rem; color:var(--text-primary); font-size:0.8rem;">
                            <option value="name" ${sortMode === 'name' ? 'selected' : ''}>Sortierung: Name A–Z</option>
                            <option value="active_first" ${sortMode === 'active_first' ? 'selected' : ''}>Sortierung: Aktive zuerst</option>
                            <option value="inactive_first" ${sortMode === 'inactive_first' ? 'selected' : ''}>Sortierung: Inaktive zuerst</option>
                            <option value="provenance" ${sortMode === 'provenance' ? 'selected' : ''}>Sortierung: Quelle</option>
                        </select>
                    </div>
                    <div style="display:flex; gap:0.4rem; flex-wrap:wrap; align-items:center;">
                        <button type="button" class="topbar-btn" style="font-size:0.74rem; ${viewMode === 'tree' ? 'border-color:var(--accent); color:var(--accent); font-weight:700;' : 'opacity:0.8;'}" data-view-mode="tree" data-on-click="window.HermesCapabilities.setSkillsViewMode(this.dataset.viewMode)">🌳 Baum</button>
                        <button type="button" class="topbar-btn" style="font-size:0.74rem; ${viewMode === 'grid' ? 'border-color:var(--accent); color:var(--accent); font-weight:700;' : 'opacity:0.8;'}" data-view-mode="grid" data-on-click="window.HermesCapabilities.setSkillsViewMode(this.dataset.viewMode)">▦ Kacheln</button>
                        <span style="font-size:0.75rem; color:var(--text-secondary);">${hasAnyFilter ? `Zeige ${filtered.length}/${totalCount} · ` : ''}${enabledCount}/${totalCount} aktiv</span>
                        <button class="topbar-btn" style="font-size:0.75rem;" data-on-click="window.HermesCapabilities.bulkToggleSkills(true)">✓ Alle an</button>
                        <button class="topbar-btn" style="font-size:0.75rem;" data-on-click="window.HermesCapabilities.bulkToggleSkills(false)">✕ Alle aus</button>
                        <button class="topbar-btn" style="font-size:0.75rem;" data-on-click="window.HermesCapabilities.refreshSkills()">↻</button>
                    </div>
                </div>
                <div style="display:flex; gap:0.35rem; flex-wrap:wrap; align-items:center;" id="cap-skills-status-bar">
                    ${statusPills.map(sp => {
                        const active = statusFilter === sp.id;
                        const activeStyle = sp.id === 'active'
                            ? 'background:rgba(16,185,129,0.16); border-color:#10b981; color:#10b981; font-weight:700;'
                            : (sp.id === 'inactive'
                                ? 'background:rgba(148,163,184,0.18); border-color:var(--text-secondary); color:var(--text-primary); font-weight:700;'
                                : 'background:var(--accent-dim, rgba(56,189,248,0.16)); border-color:var(--accent, #0284c7); color:var(--accent, #0284c7); font-weight:700;');
                        return `<button type="button" class="topbar-btn" style="font-size:0.74rem; padding:0.28rem 0.7rem; ${active ? activeStyle : 'opacity:0.85;'}" data-status-filter="${esc(sp.id)}" data-on-click="window.HermesCapabilities.setSkillsStatusFilter(this.dataset.statusFilter)">${esc(sp.label)}</button>`;
                    }).join('')}
                    <span style="width:1px; height:16px; background:var(--border); margin:0 2px;"></span>
                    ${kindPills.map(kp => {
                        const active = kindFilter === kp.id;
                        return `<button type="button" class="topbar-btn" style="font-size:0.72rem; padding:0.24rem 0.62rem; ${active ? 'background:rgba(168,85,247,0.16); border-color:#a855f7; color:#c084fc; font-weight:700;' : 'opacity:0.82;'}" data-kind-filter="${esc(kp.id)}" data-on-click="window.HermesCapabilities.setSkillsKindFilter(this.dataset.kindFilter)">${esc(kp.label)}</button>`;
                    }).join('')}
                    ${hasAnyFilter ? `<button type="button" class="topbar-btn" style="font-size:0.73rem; padding:0.28rem 0.65rem; margin-left:auto;" data-on-click="window.HermesCapabilities.resetSkillsFilters()">✕ Filter zurücksetzen</button>` : ''}
                </div>

                ${skillsContentHtml}
            </div>
        `;

        const searchEl = document.getElementById('cap-skills-search');
        if (searchEl) {
            searchEl.oninput = (e) => {
                state.skillsFilter = e.target.value;
                renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
                const restored = document.getElementById('cap-skills-search');
                if (restored) {
                    restored.focus();
                    restored.setSelectionRange(restored.value.length, restored.value.length);
                }
            };
        }
        const provEl = document.getElementById('cap-skills-prov');
        if (provEl) {
            provEl.onchange = (e) => {
                state.skillsProvenance = e.target.value;
                renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
            };
        }
        const sortEl = document.getElementById('cap-skills-sort');
        if (sortEl) {
            sortEl.onchange = (e) => {
                state.skillsSort = e.target.value;
                renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
            };
        }
    }

    async function openSkillDetails(skillName, startInEditMode = false) {
        try {
            const res = await fetch(`${base()}/api/skills/details?name=${encodeURIComponent(skillName)}`);
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ Skill '${skillName}' nicht geladen: ${data.error || 'unbekannt'}`);
                return;
            }
            populateSkillModal({
                name: data.name || skillName,
                path: data.path || '',
                group: data.group || '',
                kind: data.kind || '',
                includes: Array.isArray(data.includes) ? data.includes : [],
                content: data.content || '',
                provenance: data.provenance || 'user',
                editable: data.editable !== false,
                isNew: false,
            }, startInEditMode);
        } catch (e) {
            notice(`⚠️ Fehler beim Öffnen des Skills: ${e.message || e}`);
        }
    }

    function openNewSkillModal(opts) {
        const o = opts || {};
        const group = String(o.group || '').trim();
        const kind = String(o.kind || '').trim();
        const includes = Array.isArray(o.includes) ? o.includes : [];
        const fm = [
            '---',
            'name: mein-neuer-skill',
            'description: Kurze Beschreibung, wann der Agent diesen Skill anwenden soll.',
        ];
        if (kind) fm.push(`kind: ${kind}`);
        if (group) fm.push(`group: ${group}`);
        if (includes.length > 0) fm.push(`includes: [${includes.join(', ')}]`);
        fm.push('---', '', '# Mein neuer Skill', '', '## Vorgehensweise', '1. Kontext und Ziele erfassen.', '2. Schritte strukturiert und nachprüfbar ausführen.', '');
        populateSkillModal({
            name: String(o.name || ''),
            path: '',
            group,
            kind,
            includes,
            content: String(o.content || fm.join('\n')),
            provenance: 'user',
            editable: true,
            isNew: true,
        }, true);
    }

    function openNewGroupSkillModal(groupPath) {
        const grp = String(groupPath || '').trim();
        const template = [
            '---',
            'name: meine-skill-gruppe',
            'kind: group',
            ...(grp ? [`group: ${grp}`] : []),
            'includes: []',
            'description: Bündel-Skill — lädt alle verknüpften Definition- & Design-Sub-Skills automatisch mit.',
            '---',
            '',
            '# Skill-Gruppe: Übersicht & Orchestrierung',
            '',
            '## Zusammenspiel der Sub-Skills',
            '- Alle in `includes:` eingetragenen Sub-Skills werden beim Laden dieses Gruppen-Skills automatisch mitgeladen.',
            '- Ergänze konkrete Sub-Skills direkt im Feld „Eingebundene Sub-Skills“ oben oder erstelle sie über „＋ Sub-Skill“ in der Gruppe.',
            '',
        ].join('\n');
        openNewSkillModal({
            group: grp,
            kind: 'group',
            includes: [],
            content: template,
        });
    }

    async function toggleSkillGroup(groupPath, enabled) {
        const grp = String(groupPath || '').trim();
        if (!grp) return;
        const subBody = document.getElementById('cap-skills-subbody');
        const scrollChain = captureScrollChain(subBody || state.skillsMount);
        try {
            const res = await fetch(`${base()}/api/skills/toggle-group`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ group: grp, enabled: !!enabled }),
            });
            const data = await res.json();
            if (!res.ok || !data.ok) {
                notice(`⚠️ Gruppen-Toggle fehlgeschlagen: ${(data && data.error) || `HTTP ${res.status}`}`);
                return;
            }
            const prefix = `${grp.toLowerCase()}/`;
            for (const s of state.localSkills) {
                const sg = String(s.group || '').toLowerCase();
                if (sg === grp.toLowerCase() || sg.startsWith(prefix)) {
                    s.enabled = !!enabled;
                }
            }
            notice(`${enabled ? '✓' : '○'} Gruppe „${grp}“ (${data.count || 0} Skills) ${enabled ? 'aktiviert' : 'deaktiviert'}.`);
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
            restoreScrollChain(scrollChain);
        } catch (e) {
            notice(`⚠️ Gruppen-Toggle fehlgeschlagen: ${e.message || e}`);
        }
    }

    function populateSkillModal(skillInfo, editMode) {
        const modal = document.getElementById('modal-skill-details');
        if (!modal) return;
        state.editingSkill = skillInfo;
        state.skillEditMode = !!editMode;

        const titleEl = document.getElementById('modal-skill-details-title');
        const pathEl = document.getElementById('modal-skill-details-path');
        const preEl = document.getElementById('modal-skill-details-content');
        const mdEl = document.getElementById('modal-skill-details-rendered');
        const editorEl = document.getElementById('modal-skill-details-editor');
        const nameWrap = document.getElementById('modal-skill-new-name-wrap');
        const nameInput = document.getElementById('modal-skill-new-name');
        const metaWrap = document.getElementById('modal-skill-meta-wrap');
        const groupInput = document.getElementById('modal-skill-group');
        const groupList = document.getElementById('modal-skill-group-list');
        const kindSelect = document.getElementById('modal-skill-kind');
        const includesInput = document.getElementById('modal-skill-includes');
        const provBadge = document.getElementById('modal-skill-provenance');
        const btnEdit = document.getElementById('btn-skill-toggle-edit');
        const btnSave = document.getElementById('btn-skill-save');
        const btnArchive = document.getElementById('btn-skill-archive');
        const btnDelete = document.getElementById('btn-skill-delete');

        if (titleEl) {
            titleEl.innerText = skillInfo.isNew
                ? (skillInfo.kind === 'group' ? 'Neue Skill-Gruppe erstellen (SKILL.md)' : 'Neuen Skill erstellen (SKILL.md)')
                : `Skill: ${skillInfo.name}`;
        }
        if (pathEl) {
            const grpHint = skillInfo.group ? `${skillInfo.group}\\` : '';
            pathEl.innerText = skillInfo.path || (skillInfo.isNew ? `Ziel: %LOCALAPPDATA%\\rusty-hermes\\skills\\${grpHint}<name>\\SKILL.md` : '');
        }
        if (provBadge) {
            provBadge.textContent = skillInfo.provenance || 'user';
            provBadge.style.display = 'inline-block';
        }
        if (nameWrap && nameInput) {
            nameWrap.style.display = skillInfo.isNew ? 'block' : 'none';
            nameInput.value = skillInfo.name || '';
        }
        if (groupList) {
            const existingGroups = Array.from(new Set(state.localSkills.map(s => String(s.group || '').trim()).filter(Boolean))).sort();
            groupList.innerHTML = existingGroups.map(g => `<option value="${esc(g)}"></option>`).join('');
        }
        if (groupInput) groupInput.value = skillInfo.group || '';
        if (kindSelect) kindSelect.value = skillInfo.kind || '';
        if (includesInput) includesInput.value = Array.isArray(skillInfo.includes) ? skillInfo.includes.join(', ') : '';
        if (preEl) {
            preEl.textContent = skillInfo.content || '';
        }
        if (mdEl) {
            mdEl.innerHTML = renderMdSafe(skillInfo.content || '');
        }
        if (editorEl) {
            editorEl.value = skillInfo.content || '';
        }

        const isEditing = !!editMode;
        if (metaWrap) metaWrap.style.display = isEditing ? 'grid' : 'none';
        if (editorEl) editorEl.style.display = isEditing ? 'block' : 'none';
        if (mdEl) mdEl.style.display = isEditing ? 'none' : 'block';
        if (preEl) preEl.style.display = 'none';
        if (btnEdit) {
            btnEdit.textContent = isEditing ? '👁️ Vorschau' : '✏️ SKILL.md bearbeiten';
            btnEdit.style.display = skillInfo.editable !== false ? 'inline-flex' : 'none';
        }
        if (btnSave) btnSave.style.display = isEditing ? 'inline-flex' : 'none';
        if (btnArchive) btnArchive.style.display = skillInfo.isNew ? 'none' : 'inline-flex';
        if (btnDelete) btnDelete.style.display = skillInfo.isNew ? 'none' : 'inline-flex';

        modal.classList.add('open');
    }

    function toggleSkillEditMode() {
        if (!state.editingSkill) return;
        const editorEl = document.getElementById('modal-skill-details-editor');
        if (editorEl && state.skillEditMode) {
            state.editingSkill.content = editorEl.value;
        }
        const groupInput = document.getElementById('modal-skill-group');
        const kindSelect = document.getElementById('modal-skill-kind');
        const includesInput = document.getElementById('modal-skill-includes');
        if (state.skillEditMode) {
            if (groupInput) state.editingSkill.group = groupInput.value.trim();
            if (kindSelect) state.editingSkill.kind = kindSelect.value.trim();
            if (includesInput) {
                state.editingSkill.includes = includesInput.value.split(',').map(s => s.trim()).filter(Boolean);
            }
        }
        populateSkillModal(state.editingSkill, !state.skillEditMode);
    }

    async function saveSkillModal() {
        if (!state.editingSkill) return;
        const editorEl = document.getElementById('modal-skill-details-editor');
        const nameInput = document.getElementById('modal-skill-new-name');
        const groupInput = document.getElementById('modal-skill-group');
        const kindSelect = document.getElementById('modal-skill-kind');
        const includesInput = document.getElementById('modal-skill-includes');
        const content = editorEl ? editorEl.value : state.editingSkill.content;
        let name = state.editingSkill.isNew ? (nameInput ? nameInput.value.trim() : '') : state.editingSkill.name;
        if (!name && content) {
            const fmMatch = content.match(/^name:\s*([a-zA-Z0-9._-]+)/m);
            if (fmMatch) name = fmMatch[1].trim();
        }
        if (!name) {
            notice('⚠️ Bitte einen gültigen Skill-Namen angeben.');
            return;
        }
        if (!content || !content.trim()) {
            notice('⚠️ Der SKILL.md-Inhalt darf nicht leer sein.');
            return;
        }
        const groupVal = groupInput ? groupInput.value.trim() : (state.editingSkill.group || '');
        const kindVal = kindSelect ? kindSelect.value.trim() : (state.editingSkill.kind || '');
        const includesVal = includesInput
            ? includesInput.value.split(',').map(s => s.trim()).filter(Boolean)
            : (Array.isArray(state.editingSkill.includes) ? state.editingSkill.includes : []);
        try {
            const res = await fetch(`${base()}/api/skills/save`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    name,
                    content,
                    path: state.editingSkill.isNew ? null : (state.editingSkill.path || null),
                    group: groupInput ? groupVal : (groupVal || null),
                    kind: kindSelect ? kindVal : (kindVal || null),
                    includes: includesInput ? includesVal : (includesVal.length > 0 ? includesVal : null),
                }),
            });
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ Speichern fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            notice(`✓ Skill '${data.name || name}' gespeichert.`);
            state.editingSkill.name = data.name || name;
            state.editingSkill.path = data.path || state.editingSkill.path;
            state.editingSkill.group = groupVal;
            state.editingSkill.kind = kindVal;
            state.editingSkill.includes = includesVal;
            state.editingSkill.content = typeof data.content === 'string' ? data.content : content;
            state.editingSkill.isNew = false;
            populateSkillModal(state.editingSkill, false);
            if (typeof loadSkillsData === 'function') {
                loadSkillsData().catch(() => {});
            }
            if (state.skillsMount || document.getElementById('captab-skills')?.classList.contains('active')) {
                await renderSkillsTab(state.skillsMount);
            }
        } catch (e) {
            notice(`⚠️ Fehler beim Speichern: ${e.message || e}`);
        }
    }

    async function deleteSkill(skillName, archive) {
        const label = archive ? 'archivieren' : 'endgültig löschen';
        if (typeof global.hermesConfirm !== 'function' || !(await global.hermesConfirm(`Skill '${skillName}' wirklich ${label}?`, { title: archive ? 'Skill archivieren' : 'Skill löschen', okLabel: archive ? 'Archivieren' : 'Löschen', danger: !archive }))) return;
        try {
            const res = await fetch(`${base()}/api/skills/delete`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: skillName, archive: !!archive }),
            });
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ Aktion fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            notice(archive ? `📦 Skill '${skillName}' archiviert.` : `🗑️ Skill '${skillName}' gelöscht.`);
            if (typeof closeSkillDetailsModal === 'function') closeSkillDetailsModal();
            await renderSkillsTab(state.skillsMount);
        } catch (e) {
            notice(`⚠️ Fehler: ${e.message || e}`);
        }
    }

    async function toggleSkill(name, enabled) {
        const subBody = document.getElementById('cap-skills-subbody');
        const scrollChain = captureScrollChain(subBody || state.skillsMount);
        try {
            const res = await fetch(`${base()}/api/skills/toggle`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, enabled: !!enabled }),
            });
            const data = await res.json();
            if (data.ok === false) {
                notice(`⚠️ Toggle fehlgeschlagen: ${data.error || 'Fehler'}`);
                await renderSkillsTab(state.skillsMount);
                restoreScrollChain(scrollChain);
                return;
            }
            const entry = state.localSkills.find(s => s.name === name);
            if (entry) entry.enabled = !!enabled;
            notice(`Skill '${name}': ${enabled ? 'aktiviert' : 'deaktiviert'}`);
            if (subBody && state.skillsSubTab === 'local') {
                renderLocalSkillsSubTab(subBody);
            } else {
                await renderSkillsTab(state.skillsMount);
            }
            restoreScrollChain(scrollChain);
        } catch (e) {
            notice(`⚠️ Toggle-Fehler: ${e.message || e}`);
            await renderSkillsTab(state.skillsMount);
            restoreScrollChain(scrollChain);
        }
    }

    async function bulkToggleSkills(enabled) {
        const subBody = document.getElementById('cap-skills-subbody');
        const scrollChain = captureScrollChain(subBody || state.skillsMount);
        const targets = state.localSkills.filter(s => (s.enabled !== false) !== !!enabled);
        if (targets.length === 0) {
            notice(enabled ? 'Alle Skills sind bereits aktiv.' : 'Alle Skills sind bereits deaktiviert.');
            return;
        }
        await Promise.allSettled(targets.map(s =>
            fetch(`${base()}/api/skills/toggle`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: s.name, enabled: !!enabled }),
            })
        ));
        targets.forEach(s => { s.enabled = !!enabled; });
        notice(`${targets.length} Skills ${enabled ? 'aktiviert' : 'deaktiviert'}.`);
        if (subBody && state.skillsSubTab === 'local') {
            renderLocalSkillsSubTab(subBody);
        } else {
            await renderSkillsTab(state.skillsMount);
        }
        restoreScrollChain(scrollChain);
    }

    // --- Hub sub-tab ---
    async function renderSkillsHubSubTab(subBody) {
        if (!subBody) return;
        subBody.innerHTML = `<div style="color:var(--text-secondary); font-size:0.84rem;">Lade Skills Hub (Quellen & offizielle Skills)…</div>`;
        try {
            const [srcRes, offRes] = await Promise.all([
                fetch(`${base()}/api/skills/hub/sources`).then(r => r.json()).catch(() => ({})),
                fetch(`${base()}/api/skills/hub/official`).then(r => r.json()).catch(() => ({})),
            ]);
            state.hubSources = Array.isArray(srcRes.sources) ? srcRes.sources : [];
            state.hubOfficial = Array.isArray(offRes.skills) ? offRes.skills : [];
        } catch (e) {
            subBody.innerHTML = `<div class="cap-card" style="color:#f87171;">Hub konnte nicht geladen werden: ${esc(e.message || e)}</div>`;
            return;
        }

        const list = state.hubSearchResults !== null ? state.hubSearchResults : state.hubOfficial;
        const listTitle = state.hubSearchResults !== null
            ? `Suchergebnisse (${list.length})`
            : `Offizielle & kuratierte Hub-Skills (${list.length})`;

        subBody.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.85rem;">
                <div style="display:flex; flex-wrap:wrap; gap:0.5rem; align-items:center;">
                    <input id="hub-search-input" type="text" placeholder="Skills Hub durchsuchen (z.B. rust, github, docker, react)…"
                        style="flex:1; min-width:220px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.48rem 0.75rem; color:var(--text-primary); font-size:0.83rem;">
                    <button class="topbar-btn" data-on-click="window.HermesCapabilities.searchHub()">🔍 Suchen</button>
                    <button class="topbar-btn" data-on-click="window.HermesCapabilities.updateAllHubSkills()">↻ Alle aktualisieren</button>
                </div>

                <div style="display:flex; flex-wrap:wrap; gap:0.45rem; align-items:center; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; padding:0.65rem 0.8rem;">
                    <span style="font-size:0.76rem; color:var(--text-secondary);">Quellen:</span>
                    ${state.hubSources.length === 0 ? `<span style="font-size:0.76rem; color:#64748b;">Keine konfiguriert</span>` : state.hubSources.map(s => `
                        <span style="font-size:0.73rem; padding:2px 8px; border-radius:999px; background:var(--bg-input); border:1px solid var(--border); color:${s.available === false ? '#f87171' : '#cbd5e1'};">
                            ${esc(s.label || s.id)} ${s.rate_limited ? '(Rate-Limit)' : ''}
                        </span>
                    `).join('')}
                    <div style="margin-left:auto; display:flex; gap:0.4rem; align-items:center;">
                        <input id="hub-direct-id" type="text" placeholder="Direkt-ID (z.B. owner/repo/skill)"
                            style="width:210px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.35rem 0.6rem; color:var(--text-primary); font-size:0.78rem;">
                        <button class="topbar-btn" style="font-size:0.76rem;" data-on-click="window.HermesCapabilities.installHubIdentifier(document.getElementById('hub-direct-id').value)">Installieren</button>
                    </div>
                </div>

                <div style="font-size:0.82rem; font-weight:600; color:var(--text-secondary);">${esc(listTitle)}</div>

                ${list.length === 0 ? `
                    <div class="cap-card" style="padding:1.25rem; color:var(--text-secondary); text-align:center;">
                        Keine Hub-Einträge gefunden. Gib eine Suchanfrage oder Direkt-ID (<code>owner/repo/skill</code>) ein.
                    </div>
                ` : `
                    <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(300px, 1fr)); gap:0.75rem;">
                        ${list.map(item => {
                            const ident = item.identifier || item.name;
                            const installed = !!item.installed;
                            return `
                                <div class="cap-card" style="display:flex; flex-direction:column; gap:0.5rem; padding:0.85rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">
                                    <div style="display:flex; justify-content:space-between; gap:0.5rem; align-items:flex-start;">
                                        <div>
                                            <strong style="color:var(--text-primary); font-size:0.88rem;">${esc(item.name)}</strong>
                                            <div style="font-size:0.71rem; color:#64748b; font-family:monospace;">${esc(ident)} · ${esc(item.source || 'hub')}</div>
                                        </div>
                                        <span style="font-size:0.7rem; padding:2px 7px; border-radius:999px; ${installed ? 'background:rgba(16,185,129,0.16); color:#34d399;' : 'background:rgba(56,189,248,0.14); color:var(--accent);'}">
                                            ${installed ? 'Installiert' : (item.trust_level || 'Verfügbar')}
                                        </span>
                                    </div>
                                    <div style="font-size:0.79rem; color:var(--text-secondary); line-height:1.4; flex:1;">${esc(item.description || '')}</div>
                                    <div style="display:flex; gap:0.4rem; flex-wrap:wrap; padding-top:0.35rem; border-top:1px solid rgba(148,163,184,0.12);">
                                        <button class="topbar-btn" style="font-size:0.74rem;" data-ident="${esc(ident)}" data-on-click="window.HermesCapabilities.previewHubSkill(this.dataset.ident)">👁️ Vorschau</button>
                                        <button class="topbar-btn" style="font-size:0.74rem;" data-ident="${esc(ident)}" data-on-click="window.HermesCapabilities.scanHubSkill(this.dataset.ident)">🛡️ Scan</button>
                                        ${installed ? `
                                            <button class="topbar-btn" style="font-size:0.74rem; color:#f87171;" data-name="${esc(item.name)}" data-on-click="window.HermesCapabilities.uninstallHubSkill(this.dataset.name)">Deinstallieren</button>
                                        ` : `
                                            <button class="topbar-btn" style="font-size:0.74rem; background:rgba(16,185,129,0.18); border-color:rgba(16,185,129,0.45); color:#6ee7b7;" data-ident="${esc(ident)}" data-on-click="window.HermesCapabilities.installHubIdentifier(this.dataset.ident)">⬇️ Installieren</button>
                                        `}
                                    </div>
                                </div>
                            `;
                        }).join('')}
                    </div>
                `}
            </div>
        `;

        const inputEl = document.getElementById('hub-search-input');
        if (inputEl) {
            inputEl.onkeydown = (e) => {
                if (e.key === 'Enter') searchHub();
            };
        }
    }

    async function searchHub() {
        const q = (document.getElementById('hub-search-input')?.value || '').trim();
        if (!q) {
            state.hubSearchResults = null;
            await renderSkillsHubSubTab(document.getElementById('cap-skills-subbody'));
            return;
        }
        try {
            const res = await fetch(`${base()}/api/skills/hub/search?q=${encodeURIComponent(q)}&limit=30`);
            const data = await res.json();
            state.hubSearchResults = Array.isArray(data.results) ? data.results : (Array.isArray(data.skills) ? data.skills : []);
            await renderSkillsHubSubTab(document.getElementById('cap-skills-subbody'));
        } catch (e) {
            notice(`⚠️ Hub-Suche fehlgeschlagen: ${e.message || e}`);
        }
    }

    async function previewHubSkill(identifier) {
        try {
            const res = await fetch(`${base()}/api/skills/hub/preview?identifier=${encodeURIComponent(identifier)}`);
            const data = await res.json();
            if (data.ok === false || !data.name) {
                notice(`⚠️ Vorschau nicht verfügbar: ${data.error || 'unbekannt'}`);
                return;
            }
            openOverlay(`Hub-Vorschau: ${data.name}`, `
                <div style="font-size:0.78rem; color:var(--text-secondary);">Quelle: <code>${esc(data.source || 'hub')}</code> · Dateien: ${esc((data.files || []).join(', ') || 'SKILL.md')}</div>
                <div style="background:var(--bg-input); border:1px solid var(--border); border-radius:8px; padding:0.85rem; max-height:55vh; overflow:auto;">
                    ${renderMdSafe(data.skill_md || data.description || '')}
                </div>
                <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                    <button class="topbar-btn" data-ident="${esc(identifier)}" data-on-click="window.HermesCapabilities.scanHubSkill(this.dataset.ident)">🛡️ Sicherheitsscan</button>
                    <button class="topbar-btn" style="background:rgba(16,185,129,0.2); border-color:rgba(16,185,129,0.45); color:#6ee7b7;" data-ident="${esc(identifier)}" data-on-click="window.HermesCapabilities.installHubIdentifier(this.dataset.ident)">⬇️ Installieren</button>
                </div>
            `);
        } catch (e) {
            notice(`⚠️ Hub-Vorschau Fehler: ${e.message || e}`);
        }
    }

    async function scanHubSkill(identifier) {
        try {
            const res = await fetch(`${base()}/api/skills/hub/scan?identifier=${encodeURIComponent(identifier)}`);
            const data = await res.json();
            const findings = Array.isArray(data.findings) ? data.findings : [];
            const verdict = data.verdict || data.decision || 'pass';
            const color = verdict === 'danger' || verdict === 'block' ? '#f87171' : (verdict === 'warn' || verdict === 'confirm' ? '#fbbf24' : '#34d399');
            openOverlay(`Security-Scan: ${identifier}`, `
                <div style="padding:0.75rem; border-radius:8px; background:var(--bg-input); border:1px solid ${color}; color:${color}; font-weight:600;">
                    Urteil: ${esc(String(verdict).toUpperCase())} ${data.decision ? `(${esc(data.decision)})` : ''}
                </div>
                ${findings.length === 0 ? `
                    <div style="color:var(--text-secondary); font-size:0.83rem;">Keine verdächtigen Muster im Skill-Bundle erkannt.</div>
                ` : `
                    <div style="display:flex; flex-direction:column; gap:0.45rem;">
                        ${findings.map(f => `
                            <div style="padding:0.6rem; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; font-size:0.8rem;">
                                <div style="color:#fbbf24; font-weight:600;">${esc(f.rule || f.severity || 'Hinweis')} ${f.file ? `(${esc(f.file)})` : ''}</div>
                                <div style="color:var(--text-secondary); margin-top:2px;">${esc(f.message || f.description || '')}</div>
                            </div>
                        `).join('')}
                    </div>
                `}
            `);
        } catch (e) {
            notice(`⚠️ Scan fehlgeschlagen: ${e.message || e}`);
        }
    }

    async function installHubIdentifier(identifier) {
        const id = (identifier || '').trim();
        if (!id) {
            notice('⚠️ Bitte eine gültige Hub-Kennung angeben.');
            return;
        }
        try {
            const res = await fetch(`${base()}/api/skills/hub/install`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ identifier: id }),
            });
            const data = await res.json();
            if (data.ok === false || data.error) {
                notice(`⚠️ Hub-Install fehlgeschlagen: ${data.error || 'unbekannt'}`);
                return;
            }
            notice(`✓ Skill '${data.name || id}' aus Hub installiert.`);
            closeOverlay();
            await renderSkillsTab(state.skillsMount);
        } catch (e) {
            notice(`⚠️ Install-Fehler: ${e.message || e}`);
        }
    }

    async function uninstallHubSkill(name) {
        if (typeof global.hermesConfirm !== 'function' || !(await global.hermesConfirm(`Hub-Skill '${name}' deinstallieren?`, { title: 'Hub-Skill deinstallieren', okLabel: 'Deinstallieren', danger: true }))) return;
        try {
            const res = await fetch(`${base()}/api/skills/hub/uninstall`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name }),
            });
            const data = await res.json();
            if (data.ok === false) {
                notice(`⚠️ Deinstallation fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            notice(`✓ Skill '${name}' entfernt.`);
            await renderSkillsTab(state.skillsMount);
        } catch (e) {
            notice(`⚠️ Fehler: ${e.message || e}`);
        }
    }

    async function updateAllHubSkills() {
        try {
            const res = await fetch(`${base()}/api/skills/hub/update`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({}),
            });
            const data = await res.json();
            notice(`✓ Hub-Update abgeschlossen (${data.updated ?? 0} aktualisiert).`);
            await renderSkillsHubSubTab(document.getElementById('cap-skills-subbody'));
        } catch (e) {
            notice(`⚠️ Update fehlgeschlagen: ${e.message || e}`);
        }
    }

    // --- Curator sub-tab ---
    async function renderSkillsCuratorSubTab(subBody) {
        if (!subBody) return;
        try {
            const res = await fetch(`${base()}/api/skills/curator/status`);
            state.curatorStatus = await res.json();
        } catch (e) {
            subBody.innerHTML = `<div class="cap-card" style="color:#f87171;">Curator-Status nicht erreichbar: ${esc(e.message || e)}</div>`;
            return;
        }
        const st = state.curatorStatus || {};
        subBody.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.85rem;">
                <div class="cap-card" style="padding:1rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; display:flex; flex-direction:column; gap:0.65rem;">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                        <div>
                            <strong style="color:var(--text-primary); font-size:0.95rem;">Automatischer Skill Curator</strong>
                            <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:2px;">
                                Durchläufe: <b>${st.run_count ?? 0}</b> · Status: <b>${st.paused ? 'Pausiert' : 'Bereit'}</b>
                                ${st.last_run_at ? `· Letzter Lauf: <code>${esc(st.last_run_at)}</code>` : ''}
                            </div>
                        </div>
                        <button class="topbar-btn" style="background:rgba(56,189,248,0.18); border-color:rgba(56,189,248,0.45); color:#e0f2fe;" data-on-click="window.HermesCapabilities.runCuratorReview()">
                            🧹 Curator-Review starten
                        </button>
                    </div>
                    ${st.last_run_summary ? `<div style="font-size:0.8rem; color:var(--text-secondary); background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.6rem;">${esc(st.last_run_summary)}</div>` : ''}
                    ${state.lastCuratorReview ? `
                        <div style="font-size:0.8rem; color:#6ee7b7; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.3); border-radius:6px; padding:0.7rem;">
                            <strong>Letztes Review:</strong> ${esc(state.lastCuratorReview.summary || 'Abgeschlossen')}
                        </div>
                    ` : ''}
                </div>

                <div class="cap-card" style="padding:1rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; display:flex; flex-wrap:wrap; gap:0.5rem; align-items:center;">
                    <span style="font-size:0.82rem; color:var(--text-secondary); font-weight:600;">Manuelles Archiv / Wiederherstellung:</span>
                    <input id="curator-skill-name" type="text" placeholder="Skill-Name (z.B. alter-skill)"
                        style="flex:1; min-width:180px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.42rem 0.7rem; color:var(--text-primary); font-size:0.8rem;">
                    <button class="topbar-btn" data-on-click="window.HermesCapabilities.curatorAction('archive')">📦 Archivieren</button>
                    <button class="topbar-btn" style="color:#34d399;" data-on-click="window.HermesCapabilities.curatorAction('restore')">♻️ Wiederherstellen</button>
                </div>
            </div>
        `;
    }

    async function runCuratorReview() {
        try {
            const res = await fetch(`${base()}/api/skills/curator/review`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({}),
            });
            state.lastCuratorReview = await res.json();
            notice('✓ Curator-Review abgeschlossen.');
            await renderSkillsCuratorSubTab(document.getElementById('cap-skills-subbody'));
        } catch (e) {
            notice(`⚠️ Curator-Review fehlgeschlagen: ${e.message || e}`);
        }
    }

    async function curatorAction(action) {
        const name = (document.getElementById('curator-skill-name')?.value || '').trim();
        if (!name) {
            notice('⚠️ Bitte Skill-Namen eingeben.');
            return;
        }
        try {
            const res = await fetch(`${base()}/api/skills/curator/${action}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name }),
            });
            const data = await res.json();
            if (data.ok === false) {
                notice(`⚠️ Curator-Aktion fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            notice(action === 'archive' ? `📦 '${name}' archiviert.` : `♻️ '${name}' wiederhergestellt.`);
            await renderSkillsCuratorSubTab(document.getElementById('cap-skills-subbody'));
        } catch (e) {
            notice(`⚠️ Fehler: ${e.message || e}`);
        }
    }

    function promptSkillImport() {
        openOverlay('Skill per Pfad oder YAML/Markdown importieren', `
            <div style="font-size:0.8rem; color:var(--text-secondary);">Erstellt einen lokalen Skill oder importiert eine vorhandene <code>SKILL.md</code>.</div>
            <label style="font-size:0.78rem; color:var(--text-secondary);">Skill-Name
                <input id="imp-skill-name" type="text" placeholder="mein-skill" style="width:100%; margin-top:4px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem; color:var(--text-primary);">
            </label>
            <label style="font-size:0.78rem; color:var(--text-secondary);">SKILL.md Inhalt
                <textarea id="imp-skill-md" rows="8" placeholder="---\nname: mein-skill\ndescription: Beschreibung\n---\n\n# Anweisungen..." style="width:100%; margin-top:4px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.55rem; color:var(--text-primary); font-family:monospace; font-size:0.78rem;"></textarea>
            </label>
            <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                <button class="topbar-btn" data-on-click="window.HermesCapabilities.closeOverlay()">Abbrechen</button>
                <button class="topbar-btn" style="background:rgba(56,189,248,0.2); border-color:rgba(56,189,248,0.45); color:#e0f2fe;" data-on-click="window.HermesCapabilities.submitQuickSkillImport()">💾 Speichern</button>
            </div>
        `);
    }

    async function submitQuickSkillImport() {
        const name = (document.getElementById('imp-skill-name')?.value || '').trim();
        const content = (document.getElementById('imp-skill-md')?.value || '').trim();
        if (!name || !content) {
            notice('⚠️ Name und SKILL.md-Inhalt erforderlich.');
            return;
        }
        const res = await fetch(`${base()}/api/skills/save`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, content }),
        });
        const data = await res.json();
        if (!data.ok) {
            notice(`⚠️ Import fehlgeschlagen: ${data.error || 'Fehler'}`);
            return;
        }
        closeOverlay();
        notice(`✓ Skill '${name}' importiert.`);
        await renderSkillsTab(state.skillsMount);
    }

    // ========================================================================
    // B. DYNAMIC TOOLSETS (Katalog aus GET /api/toolsets mit echten Tool-Namen)
    // ========================================================================
    let toolsetsSaveChain = Promise.resolve();

    function isMountConnected(el) {
        return !!(el && el.isConnected !== false);
    }

    function enqueueToolsetMutation(task) {
        state.toolsetsInFlight += 1;
        const run = toolsetsSaveChain.then(task, task);
        toolsetsSaveChain = run.catch(() => {});
        return run.finally(() => {
            state.toolsetsMutationEpoch += 1;
            state.toolsetsInFlight = Math.max(0, state.toolsetsInFlight - 1);
            if (state.toolsetsInFlight === 0 && state.toolsetsNeedsResync) {
                state.toolsetsNeedsResync = false;
                if (isMountConnected(state.toolsetsMount)) {
                    renderToolsetsTab(state.toolsetsMount, { silent: true });
                }
            }
        });
    }

    function recomputeToolsetPresetBadges() {
        const enabledSet = new Set(state.toolsetsCatalog.filter(t => t.enabled !== false).map(t => t.id));
        state.toolsetsPresets.forEach(p => {
            const want = Array.isArray(p.enabled_toolsets) ? p.enabled_toolsets : [];
            p.active = want.every(w => enabledSet.has(w))
                && state.toolsetsCatalog.every(t => t.is_alias || want.includes(t.id) === (t.enabled !== false));
        });
    }

    async function renderToolsetsTab(container, opts) {
        container = container || state.toolsetsMount || document.getElementById('capabilities-body');
        if (!container) return;
        const silent = !!(opts && opts.silent);
        const fromPresetTail = !!(opts && opts.fromPresetTail);
        const scrollChain = silent ? captureScrollChain(container) : null;
        state.toolsetsMount = container;
        // Wenn bereits eine Toggle-/Preset-Mutation läuft, keinen konkurrierenden Vorher-GET starten,
        // sondern sauber nach Ablauf der Queue nachsynchronisieren.
        if (!fromPresetTail && state.toolsetsInFlight > 0) {
            state.toolsetsNeedsResync = true;
            if (state.toolsetsCatalog.length > 0 && isMountConnected(container)) {
                renderToolsetsView(container);
                if (scrollChain) restoreScrollChain(scrollChain);
            }
            return;
        }
        if (!silent && isMountConnected(container)) {
            container.innerHTML = `<div style="padding:1rem; color:var(--text-secondary);">Lade Toolsets…</div>`;
        }
        const myEpoch = ++state.toolsetsMutationEpoch;
        try {
            const res = await fetch(`${base()}/api/toolsets`);
            if (!res.ok) {
                throw new Error(`HTTP ${res.status}`);
            }
            const data = await res.json();
            // Veraltete GET-Antwort verwerfen, falls inzwischen ein neuer Toggle, Preset oder
            // Reload gestartet/abgeschlossen wurde (verhindert Zurückspringen optimistischer UI-Zustände).
            if (state.toolsetsMutationEpoch !== myEpoch || (!fromPresetTail && state.toolsetsInFlight > 0)) {
                if (state.toolsetsInFlight > 0) {
                    state.toolsetsNeedsResync = true;
                }
                return;
            }
            if (state.toolsetsInFlight === 0 || (fromPresetTail && state.toolsetsInFlight <= 1)) {
                state.toolsetsNeedsResync = false;
            }
            if (Array.isArray(data.catalog)) {
                state.toolsetsCatalog = data.catalog;
            } else {
                // Fallback für ältere flache Payloads
                state.toolsetsCatalog = Object.keys(data)
                    .filter(k => typeof data[k] === 'boolean')
                    .map(k => ({ id: k, label: k, category: 'Core', description: '', enabled: data[k], tools: [] }));
            }
            const committed = {};
            for (const item of state.toolsetsCatalog) {
                if (item && item.id) committed[item.id] = item.enabled !== false;
            }
            state.toolsetsLastCommitted = committed;
            state.toolsetsPresets = Array.isArray(data.presets) ? data.presets : [];
            state.toolsetsActiveSchemaTokens = Number(data.active_schema_tokens || 0) || 0;
            state.toolsetsTotalActiveTools = Number(data.total_active_tools || 0) || 0;
        } catch (e) {
            if (fromPresetTail || state.toolsetsInFlight > 0) {
                state.toolsetsNeedsResync = true;
            }
            if (!silent && state.toolsetsMutationEpoch === myEpoch && isMountConnected(container)) {
                container.innerHTML = `<div class="cap-card" style="color:#f87171;">Fehler beim Laden der Toolsets: ${esc(e.message || e)}</div>`;
            }
            return;
        }

        if (isMountConnected(container)) {
            renderToolsetsView(container);
            if (scrollChain) restoreScrollChain(scrollChain);
        }
    }

    function renderToolsetStatusBadge(ts) {
        const st = ts && ts.status ? String(ts.status) : (ts && ts.is_alias ? 'alias' : 'rust-native');
        const note = ts && ts.status_note ? String(ts.status_note) : '';
        const meta = {
            'rust-native': {
                label: '🟢 Nativ',
                bg: 'rgba(16,185,129,0.14)',
                color: '#34d399',
                border: 'rgba(16,185,129,0.35)',
            },
            'requires-config': {
                label: '🔑 Setup nötig',
                bg: 'rgba(245,158,11,0.14)',
                color: '#fbbf24',
                border: 'rgba(245,158,11,0.35)',
            },
            'seam-stub': {
                label: '🧪 Stub / Offen',
                bg: 'rgba(100,116,139,0.2)',
                color: '#cbd5e1',
                border: 'rgba(148,163,184,0.35)',
            },
            'alias': {
                label: '↪️ Alias',
                bg: 'rgba(99,102,241,0.15)',
                color: '#a5b4fc',
                border: 'rgba(99,102,241,0.35)',
            },
        }[st] || {
            label: esc(st),
            bg: 'rgba(100,116,139,0.2)',
            color: '#94a3b8',
            border: 'rgba(148,163,184,0.3)',
        };
        return `<span data-toolset-status="${esc(st)}" title="${esc(note)}" style="font-size:0.65rem; padding:1px 6px; border-radius:999px; background:${meta.bg}; color:${meta.color}; border:1px solid ${meta.border}; white-space:nowrap;">${meta.label}</span>`;
    }

    function formatSchemaTokensCompact(toks) {
        const n = Math.max(0, Math.round(Number(toks) || 0));
        if (n >= 1000) return `~${(n / 1000).toFixed(1).replace(/\.0$/, '')}k tok`;
        return `~${n} tok`;
    }

    function renderToolsetsView(container) {
        if (!container) return;
        const q = (state.toolsetsFilter || '').toLowerCase();
        const filtered = state.toolsetsCatalog.filter(t => {
            if (!q) return true;
            const hay = `${t.id} ${t.label} ${t.category} ${t.description} ${(t.tools || []).join(' ')}`.toLowerCase();
            return hay.includes(q);
        });

        const byCategory = {};
        for (const item of filtered) {
            const cat = item.category || 'Sonstige';
            if (!byCategory[cat]) byCategory[cat] = [];
            byCategory[cat].push(item);
        }

        const activeItems = state.toolsetsCatalog.filter(t => t.enabled !== false && !t.is_alias);
        const activeCount = state.toolsetsCatalog.filter(t => t.enabled !== false).length;
        const liveSchemaTokens = activeItems.reduce((sum, t) => sum + (Number(t.estimated_tokens) || 0), 0);
        const liveToolCount = activeItems.reduce((sum, t) => sum + (Number(t.tool_count || (Array.isArray(t.tools) ? t.tools.length : 0)) || 0), 0);
        const presets = Array.isArray(state.toolsetsPresets) ? state.toolsetsPresets : [];

        container.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.85rem;">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <h3 style="margin:0; font-size:1.05rem; color:var(--text-primary);">🛠️ Aktive Toolsets (${activeCount}/${state.toolsetsCatalog.length} · ${liveToolCount} Tools · ${formatSchemaTokensCompact(liveSchemaTokens)})</h3>
                        <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:2px;">
                            Steuert direkt, welche Werkzeug-Gruppen <code>select_run_tools</code> dem Agenten zur Verfügung stellt. Weniger aktive Toolsets sparen Turn-1-Kontext-Tokens.
                        </div>
                    </div>
                    <input id="toolsets-filter-input" type="text" placeholder="Toolsets / Tools suchen…" value="${esc(state.toolsetsFilter)}"
                        style="width:240px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.44rem 0.7rem; color:var(--text-primary); font-size:0.82rem;">
                </div>

                ${presets.length > 0 ? `
                    <div id="toolsets-preset-bar" style="display:flex; flex-direction:column; gap:0.45rem; padding:0.7rem 0.85rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px;">
                        <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                            <span style="font-size:0.76rem; font-weight:700; color:var(--text-primary); text-transform:uppercase; letter-spacing:0.04em;">⚡ 1-Klick-Toolset-Presets (Profil-Budget)</span>
                            <span style="font-size:0.72rem; color:var(--text-secondary);">Gilt ab dem nächsten Chat/Turn (Prompt-Cache bleibt intakt)</span>
                        </div>
                        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:0.5rem;">
                            ${presets.map(p => {
                                const active = !!p.active;
                                return `
                                    <button type="button" class="btn-outline" data-preset-id="${esc(p.id)}"
                                        data-on-click="window.HermesCapabilities.applyToolsetPreset(this.dataset.presetId)"
                                        title="${esc(p.description || '')}"
                                        style="text-align:left; padding:0.5rem 0.65rem; border-radius:7px; display:flex; flex-direction:column; gap:3px; border-color:${active ? 'var(--accent)' : 'var(--border)'}; background:${active ? 'rgba(56,189,248,0.12)' : 'var(--bg-input)'};">
                                        <span style="display:flex; justify-content:space-between; align-items:center; gap:6px; width:100%;">
                                            <strong style="font-size:0.82rem; color:var(--text-primary);">${active ? '✓ ' : ''}${esc(p.label || p.id)}</strong>
                                            <span style="font-size:0.68rem; font-family:monospace; padding:1px 5px; border-radius:999px; background:rgba(99,102,241,0.15); color:var(--accent);">${Number(p.tool_count || 0)} Tools · ${formatSchemaTokensCompact(p.estimated_tokens)}</span>
                                        </span>
                                        <span style="font-size:0.71rem; color:var(--text-secondary); line-height:1.25;">${esc(p.description || '')}</span>
                                    </button>
                                `;
                            }).join('')}
                        </div>
                    </div>
                ` : ''}

                ${Object.keys(byCategory).map(cat => `
                    <div style="display:flex; flex-direction:column; gap:0.5rem;">
                        <div style="font-size:0.75rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--accent); font-weight:700; padding-top:0.25rem;">
                            ${esc(cat)} (${byCategory[cat].length})
                        </div>
                        <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(290px, 1fr)); gap:0.65rem;">
                            ${byCategory[cat].map(ts => {
                                const on = ts.enabled !== false;
                                const tools = Array.isArray(ts.tools) ? ts.tools : [];
                                const toolCnt = Number(ts.tool_count || tools.length) || 0;
                                const estTok = Number(ts.estimated_tokens || 0) || 0;
                                const showNote = ts.status && ts.status !== 'rust-native' && ts.status_note;
                                return `
                                    <div class="cap-card" style="padding:0.8rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; display:flex; flex-direction:column; gap:0.45rem; opacity:${on ? '1' : '0.68'};">
                                        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
                                            <div style="min-width:0;">
                                                <div style="display:flex; align-items:center; gap:0.35rem; flex-wrap:wrap;">
                                                    <strong style="color:var(--text-primary); font-size:0.88rem;">${esc(ts.label || ts.id)}</strong>
                                                    ${renderToolsetStatusBadge(ts)}
                                                    ${toolCnt > 0 ? `<span data-toolset-tokens="${estTok}" title="Geschätzte Schema-Tokens im System-Aufruf" style="font-size:0.65rem; font-family:monospace; padding:1px 6px; border-radius:999px; background:rgba(56,189,248,0.12); color:#38bdf8; border:1px solid rgba(56,189,248,0.28); white-space:nowrap;">${toolCnt} ${toolCnt === 1 ? 'Tool' : 'Tools'} · ${formatSchemaTokensCompact(estTok)}</span>` : ''}
                                                    ${ts.opt_in ? `<span style="font-size:0.62rem; padding:1px 5px; border-radius:999px; background:rgba(148,163,184,0.14); color:var(--text-secondary);">Opt-in</span>` : ''}
                                                </div>
                                                <div style="font-family:monospace; font-size:0.7rem; color:#64748b;">${esc(ts.id)}</div>
                                            </div>
                                            <label style="display:flex; align-items:center; gap:5px; cursor:pointer; font-size:0.75rem; color:${on ? '#34d399' : '#94a3b8'}; flex-shrink:0;">
                                                <input type="checkbox" ${on ? 'checked' : ''} data-toolset-id="${esc(ts.id)}" data-on-change="window.HermesCapabilities.toggleToolset(this.dataset.toolsetId, this.checked)">
                                                ${on ? 'Aktiv' : 'Aus'}
                                            </label>
                                        </div>
                                        ${ts.description ? `<div style="font-size:0.78rem; color:var(--text-secondary); line-height:1.35;">${esc(ts.description)}</div>` : ''}
                                        ${showNote ? `<div style="font-size:0.72rem; color:${ts.status === 'requires-config' ? '#fbbf24' : '#94a3b8'}; line-height:1.3;">${esc(ts.status_note)}</div>` : ''}
                                        ${tools.length > 0 ? `
                                            <div style="display:flex; flex-wrap:wrap; gap:4px; margin-top:2px;">
                                                ${tools.map(tl => `<code style="font-size:0.68rem; padding:1px 5px; border-radius:4px; background:var(--bg-input); border:1px solid var(--border); color:var(--text-secondary);">${esc(tl)}</code>`).join('')}
                                            </div>
                                        ` : ''}
                                    </div>
                                `;
                            }).join('')}
                        </div>
                    </div>
                `).join('')}
            </div>
        `;

        const inp = document.getElementById('toolsets-filter-input');
        if (inp) {
            inp.oninput = (e) => {
                state.toolsetsFilter = e.target.value;
                renderToolsetsView(state.toolsetsMount || document.getElementById('capabilities-body'));
                const r = document.getElementById('toolsets-filter-input');
                if (r) {
                    r.focus();
                    r.setSelectionRange(r.value.length, r.value.length);
                }
            };
        }
    }

    async function toggleToolset(id, enabled) {
        const mount = state.toolsetsMount || document.getElementById('capabilities-body');
        const nextEnabled = !!enabled;
        const entry = state.toolsetsCatalog.find(t => t.id === id);
        if (!Object.prototype.hasOwnProperty.call(state.toolsetsLastCommitted, id)) {
            state.toolsetsLastCommitted[id] = entry ? (entry.enabled !== false) : !nextEnabled;
        }
        state.toolsetsMutationEpoch += 1;
        const seq = (state.toolsetsPendingSeq[id] || 0) + 1;
        state.toolsetsPendingSeq[id] = seq;

        // Optimistisches State-Update VOR dem Netzwerk-Request, damit schnelle Mehrfachklicks
        // nie durch Re-Renders älterer Requests optisch zurückspringen.
        if (entry) entry.enabled = nextEnabled;
        recomputeToolsetPresetBadges();
        if (isMountConnected(mount)) {
            const scrollChain = captureScrollChain(mount);
            renderToolsetsView(mount);
            restoreScrollChain(scrollChain);
        }

        return enqueueToolsetMutation(async () => {
            try {
                let ok = false;
                let errMsg = '';
                if (typeof saveToolsetEnabled === 'function') {
                    const res = await saveToolsetEnabled(id, nextEnabled);
                    if (res && typeof res === 'object') {
                        ok = res.ok !== false;
                        errMsg = res.error || '';
                    } else {
                        ok = res !== false;
                    }
                } else {
                    const res = await fetch(`${base()}/api/toolsets/toggle`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ id, enabled: nextEnabled }),
                    });
                    const data = await res.json().catch(() => null);
                    ok = !!(res.ok && data && data.success !== false);
                    if (!ok) {
                        errMsg = (data && data.error) ? data.error : `HTTP ${res.status}`;
                    }
                }
                if (!ok) {
                    throw new Error(errMsg || 'Speichern fehlgeschlagen');
                }
                state.toolsetsLastCommitted[id] = nextEnabled;
                if (state.toolsetsPendingSeq[id] === seq) {
                    const curEntry = state.toolsetsCatalog.find(t => t.id === id);
                    if (curEntry && (curEntry.enabled !== false) !== nextEnabled) {
                        curEntry.enabled = nextEnabled;
                        recomputeToolsetPresetBadges();
                        const curMount = state.toolsetsMount || document.getElementById('capabilities-body');
                        if (isMountConnected(curMount)) {
                            const scrollChain = captureScrollChain(curMount);
                            renderToolsetsView(curMount);
                            restoreScrollChain(scrollChain);
                        }
                    }
                }
            } catch (e) {
                // Nur zurückrollen, wenn zwischenzeitlich kein neuerer Klick für dieselbe ID kam.
                if (state.toolsetsPendingSeq[id] === seq) {
                    const fallbackEnabled = !!state.toolsetsLastCommitted[id];
                    const curEntry = state.toolsetsCatalog.find(t => t.id === id);
                    if (curEntry) curEntry.enabled = fallbackEnabled;
                    recomputeToolsetPresetBadges();
                    const curMount = state.toolsetsMount || document.getElementById('capabilities-body');
                    if (isMountConnected(curMount)) {
                        const scrollChain = captureScrollChain(curMount);
                        renderToolsetsView(curMount);
                        restoreScrollChain(scrollChain);
                    }
                }
                if (typeof saveToolsetEnabled !== 'function') {
                    notice(`⚠️ Toolset-Toggle fehlgeschlagen: ${e.message || e}`);
                }
            }
        });
    }

    async function applyToolsetPreset(presetId) {
        state.toolsetsMutationEpoch += 1;
        return enqueueToolsetMutation(async () => {
            const mount = state.toolsetsMount || document.getElementById('capabilities-body');
            try {
                const res = await fetch(`${base()}/api/toolsets/preset`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ preset: presetId }),
                });
                const data = await res.json().catch(() => null);
                if (!res.ok || !data || data.success === false) {
                    notice(`⚠️ Toolset-Preset fehlgeschlagen: ${(data && data.error) || `HTTP ${res.status}`}`);
                    return;
                }
                notice(`✅ Preset „${data.label || presetId}“ aktiviert (${data.tool_count || 0} Tools · ${formatSchemaTokensCompact(data.estimated_tokens)})`);
                if (state.toolsetsInFlight > 1) {
                    // Weitere Mutationen warten bereits in der Queue — erst nach Ablauf synchronisieren.
                    state.toolsetsNeedsResync = true;
                } else if (isMountConnected(mount)) {
                    await renderToolsetsTab(mount, { silent: true, fromPresetTail: true });
                }
            } catch (e) {
                notice(`⚠️ Toolset-Preset fehlgeschlagen: ${e.message || e}`);
            }
        });
    }

    function syncToolsetsFromEvent(data) {
        const mount = state.toolsetsMount;
        if (!isMountConnected(mount)) return;
        if (!data || typeof data !== 'object') return;
        const isToolsetEvent = data.type === 'toolsets_updated';
        const key = String(data.key || '');
        const isRelevantConfigSync = data.type === 'config_synced'
            && (key === 'toolsets' || key.startsWith('toolset.') || key === 'memory.memory_enabled');
        if (!isToolsetEvent && !isRelevantConfigSync) return;

        if (isToolsetEvent && data.id && typeof data.enabled === 'boolean') {
            if (state.toolsetsInFlight > 0) {
                const cur = state.toolsetsCatalog.find(t => t.id === data.id);
                const isOwnToggle = Object.prototype.hasOwnProperty.call(state.toolsetsPendingSeq, data.id)
                    && cur && (cur.enabled !== false) === data.enabled;
                if (!isOwnToggle) {
                    state.toolsetsNeedsResync = true;
                }
                return;
            }
            state.toolsetsLastCommitted[data.id] = data.enabled;
            const entry = state.toolsetsCatalog.find(t => t.id === data.id);
            if (!entry) {
                renderToolsetsTab(mount, { silent: true });
                return;
            }
            if ((entry.enabled !== false) === data.enabled) return;
            entry.enabled = data.enabled;
            recomputeToolsetPresetBadges();
            const scrollChain = captureScrollChain(mount);
            renderToolsetsView(mount);
            restoreScrollChain(scrollChain);
            return;
        }

        if (state.toolsetsInFlight > 0) {
            state.toolsetsNeedsResync = true;
            return;
        }
        renderToolsetsTab(mount, { silent: true });
    }

    // ========================================================================
    // C. MCP SERVERS, OFFICIAL 66-CATALOG, OAUTH LOGIN & TOOL-FILTER
    // ========================================================================
    async function renderMcpTab(container) {
        container = container || state.mcpMount || document.getElementById('capabilities-body');
        if (!container) return;
        state.mcpMount = container;
        container.innerHTML = `<div style="padding:1rem; color:var(--text-secondary);">Lade MCP-Server & Offiziellen Katalog…</div>`;
        try {
            const [srvRes, catRes] = await Promise.all([
                fetch(`${base()}/api/mcp/servers`).then(r => r.json()).catch(() => ({})),
                fetch(`${base()}/api/mcp/catalog`).then(r => r.json()).catch(() => ({})),
            ]);
            state.mcpServers = Array.isArray(srvRes.servers)
                ? srvRes.servers.filter(s => s && !s.is_catalog_entry)
                : [];
            state.mcpCatalog = Array.isArray(catRes.entries) ? catRes.entries : [];
        } catch (e) {
            container.innerHTML = `<div class="cap-card" style="color:#f87171;">MCP-Daten konnten nicht geladen werden: ${esc(e.message || e)}</div>`;
            return;
        }

        container.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.85rem;">
                <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:0.65rem;">
                    <div>
                        <h3 style="margin:0; font-size:1.05rem; color:var(--text-primary);">🔌 Model Context Protocol (MCP)</h3>
                        <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:2px;">
                            Verbinde lokale <code>stdio</code>-Prozesse oder entfernte <code>http</code>-Endpoints, filtere Tools und authentifiziere per OAuth.
                        </div>
                    </div>
                    <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
                        <button class="topbar-btn" data-on-click="if(typeof openMcpEditorModal==='function') openMcpEditorModal();">📝 mcp.json</button>
                        <button class="topbar-btn" style="background:rgba(56,189,248,0.18); border-color:rgba(56,189,248,0.45); color:#e0f2fe;" data-on-click="if(typeof openMcpAddModal==='function') openMcpAddModal();">＋ Server manuell hinzufügen</button>
                        <button class="topbar-btn" data-on-click="window.HermesCapabilities.renderMcpTab()">↻</button>
                    </div>
                </div>

                <div style="display:flex; gap:0.45rem; border-bottom:1px solid var(--border); padding-bottom:0.5rem; flex-wrap:wrap; align-items:center;">
                    <button class="topbar-btn" style="${state.mcpSubTab === 'installed' ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);' : 'opacity:0.8;'}"
                        data-on-click="window.HermesCapabilities.switchMcpSubTab('installed')">🔌 Installierte Server (${state.mcpServers.length})</button>
                    <button class="topbar-btn" style="${state.mcpSubTab === 'catalog' ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);' : 'opacity:0.8;'}"
                        data-on-click="window.HermesCapabilities.switchMcpSubTab('catalog')">📦 Offizieller MCP-Katalog (${state.mcpCatalog.length})</button>
                </div>

                <div id="cap-mcp-subbody"></div>
            </div>
        `;

        const subBody = document.getElementById('cap-mcp-subbody');
        if (state.mcpSubTab === 'catalog') {
            renderMcpCatalogSubTab(subBody);
        } else {
            renderMcpInstalledSubTab(subBody);
        }
    }

    function renderMcpInstalledSubTab(subBody) {
        if (!subBody) return;
        if (state.mcpServers.length === 0) {
            subBody.innerHTML = `
                <div class="cap-card" style="text-align:center; padding:1.5rem; color:var(--text-secondary);">
                    Noch keine MCP-Server konfiguriert. Wechsle in den <b>Offiziellen MCP-Katalog</b> oder füge manuell einen <code>stdio</code>/<code>http</code> Server hinzu.
                </div>
            `;
            return;
        }
        subBody.innerHTML = `
            <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(330px, 1fr)); gap:0.75rem;">
                ${state.mcpServers.map(srv => {
                    const id = srv.id || srv.name;
                    const isHttp = !!srv.url;
                    const enabled = srv.enabled !== false;
                    const envKeys = srv.env ? Object.keys(srv.env) : [];
                    const headerKeys = srv.headers ? Object.keys(srv.headers) : [];
                    const probe = state.mcpProbeResults[id];
                    const toolsDesc = formatToolsFilterBadge(srv.tools);
                    return `
                        <div class="cap-card" style="padding:0.85rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; display:flex; flex-direction:column; gap:0.55rem; opacity:${enabled ? '1' : '0.72'};">
                            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
                                <div style="min-width:0;">
                                    <div style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">
                                        <strong style="color:var(--text-primary); font-size:0.9rem;">${esc(id)}</strong>
                                        <span style="font-size:0.68rem; padding:1px 6px; border-radius:999px; background:var(--bg-input); border:1px solid var(--border); color:${isHttp ? '#c084fc' : '#38bdf8'};">${isHttp ? 'HTTP' : 'STDIO'}</span>
                                        <span style="font-size:0.68rem; padding:1px 6px; border-radius:999px; background:var(--bg-input); border:1px solid var(--border); color:var(--text-secondary);">${esc(toolsDesc)}</span>
                                    </div>
                                    <div style="font-family:monospace; font-size:0.72rem; color:#64748b; margin-top:3px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                                        ${isHttp ? esc(srv.url) : esc(`${srv.command || ''} ${(srv.args || []).join(' ')}`)}
                                    </div>
                                </div>
                                <label style="display:flex; align-items:center; gap:4px; cursor:pointer; font-size:0.74rem; color:${enabled ? '#34d399' : '#94a3b8'};">
                                    <input type="checkbox" ${enabled ? 'checked' : ''} data-mcp-id="${esc(id)}" data-on-change="window.HermesCapabilities.toggleMcpServer(this.dataset.mcpId, this.checked)">
                                    ${enabled ? 'Aktiv' : 'Aus'}
                                </label>
                            </div>
                            ${(envKeys.length > 0 || headerKeys.length > 0) ? `
                                <div style="font-size:0.72rem; color:var(--text-secondary);">
                                    ${envKeys.length ? `Env: <code>${esc(envKeys.join(', '))}</code> ` : ''}
                                    ${headerKeys.length ? `Headers: <code>${esc(headerKeys.join(', '))}</code>` : ''}
                                </div>
                            ` : ''}
                            ${probe ? `
                                <div style="font-size:0.74rem; padding:0.45rem 0.6rem; border-radius:6px; background:var(--bg-input); border:1px solid ${probe.ok ? 'rgba(16,185,129,0.35)' : 'rgba(248,113,113,0.4)'}; color:${probe.ok ? '#6ee7b7' : '#fca5a5'};">
                                    ${probe.ok
                                        ? `✓ Verbunden (${Array.isArray(probe.tools) ? probe.tools.length + ' Tools gefunden' : (probe.message || 'OK')})`
                                        : `✕ Probe-Fehler: ${esc(probe.error || 'nicht erreichbar')}`}
                                </div>
                            ` : (enabled && Number(srv.tool_count) > 0 ? `
                                <div style="font-size:0.74rem; padding:0.45rem 0.6rem; border-radius:6px; background:var(--bg-input); border:1px solid rgba(16,185,129,0.35); color:#6ee7b7;">
                                    ✓ Aktiv (${Number(srv.tool_count)} Tools bereit)
                                </div>
                            ` : (enabled && srv.status === 'error' ? `
                                <div style="font-size:0.74rem; padding:0.45rem 0.6rem; border-radius:6px; background:var(--bg-input); border:1px solid rgba(251,146,60,0.4); color:#fdba74;">
                                    ⚠ Server nicht startbar — Probe für Details
                                </div>
                            ` : ''))}
                            <div style="display:flex; gap:0.4rem; flex-wrap:wrap; padding-top:0.35rem; border-top:1px solid rgba(148,163,184,0.12);">
                                <button class="topbar-btn" style="font-size:0.74rem;" data-mcp-id="${esc(id)}" data-on-click="window.HermesCapabilities.probeMcpServer(this.dataset.mcpId)">⚡ Probe</button>
                                <button class="topbar-btn" style="font-size:0.74rem;" data-mcp-id="${esc(id)}" data-on-click="window.HermesCapabilities.openMcpToolsFilterModal(this.dataset.mcpId)">🎛️ Tool-Filter</button>
                                ${isHttp ? `<button class="topbar-btn" style="font-size:0.74rem; color:#c084fc;" data-mcp-id="${esc(id)}" data-on-click="window.HermesCapabilities.startMcpOAuth(this.dataset.mcpId)">🔑 OAuth Login</button>` : ''}
                                <button class="topbar-btn" style="font-size:0.74rem; color:#f87171;" data-mcp-id="${esc(id)}" data-on-click="window.HermesCapabilities.removeMcpServer(this.dataset.mcpId)">🗑️ Entfernen</button>
                            </div>
                        </div>
                    `;
                }).join('')}
            </div>
        `;
    }

    function formatToolsFilterBadge(tools) {
        if (!tools) return 'Alle Tools';
        if (Array.isArray(tools.include) && tools.include.length > 0) return `Nur ${tools.include.length} aktiv`;
        if (Array.isArray(tools.exclude) && tools.exclude.length > 0) return `${tools.exclude.length} ausgeschlossen`;
        return 'Alle Tools';
    }

    function renderMcpCatalogSubTab(subBody) {
        if (!subBody) return;
        const q = (state.mcpFilter || '').toLowerCase();
        const tf = state.mcpTransportFilter || 'all';

        const filtered = state.mcpCatalog.filter(e => {
            if (tf !== 'all' && e.transport !== tf) return false;
            if (!q) return true;
            const hay = `${e.name} ${e.description} ${e.connector_slug || ''} ${(e.suggest?.keywords || []).join(' ')}`.toLowerCase();
            return hay.includes(q);
        });

        subBody.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.75rem;">
                <div style="display:flex; gap:0.5rem; flex-wrap:wrap; align-items:center;">
                    <input id="mcp-cat-search" type="text" placeholder="Katalog durchsuchen (z.B. github, postgres, slack, linear)…" value="${esc(state.mcpFilter)}"
                        style="flex:1; min-width:220px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.7rem; color:var(--text-primary); font-size:0.82rem;">
                    <select id="mcp-cat-transport" style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.6rem; color:var(--text-secondary); font-size:0.8rem;">
                        <option value="all" ${tf === 'all' ? 'selected' : ''}>Alle Transporte</option>
                        <option value="stdio" ${tf === 'stdio' ? 'selected' : ''}>stdio (lokal)</option>
                        <option value="http" ${tf === 'http' ? 'selected' : ''}>http (remote)</option>
                    </select>
                </div>

                <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(300px, 1fr)); gap:0.75rem;">
                    ${filtered.map(item => `
                        <div class="cap-card" style="padding:0.85rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; display:flex; flex-direction:column; gap:0.5rem;">
                            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
                                <div>
                                    <strong style="color:var(--text-primary); font-size:0.9rem;">${esc(item.name)}</strong>
                                    <div style="font-size:0.71rem; color:#64748b;">
                                        <code>${esc(item.transport)}</code> · Auth: <code>${esc(item.auth_type || 'none')}</code>
                                    </div>
                                </div>
                                <span style="font-size:0.7rem; padding:2px 7px; border-radius:999px; ${item.installed ? 'background:rgba(16,185,129,0.16); color:#34d399;' : 'background:rgba(148,163,184,0.14); color:var(--text-secondary);'}">
                                    ${item.installed ? 'Installiert' : 'Verfügbar'}
                                </span>
                            </div>
                            <div style="font-size:0.78rem; color:var(--text-secondary); line-height:1.4; flex:1;">${esc(item.description || '')}</div>
                            ${Array.isArray(item.required_env) && item.required_env.length > 0 ? `
                                <div style="font-size:0.71rem; color:#fbbf24;">Benötigt Env: ${item.required_env.map(ev => `<code>${esc(ev.name)}</code>`).join(', ')}</div>
                            ` : ''}
                            <div style="display:flex; gap:0.4rem; justify-content:flex-end; padding-top:0.35rem; border-top:1px solid rgba(148,163,184,0.12);">
                                ${item.installed ? `
                                    ${item.auth_type === 'oauth' || item.transport === 'http'
                                        ? `<button class="topbar-btn" style="font-size:0.74rem; color:#c084fc;" data-mcp-name="${esc(item.name)}" data-on-click="window.HermesCapabilities.startMcpOAuth(this.dataset.mcpName)">🔑 OAuth Login</button>`
                                        : ''}
                                    <button class="topbar-btn" style="font-size:0.74rem;" data-on-click="window.HermesCapabilities.switchMcpSubTab('installed')">In Server-Liste öffnen</button>
                                ` : `
                                    <button class="topbar-btn" style="font-size:0.74rem; background:rgba(16,185,129,0.18); border-color:rgba(16,185,129,0.45); color:#6ee7b7;" data-mcp-name="${esc(item.name)}" data-on-click="window.HermesCapabilities.promptCatalogInstall(this.dataset.mcpName)">⬇️ Installieren</button>
                                `}
                            </div>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;

        const sEl = document.getElementById('mcp-cat-search');
        if (sEl) {
            sEl.oninput = (e) => {
                state.mcpFilter = e.target.value;
                renderMcpCatalogSubTab(document.getElementById('cap-mcp-subbody'));
                const r = document.getElementById('mcp-cat-search');
                if (r) {
                    r.focus();
                    r.setSelectionRange(r.value.length, r.value.length);
                }
            };
        }
        const tEl = document.getElementById('mcp-cat-transport');
        if (tEl) {
            tEl.onchange = (e) => {
                state.mcpTransportFilter = e.target.value;
                renderMcpCatalogSubTab(document.getElementById('cap-mcp-subbody'));
            };
        }
    }

    async function promptCatalogInstall(name) {
        const entry = state.mcpCatalog.find(e => e.name === name);
        if (!entry) return;
        const envSpecs = Array.isArray(entry.required_env) ? entry.required_env : [];
        if (envSpecs.length === 0) {
            await executeCatalogInstall(name, {});
            return;
        }

        openOverlay(`MCP Server installieren: ${name}`, `
            <div style="font-size:0.8rem; color:var(--text-secondary);">${esc(entry.description || '')}</div>
            ${entry.post_install ? `<div style="font-size:0.76rem; color:var(--text-secondary); background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.55rem;">${esc(entry.post_install)}</div>` : ''}
            ${envSpecs.map(ev => `
                <label style="font-size:0.78rem; color:var(--text-secondary); display:flex; flex-direction:column; gap:3px;">
                    <span><code>${esc(ev.name)}</code> ${ev.required ? '<span style="color:#f87171;">*</span>' : ''} ${ev.prompt ? `— ${esc(ev.prompt)}` : ''}</span>
                    <input data-mcp-env-name="${esc(ev.name)}" type="${ev.secret ? 'password' : 'text'}" placeholder="${esc(ev.name)}"
                        style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem; color:var(--text-primary);">
                </label>
            `).join('')}
            <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                <button class="topbar-btn" data-on-click="window.HermesCapabilities.closeOverlay()">Abbrechen</button>
                <button class="topbar-btn" style="background:rgba(16,185,129,0.2); border-color:rgba(16,185,129,0.45); color:#6ee7b7;" data-mcp-name="${esc(name)}" data-on-click="window.HermesCapabilities.submitCatalogInstallForm(this.dataset.mcpName)">⬇️ Installieren & aktivieren</button>
            </div>
        `);
    }

    async function submitCatalogInstallForm(name) {
        const env = {};
        document.querySelectorAll('#hermes-cap-overlay-body [data-mcp-env-name]').forEach(inp => {
            const k = inp.getAttribute('data-mcp-env-name');
            const v = inp.value.trim();
            if (k && v) env[k] = v;
        });
        await executeCatalogInstall(name, env);
    }

    async function executeCatalogInstall(name, env) {
        try {
            const res = await fetch(`${base()}/api/mcp/catalog/install`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, env, enable: true }),
            });
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ Installation fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            closeOverlay();
            notice(`✓ MCP-Server '${name}' installiert.`);
            await renderMcpTab(state.mcpMount);
        } catch (e) {
            notice(`⚠️ Install-Fehler: ${e.message || e}`);
        }
    }

    async function probeMcpServer(id) {
        notice(`⏳ Teste Verbindung zu MCP-Server '${id}'…`);
        try {
            const res = await fetch(`${base()}/api/mcp/probe`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id }),
            });
            const data = await res.json();
            state.mcpProbeResults[id] = data;
            renderMcpInstalledSubTab(document.getElementById('cap-mcp-subbody'));
        } catch (e) {
            state.mcpProbeResults[id] = { ok: false, error: e.message || String(e) };
            renderMcpInstalledSubTab(document.getElementById('cap-mcp-subbody'));
        }
    }

    async function toggleMcpServer(id, enabled) {
        await fetch(`${base()}/api/mcp/toggle`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id, enabled: !!enabled }),
        });
        notice(`MCP-Server '${id}': ${enabled ? 'aktiviert' : 'deaktiviert'}`);
        await renderMcpTab(state.mcpMount);
    }

    async function removeMcpServer(id) {
        if (typeof global.hermesConfirm !== 'function' || !(await global.hermesConfirm(`MCP-Server '${id}' wirklich entfernen?`, { title: 'MCP-Server entfernen', okLabel: 'Entfernen', danger: true }))) return;
        await fetch(`${base()}/api/mcp/remove`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id }),
        });
        notice(`🗑️ MCP-Server '${id}' entfernt.`);
        await renderMcpTab(state.mcpMount);
    }

    function openMcpToolsFilterModal(id) {
        const srv = state.mcpServers.find(s => (s.id || s.name) === id);
        if (!srv) return;
        const inc = Array.isArray(srv.tools?.include) ? srv.tools.include.join(', ') : '';
        const exc = Array.isArray(srv.tools?.exclude) ? srv.tools.exclude.join(', ') : '';
        const discovered = Array.isArray(state.mcpProbeResults[id]?.tools)
            ? state.mcpProbeResults[id].tools.map(t => t.name || t)
            : [];

        openOverlay(`Tool-Filter für '${id}'`, `
            <div style="font-size:0.78rem; color:var(--text-secondary);">Kommagetrennte Tool-Namen. Leer lassen, um alle Tools freizugeben.</div>
            ${discovered.length > 0 ? `<div style="font-size:0.74rem; color:var(--text-secondary);">Gefundene Tools (Probe): <code>${esc(discovered.join(', '))}</code></div>` : ''}
            <label style="font-size:0.78rem; color:var(--text-secondary);">Nur erlauben (Include-Liste)
                <input id="mcp-filter-include" type="text" value="${esc(inc)}" placeholder="z.B. read_issue, search_code"
                    style="width:100%; margin-top:4px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem; color:var(--text-primary);">
            </label>
            <label style="font-size:0.78rem; color:var(--text-secondary);">Ausschließen (Exclude-Liste)
                <input id="mcp-filter-exclude" type="text" value="${esc(exc)}" placeholder="z.B. delete_repo, force_push"
                    style="width:100%; margin-top:4px; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem; color:var(--text-primary);">
            </label>
            <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                <button class="topbar-btn" data-on-click="window.HermesCapabilities.closeOverlay()">Abbrechen</button>
                <button class="topbar-btn" style="background:rgba(56,189,248,0.2); border-color:rgba(56,189,248,0.45); color:#e0f2fe;" data-mcp-id="${esc(id)}" data-on-click="window.HermesCapabilities.saveMcpToolsFilter(this.dataset.mcpId)">💾 Filter speichern</button>
            </div>
        `);
    }

    async function saveMcpToolsFilter(id) {
        const parseCsv = (val) => val.split(',').map(s => s.trim()).filter(Boolean);
        const include = parseCsv(document.getElementById('mcp-filter-include')?.value || '');
        const exclude = parseCsv(document.getElementById('mcp-filter-exclude')?.value || '');
        const tools = (include.length === 0 && exclude.length === 0) ? null : { include, exclude };
        try {
            const res = await fetch(`${base()}/api/mcp/tools-filter`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id, tools }),
            });
            const data = await res.json();
            if (!data.success) {
                notice(`⚠️ Tool-Filter fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            closeOverlay();
            notice(`✓ Tool-Filter für '${id}' gespeichert.`);
            await renderMcpTab(state.mcpMount);
        } catch (e) {
            notice(`⚠️ Fehler: ${e.message || e}`);
        }
    }

    async function startMcpOAuth(name) {
        try {
            const res = await fetch(`${base()}/api/mcp/servers/${encodeURIComponent(name)}/auth`, { method: 'POST' });
            const data = await res.json();
            if (!data.flow_id && !data.ok) {
                notice(`⚠️ OAuth-Start fehlgeschlagen: ${data.error || 'nicht unterstützt'}`);
                return;
            }
            const safeHttpUrl = (u) => {
                const s = String(u || '').trim();
                return /^https?:\/\//i.test(s) ? s : '';
            };
            const flowId = data.flow_id;
            const authUrl = safeHttpUrl(data.authorization_url);
            openOverlay(`MCP OAuth Anmeldung: ${name}`, `
                <div id="mcp-oauth-status-box" style="padding:0.75rem; background:var(--bg-input); border:1px solid var(--border); border-radius:8px; font-size:0.82rem; color:var(--text-secondary);">
                    Status: <strong id="mcp-oauth-status-text">${esc(data.status || 'starting')}</strong>
                </div>
                <div id="mcp-oauth-link-wrap" style="display:${authUrl ? 'block' : 'none'};">
                    <a id="mcp-oauth-link" href="${esc(authUrl || '#')}" target="_blank" rel="noopener"
                        style="display:inline-block; padding:0.55rem 0.9rem; border-radius:6px; background:rgba(56,189,248,0.2); border:1px solid #38bdf8; color:#e0f2fe; text-decoration:none; font-size:0.84rem;">
                        🔗 Im Browser anmelden
                    </a>
                </div>
                <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                    <button class="topbar-btn" data-flow-id="${esc(flowId || '')}" data-on-click="window.HermesCapabilities.cancelMcpOAuth(this.dataset.flowId)">Abbrechen</button>
                </div>
            `);
            if (authUrl) {
                window.open(authUrl, '_blank', 'noopener');
            }
            if (flowId) {
                pollMcpOAuth(flowId);
            }
        } catch (e) {
            notice(`⚠️ OAuth Fehler: ${e.message || e}`);
        }
    }

    function pollMcpOAuth(flowId) {
        if (state.oauthPollers[flowId]) clearInterval(state.oauthPollers[flowId]);
        state.oauthPollers[flowId] = setInterval(async () => {
            try {
                const res = await fetch(`${base()}/api/mcp/oauth/flows/${encodeURIComponent(flowId)}`);
                if (!res.ok) return;
                const snap = await res.json();
                const statusEl = document.getElementById('mcp-oauth-status-text');
                if (statusEl) statusEl.textContent = snap.status || 'starting';
                const nextAuthUrl = (/^https?:\/\//i.test(String(snap.authorization_url || '').trim()))
                    ? String(snap.authorization_url).trim()
                    : '';
                if (nextAuthUrl) {
                    const wrap = document.getElementById('mcp-oauth-link-wrap');
                    const link = document.getElementById('mcp-oauth-link');
                    if (wrap) wrap.style.display = 'block';
                    if (link && link.href !== nextAuthUrl) link.href = nextAuthUrl;
                }
                if (snap.status === 'approved' || snap.status === 'error') {
                    clearInterval(state.oauthPollers[flowId]);
                    delete state.oauthPollers[flowId];
                    if (snap.status === 'approved') {
                        notice(`✓ OAuth Anmeldung für '${snap.server_name}' erfolgreich!`);
                        closeOverlay();
                        await renderMcpTab(state.mcpMount);
                    } else if (statusEl) {
                        statusEl.textContent = `Fehler: ${snap.error || 'OAuth fehlgeschlagen'}`;
                    }
                }
            } catch (_) { /* transient poll ignore */ }
        }, 1200);
    }

    async function cancelMcpOAuth(flowId) {
        if (state.oauthPollers[flowId]) {
            clearInterval(state.oauthPollers[flowId]);
            delete state.oauthPollers[flowId];
        }
        if (flowId) {
            await fetch(`${base()}/api/mcp/oauth/flows/${encodeURIComponent(flowId)}`, { method: 'DELETE' }).catch(() => {});
        }
        closeOverlay();
    }

    async function submitMcpAddForm() {
        const id = (document.getElementById('mcp-add-id')?.value || '').trim();
        const command = (document.getElementById('mcp-add-cmd')?.value || document.getElementById('mcp-add-command')?.value || '').trim();
        const argsRaw = (document.getElementById('mcp-add-args')?.value || '').trim();
        const url = (document.getElementById('mcp-add-url')?.value || '').trim();
        const envRaw = (document.getElementById('mcp-add-env')?.value || '').trim();
        const headersRaw = (document.getElementById('mcp-add-headers')?.value || '').trim();

        if (!id) {
            notice('⚠️ Bitte eine Server-ID angeben.');
            return;
        }
        let env = {};
        if (envRaw) {
            try { env = JSON.parse(envRaw); }
            catch (e) { notice(`⚠️ Env JSON ungültig: ${e.message}`); return; }
        }
        let headers = {};
        if (headersRaw) {
            try { headers = JSON.parse(headersRaw); }
            catch (e) { notice(`⚠️ Headers JSON ungültig: ${e.message}`); return; }
        }
        const args = argsRaw ? argsRaw.split(/\s+/).filter(Boolean) : [];
        const payload = url
            ? { id, url, headers, env, enabled: true }
            : { id, command: command || null, args, env, headers, enabled: true };

        const res = await fetch(`${base()}/api/mcp/add`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!data.success) {
            notice(`⚠️ MCP-Add fehlgeschlagen: ${data.error || 'Fehler'}`);
            return;
        }
        if (typeof closeMcpAddModal === 'function') closeMcpAddModal();
        notice(`✓ MCP-Server '${id}' gespeichert.`);
        await renderMcpTab(state.mcpMount);
    }

    // ========================================================================
    // D. DESKTOP PLUGINS (Manifest, config_schema Settings, Uninstall, Dev-Load)
    // ========================================================================
    function getPluginsScrollHost(container) {
        if (!container) return null;
        if (container.scrollTop > 0 || container.scrollHeight > container.clientHeight + 2) {
            return container;
        }
        return (typeof container.closest === 'function' ? container.closest('.split-body') : null) || container;
    }

    async function renderPluginsTab(container, defaultSubTab) {
        container = container || state.pluginsMount || document.getElementById('capabilities-body');
        if (!container) return;
        state.pluginsMount = container;
        if (defaultSubTab) state.pluginsSubTab = defaultSubTab;
        const scrollHost = getPluginsScrollHost(container);
        const prevScrollTop = scrollHost ? (scrollHost.scrollTop || 0) : 0;
        const hadGrid = !!container.querySelector('#cap-plugins-grid');
        if (!hadGrid) {
            container.innerHTML = `<div style="padding:1rem; color:var(--text-secondary);">Lade Desktop-Plugins & Manifeste…</div>`;
        }
        try {
            const res = await fetch(`${base()}/api/plugins/list`);
            const data = await res.json();
            state.pluginsData = {
                installed: Array.isArray(data.installed) ? data.installed : [],
                marketplace: Array.isArray(data.marketplace) ? data.marketplace : [],
            };
        } catch (e) {
            container.innerHTML = `<div class="cap-card" style="color:#f87171;">Fehler beim Laden der Plugins: ${esc(e.message || e)}</div>`;
            return;
        }

        const installed = state.pluginsData.installed;
        const marketplace = state.pluginsData.marketplace;

        if (hadGrid && container.querySelector('#cap-plugins-tab-installed')) {
            const tabInst = container.querySelector('#cap-plugins-tab-installed');
            const tabMkt = container.querySelector('#cap-plugins-tab-marketplace');
            if (tabInst) {
                tabInst.textContent = `Installiert (${installed.length})`;
                tabInst.style.cssText = state.pluginsSubTab === 'installed'
                    ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);'
                    : 'opacity:0.8;';
            }
            if (tabMkt) {
                tabMkt.textContent = `Katalog / Marketplace (${marketplace.length})`;
                tabMkt.style.cssText = state.pluginsSubTab === 'marketplace'
                    ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);'
                    : 'opacity:0.8;';
            }
            renderPluginsGridItems();
            if (scrollHost && prevScrollTop > 0) {
                scrollHost.scrollTop = prevScrollTop;
                if (typeof global.requestAnimationFrame === 'function') {
                    global.requestAnimationFrame(() => { scrollHost.scrollTop = prevScrollTop; });
                }
            }
            return;
        }

        container.innerHTML = `
            <div style="display:flex; flex-direction:column; gap:0.85rem; padding-bottom:2.25rem;">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <h3 style="margin:0; font-size:1.05rem; color:var(--text-primary);">📦 Desktop-Plugins & Erweiterungen</h3>
                        <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:2px;">
                            Verwaltet native Rust-Plugins, <code>plugin.yaml</code>-Manifeste und gespeicherte Plugin-Einstellungen.
                        </div>
                    </div>
                    <div style="display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;">
                        ${((window.__configCache && (window.__configCache['plugins.dev_mode'] === true || window.__configCache['plugins.dev_mode'] === 'true'))) ? '<span style="font-size:0.68rem; padding:2px 6px; border-radius:999px; background:rgba(245,158,11,0.16); border:1px solid rgba(245,158,11,0.45); color:#fbbf24;">🛠️ Dev-Mode</span>' : ''}
                        ${((!window.__configCache || (window.__configCache['plugins.hot_reload'] !== false && window.__configCache['plugins.hot_reload'] !== 'false'))) ? '<span style="font-size:0.68rem; padding:2px 6px; border-radius:999px; background:rgba(52,211,153,0.12); border:1px solid rgba(52,211,153,0.35); color:#6ee7b7;">🔥 Hot-Reload</span>' : ''}
                        <button id="cap-btn-install-python" class="topbar-btn" style="background:rgba(56,189,248,0.14); border-color:rgba(56,189,248,0.4); color:var(--accent);" data-on-click="window.HermesCapabilities.installPythonForConsole()" title="Python 3.12 für die integrierte Konsole & Python-Plugins installieren und im User-PATH registrieren">🐍 Python für Konsole installieren</button>
                        <button class="topbar-btn" data-on-click="window.HermesCapabilities.promptDevLoadPlugin()">🛠️ Dev-Plugin laden</button>
                        <button class="topbar-btn" data-on-click="window.HermesCapabilities.renderPluginsTab()">↻</button>
                    </div>
                </div>

                <div style="font-size:0.77rem; color:var(--text-secondary); background:rgba(56,189,248,0.08); border:1px solid rgba(56,189,248,0.28); border-radius:8px; padding:0.65rem 0.85rem; line-height:1.45;">
                    <b>Hinweis zur Architektur (Rust vs. Electron-Original):</b> Manifest-Metadaten (<code>plugin.yaml</code>), deklarative <code>config_schema</code>-Einstellungen, native Rust-Plugins und CLI/Python-Hooks werden direkt ausgeführt. Electron-spezifische React-UI-Komponenten (<code>ui/index.js</code>) aus Dritt-Plugins können in Tauri/Rust hingegen nicht nativ als JSX geladen werden.
                </div>

                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; border-bottom:1px solid var(--border); padding-bottom:0.55rem;">
                    <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
                        <button id="cap-plugins-tab-installed" class="topbar-btn" style="${state.pluginsSubTab === 'installed' ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);' : 'opacity:0.8;'}"
                            data-on-click="window.HermesCapabilities.switchPluginsSubTab('installed')">Installiert (${installed.length})</button>
                        <button id="cap-plugins-tab-marketplace" class="topbar-btn" style="${state.pluginsSubTab === 'marketplace' ? 'background:var(--accent-dim); border-color:var(--accent); color:var(--accent);' : 'opacity:0.8;'}"
                            data-on-click="window.HermesCapabilities.switchPluginsSubTab('marketplace')">Katalog / Marketplace (${marketplace.length})</button>
                    </div>
                    <div style="display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;">
                        <input id="cap-plugins-search" type="text" class="input-text" placeholder="🔍 Plugins filtern (Name, ID, Tool, Hook)…"
                            value="${esc(state.pluginsFilter || '')}"
                            data-on-input="window.HermesCapabilities.filterPluginsGrid(this.value)"
                            style="width:240px; font-size:0.78rem; padding:0.35rem 0.6rem;">
                        <select id="cap-plugins-cat-filter" class="input-select" data-on-change="window.HermesCapabilities.setPluginsCategoryFilter(this.value)" style="font-size:0.76rem; padding:0.32rem 0.5rem;">
                            <option value="all" ${state.pluginsCategoryFilter === 'all' ? 'selected' : ''}>Alle zeigen</option>
                            <option value="active" ${state.pluginsCategoryFilter === 'active' ? 'selected' : ''}>Nur Aktive</option>
                            <option value="inactive" ${state.pluginsCategoryFilter === 'inactive' ? 'selected' : ''}>Nur Deaktivierte</option>
                            <option value="native" ${state.pluginsCategoryFilter === 'native' ? 'selected' : ''}>Rust-Native / Built-in</option>
                        </select>
                    </div>
                </div>

                <div id="cap-plugins-grid" style="display:grid; grid-template-columns:repeat(auto-fill, minmax(320px, 1fr)); gap:0.75rem;"></div>
            </div>
        `;

        renderPluginsGridItems();
        if (hadGrid && scrollHost && prevScrollTop > 0) {
            scrollHost.scrollTop = prevScrollTop;
            if (typeof global.requestAnimationFrame === 'function') {
                global.requestAnimationFrame(() => { scrollHost.scrollTop = prevScrollTop; });
            }
        }
    }

    function filterPluginsGrid(q) {
        state.pluginsFilter = String(q || '');
        renderPluginsGridItems();
    }

    function setPluginsCategoryFilter(cat) {
        state.pluginsCategoryFilter = cat || 'all';
        renderPluginsGridItems();
    }

    function renderPluginsGridItems() {
        const grid = document.getElementById('cap-plugins-grid');
        if (!grid) return;
        const rawList = state.pluginsSubTab === 'marketplace' ? state.pluginsData.marketplace : state.pluginsData.installed;
        const q = (state.pluginsFilter || '').trim().toLowerCase();
        const cat = state.pluginsCategoryFilter || 'all';

        const list = rawList.filter(p => {
            const on = p.enabled !== false;
            if (state.pluginsSubTab === 'installed') {
                if (cat === 'active' && !on) return false;
                if (cat === 'inactive' && on) return false;
                if (cat === 'native' && !(p.is_builtin || p.status === 'rust-native')) return false;
            }
            if (!q) return true;
            const hay = [
                p.name, p.id, p.description, p.category, p.author, p.kind,
                ...(Array.isArray(p.hooks) ? p.hooks : []),
                ...(Array.isArray(p.tools) ? p.tools : []),
            ].filter(Boolean).join(' ').toLowerCase();
            return hay.includes(q);
        });

        if (list.length === 0) {
            grid.innerHTML = `<div class="cap-card" style="grid-column:1/-1; text-align:center; padding:1.25rem; color:var(--text-secondary);">Keine passenden Plugins gefunden.</div>`;
            return;
        }

        const devMode = !!(window.__configCache && (window.__configCache['plugins.dev_mode'] === true || window.__configCache['plugins.dev_mode'] === 'true'));
        const pluginStatusBadge = (p) => {
            const st = String(p.status || '');
            const map = {
                'rust-native': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(16,185,129,0.16); border:1px solid rgba(16,185,129,0.35); color:#34d399;">🦀 Rust-Nativ</span>',
                'frontend-native': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(6,182,212,0.16); border:1px solid rgba(6,182,212,0.35); color:#22d3ee;">🎨 Frontend-Nativ</span>',
                'python-bridge': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(99,102,241,0.18); border:1px solid rgba(99,102,241,0.4); color:#a5b4fc;">🐍 Python-Bridge</span>',
                'mcp-bridge': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(16,185,129,0.16); border:1px solid rgba(16,185,129,0.35); color:#6ee7b7;">🔌 MCP-Bridge</span>',
                'requires-config': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(245,158,11,0.15); border:1px solid rgba(245,158,11,0.35); color:#fbbf24;">⚙️ Einrichtung nötig</span>',
                'requires-python': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(245,158,11,0.15); border:1px solid rgba(245,158,11,0.35); color:#fbbf24;">🐍 Python benötigt</span>',
                'config-only': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(148,163,184,0.14); border:1px solid rgba(148,163,184,0.3); color:var(--text-secondary);">⚙️ Konfiguration</span>',
                'dev': '<span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(168,85,247,0.16); border:1px solid rgba(168,85,247,0.35); color:#c084fc;">🔧 Dev-Plugin</span>',
            };
            const pill = map[st] || '';
            const runningPill = p.runtime_loaded
                ? ' <span style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(34,197,94,0.2); border:1px solid rgba(34,197,94,0.45); color:#4ade80;">🟢 Läuft</span>'
                : '';
            const isoPill = formatPluginIsolationBadge(p);
            return pill + runningPill + (isoPill ? ' ' + isoPill : '');
        };
        grid.innerHTML = list.map(p => {
            const on = p.enabled !== false;
            const kind = p.kind || (p.is_builtin ? 'builtin' : 'manifest');
            const hooks = Array.isArray(p.hooks) ? p.hooks : [];
            const tools = Array.isArray(p.tools) ? p.tools : [];
            const reqEnv = Array.isArray(p.requires_env) ? p.requires_env : [];
            const isInstalledInMkt = state.pluginsSubTab === 'marketplace' && (p.is_installed || state.pluginsData.installed.some(i => i.id === p.id));
            const bridgeBtn = (state.pluginsSubTab === 'installed' && p.bridge_supported === true)
                ? `<button class="topbar-btn" style="font-size:0.74rem; ${p.runtime_loaded ? 'border-color:rgba(248,113,113,0.45); color:#fca5a5;' : 'border-color:rgba(99,102,241,0.5); color:#a5b4fc;'}" data-plugin-id="${esc(p.id)}" data-loaded="${p.runtime_loaded ? 'true' : 'false'}" data-on-click="window.HermesCapabilities.togglePluginBridge(this.dataset.pluginId, this.dataset.loaded === 'true')">${p.runtime_loaded ? '⏹ Bridge stoppen' : '▶ Bridge starten'}</button>`
                : '';
            return `
                <div class="cap-card" data-plugin-id="${esc(p.id)}" style="padding:0.9rem; background:var(--bg-card); border:1px solid var(--border); border-radius:8px; display:flex; flex-direction:column; gap:0.5rem; opacity:${state.pluginsSubTab === 'installed' && !on ? '0.72' : '1'};">
                    <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
                        <div>
                            <div style="display:flex; align-items:center; gap:0.4rem; flex-wrap:wrap;">
                                <strong style="color:var(--text-primary); font-size:0.92rem;">${esc(p.name || p.id)}</strong>
                                <span style="font-size:0.68rem; padding:1px 6px; border-radius:999px; background:var(--bg-input); border:1px solid var(--border); color:var(--accent);">${esc(kind)}</span>
                                ${pluginStatusBadge(p)}
                                ${devMode ? `<span style="font-size:0.66rem; padding:1px 5px; border-radius:4px; background:rgba(245,158,11,0.14); color:#fbbf24;">DEV:${esc(p.id)}</span>` : ''}
                            </div>
                            <div style="font-size:0.71rem; color:#64748b; margin-top:2px;">
                                v${esc(p.version || '1.0.0')} · ${esc(p.author || 'Community')} ${p.category ? `· ${esc(p.category)}` : ''}
                            </div>
                            ${devMode && p.path ? `<div style="font-size:0.66rem; color:var(--text-secondary); font-family:monospace; word-break:break-all;">${esc(p.path)}</div>` : ''}
                        </div>
                        ${state.pluginsSubTab === 'installed' ? `
                            <label class="cap-plugin-toggle-lbl" style="display:flex; align-items:center; gap:4px; cursor:pointer; font-size:0.74rem; color:${on ? '#34d399' : '#94a3b8'};">
                                <input type="checkbox" ${on ? 'checked' : ''} data-plugin-id="${esc(p.id)}" data-on-change="window.HermesCapabilities.togglePlugin(this.dataset.pluginId, this.checked, this)">
                                <span class="cap-plugin-toggle-text">${on ? 'Aktiv' : 'Aus'}</span>
                            </label>
                        ` : ''}
                    </div>
                    <div style="font-size:0.79rem; color:var(--text-secondary); line-height:1.4; flex:1;">${esc(p.description || '')}</div>
                    ${(hooks.length > 0 || tools.length > 0 || reqEnv.length > 0) ? `
                        <div style="font-size:0.72rem; color:var(--text-secondary); display:flex; flex-direction:column; gap:2px;">
                            ${hooks.length ? `<div>Hooks: <code>${esc(hooks.join(', '))}</code></div>` : ''}
                            ${tools.length ? `<div>Tools: <code>${esc(tools.join(', '))}</code></div>` : ''}
                            ${reqEnv.length ? `<div style="color:#fbbf24;">Env: <code>${esc(reqEnv.join(', '))}</code></div>` : ''}
                        </div>
                    ` : ''}
                    <div style="display:flex; gap:0.4rem; flex-wrap:wrap; padding-top:0.35rem; border-top:1px solid rgba(148,163,184,0.12);">
                        ${state.pluginsSubTab === 'installed' ? `
                            ${bridgeBtn}
                            <button class="topbar-btn" style="font-size:0.74rem;" data-plugin-id="${esc(p.id)}" data-on-click="window.HermesCapabilities.openPluginSettingsModal(this.dataset.pluginId)">⚙️ Einstellungen</button>
                            ${!p.is_builtin ? `<button class="topbar-btn" style="font-size:0.74rem; color:#f87171;" data-plugin-id="${esc(p.id)}" data-on-click="window.HermesCapabilities.uninstallPlugin(this.dataset.pluginId)">🗑️ Deinstallieren</button>` : ''}
                        ` : (isInstalledInMkt ? `
                            <button class="topbar-btn" style="font-size:0.74rem;" data-plugin-id="${esc(p.id)}" data-on-click="window.HermesCapabilities.openPluginSettingsModal(this.dataset.pluginId)">⚙️ Einstellungen</button>
                            <span style="font-size:0.73rem; color:#34d399; display:inline-flex; align-items:center; padding:0 6px;">✓ Installiert</span>
                        ` : `
                            <button class="topbar-btn" style="font-size:0.74rem; background:rgba(16,185,129,0.18); border-color:rgba(16,185,129,0.45); color:#6ee7b7;" data-plugin-id="${esc(p.id)}" data-on-click="window.HermesCapabilities.installPlugin(this.dataset.pluginId)">⬇️ Installieren</button>
                        `)}
                    </div>
                </div>
            `;
        }).join('');
    }

    /**
     * RH43-04: Rendert ein ehrliches, farbkodiertes Isolationstiefen-Badge für Python-Bridge-Plugins
     * (zeigt reale OS-Grenze: Container/Namespace, Linux Landlock+Seccomp vs. Windows Restricted Token
     * ohne OS-Netzwerk-Namespace sowie Drittanbieter-Vertrauensstufe).
     */
    function formatPluginIsolationBadge(p) {
        const sb = p && p.sandbox && typeof p.sandbox === 'object' ? p.sandbox : null;
        if (!sb || !sb.isolation_tier) return '';
        const tier = String(sb.isolation_tier);
        const netTier = String(sb.network_isolation_tier || '');
        const trust = String(sb.trust_level || '');
        const osNet = sb.os_network_enforced === true;

        const tierMeta = {
            'container_or_namespace': {
                label: '🛡️ Namespace/Container (OS-Netzwerk)',
                bg: 'rgba(16,185,129,0.16)',
                border: 'rgba(16,185,129,0.42)',
                color: '#34d399',
                tip: 'Vollständige Dateisystem- & Netzwerk-Namespace-Isolation (bwrap/wsl_bwrap/docker/podman)',
            },
            'linux_landlock_v4_seccomp': {
                label: '🛡️ Landlock v4 + Seccomp (OS-Netzwerk)',
                bg: 'rgba(16,185,129,0.16)',
                border: 'rgba(16,185,129,0.42)',
                color: '#34d399',
                tip: 'Linux-Kernel Landlock FS + seccomp-bpf Netzwerksperre (TCP/UDP/DNS/IPv6)',
            },
            'linux_landlock_v4': {
                label: '🛡️ Landlock v4 (nur TCP)',
                bg: 'rgba(245,158,11,0.15)',
                border: 'rgba(245,158,11,0.4)',
                color: '#fbbf24',
                tip: 'Linux Landlock ABI v4 sperrt TCP, aber kein UDP — für volle Isolation bwrap/docker nutzen',
            },
            'linux_landlock_v1': {
                label: '⚠️ Landlock v1 (kein OS-Netzwerk)',
                bg: 'rgba(245,158,11,0.15)',
                border: 'rgba(245,158,11,0.4)',
                color: '#fbbf24',
                tip: 'Nur Dateisystem-Isolation; keine OS-Netzwerksperre',
            },
            'windows_restricted_token_job': {
                label: osNet ? '🛡️ Restricted Token + Job' : '⚠️ Restricted Token + Job (kein OS-Net-NS)',
                bg: 'rgba(245,158,11,0.15)',
                border: 'rgba(245,158,11,0.4)',
                color: '#fbbf24',
                tip: 'Windows CreateRestrictedToken + Zero-Race Job Object; Netzwerk-Capability im OS-Modus nur via Python-Audit-Hook — für Drittanbieter wsl_bwrap/docker nutzen',
            },
            'windows_job_object': {
                label: '⚠️ Job Object (kein OS-Net-NS)',
                bg: 'rgba(245,158,11,0.15)',
                border: 'rgba(245,158,11,0.4)',
                color: '#fbbf24',
                tip: 'Windows Zero-Race Job Object ohne Restricted Token und ohne OS-Netzwerk-Namespace',
            },
            'unix_rlimits': {
                label: '⚠️ Unix RLimits (kein NS)',
                bg: 'rgba(245,158,11,0.15)',
                border: 'rgba(245,158,11,0.4)',
                color: '#fbbf24',
                tip: 'Nur Prozess-/Speicherlimits ohne FS-/Netzwerk-Namespace',
            },
            'config_error': {
                label: '🚫 Sandbox-Policy-Fehler',
                bg: 'rgba(239,68,68,0.18)',
                border: 'rgba(239,68,68,0.45)',
                color: '#f87171',
                tip: sb.error || 'Ungültige Plugin-Sandbox-Konfiguration (Fail-Closed)',
            },
            'disabled': {
                label: '🔓 Sandbox aus',
                bg: 'rgba(239,68,68,0.18)',
                border: 'rgba(239,68,68,0.45)',
                color: '#f87171',
                tip: 'Plugin-Sandbox ist deaktiviert',
            },
        };
        const meta = tierMeta[tier] || {
            label: `🛡️ ${tier}`,
            bg: 'rgba(148,163,184,0.14)',
            border: 'rgba(148,163,184,0.35)',
            color: 'var(--text-secondary)',
            tip: `Isolation: ${tier}${netTier ? ` (${netTier})` : ''}`,
        };
        const titleAttr = `${meta.tip}${netTier ? ` · Netzwerk: ${netTier}` : ''}`;
        let html = `<span class="plugin-isolation-badge" data-isolation-tier="${esc(tier)}" title="${esc(titleAttr)}" style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:${meta.bg}; border:1px solid ${meta.border}; color:${meta.color};">${esc(meta.label)}</span>`;
        if (trust === 'untrusted_third_party') {
            html += ' <span class="plugin-trust-badge" data-trust-level="untrusted_third_party" title="Externes Drittanbieter-Plugin (nicht in plugins.trusted)" style="font-size:0.64rem; padding:1px 6px; border-radius:999px; background:rgba(245,158,11,0.12); border:1px solid rgba(245,158,11,0.35); color:#fbbf24;">🔒 Drittanbieter</span>';
        }
        return html;
    }

    async function togglePluginBridge(id, isRunning) {
        const endpoint = isRunning ? 'unload' : 'load';
        notice(isRunning ? `Stoppe Python-Bridge '${id}'…` : `Starte Python-Bridge '${id}'…`);
        try {
            const res = await fetch(`${base()}/api/plugins/bridge/${endpoint}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id }),
            });
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ Bridge-Fehler für '${id}': ${data.error || 'unbekannt'}`);
                return;
            }
            if (isRunning) {
                notice(`⏹ Python-Bridge '${id}' gestoppt.`);
            } else {
                const nTools = Array.isArray(data.tools) ? data.tools.length : 0;
                notice(`✔ Python-Bridge '${id}' läuft (${nTools} Tool(s) geladen).`);
            }
            await renderPluginsTab(state.pluginsMount);
        } catch (e) {
            notice(`⚠️ Bridge-Anfrage fehlgeschlagen: ${e.message || e}`);
        }
    }

    async function togglePlugin(id, enabled, checkboxEl) {
        const container = state.pluginsMount || document.getElementById('capabilities-body');
        const scrollHost = getPluginsScrollHost(container);
        const prevScrollTop = scrollHost ? (scrollHost.scrollTop || 0) : 0;
        const on = !!enabled;
        try {
            const res = await fetch(`${base()}/api/plugins/toggle`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id, enabled: on }),
            });
            if (!res.ok) throw new Error('HTTP ' + res.status);
            for (const arr of [state.pluginsData.installed, state.pluginsData.marketplace]) {
                if (!Array.isArray(arr)) continue;
                const entry = arr.find(x => x && x.id === id);
                if (entry) entry.enabled = on;
            }
            notice(`Plugin '${id}': ${on ? 'aktiviert' : 'deaktiviert'}`);
            if (state.pluginsCategoryFilter === 'active' || state.pluginsCategoryFilter === 'inactive') {
                renderPluginsGridItems();
                if (scrollHost && prevScrollTop > 0) {
                    scrollHost.scrollTop = prevScrollTop;
                    if (typeof global.requestAnimationFrame === 'function') {
                        global.requestAnimationFrame(() => { scrollHost.scrollTop = prevScrollTop; });
                    }
                }
                return;
            }
            const card = (checkboxEl && typeof checkboxEl.closest === 'function' ? checkboxEl.closest('.cap-card') : null)
                || (container && Array.from(container.querySelectorAll('.cap-card[data-plugin-id]')).find(el => el.dataset.pluginId === id));
            if (card) {
                card.style.opacity = on ? '1' : '0.72';
                const lbl = card.querySelector('.cap-plugin-toggle-lbl');
                if (lbl) lbl.style.color = on ? '#34d399' : '#94a3b8';
                const txt = card.querySelector('.cap-plugin-toggle-text');
                if (txt) txt.textContent = on ? 'Aktiv' : 'Aus';
                const cb = card.querySelector('input[type="checkbox"]');
                if (cb) cb.checked = on;
                return;
            }
            await renderPluginsTab(container);
        } catch (e) {
            if (checkboxEl) checkboxEl.checked = !on;
            notice(`⚠️ Umschalten fehlgeschlagen: ${e.message || e}`);
        }
    }

    async function installPlugin(id) {
        const res = await fetch(`${base()}/api/plugins/install`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id }),
        });
        const data = await res.json();
        if (data.ok === false) {
            notice(`⚠️ Installation fehlgeschlagen: ${data.error || 'Fehler'}`);
            return;
        }
        notice(`✓ Plugin '${id}' installiert.`);
        state.pluginsSubTab = 'installed';
        await renderPluginsTab(state.pluginsMount);
    }

    async function uninstallPlugin(id) {
        if (typeof global.hermesConfirm !== 'function' || !(await global.hermesConfirm(`Plugin '${id}' wirklich deinstallieren?`, { title: 'Plugin deinstallieren', okLabel: 'Deinstallieren', danger: true }))) return;
        const res = await fetch(`${base()}/api/plugins/uninstall`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id }),
        });
        const data = await res.json();
        if (!data.ok) {
            notice(`⚠️ Deinstallation fehlgeschlagen: ${data.error || 'Fehler'}`);
            return;
        }
        notice(`🗑️ Plugin '${id}' deaktiviert/deinstalliert.`);
        await renderPluginsTab(state.pluginsMount);
    }

    const DEFAULT_PLUGIN_SCHEMA = {
        auto_start: {
            type: 'boolean',
            label: 'Automatisch mit Session aktivieren',
            description: 'Hooks und Tools dieses Plugins beim Start einer Konversation automatisch bereitstellen',
            default: true,
        },
        log_level: {
            type: 'string',
            label: 'Diagnose- & Log-Level',
            description: 'Detailgrad für Ausgaben im Gateway-Log',
            enum: ['info', 'debug', 'warn', 'error'],
            default: 'info',
        },
        timeout_sec: {
            type: 'number',
            label: 'Ausführungs-Timeout (Sekunden)',
            description: 'Maximale Wartezeit für Plugin-Hooks und Aktionen',
            default: 30,
        },
        custom_args: {
            type: 'string',
            label: 'Zusätzliche Parameter / Notizen',
            description: 'Optionale Argumente oder Umgebungshinweise für dieses Plugin',
            default: '',
        },
    };

    async function openPluginSettingsModal(pluginId) {
        if (!state.pluginsData.installed || state.pluginsData.installed.length === 0) {
            try {
                const res = await fetch(`${base()}/api/plugins/list`);
                const data = await res.json();
                state.pluginsData = {
                    installed: Array.isArray(data.installed) ? data.installed : [],
                    marketplace: Array.isArray(data.marketplace) ? data.marketplace : [],
                };
            } catch (_) {}
        }
        const p = state.pluginsData.installed.find(x => x.id === pluginId)
            || state.pluginsData.marketplace.find(x => x.id === pluginId);
        if (!p) return;

        const rawSchema = (p.config_schema && typeof p.config_schema === 'object' && Object.keys(p.config_schema).length > 0)
            ? p.config_schema
            : DEFAULT_PLUGIN_SCHEMA;
        const current = (p.settings && typeof p.settings === 'object') ? p.settings : {};
        const keys = Object.keys(rawSchema);
        const on = p.enabled !== false;

        openOverlay(`⚙️ Plugin-Einstellungen: ${p.name || p.id}`, `
            <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; padding:0.55rem 0.75rem; background:rgba(56,189,248,0.08); border:1px solid rgba(56,189,248,0.25); border-radius:8px;">
                <div style="font-size:0.76rem; color:var(--text-secondary);">
                    <strong>${esc(p.name || p.id)}</strong> <span style="color:var(--text-secondary);">v${esc(p.version || '1.0.0')} · ${esc(p.category || p.kind || 'Plugin')}</span>
                    ${p.description ? `<div style="color:var(--text-secondary); margin-top:2px;">${esc(p.description)}</div>` : ''}
                </div>
                <label style="display:flex; align-items:center; gap:6px; cursor:pointer; font-size:0.78rem; font-weight:600; color:${on ? '#34d399' : '#94a3b8'}; flex-shrink:0;">
                    <input type="checkbox" id="plugin-modal-enabled-chk" ${on ? 'checked' : ''} data-plugin-id="${esc(p.id)}" data-on-change="window.HermesCapabilities.togglePlugin(this.dataset.pluginId, this.checked)">
                    <span>Aktiv</span>
                </label>
            </div>
            <div style="display:flex; flex-direction:column; gap:0.65rem; margin-top:0.2rem;">
                ${keys.map(key => {
                    const spec = rawSchema[key] || {};
                    const val = current[key] !== undefined ? current[key] : (spec.default ?? '');
                    const label = spec.label || spec.title || key;
                    const desc = spec.description || '';
                    const typ = (spec.type || typeof spec.default || 'string').toLowerCase();

                    if (typ === 'boolean' || typ === 'bool') {
                        return `
                            <label style="display:flex; align-items:flex-start; gap:0.55rem; background:var(--bg-input); border:1px solid var(--border); border-radius:8px; padding:0.6rem 0.75rem; cursor:pointer;">
                                <input type="checkbox" data-plugin-cfg-key="${esc(key)}" data-plugin-cfg-type="boolean" ${val ? 'checked' : ''} style="margin-top:3px;">
                                <div>
                                    <div style="font-size:0.82rem; color:var(--text-primary); font-weight:600;">${esc(label)}</div>
                                    ${desc ? `<div style="font-size:0.73rem; color:var(--text-secondary);">${esc(desc)}</div>` : ''}
                                </div>
                            </label>
                        `;
                    }
                    if (Array.isArray(spec.enum) && spec.enum.length > 0) {
                        return `
                            <label style="font-size:0.8rem; color:var(--text-secondary); display:flex; flex-direction:column; gap:4px;">
                                <span><strong>${esc(label)}</strong> ${desc ? `<span style="color:var(--text-secondary);">— ${esc(desc)}</span>` : ''}</span>
                                <select data-plugin-cfg-key="${esc(key)}" data-plugin-cfg-type="string"
                                    style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.6rem; color:var(--text-primary);">
                                    ${spec.enum.map(opt => `<option value="${esc(opt)}" ${String(val) === String(opt) ? 'selected' : ''}>${esc(opt)}</option>`).join('')}
                                </select>
                            </label>
                        `;
                    }
                    const inputType = spec.secret ? 'password' : (typ === 'number' || typ === 'integer' ? 'number' : 'text');
                    const displayVal = Array.isArray(val) ? val.join(', ') : val;
                    return `
                        <label style="font-size:0.8rem; color:var(--text-secondary); display:flex; flex-direction:column; gap:4px;">
                            <span><strong>${esc(label)}</strong> ${desc ? `<span style="color:var(--text-secondary);">— ${esc(desc)}</span>` : ''}</span>
                            <input type="${inputType}" data-plugin-cfg-key="${esc(key)}" data-plugin-cfg-type="${esc(typ)}" value="${esc(displayVal ?? '')}"
                                style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.6rem; color:var(--text-primary);">
                        </label>
                    `;
                }).join('')}
                <details style="font-size:0.75rem; color:var(--text-secondary); margin-top:0.15rem;">
                    <summary style="cursor:pointer; user-select:none;">Erweiterte JSON-Konfiguration (optional)</summary>
                    <textarea id="plugin-raw-settings" rows="5" style="margin-top:0.4rem; width:100%; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.55rem; color:var(--text-primary); font-family:monospace; font-size:0.75rem;">${esc(JSON.stringify(current, null, 2))}</textarea>
                </details>
            </div>
            <div style="display:flex; justify-content:flex-end; gap:0.5rem; margin-top:0.6rem; padding-top:0.6rem; border-top:1px solid var(--border);">
                <button type="button" class="btn-outline topbar-btn" data-on-click="window.HermesCapabilities.closeOverlay()">Abbrechen</button>
                <button type="button" class="btn-send topbar-btn" style="background:var(--accent, #38bdf8); color:#041019; border:none; font-weight:600;" data-plugin-id="${esc(p.id)}" data-on-click="window.HermesCapabilities.savePluginSettings(this.dataset.pluginId, false)">💾 Speichern</button>
            </div>
        `);
    }

    async function savePluginSettings(pluginId, rawMode) {
        let settings = {};
        if (rawMode) {
            const rawText = document.getElementById('plugin-raw-settings')?.value || '{}';
            try {
                settings = JSON.parse(rawText);
            } catch (e) {
                notice(`⚠️ JSON-Fehler: ${e.message}`);
                return;
            }
        } else {
            const rawEl = document.getElementById('plugin-raw-settings');
            if (rawEl && rawEl.value.trim()) {
                try {
                    const parsedRaw = JSON.parse(rawEl.value);
                    if (parsedRaw && typeof parsedRaw === 'object') Object.assign(settings, parsedRaw);
                } catch (_) {}
            }
            document.querySelectorAll('#hermes-cap-overlay-body [data-plugin-cfg-key]').forEach(el => {
                const key = el.getAttribute('data-plugin-cfg-key');
                const typ = el.getAttribute('data-plugin-cfg-type');
                if (!key) return;
                if (typ === 'boolean' || typ === 'bool') {
                    settings[key] = !!el.checked;
                } else if (typ === 'number' || typ === 'integer') {
                    settings[key] = el.value === '' ? null : Number(el.value);
                } else if (typ === 'array') {
                    settings[key] = el.value.split(',').map(s => s.trim()).filter(Boolean);
                } else {
                    settings[key] = el.value;
                }
            });
        }

        try {
            const res = await fetch(`${base()}/api/plugins/config`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: pluginId, settings }),
            });
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ Speichern fehlgeschlagen: ${data.error || 'Fehler'}`);
                return;
            }
            closeOverlay();
            notice(`✓ Einstellungen für '${pluginId}' gespeichert.`);
            const hotReload = !window.__configCache || (window.__configCache['plugins.hot_reload'] !== false && window.__configCache['plugins.hot_reload'] !== 'false');
            if (hotReload) {
                await renderPluginsTab(state.pluginsMount);
            }
        } catch (e) {
            notice(`⚠️ Fehler: ${e.message || e}`);
        }
    }

    function promptDevLoadPlugin() {
        openOverlay('Entwickler-Plugin aus plugin.json / Verzeichnis laden', `
            <div style="font-size:0.78rem; color:var(--text-secondary);">Gib den lokalen Pfad zur <code>plugin.json</code> oder zum Plugin-Ordner an:</div>
            <input id="dev-plugin-path" type="text" placeholder="C:\\pfad\\zum\\plugin\\plugin.json"
                style="width:100%; background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.48rem; color:var(--text-primary);">
            <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
                <button class="topbar-btn" data-on-click="window.HermesCapabilities.closeOverlay()">Abbrechen</button>
                <button class="topbar-btn" style="background:rgba(56,189,248,0.2); border-color:var(--accent); color:#e0f2fe;" data-on-click="window.HermesCapabilities.submitDevLoadPlugin()">Laden</button>
            </div>
        `);
    }

    async function submitDevLoadPlugin() {
        const path = (document.getElementById('dev-plugin-path')?.value || '').trim();
        if (!path) {
            notice('⚠️ Pfad erforderlich.');
            return;
        }
        const res = await fetch(`${base()}/api/plugins/dev-load`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path }),
        });
        const data = await res.json();
        if (!data.ok) {
            notice(`⚠️ Laden fehlgeschlagen: ${data.error || 'Fehler'}`);
            return;
        }
        closeOverlay();
        notice(`✓ Dev-Plugin geladen.`);
        await renderPluginsTab(state.pluginsMount);
    }

    async function installPythonForConsole() {
        const btn = document.getElementById('cap-btn-install-python');
        const origText = btn ? btn.textContent : '';
        if (btn) {
            btn.disabled = true;
            btn.textContent = '⏳ Python 3.12 wird eingerichtet…';
        }
        notice('⏳ Prüfe / installiere Python 3.12 für Konsole & Plugins…');
        try {
            const res = await fetch(`${base()}/api/system/install-python`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
            });
            const data = await res.json();
            if (!data.ok) {
                notice(`⚠️ ${data.error || 'Python-Installation fehlgeschlagen'}`);
                return data;
            }
            notice(`✓ ${data.message || `Python bereit: ${data.version || ''}`}`);
            await renderPluginsTab(state.pluginsMount);
            return data;
        } catch (e) {
            notice(`⚠️ Python-Installation fehlgeschlagen: ${e.message || e}`);
            return { ok: false, error: String(e.message || e) };
        } finally {
            const b = document.getElementById('cap-btn-install-python');
            if (b) {
                b.disabled = false;
                if (origText) b.textContent = origText;
            }
        }
    }

    async function archiveOrDeleteCurrentSkill(archive) {
        if (!state.editingSkill || state.editingSkill.isNew || !state.editingSkill.name) return;
        await deleteSkill(state.editingSkill.name, !!archive);
    }

    // Export public API
    window.HermesCapabilities = {
        renderSkillsTab,
        refreshSkills: () => renderSkillsTab(state.skillsMount),
        switchSkillsSubTab: (tab) => {
            state.skillsSubTab = tab;
            renderSkillsTab(state.skillsMount);
        },
        setSkillsStatusFilter: (status) => {
            state.skillsStatusFilter = (status === 'active' || status === 'inactive') ? status : 'all';
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
        },
        setSkillsKindFilter: (kind) => {
            const valid = ['all', 'group', 'definition', 'design', 'workflow'];
            state.skillsKindFilter = valid.includes(kind) ? kind : 'all';
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
        },
        setSkillsViewMode: (mode) => {
            state.skillsViewMode = mode === 'grid' ? 'grid' : 'tree';
            try { localStorage.setItem('hermes_skills_view_mode', state.skillsViewMode); } catch {}
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
        },
        toggleSkillGroupCollapse: (groupKey) => {
            if (!groupKey) return;
            state.skillsCollapsedGroups[groupKey] = !state.skillsCollapsedGroups[groupKey];
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
        },
        setSkillsSort: (sort) => {
            state.skillsSort = sort || 'name';
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
        },
        resetSkillsFilters: () => {
            state.skillsFilter = '';
            state.skillsProvenance = 'all';
            state.skillsStatusFilter = 'all';
            state.skillsKindFilter = 'all';
            state.skillsSort = 'name';
            renderLocalSkillsSubTab(document.getElementById('cap-skills-subbody'));
        },
        openSkillDetails,
        openNewSkillModal,
        openNewGroupSkillModal,
        toggleSkillGroup,
        toggleSkillEditMode,
        saveSkillModal,
        deleteSkill,
        archiveOrDeleteCurrentSkill,
        toggleSkill,
        bulkToggleSkills,
        searchHub,
        previewHubSkill,
        scanHubSkill,
        installHubIdentifier,
        uninstallHubSkill,
        updateAllHubSkills,
        runCuratorReview,
        curatorAction,
        promptSkillImport,
        submitQuickSkillImport,

        renderToolsetsTab,
        toggleToolset,
        applyToolsetPreset,
        syncToolsetsFromEvent,

        renderMcpTab,
        switchMcpSubTab: (tab) => {
            state.mcpSubTab = tab;
            renderMcpTab(state.mcpMount);
        },
        promptCatalogInstall,
        submitCatalogInstallForm,
        probeMcpServer,
        toggleMcpServer,
        removeMcpServer,
        openMcpToolsFilterModal,
        saveMcpToolsFilter,
        startMcpOAuth,
        cancelMcpOAuth,
        submitMcpAddForm,

        renderPluginsTab,
        filterPluginsGrid,
        setPluginsCategoryFilter,
        switchPluginsSubTab: (tab) => {
            state.pluginsSubTab = tab;
            renderPluginsTab(state.pluginsMount);
        },
        togglePlugin,
        togglePluginBridge,
        formatPluginIsolationBadge,
        installPlugin,
        uninstallPlugin,
        openPluginSettingsModal,
        savePluginSettings,
        promptDevLoadPlugin,
        submitDevLoadPlugin,
        installPythonForConsole,

        closeOverlay,
    };
})();
