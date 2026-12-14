#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_structure_reports.py — Strukturanalyse aus einem graphify-Graph.

Erzeugt (maschinenlesbar, für Sprachmodelle):
  <out>/<name>.md                          Hauptreport
  <out>/<name>_Teile/01_<Bereich>.md ...   Teilberichte pro Top-Bereich
  <out>/<name>_Teile/Forkmuster_Vererbung.md
  <out>/<name>_Teile/Katalog_Klassen.csv
  <out>/<name>_Teile/Katalog_Funktionen.csv
  <out>/<name>_Teile/Katalog_Verbundenheiten.csv
  <out>/<name>_Teile/Katalog_Kanten_aggregiert.csv

Nur Lesezugriff auf den Graph; schreibt ausschließlich die Report-Dateien.

Aufruf:
  python generate_structure_reports.py <graph.json> <output_dir> \
      [--name Strukturanalyse] [--prefixes wnd,bus,ds] [--top 30] [--areas 6] [--note "..."]
"""
import argparse, collections, datetime, json, os, re, sys

def area_of(sf):
    """Top-Level-Bereich: Source/Client/<Proj> (V17) | Source/<Proj> | Custom/<Kunde> | src/<Proj> (V12.7) | <root>."""
    if not sf: return '?'
    norm = re.sub(r'^(?:\./)+', '', str(sf).replace('\\', '/')).lstrip('/')
    p = norm.split('/') if norm else ['?']
    if len(p) >= 3 and p[0] == 'Source' and p[1] in ('Client', 'Server'):
        return f"{p[0]}/{p[1]}/{p[2]}"
    if len(p) >= 2 and p[0] in ('Source', 'Custom', 'src'):
        return f"{p[0]}/{p[1]}"
    return p[0]


def _iter_json_array(filepath, target_key, chunk_size=4 * 1024 * 1024):
    """Streamt ein Top-Level-JSON-Array (`nodes` oder `links`, exakt auf Tiefe 1) ohne OOM."""
    decoder = json.JSONDecoder()
    needle = f'"{target_key}"'
    with open(filepath, 'r', encoding='utf-8-sig') as f:
        buf = ''
        pos = 0
        depth = 0
        in_str = False
        esc = False
        found = False
        eof = False
        while not found:
            if pos >= len(buf):
                if eof:
                    return
                more = f.read(chunk_size)
                if not more:
                    eof = True
                    return
                buf = more
                pos = 0
            ch = buf[pos]
            if in_str:
                if esc:
                    esc = False
                elif ch == '\\':
                    esc = True
                elif ch == '"':
                    in_str = False
                pos += 1
                continue
            if ch == '"':
                # Prüfe Top-Level-Key exakt auf Tiefe 1 (innerhalb des Root-Objekts `{...}`)
                if depth == 1:
                    while pos + len(needle) + 64 > len(buf) and not eof:
                        more = f.read(65536)
                        if not more:
                            eof = True
                            break
                        buf += more
                    if buf.startswith(needle, pos):
                        after = pos + len(needle)
                        rest = buf[after:].lstrip()
                        if rest.startswith(':'):
                            rest2 = rest[1:].lstrip()
                            if rest2.startswith('['):
                                bracket_idx = buf.find('[', after)
                                buf = buf[bracket_idx + 1:]
                                found = True
                                break
                in_str = True
                pos += 1
                continue
            if ch in '{[':
                depth += 1
            elif ch in '}]':
                depth = max(0, depth - 1)
            pos += 1
        idx = 0
        while True:
            while idx < len(buf) and buf[idx] in ' \t\r\n,':
                idx += 1
            if idx >= len(buf):
                if eof:
                    return
                more = f.read(chunk_size)
                if not more:
                    eof = True
                    return
                buf = more
                idx = 0
                continue
            if buf[idx] == ']':
                return
            try:
                obj, end_idx = decoder.raw_decode(buf, idx)
                yield obj
                idx = end_idx
                if idx > chunk_size:
                    buf = buf[idx:]
                    idx = 0
            except json.JSONDecodeError:
                if eof:
                    raise
                more = f.read(chunk_size)
                if not more:
                    eof = True
                else:
                    buf = buf[idx:] + more
                    idx = 0


def _load_graph_streaming(filepath):
    """Lädt nur die für Reports nötigen Felder aus `graph.json` (senkt Peak-RAM bei 1-GB-Graphen um ~10x)."""
    import html as _html
    nodes = []
    for n in _iter_json_array(filepath, 'nodes'):
        if not isinstance(n, dict) or 'id' not in n:
            continue
        lbl = n.get('label') or ''
        if '&' in lbl or ';' in lbl:
            lbl = _html.unescape(lbl).replace(';', '_')
        nodes.append({
            'id': n['id'],
            'label': lbl,
            'source_file': n.get('source_file'),
            '_callable_class': bool(n.get('_callable_class')),
            '_callable': bool(n.get('_callable')),
        })
    links = []
    for e in _iter_json_array(filepath, 'links'):
        if not isinstance(e, dict) or 'source' not in e or 'target' not in e:
            continue
        links.append({
            'source': e['source'],
            'target': e['target'],
            'relation': e.get('relation', '?'),
        })
    return nodes, links


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('graph')
    ap.add_argument('outdir')
    ap.add_argument('--name', default='Strukturanalyse')
    ap.add_argument('--prefixes', default='', help="komma-getrennt; leer=Auto")
    ap.add_argument('--top', type=int, default=30)
    ap.add_argument('--areas', type=int, default=6)
    ap.add_argument('--note', default='')
    a = ap.parse_args()

    print(f"[1/5] Lade Graph (streaming): {a.graph}")
    nodes, links = _load_graph_streaming(a.graph)
    byid = {n['id']: n for n in nodes}
    print(f"      Nodes={len(nodes)} Kanten={len(links)}")

    deg = collections.Counter()
    for e in links:
        deg[e['source']] += 1
        if e['target'] != e['source']: deg[e['target']] += 1

    classes = [n for n in nodes if n.get('_callable_class')]
    methods = [n for n in nodes if n.get('_callable') and not n.get('_callable_class')]
    others  = len(nodes) - len(classes) - len(methods)

    rels = collections.Counter(e.get('relation','?') for e in links)
    inh  = [(byid[e['source']], byid[e['target']]) for e in links if e.get('relation')=='inherits' and e['source'] in byid and e['target'] in byid]
    impl = [(byid[e['source']], byid[e['target']]) for e in links if e.get('relation')=='implements' and e['source'] in byid and e['target'] in byid]

    # Eigentümer der Methoden (method-Kante Klasse->Methode; Fallback Label-Präfix)
    owner_of = {}
    for e in links:
        if e.get('relation')=='method':
            s,t = byid.get(e['source']), byid.get(e['target'])
            if s and t and s.get('_callable_class'): owner_of[t['id']] = s['label']

    # Aggregierte calls/references nach Label-Paaren (K=Klasse, M=Methode)
    agg = collections.Counter()
    for e in links:
        r = e.get('relation')
        if r not in ('calls','references'): continue
        s,t = byid.get(e['source']), byid.get(e['target'])
        if not s or not t: continue
        def k(n): return 'K' if n.get('_callable_class') else ('M' if n.get('_callable') else '?')
        agg[(r, k(s), s['label'], k(t), t['label'])] += 1

    parents = collections.defaultdict(set); ifs = collections.defaultdict(set)
    for s,t in inh:  parents[s['label']].add(t['label'])
    for s,t in impl:  ifs[s['label']].add(t['label'])

    # Bereiche
    ca = collections.Counter(area_of(n.get('source_file')) for n in classes)
    ma = collections.Counter(area_of(n.get('source_file')) for n in methods)
    na = collections.Counter(area_of(n.get('source_file')) for n in nodes)

    # Kopplung zwischen Bereichen (alle Kanten, ohne Selbstpaare)
    cross = collections.Counter()
    for e in links:
        s,t = byid.get(e['source']), byid.get(e['target'])
        if not s or not t: continue
        a1,a2 = area_of(s.get('source_file')), area_of(t.get('source_file'))
        if a1 != a2 and a1!='?' and a2!='?': cross[frozenset((a1,a2))] += 1

    # God Nodes (Klassen & Methoden)
    top_cls = sorted(classes, key=lambda n:-deg[n['id']])[:a.top]
    top_m   = sorted(methods, key=lambda n:-deg[n['id']])[:a.top]

    # Vererbung: Wurzeln, Mehrfachvererbung
    par_count = collections.Counter(t['label'] for s,t in inh)
    child_set = {s['id'] for s,t in inh}
    roots_c   = collections.Counter(t['label'] for s,t in inh if t['id'] not in child_set)
    multi     = sum(1 for v in par_count.values() if v>1)

    # ---- Präfixe: Auto-Erkennung. Primäres Signal = Fork-Familien (Custom-Klasse erbt von
    #      Basis ohne 'custom'). Sekundär: duplizierte Instanzen NUR innerhalb desselben Präfixes.
    #      Präfix = führender Kleinschreib-Lauf des Klassennamens (wnd, bus, ds, ...).
    if a.prefixes.strip():
        prefixes = [p.lower() for p in a.prefixes.split(',') if p.strip()]
    else:
        def pref_of(nm):
            m = re.match(r'^([a-z]{2,})', nm or '')
            return m.group(1).lower() if m else None
        fams = collections.defaultdict(set)   # Basisname -> {Custom-Namen}
        for s,t in inh:
            sl, tl = (s.get('label') or ''), (t.get('label') or '')
            if 'custom' in sl.lower() and 'custom' not in tl.lower():
                fams[tl].add(sl)
        pref_forks = collections.Counter()    # Anzahl Fork-Familien je Präfix
        for base_nm, fam in fams.items():
            pr = pref_of(base_nm) or '(kein)'
            if pr != '(kein)': pref_forks[pr] += len(fam)
        name_count = collections.Counter(n['label'] for n in classes)
        dups = {k:v for k,v in name_count.items() if v>1}
        pref_dup_inst = collections.Counter() # duplizierte Instanzen je Präfix (nur Präfixe mit Forks)
        for nm,c in dups.items():
            pr = pref_of(nm)
            if pr and pr in pref_forks: pref_dup_inst[pr] += c
        ranked = sorted(pref_forks, key=lambda p:(-pref_forks[p], -pref_dup_inst.get(p,0), p))
        prefixes = ranked[:5]
    print(f"[2/5] Fork-/Vererbungs-Präfixe: {prefixes or '(keine erkannt)'}")

    # Instanzen pro Klassenname (für Fork-Erkennung)
    inst_by_name = collections.defaultdict(list)
    for n in classes: inst_by_name[n['label']].append(n)

    OUT  = a.outdir
    TEIL = os.path.join(OUT, f"{a.name}_Teile")
    os.makedirs(TEIL, exist_ok=True)
    TODAY = datetime.date.today().isoformat()
    written = []

    def w(relpath, content):
        p = relpath if os.path.isabs(relpath) else os.path.join(OUT, relpath)
        with open(p,'w',encoding='utf-8') as f: f.write(content)
        written.append((p, len(content)))
        print(f"      geschrieben: {p} ({len(content)/1024:.0f} KB)")

    # ================= CSV-Kataloge =================
    rows = [f"{n['label']};{('|'.join(sorted(parents[n['label']])) if parents[n['label']] else '')}"
            f";{('|'.join(sorted(ifs[n['label']])) if ifs[n['label']] else '')}"
            f";{area_of(n.get('source_file'))};{deg[n['id']]}"
            for n in sorted(classes, key=lambda x:(area_of(x.get('source_file')), x.get('label') or ''))]
    w(os.path.join(TEIL,'Katalog_Klassen.csv'),
      "klasse;elternklassen;interfaces;bereich;degree\n" + "\n".join(rows) + "\n")

    rows = [f"{owner_of.get(n['id']) or ((n.get('label') or '').split('.')[0] if '.' in (n.get('label') or '') else '?')};"
            f"{n['label']};{area_of(n.get('source_file'))};{deg[n['id']]}"
            for n in sorted(methods, key=lambda x:(area_of(x.get('source_file')), x.get('label') or ''))]
    w(os.path.join(TEIL,'Katalog_Funktionen.csv'),
      "eigentuemer;funktion;bereich;degree\n" + "\n".join(rows) + "\n")

    rows = [f"inherits;{s['label']};{t['label']};{area_of(s.get('source_file'))};{area_of(t.get('source_file'))}"
            for s,t in sorted(inh, key=lambda p:(p[1]['label'],p[0]['label']))]
    rows += [f"implements;{s['label']};{t['label']};{area_of(s.get('source_file'))};{area_of(t.get('source_file'))}"
             for s,t in sorted(impl, key=lambda p:(p[1]['label'],p[0]['label']))]
    w(os.path.join(TEIL,'Katalog_Verbundenheiten.csv'),
      "relation;quelle;ziel;bereich_quelle;bereich_ziel\n" + "\n".join(rows) + "\n")

    rows = [f"{r};{sk};{sl};{tk};{tl};{c}" for (r,sk,sl,tk,tl),c in agg.most_common()]
    w(os.path.join(TEIL,'Katalog_Kanten_aggregiert.csv'),
      "relation;art_quelle;quelle;art_ziel;ziel;anzahl\n" + "\n".join(rows) + "\n")

    # ================= Forkmuster_Vererbung.md =================
    L=[]; A=L.append
    A(f"# {a.name} — Fork-Muster & Vererbung (maschinenlesbar)")
    A("")
    A(f"> **Quelle:** graph.json ({len(nodes)} Nodes / {len(links)} Kanten), Stand {TODAY}")
    A("> **Leseregeln:** `A : B` = A erbt von B; `A -> B` = A referenziert/ruft B. `[Ort]` = Bereich der Instanz; `(deg N)` = Grad im Gesamtgraphen.")
    A("> Gleicher Klassenname in mehreren Bereichen = **Fork** (eine Subklasse pro Kunde/Bereich, eigene Assembly).")
    A("")
    A("## 0. Größen & Wurzeln")
    A(f"- Klassen: {len(classes)} | Funktionen: {len(methods)} | inherits-Kanten: {len(inh)} | implements: {len(impl)}")
    A(f"- Vererbungs-Wurzeln: {len(roots_c)} | Klassen mit >1 Elternklasse: {multi}")
    A("- Top-Wurzeln: " + ", ".join(f"`{r}` ({c})" for r,c in roots_c.most_common(8)))
    A("")

    def locs_of(name):
        return ", ".join(sorted({area_of(x.get('source_file')) for x in inst_by_name[name] if area_of(x.get('source_file'))!='?'})) or '?'

    for pref in prefixes:
        P = pref.lower()
        pcls  = [n for n in classes if (n.get('label') or '').lower().startswith(P)]
        pinh  = [(s,t) for s,t in inh if (s['label'] or '').lower().startswith(P) and (t['label'] or '').lower().startswith(P)]
        pchildren = collections.defaultdict(list)
        for s,t in pinh: pchildren[t['label']].append(s)
        ppar  = collections.Counter(t['label'] for s,t in pinh)
        pchild_labels = {n['label'] for lst in pchildren.values() for n in lst}
        proots = [p for p in ppar if p not in pchild_labels]

        A(f"## Präfix `{pref}*` — {len(pcls)} Klassen, {len(pinh)} Erbskanten")
        A("")
        # Forks: Basis mit >1 Custom-Kind bzw. duplizierte Namen
        fork_bases = sorted({t['label'] for s,t in pinh if 'custom' in s['label'].lower()},
                            key=lambda b:-len([x for x in pchildren.get(b,[]) if 'custom' in x['label'].lower()]))
        A("### Fork-Muster (Basis -> Kunden-Forks)")
        if fork_bases:
            for b in fork_bases:
                forks=[s for s in pchildren.get(b,[]) if 'custom' in s['label'].lower()]
                by_name=collections.defaultdict(list)
                for fk in forks: by_name[fk['label']].append(fk)
                parts=[]
                for nm in sorted(by_name,key=lambda k:-max(deg[x['id']] for x in by_name[k])):
                    insts=by_name[nm]
                    locs=", ".join(sorted({area_of(x.get('source_file')) for x in insts if area_of(x.get('source_file'))!='?'})) or '?'
                    dgs=sorted({deg[x['id']] for x in insts})
                    dg=f"deg {dgs[0]}" if len(dgs)==1 else f"deg {min(dgs)}-{max(dgs)}"
                    parts.append(f"`{nm}` [{locs}] ({dg}, {len(insts)}x)")
                A(f"- `{b}` — {len(by_name)} Fork-Namen: " + ", ".join(parts))
        else:
            A("_(keine Custom-Forks)_")
        # Duplizierte Namen ohne Erbs-Kante (reine Kopien)
        dup_names = collections.Counter(n['label'] for n in pcls)
        dups = sorted(((k,v) for k,v in dup_names.items() if v>1), key=lambda x:-x[1])
        A("")
        A("### Duplizierte Namen (Forks, vollständig)")
        if dups:
            for k,v in dups:
                locs = ", ".join(sorted({area_of(x.get('source_file')) for x in inst_by_name[k] if area_of(x.get('source_file'))!='?'}))
                A(f"- {v}× `{k}` [{locs}]")
        else:
            A("_(keine)_")
        # Erbsbaum (mit Zyklenschutz)
        A("")
        A("### Erbsbaum (vollständig)")
        if proots:
            def tree(root, depth=0, visited=None):
                if visited is None: visited=set()
                out=[]
                for k in sorted(pchildren.get(root,[]), key=lambda n:-deg[n['id']]):
                    mark = "" if k['label'] not in visited else "  [ZYKLUS]"
                    out.append(f"{'  '*depth}- `{k['label']}` [{locs_of(k['label'])}] (deg {deg[k['id']]}){mark}")
                    if k['label'] not in visited:
                        visited.add(k['label']); out += tree(k['label'], depth+1, visited)
                return out
            A("```text")
            for r in sorted(proots, key=lambda p:-ppar[p]):
                A(f"{r}  <- WURZEL ({ppar[r]} direkte Kinder)")
                A("\n".join(tree(r)))
            A("```")
        else:
            A("_(keine Erbskanten innerhalb des Präfixes)_")
        # Referenzen zwischen Präfix-Klassen (ohne inherits)
        pref_ids = {n['id'] for n in pcls}
        pref_ref = collections.Counter()
        for e in links:
            if e.get('relation') not in ('references','calls'): continue
            s,t = byid.get(e['source']), byid.get(e['target'])
            if s and t and s['id'] in pref_ids and t['id'] in pref_ids and s['id']!=t['id']:
                pref_ref[(s['label'],t['label'])] += 1
        A("")
        A("### Referenz-/Aufruf-Kanten innerhalb des Präfixes (ohne Erbs)")
        if pref_ref:
            for (x,y),c in pref_ref.most_common(30): A(f"- `{x}` -> `{y}` x{c}")
            if len(pref_ref)>30: A(f"_(... {len(pref_ref)-30} weitere Paare)_")
        else:
            A("_(keine)_")
        # Katalog
        A("")
        A("### Katalog (alle Klassen des Präfixes)")
        A("| Klasse | Eltern | Ort | deg |")
        A("|---|---|---|---:|")
        for n in sorted(pcls, key=lambda x:(area_of(x.get('source_file')), -deg[x['id']])):
            A(f"| `{n['label']}` | {'/'.join(sorted(parents[n['label']] & {t['label'] for s,t in pinh if s['label']==n['label']})) or '-'} | {area_of(n.get('source_file'))} | {deg[n['id']]} |")
        A("")

    # Vererbung gesamt (Top-Wurzeln + Top-Eltern)
    A("## Gesamtvererbung (alle Präfixe)")
    A("- Top-Elternklassen: " + ", ".join(f"`{p}` ({c})" for p,c in par_count.most_common(15)))
    A("")
    w(os.path.join(TEIL,'Forkmuster_Vererbung.md'), "\n".join(L)+"\n")

    # ================= Teilberichte pro Bereich =================
    print(f"[3/5] Teilberichte für Top-{a.areas} Bereiche ...")
    for i,(ar,c) in enumerate(ca.most_common(a.areas),1):
        ac = [n for n in classes if area_of(n.get('source_file'))==ar]
        am = [n for n in methods if area_of(n.get('source_file'))==ar]
        L=[]; A=L.append
        A(f"# {a.name} — Teilbericht: `{ar}`")
        A("")
        A(f"> {c} Klassen, {ma.get(ar,0)} Funktionen (von {len(classes)}/{len(methods)} gesamt), Stand {TODAY}")
        A("")
        A("## Top-Klassen des Bereichs")
        A("| Klasse | Eltern | deg |")
        A("|---|---|---:|")
        for n in sorted(ac, key=lambda x:-deg[x['id']])[:25]:
            A(f"| `{n['label']}` | {'/'.join(sorted(parents[n['label']])) or '-'} | {deg[n['id']]} |")
        A("")
        A("## Top-Funktionen des Bereichs")
        A("| Funktion | Eigentümer | deg |")
        A("|---|---|---:|")
        for n in sorted(am, key=lambda x:-deg[x['id']])[:25]:
            A(f"| `{n['label']}` | {owner_of.get(n['id'],'?')} | {deg[n['id']]} |")
        # Forks im Bereich
        dup = collections.Counter(n['label'] for n in ac)
        dups = sorted(((k,v) for k,v in dup.items() if v>1), key=lambda x:-x[1])[:20]
        A("")
        A("## Duplizierte Klassennamen im Bereich")
        A(", ".join(f"{v}× `{k}`" for k,v in dups) or "_(keine)_")
        # Kopplung zu anderen Bereichen
        L2 = []
        for fs,cnt in cross.most_common(50):
            if ar in fs:
                other = [x for x in fs if x!=ar][0]
                L2.append(f"{other} ({cnt})")
        A("")
        A("## Stärkste Kopplung zu anderen Bereichen")
        A(", ".join(L2[:10]) or "_(keine)_")
        w(os.path.join(TEIL, f"{i:02d}_{re.sub(r'[^A-Za-z0-9._-]+','_',ar)}.md"), "\n".join(L)+"\n")

    # ================= Hauptreport =================
    print("[4/5] Hauptreport ...")
    L=[]; A=L.append
    A(f"# {a.name} — Strukturanalyse des Projekts")
    A("")
    A(f"> **Methode:** graphify-Knowledge-Graph (AST-Extraktion, EXTRACTED/INFERRED), Clustering + Grad-/Kopplungsanalyse. Stand: {TODAY}.")
    if a.note: A(f"> **Scan-Modus:** {a.note}")
    A("")
    A("## 1. Datenbasis")
    A(f"- Nodes: **{len(nodes)}** (Klassen {len(classes)}, Funktionen {len(methods)}, sonst {others}) | Kanten: **{len(links)}**")
    comms = len({n.get('community') for n in nodes if 'community' in n and n.get('community') is not None})
    A(f"- Communities: **{comms}** (Labels ohne LLM-Backend sind Platzhalter — unkritisch)")
    A("- Kantentypen: " + ", ".join(f"{r} {c}" for r,c in rels.most_common(8)))
    A("")
    A("## 2. Schichtenmodell nach Bereichen")
    A("| Bereich | Nodes | Klassen | Funktionen | Anteil Nodes |")
    A("|---|---:|---:|---:|---:|")
    for ar,c in na.most_common(15):
        A(f"| {ar} | {c} | {ca.get(ar,0)} | {ma.get(ar,0)} | {100*c/len(nodes):.1f}% |")
    A("")
    A("## 3. God Nodes (Top-Klassen)")
    A("| # | Klasse | Bereich | deg | Eltern | Interfaces |")
    A("|---:|---|---|---:|---|---|")
    for i,n in enumerate(top_cls,1):
        A(f"| {i} | `{n['label']}` | {area_of(n.get('source_file'))} | {deg[n['id']]} | {'/'.join(sorted(parents[n['label']])) or '-'} | {'/'.join(sorted(ifs[n['label']])) or '-'} |")
    A("")
    A("## 4. God Nodes (Top-Funktionen)")
    A("| # | Funktion | Eigentümer | Bereich | deg |")
    A("|---:|---|---|---|---:|")
    for i,n in enumerate(top_m,1):
        A(f"| {i} | `{n['label']}` | {owner_of.get(n['id'],'?')} | {area_of(n.get('source_file'))} | {deg[n['id']]} |")
    A("")
    A("## 5. Kopplung zwischen Bereichen (Top-10)")
    for fs,cnt in cross.most_common(10):
        x,y = sorted(fs)
        A(f"- `{x}` <-> `{y}`: **{cnt}** Kanten")
    A("")
    A("## 6. Vererbung & Interfaces")
    A(f"- inherits-Kanten: {len(inh)} | implements: {len(impl)} | Wurzeln: {len(roots_c)} | Mehrfachvererbung: {multi}")
    A("- Top-Interfaces: " + ", ".join(f"`{i}` ({c})" for i,c in collections.Counter(t['label'] for s,t in impl).most_common(8)))
    A("")
    A("## 7. Struktursignale (automatisch)")
    sig=[]
    if multi: sig.append(f"{multi} Klassen mit Mehrfachvererbung (>1 Elternklasse) — prüfen, ob beabsichtigt.")
    dup_all = collections.Counter(n['label'] for n in classes)
    ndup = sum(1 for v in dup_all.values() if v>1)
    if ndup: sig.append(f"{ndup} Klassennamen existieren mehrfach (Forks/Kopien) — Details in Forkmuster_Vererbung.md.")
    big_cross = cross.most_common(3)
    if big_cross:
        x,y = sorted(big_cross[0][0])
        sig.append(f"Stärkste Kopplung: `{x}` <-> `{y}` ({big_cross[0][1]} Kanten).")
    js_noise = sum(1 for n in methods if (n.get('source_file') or '').lower().endswith('.js'))
    if js_noise > 500: sig.append(f"{js_noise} Funktionen stammen aus .js-Dateien (ggf. minifizierte Bundles) — für saubere Reports filterbar.")
    for s in sig: A(f"- {s}")
    A("")
    A("## 8. Erzeugte Dateien")
    A("| Datei | Inhalt |")
    A("|---|---|")
    A(f"| `{a.name}.md` | dieser Hauptreport |")
    for i,(ar,c) in enumerate(ca.most_common(a.areas),1):
        A(f"| `{a.name}_Teile/{i:02d}_{re.sub(r'[^A-Za-z0-9._-]+','_',ar)}.md` | Teilbericht Bereich {ar} ({c} Klassen) |")
    A(f"| `{a.name}_Teile/Forkmuster_Vererbung.md` | Fork-/Duplikat- & Vererbungsanalyse (Präfixe: {', '.join(prefixes) or 'auto'}) |")
    A(f"| `{a.name}_Teile/Katalog_Klassen.csv` | alle {len(classes)} Klassen |")
    A(f"| `{a.name}_Teile/Katalog_Funktionen.csv` | alle {len(methods)} Funktionen |")
    A(f"| `{a.name}_Teile/Katalog_Verbundenheiten.csv` | {len(inh)+len(impl)} inherits/implements-Kanten |")
    A(f"| `{a.name}_Teile/Katalog_Kanten_aggregiert.csv` | {len(agg)} aggregierte calls/references-Paare |")
    w(os.path.join(OUT, f"{a.name}.md"), "\n".join(L)+"\n")

    print("[5/5] Fertig.")
    for p,sz in written: print(f"  {p} ({sz/1024:.0f} KB)")

if __name__ == '__main__':
    main()
