// CSP-safe declarative event delegation (no dynamic code execution, zero inline event attributes).
// Replaces HTML `on<event>="..."` attributes with `data-on-<event>="..."` so strict CSP
// (`script-src 'self' http://127.0.0.1:* http://localhost:*` without `'unsafe-inline'`) stays 100% intact.
(function (global) {
    'use strict';

    const BUBBLE_EVENTS = [
        'click', 'dblclick', 'mousedown', 'mouseup', 'mouseover', 'mouseout',
        'change', 'input', 'keydown', 'keyup', 'keypress', 'submit',
        'contextmenu', 'dragstart', 'dragover', 'dragleave', 'drop'
    ];
    const CAPTURE_EVENTS = ['focus', 'blur', 'load', 'error'];
    const ALL_EVENTS = BUBBLE_EVENTS.concat(CAPTURE_EVENTS);
    const EVENT_ATTR_SET = new Set(ALL_EVENTS.map((e) => 'on' + e));

    // ── Tokenizer ───────────────────────────────────────────────────────────
    const MULTI_OPS = ['===', '!==', '==', '!=', '<=', '>=', '&&', '||', '?.'];
    const SINGLE_PUNCT = new Set(['(', ')', '{', '}', '[', ']', ',', ';', ':', '?', '.', '=', '!', '+', '-', '<', '>']);
    const KEYWORDS = new Set(['if', 'else', 'const', 'let', 'var', 'typeof', 'true', 'false', 'null', 'undefined', 'return']);

    function tokenize(source) {
        const tokens = [];
        const src = String(source || '');
        let i = 0;
        const len = src.length;

        while (i < len) {
            const ch = src[i];
            if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
                i++;
                continue;
            }
            // String literal (single or double quotes, supporting \' / \" / \\ / \n / \t)
            if (ch === '\'' || ch === '"') {
                const quote = ch;
                i++;
                let val = '';
                let closed = false;
                while (i < len) {
                    const c = src[i];
                    if (c === '\\' && i + 1 < len) {
                        const nxt = src[i + 1];
                        if (nxt === 'n') val += '\n';
                        else if (nxt === 'r') val += '\r';
                        else if (nxt === 't') val += '\t';
                        else val += nxt;
                        i += 2;
                        continue;
                    }
                    if (c === quote) {
                        i++;
                        closed = true;
                        break;
                    }
                    val += c;
                    i++;
                }
                if (!closed) {
                    throw new SyntaxError('Unterminated string literal in handler: ' + src);
                }
                tokens.push({ type: 'string', value: val });
                continue;
            }
            // Number literal
            if ((ch >= '0' && ch <= '9') || (ch === '.' && i + 1 < len && src[i + 1] >= '0' && src[i + 1] <= '9')) {
                let numStr = '';
                let hasDot = false;
                while (i < len) {
                    const c = src[i];
                    if (c >= '0' && c <= '9') {
                        numStr += c;
                        i++;
                    } else if (c === '.' && !hasDot) {
                        hasDot = true;
                        numStr += c;
                        i++;
                    } else {
                        break;
                    }
                }
                tokens.push({ type: 'number', value: Number(numStr) });
                continue;
            }
            // Multi-char operators
            let matchedOp = null;
            for (const op of MULTI_OPS) {
                if (src.startsWith(op, i)) {
                    matchedOp = op;
                    break;
                }
            }
            if (matchedOp) {
                tokens.push({ type: 'op', value: matchedOp });
                i += matchedOp.length;
                continue;
            }
            // Single-char punctuation / operators
            if (SINGLE_PUNCT.has(ch)) {
                tokens.push({ type: 'op', value: ch });
                i++;
                continue;
            }
            // Identifier or keyword
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$') {
                let ident = '';
                while (i < len) {
                    const c = src[i];
                    if (
                        (c >= 'a' && c <= 'z') ||
                        (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') ||
                        c === '_' ||
                        c === '$'
                    ) {
                        ident += c;
                        i++;
                    } else {
                        break;
                    }
                }
                if (KEYWORDS.has(ident)) {
                    tokens.push({ type: 'kw', value: ident });
                } else {
                    tokens.push({ type: 'ident', value: ident });
                }
                continue;
            }
            throw new SyntaxError(`Unexpected character '${ch}' at index ${i} in handler: ${src}`);
        }
        tokens.push({ type: 'eof', value: '' });
        return tokens;
    }

    // ── Recursive-Descent Parser ────────────────────────────────────────────
    const AST_CACHE = new Map();

    function parseHandler(source) {
        const key = String(source || '').trim();
        if (AST_CACHE.has(key)) return AST_CACHE.get(key);

        const tokens = tokenize(key);
        let pos = 0;

        function peek(offset) {
            return tokens[pos + (offset || 0)] || { type: 'eof', value: '' };
        }
        function next() {
            return tokens[pos++];
        }
        function isOp(val) {
            const t = peek();
            return t.type === 'op' && t.value === val;
        }
        function isKw(val) {
            const t = peek();
            return t.type === 'kw' && t.value === val;
        }
        function expectOp(val) {
            const t = next();
            if (t.type !== 'op' || t.value !== val) {
                throw new SyntaxError(`Expected '${val}', got '${t.value || t.type}' in handler: ${key}`);
            }
            return t;
        }

        function parseProgram() {
            const body = [];
            while (peek().type !== 'eof') {
                if (isOp(';')) {
                    next();
                    continue;
                }
                body.push(parseStatement());
            }
            return { type: 'Program', body };
        }

        function parseBlock() {
            expectOp('{');
            const body = [];
            while (!isOp('}') && peek().type !== 'eof') {
                if (isOp(';')) {
                    next();
                    continue;
                }
                body.push(parseStatement());
            }
            expectOp('}');
            return { type: 'Block', body };
        }

        function parseStatement() {
            if (isOp('{')) {
                return parseBlock();
            }
            if (isKw('if')) {
                next();
                expectOp('(');
                const test = parseExpression();
                expectOp(')');
                const consequent = parseStatement();
                let alternate = null;
                if (isKw('else')) {
                    next();
                    alternate = parseStatement();
                }
                return { type: 'If', test, consequent, alternate };
            }
            if (isKw('const') || isKw('let') || isKw('var')) {
                next();
                const id = next();
                if (id.type !== 'ident') {
                    throw new SyntaxError(`Expected identifier after const/let/var in handler: ${key}`);
                }
                expectOp('=');
                const init = parseExpression();
                if (isOp(';')) next();
                return { type: 'VarDecl', name: id.value, init };
            }
            if (isKw('return')) {
                next();
                let argument = null;
                if (!isOp(';') && !isOp('}') && peek().type !== 'eof') {
                    argument = parseExpression();
                }
                if (isOp(';')) next();
                return { type: 'Return', argument };
            }
            const expr = parseExpression();
            if (isOp(';')) next();
            return { type: 'ExprStmt', expr };
        }

        function parseExpression() {
            return parseAssignment();
        }

        function parseAssignment() {
            const left = parseTernary();
            if (isOp('=')) {
                next();
                const right = parseAssignment();
                return { type: 'Assign', left, right };
            }
            return left;
        }

        function parseTernary() {
            const test = parseLogicalOr();
            if (isOp('?')) {
                next();
                const consequent = parseAssignment();
                expectOp(':');
                const alternate = parseAssignment();
                return { type: 'Ternary', test, consequent, alternate };
            }
            return test;
        }

        function parseLogicalOr() {
            let left = parseLogicalAnd();
            while (isOp('||')) {
                next();
                const right = parseLogicalAnd();
                left = { type: 'Logical', op: '||', left, right };
            }
            return left;
        }

        function parseLogicalAnd() {
            let left = parseEquality();
            while (isOp('&&')) {
                next();
                const right = parseEquality();
                left = { type: 'Logical', op: '&&', left, right };
            }
            return left;
        }

        function parseEquality() {
            let left = parseRelational();
            while (isOp('===') || isOp('!==') || isOp('==') || isOp('!=')) {
                const op = next().value;
                const right = parseRelational();
                left = { type: 'Binary', op, left, right };
            }
            return left;
        }

        function parseRelational() {
            let left = parseAdditive();
            while (isOp('<') || isOp('>') || isOp('<=') || isOp('>=')) {
                const op = next().value;
                const right = parseAdditive();
                left = { type: 'Binary', op, left, right };
            }
            return left;
        }

        function parseAdditive() {
            let left = parseUnary();
            while (isOp('+') || isOp('-')) {
                const op = next().value;
                const right = parseUnary();
                left = { type: 'Binary', op, left, right };
            }
            return left;
        }

        function parseUnary() {
            if (isOp('!') || isOp('-') || isOp('+')) {
                const op = next().value;
                return { type: 'Unary', op, argument: parseUnary() };
            }
            if (isKw('typeof')) {
                next();
                return { type: 'Typeof', argument: parseUnary() };
            }
            return parsePostfix();
        }

        function parsePostfix() {
            let node = parsePrimary();
            while (true) {
                if (isOp('.') || isOp('?.')) {
                    const optional = next().value === '?.';
                    if (isOp('(')) {
                        // Optional call fn?.(...)
                        next();
                        const args = parseArgList();
                        node = { type: 'Call', callee: node, args, optional: true };
                        continue;
                    }
                    const propTok = next();
                    if (propTok.type !== 'ident' && propTok.type !== 'kw') {
                        throw new SyntaxError(`Expected property name after '.' in handler: ${key}`);
                    }
                    node = { type: 'Member', object: node, property: propTok.value, computed: false, optional };
                    continue;
                }
                if (isOp('[')) {
                    next();
                    const propExpr = parseExpression();
                    expectOp(']');
                    node = { type: 'Member', object: node, property: propExpr, computed: true, optional: false };
                    continue;
                }
                if (isOp('(')) {
                    next();
                    const args = parseArgList();
                    node = { type: 'Call', callee: node, args, optional: false };
                    continue;
                }
                break;
            }
            return node;
        }

        function parseArgList() {
            const args = [];
            if (!isOp(')')) {
                while (true) {
                    args.push(parseExpression());
                    if (isOp(',')) {
                        next();
                        if (isOp(')')) break;
                    } else {
                        break;
                    }
                }
            }
            expectOp(')');
            return args;
        }

        function parsePrimary() {
            const t = peek();
            if (t.type === 'string' || t.type === 'number') {
                next();
                return { type: 'Literal', value: t.value };
            }
            if (t.type === 'kw') {
                if (t.value === 'true') { next(); return { type: 'Literal', value: true }; }
                if (t.value === 'false') { next(); return { type: 'Literal', value: false }; }
                if (t.value === 'null') { next(); return { type: 'Literal', value: null }; }
                if (t.value === 'undefined') { next(); return { type: 'Literal', value: undefined }; }
            }
            if (t.type === 'ident') {
                next();
                return { type: 'Ident', name: t.value };
            }
            if (isOp('(')) {
                next();
                const expr = parseExpression();
                expectOp(')');
                return expr;
            }
            if (isOp('{')) {
                next();
                const props = [];
                while (!isOp('}') && peek().type !== 'eof') {
                    const kTok = next();
                    if (kTok.type !== 'ident' && kTok.type !== 'string' && kTok.type !== 'kw') {
                        throw new SyntaxError(`Expected object key in handler: ${key}`);
                    }
                    expectOp(':');
                    const valExpr = parseExpression();
                    props.push({ key: kTok.value, value: valExpr });
                    if (isOp(',')) {
                        next();
                    } else {
                        break;
                    }
                }
                expectOp('}');
                return { type: 'ObjectExpr', props };
            }
            if (isOp('[')) {
                next();
                const items = [];
                while (!isOp(']') && peek().type !== 'eof') {
                    items.push(parseExpression());
                    if (isOp(',')) next();
                    else break;
                }
                expectOp(']');
                return { type: 'ArrayExpr', items };
            }
            throw new SyntaxError(`Unexpected token '${t.value || t.type}' in handler: ${key}`);
        }

        const ast = parseProgram();
        if (AST_CACHE.size < 2048) {
            AST_CACHE.set(key, ast);
        }
        return ast;
    }

    // ── Eval-Free AST Interpreter ───────────────────────────────────────────
    const BLOCKED_PROPS = new Set(['__proto__', 'constructor', 'prototype']);

    function isSafeProp(prop) {
        return !BLOCKED_PROPS.has(String(prop));
    }

    function evalAst(ast, ctx) {
        const ret = { returned: false, value: undefined };

        function resolveIdent(name) {
            if (name === 'this') return ctx.el;
            if (name === 'event') return ctx.event;
            if (name === 'window') return ctx.win;
            if (name === 'document') return ctx.doc;
            if (name === 'Infinity') return Infinity;
            if (name === 'Number') return Number;
            if (name === 'String') return String;
            if (name === 'Boolean') return Boolean;
            if (Object.prototype.hasOwnProperty.call(ctx.locals, name)) {
                return ctx.locals[name];
            }
            if (ctx.win && name in ctx.win) {
                return ctx.win[name];
            }
            return undefined;
        }

        function evalMemberRef(node) {
            const obj = evalExpr(node.object);
            if (obj == null) {
                if (node.optional) return { obj: undefined, prop: undefined, val: undefined, shortCircuit: true };
                throw new TypeError(`Cannot read property '${node.property}' of ${obj}`);
            }
            const prop = node.computed ? evalExpr(node.property) : node.property;
            if (!isSafeProp(prop)) {
                throw new Error(`Blocked property access: ${prop}`);
            }
            return { obj, prop, val: obj[prop], shortCircuit: false };
        }

        function evalExpr(node) {
            if (!node) return undefined;
            switch (node.type) {
                case 'Literal':
                    return node.value;
                case 'Ident':
                    return resolveIdent(node.name);
                case 'ObjectExpr': {
                    const out = {};
                    for (const p of node.props) {
                        if (isSafeProp(p.key)) out[p.key] = evalExpr(p.value);
                    }
                    return out;
                }
                case 'ArrayExpr':
                    return node.items.map(evalExpr);
                case 'Typeof': {
                    if (node.argument.type === 'Ident') {
                        return typeof resolveIdent(node.argument.name);
                    }
                    try {
                        return typeof evalExpr(node.argument);
                    } catch {
                        return 'undefined';
                    }
                }
                case 'Unary': {
                    const v = evalExpr(node.argument);
                    if (node.op === '!') return !v;
                    if (node.op === '-') return -v;
                    if (node.op === '+') return +v;
                    return v;
                }
                case 'Binary': {
                    const l = evalExpr(node.left);
                    const r = evalExpr(node.right);
                    switch (node.op) {
                        case '+': return l + r;
                        case '-': return l - r;
                        case '===': return l === r;
                        case '!==': return l !== r;
                        case '==': return l == r;
                        case '!=': return l != r;
                        case '<': return l < r;
                        case '>': return l > r;
                        case '<=': return l <= r;
                        case '>=': return l >= r;
                        default: return undefined;
                    }
                }
                case 'Logical': {
                    const l = evalExpr(node.left);
                    if (node.op === '&&') return l ? evalExpr(node.right) : l;
                    if (node.op === '||') return l ? l : evalExpr(node.right);
                    return undefined;
                }
                case 'Ternary':
                    return evalExpr(node.test) ? evalExpr(node.consequent) : evalExpr(node.alternate);
                case 'Member':
                    return evalMemberRef(node).val;
                case 'Call': {
                    let fn;
                    let thisArg = ctx.win;
                    if (node.callee.type === 'Member') {
                        const ref = evalMemberRef(node.callee);
                        if (ref.shortCircuit) return undefined;
                        fn = ref.val;
                        thisArg = ref.obj;
                    } else {
                        fn = evalExpr(node.callee);
                    }
                    if (fn == null && node.optional) {
                        return undefined;
                    }
                    if (typeof fn !== 'function') {
                        // Optional chain on receiver (e.g. `HermesNative?.openAuxWindow(...)` where HermesNative is undefined)
                        if (node.callee.type === 'Member' && node.callee.optional) {
                            return undefined;
                        }
                        return undefined;
                    }
                    const args = node.args.map(evalExpr);
                    return fn.apply(thisArg, args);
                }
                case 'Assign': {
                    const val = evalExpr(node.right);
                    if (node.left.type === 'Member') {
                        const ref = evalMemberRef(node.left);
                        if (!ref.shortCircuit && ref.obj != null && isSafeProp(ref.prop)) {
                            ref.obj[ref.prop] = val;
                        }
                    } else if (node.left.type === 'Ident') {
                        if (Object.prototype.hasOwnProperty.call(ctx.locals, node.left.name)) {
                            ctx.locals[node.left.name] = val;
                        } else if (ctx.win && isSafeProp(node.left.name)) {
                            ctx.win[node.left.name] = val;
                        }
                    }
                    return val;
                }
                default:
                    return undefined;
            }
        }

        function evalStmt(stmt) {
            if (!stmt || ret.returned) return;
            switch (stmt.type) {
                case 'Program':
                case 'Block':
                    for (const s of stmt.body) {
                        evalStmt(s);
                        if (ret.returned) break;
                    }
                    break;
                case 'VarDecl':
                    ctx.locals[stmt.name] = evalExpr(stmt.init);
                    break;
                case 'If':
                    if (evalExpr(stmt.test)) {
                        evalStmt(stmt.consequent);
                    } else if (stmt.alternate) {
                        evalStmt(stmt.alternate);
                    }
                    break;
                case 'Return':
                    ret.value = stmt.argument ? evalExpr(stmt.argument) : undefined;
                    ret.returned = true;
                    break;
                case 'ExprStmt':
                    evalExpr(stmt.expr);
                    break;
            }
        }

        evalStmt(ast);
        return ret.value;
    }

    function executeHandler(source, element, event, winOverride) {
        const trimmed = String(source || '').trim();
        if (!trimmed) return undefined;
        const win = winOverride || (typeof window !== 'undefined' ? window : global);
        const doc = (element && element.ownerDocument) || (win && win.document) || (typeof document !== 'undefined' ? document : null);
        const ast = parseHandler(trimmed);
        return evalAst(ast, {
            el: element,
            event: event,
            win: win,
            doc: doc,
            locals: Object.create(null)
        });
    }

    // ── DOM Migration Safety Net & Event Delegation ─────────────────────────
    function migrateElement(el) {
        if (!el || el.nodeType !== 1 || !el.attributes) return 0;
        let count = 0;
        const toRemove = [];
        for (let i = 0; i < el.attributes.length; i++) {
            const attr = el.attributes[i];
            if (!attr) continue;
            const lower = attr.name.toLowerCase();
            if (EVENT_ATTR_SET.has(lower)) {
                const evtName = lower.slice(2);
                const dataAttr = 'data-on-' + evtName;
                if (!el.hasAttribute(dataAttr)) {
                    el.setAttribute(dataAttr, attr.value);
                }
                toRemove.push(attr.name);
                count++;
            }
        }
        for (const name of toRemove) {
            el.removeAttribute(name);
        }
        return count;
    }

    function migrateInlineAttributes(root) {
        if (!root) return 0;
        let count = migrateElement(root);
        if (typeof root.querySelectorAll === 'function') {
            const all = root.querySelectorAll('*');
            for (let i = 0; i < all.length; i++) {
                count += migrateElement(all[i]);
            }
        }
        return count;
    }

    function dispatchDelegated(event, evtName, isCapture) {
        const attrName = 'data-on-' + evtName;
        const rawTarget = event.target;
        if (!rawTarget || rawTarget.nodeType !== 1) {
            // Text nodes can be targets for click/mousedown in some browsers
            if (rawTarget && rawTarget.parentElement) {
                // fall through using parentElement below
            } else {
                return;
            }
        }
        const startEl = rawTarget.nodeType === 1 ? rawTarget : rawTarget.parentElement;
        if (!startEl) return;

        if (isCapture) {
            if (startEl.hasAttribute && startEl.hasAttribute(attrName)) {
                const code = startEl.getAttribute(attrName);
                try {
                    const res = executeHandler(code, startEl, event);
                    if (res === false && typeof event.preventDefault === 'function') {
                        event.preventDefault();
                    }
                } catch (err) {
                    console.error(`[HermesCspEvents] Fehler in ${attrName}:`, code, err);
                }
            }
            return;
        }

        // Walk up the ancestor chain matching native event bubbling semantics, respecting stopPropagation().
        let stopped = false;
        const origStopProp = typeof event.stopPropagation === 'function' ? event.stopPropagation.bind(event) : null;
        const origStopImm = typeof event.stopImmediatePropagation === 'function' ? event.stopImmediatePropagation.bind(event) : null;

        let cur = startEl;
        while (cur && cur.nodeType === 1) {
            if (cur.hasAttribute && cur.hasAttribute(attrName)) {
                const code = cur.getAttribute(attrName);
                const proxyEvent = new Proxy(event, {
                    get(target, prop) {
                        if (prop === 'stopPropagation') {
                            return function () {
                                stopped = true;
                                if (origStopProp) origStopProp();
                            };
                        }
                        if (prop === 'stopImmediatePropagation') {
                            return function () {
                                stopped = true;
                                if (origStopImm) origStopImm();
                            };
                        }
                        if (prop === 'currentTarget') {
                            return cur;
                        }
                        const v = target[prop];
                        return typeof v === 'function' ? v.bind(target) : v;
                    }
                });
                try {
                    const res = executeHandler(code, cur, proxyEvent);
                    if (res === false && typeof event.preventDefault === 'function') {
                        event.preventDefault();
                    }
                } catch (err) {
                    console.error(`[HermesCspEvents] Fehler in ${attrName}:`, code, err);
                }
                if (stopped || event.cancelBubble) {
                    break;
                }
            }
            cur = cur.parentElement;
        }
    }

    function installDelegation(doc) {
        if (!doc || doc.__hermesCspDelegationInstalled) return;
        doc.__hermesCspDelegationInstalled = true;

        for (const evtName of BUBBLE_EVENTS) {
            doc.addEventListener(evtName, function (event) {
                dispatchDelegated(event, evtName, false);
            }, false);
        }
        for (const evtName of CAPTURE_EVENTS) {
            doc.addEventListener(evtName, function (event) {
                dispatchDelegated(event, evtName, true);
            }, true);
        }

        const runMigration = () => {
            if (doc.documentElement) migrateInlineAttributes(doc.documentElement);
        };
        if (doc.readyState === 'loading') {
            doc.addEventListener('DOMContentLoaded', runMigration, { once: true });
        } else {
            runMigration();
        }

        if (typeof MutationObserver === 'function' && doc.documentElement) {
            const obs = new MutationObserver((mutations) => {
                for (const m of mutations) {
                    if (m.type === 'attributes' && m.target) {
                        migrateElement(m.target);
                    } else if (m.type === 'childList' && m.addedNodes) {
                        for (let i = 0; i < m.addedNodes.length; i++) {
                            const n = m.addedNodes[i];
                            if (n && n.nodeType === 1) migrateInlineAttributes(n);
                        }
                    }
                }
            });
            obs.observe(doc.documentElement, {
                childList: true,
                subtree: true,
                attributes: true
            });
            doc.__hermesCspObserver = obs;
        }
    }

    const api = {
        BUBBLE_EVENTS,
        CAPTURE_EVENTS,
        ALL_EVENTS,
        parseHandler,
        executeHandler,
        migrateInlineAttributes,
        installDelegation
    };

    global.HermesCspEvents = api;

    if (typeof document !== 'undefined') {
        installDelegation(document);
    }

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);
