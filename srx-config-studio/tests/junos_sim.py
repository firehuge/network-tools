"""Independent, small Junos configuration-mode simulator (written separately from the tool).

Parses curly-brace Junos configuration into its own tree and applies configuration-mode
commands: set, delete, rename, insert ... before/after, activate, deactivate, annotate.
Used to check that the tool's exported change commands turn the original config into the edited one.
"""
import re

class N:
    __slots__ = ('k', 'b', 'c', 'i', 'p', 'a', 'cm', 'text')
    def __init__(s, k, b):
        s.k = k; s.b = b; s.c = [] if b else None; s.i = False; s.p = False; s.a = None; s.cm = False; s.text = ''

def toks_of(line):
    out = []; i = 0; n = len(line)
    while i < n:
        while i < n and line[i].isspace(): i += 1
        if i >= n: break
        if line[i] == '"':
            j = i + 1; v = ''
            while j < n:
                if line[j] == '\\' and j + 1 < n: v += line[j+1]; j += 2; continue
                if line[j] == '"': break
                v += line[j]; j += 1
            out.append(v); i = j + 1
        else:
            j = i
            while j < n and not line[j].isspace(): j += 1
            out.append(line[i:j]); i = j
    return out

def lex(text):
    t = []; i = 0; n = len(text)
    while i < n:
        c = text[i]
        if c.isspace(): i += 1; continue
        if text.startswith('/*', i):
            e = text.find('*/', i + 2); e = n if e < 0 else e
            t.append(('ann', text[i+2:e].strip())); i = e + 2; continue
        if c == '#':
            e = text.find('\n', i); e = n if e < 0 else e
            t.append(('hash', text[i:e].strip())); i = e; continue
        if c in '{};[]': t.append((c, c)); i += 1; continue
        if c == '"':
            j = i + 1; v = ''
            while j < n:
                if text[j] == '\\' and j + 1 < n: v += text[j+1]; j += 2; continue
                if text[j] == '"': break
                v += text[j]; j += 1
            t.append(('w', v)); i = j + 1; continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in '{};[]"' and not text.startswith('/*', j): j += 1
        t.append(('w', text[i:j])); i = j
    return t

def parse_curly(text):
    ts = lex(text.replace('\r\n', '\n'))
    root = []; stack = [root]; stmt = []; inact = False; prot = False; lst = None; ann = None
    k = 0
    while k < len(ts):
        typ, v = ts[k]; k += 1
        if typ == 'ann':
            ann = v; continue
        if typ == 'hash':
            if v.startswith('##') and re.search(r'last (commit|changed)', v, re.I): continue
            if v.strip() == '## SECRET-DATA': continue
            c = N([], False); c.cm = True; c.text = v; stack[-1].append(c); continue
        if typ == 'w':
            if not stmt and lst is None and v in ('inactive:', 'protect:') or (not stmt and v.split(':')[0] in ('inactive', 'protect') and v.endswith(':')):
                if v.startswith('inactive'): inact = True
                else: prot = True
                continue
            m = re.match(r'^(inactive|protect):(.+)$', v)
            if m and not stmt:
                if m.group(1) == 'inactive': inact = True
                else: prot = True
                (lst if lst is not None else stmt).append(m.group(2)); continue
            if lst is not None: lst.append(v)
            else: stmt.append(v)
            continue
        if typ == '[': lst = []; continue
        if typ == ']':
            stmt.append(('list', lst or [])); lst = None; continue
        if typ in ('{', ';'):
            lists = [x for x in stmt if isinstance(x, tuple)]
            groups = []
            if lists:
                li = stmt.index(lists[0])
                for val in lists[0][1]:
                    groups.append(stmt[:li] + [val] + [x for x in stmt[li+1:] if not isinstance(x, tuple)])
                if not lists[0][1]: groups.append([x for x in stmt if not isinstance(x, tuple)])
            else:
                groups.append(stmt)
            for g in groups:
                nd = N(list(g), typ == '{')
                nd.i = inact; nd.p = prot; nd.a = ann
                stack[-1].append(nd)
                if typ == '{': stack.append(nd.c)
            ann = None
            stmt = []; inact = False; prot = False
            continue
        if typ == '}':
            if len(stack) > 1: stack.pop()
            continue
    return root

def key(n): return ('\x00' + n.text) if n.cm else '\x01'.join(n.k)

def find_child(children, words, pos):
    best = None
    for ch in children:
        if ch.cm: continue
        L = len(ch.k)
        if L and pos + L <= len(words) and words[pos:pos+L] == ch.k:
            if best is None or L > len(best.k): best = ch
    return best

class SimError(Exception): pass

NAMED = set('user class group unit policy rule rule-set pool security-zone application application-set scheduler proposal gateway vpn policy-statement term community filter client logical-system tenant ids-option from-zone to-zone stream file neighbor area address-set traffic-selector prefix-list routing-instance interface route redundancy-group trap-group profile vlan'.split())
BARE = set('interfaces groups vlans routing-instances logical-systems tenants'.split())
CONT = set('system security interfaces protocols routing-options groups vlans access applications schedulers firewall forwarding-options event-options chassis snmp routing-instances policy-options services zones policies nat ike ipsec then match login syslog ntp'.split())

def _reshape(children, parent_kw):
    out = []
    for n in children:
        if n.cm: out.append(n); continue
        kw = n.k[0] if n.k else ''
        kd = n.c or []
        if not kd:
            n.b = False; n.c = None; out.append(n); continue
        if parent_kw in BARE:
            n.c = _reshape(kd, kw); out.append(n); continue
        if kw in NAMED:
            for idn in kd:
                m = N([kw] + idn.k, True); m.i = idn.i; m.p = idn.p; m.a = idn.a
                if not (idn.c or []):
                    m.b = False; m.c = None
                else:
                    m.c = _reshape(idn.c, idn.k[0])
                out.append(m)
            continue
        if all((not c.cm) and not (c.c or []) for c in kd) and kw not in CONT:
            for v in kd:
                lf = N([kw] + v.k, False); lf.i = v.i or n.i; lf.p = v.p; lf.a = v.a
                out.append(lf)
            continue
        n.c = _reshape(kd, kw); out.append(n)
    return out

def parse_set(text):
    root = []
    deferred = []
    for raw in text.replace('\r\n', '\n').split('\n'):
        line = raw.strip()
        if not line or line.startswith('#'): continue
        tk = toks_of(line)
        cmd, rest = tk[0], tk[1:]
        if cmd == 'set':
            cur = root
            for i, w in enumerate(rest):
                ch = next((c for c in cur if not c.cm and c.k == [w]), None)
                if ch is None:
                    ch = N([w], True); cur.append(ch)
                if ch.c is None: ch.b = True; ch.c = []
                last = ch; cur = ch.c
        elif cmd in ('deactivate', 'activate', 'protect'):
            deferred.append((cmd, rest))
        else:
            raise SimError('unsupported line ' + line)
    root = _reshape(root, '')
    for cmd, rest in deferred:
        parent, nd = locate({'c': root, 'b': True}, rest)
        if nd is None: raise SimError('deactivate target missing')
        if cmd == 'deactivate': nd.i = True
        elif cmd == 'activate': nd.i = False
        else: nd.p = True
    return root

def locate(rootnode, words):
    """Return (parent_children_list, node) for the statement named by words."""
    cur = rootnode; pos = 0; parent_list = None
    while pos < len(words):
        ch = find_child(cur.c or [], words, pos)
        if ch is None: return None, None
        parent_list = cur.c
        pos += len(ch.k)
        cur = ch
    return parent_list, cur

def locate_parent(rootnode, words):
    """Find split: parent node whose child is the statement; try every split point from the end."""
    # descend while a child matches a prefix, leaving at least the final statement
    cur = rootnode; pos = 0
    while True:
        ch = find_child(cur.c or [], words, pos)
        if ch is None or pos + len(ch.k) >= len(words):
            return cur, words[pos:]
        pos += len(ch.k)
        if not ch.b:
            ch.b = True; ch.c = []
        cur = ch

def apply(root, commands):
    holder = N([], True); holder.c = root
    for cmd in commands:
        tk = toks_of(cmd)
        if not tk: continue
        op, rest = tk[0], tk[1:]
        if op == 'set':
            expanded, flags = expand(holder.c, '')
            apply_set_lines(expanded, [cmd])
            holder.c = _reshape(expanded, '')
            reapply_flags(holder.c, flags)
        elif op == 'delete':
            plist, nd = locate(holder, rest)
            if nd is None: raise SimError('delete: not found: ' + cmd)
            # delete without value on a list removes all members with that keyword
            if not nd.b and len(nd.k) == 1:
                for c in [c for c in plist if not c.cm and c.k and c.k[0] == nd.k[0]]:
                    plist.remove(c)
            else:
                plist.remove(nd)
        elif op == 'rename':
            if 'to' not in rest: raise SimError('rename syntax')
            ti = len(rest) - 1 - rest[::-1].index('to')
            src, dst = rest[:ti], rest[ti+1:]
            plist, nd = locate(holder, src)
            if nd is None: raise SimError('rename: not found: ' + cmd)
            nd.k = nd.k[:-len(dst)] + dst if len(dst) <= len(nd.k) else dst
        elif op == 'insert':
            if 'before' in rest: rel = 'before'; ri = rest.index('before')
            elif 'after' in rest: rel = 'after'; ri = rest.index('after')
            else: raise SimError('insert syntax')
            left, right = rest[:ri], rest[ri+1:]
            # left = path + identifier1 ; identifier1 has same length as right
            ident1 = left[len(left)-len(right):]
            path = left[:len(left)-len(right)]
            _, parent = locate(holder, path) if path else (None, holder)
            if parent is None: raise SimError('insert: parent missing: ' + cmd)
            a = find_child(parent.c, ident1, 0); b = find_child(parent.c, right, 0)
            if a is None or b is None: raise SimError('insert: element missing: ' + cmd)
            parent.c.remove(a)
            j = parent.c.index(b)
            parent.c.insert(j if rel == 'before' else j + 1, a)
        elif op in ('deactivate', 'activate'):
            _, nd = locate(holder, rest)
            if nd is None: raise SimError(op + ': not found: ' + cmd)
            nd.i = (op == 'deactivate')
        elif op == 'annotate':
            m = re.search(r'\s"((?:[^"\\\\]|\\\\.)*)"\s*$', cmd)
            if not m: raise SimError('annotate syntax')
            target = cmd[:m.start()]
            _, nd = locate(holder, toks_of(target)[1:])
            if nd is None: raise SimError('annotate: not found')
            txt = m.group(1).replace('\\"', '"')
            nd.a = txt or None
        else:
            raise SimError('unsupported command ' + op)
    return holder.c

LIST_LEAFS = set('name-server address application source-address destination-address interface system-services protocols server community next-hop from-zone to-zone apply-groups dns-name permit? source-port destination-port'.split())
def is_list_leaf(parent, kw):
    same = [c for c in parent.c if not c.cm and c.k and c.k[0] == kw]
    if len(same) > 1: return True
    return kw in LIST_LEAFS

def canon(children):
    out = []
    for n in children:
        if n.cm: continue
        o = [n.k, n.i, n.p]
        if n.b: o.append(canon(n.c))
        out.append(o)
    return out

def flat(children, path=()):
    out = []
    for n in children:
        if n.cm: continue
        p = path + tuple(n.k)
        if n.b:
            if not n.c: out.append(('set', p))
            if n.i: out.append(('deactivate', p))
            out += flat(n.c, p)
        else:
            out.append(('set', p))
            if n.i: out.append(('deactivate', p))
    return out

def expand(children, parent_kw):
    """Inverse of _reshape: one token per level. Returns (expanded, flags_by_path)."""
    out = []
    flags = {}
    for n in children:
        if n.cm:
            out.append(n); continue
        # build chain
        head = None; cur = None
        for t in n.k:
            nd = N([t], True)
            if head is None: head = nd
            else: cur.c.append(nd)
            cur = nd
        if n.b:
            sub, sf = expand(n.c, n.k[-1] if n.k else '')
            cur.c = sub
            flags.update({tuple(n.k) + kk: vv for kk, vv in sf.items()})
        else:
            cur.b = False; cur.c = None
        head_flags = (n.i, n.p, n.a)
        flags[tuple(n.k)] = head_flags
        out.append(head)
    # Repeated keywords (for example several policies) share one path in Junos.
    merged = {}
    result = []
    for n in out:
        if n.cm:
            result.append(n)
            continue
        key = tuple(n.k)
        prev = merged.get(key)
        if prev is None:
            merged[key] = n
            result.append(n)
        else:
            prev.b = prev.b or n.b
            if prev.b:
                prev.c = (prev.c or []) + (n.c or [])
    return result, flags

def restore_flags(children, flags, prefix=()):
    # not used
    pass

def apply_set_lines(root, lines):
    for ln in lines:
        tk = toks_of(ln)
        cur = root
        for w in tk[1:]:
            ch = next((c for c in cur if not c.cm and c.k == [w]), None)
            if ch is None:
                ch = N([w], True); cur.append(ch)
            if ch.c is None: ch.b = True; ch.c = []
            cur = ch.c

def reapply_flags(children, flags, prefix=()):
    for n in children:
        if n.cm: continue
        kk = prefix + tuple(n.k)
        if kk in flags:
            i, p, a = flags[kk]
            n.i = n.i or i; n.p = n.p or p
            if a and not n.a: n.a = a
        if n.b: reapply_flags(n.c, flags, kk)
