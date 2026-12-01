/* SPDX-License-Identifier: Apache-2.0 */
/* CrowdStrike Firewall Log Viewer: engine (CSV parser, columns, filter language, search). No DOM, no network. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.CSFW = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  /* ------------------------------------------------------------------ CSV (streaming) */
  function detectDelimiter(s) {
    const cnt = { ",": 0, "\t": 0, ";": 0, "|": 0 };
    let q = false;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '"') q = !q;
      else if (!q) { if (c === "\n" || c === "\r") break; if (c in cnt) cnt[c]++; }
    }
    let best = ",";
    for (const d of ["\t", ";", "|"]) if (cnt[d] > cnt[best]) best = d;
    return best;
  }

  /* Parses complete records from s and returns how many chars were consumed. A record that may continue past the end of s is left
     for the next call unless eof is true. Handles quoted fields, "" escapes, delimiters and CR/LF/CRLF inside quotes. */
  function parseRecords(s, eof, D, emit) {
    const n = s.length;
    let i = 0;
    while (i < n) {
      const recStart = i;
      const rec = [];
      for (;;) {
        let val;
        if (i < n && s.charCodeAt(i) === 34) {
          let j = i + 1, seg = j;
          val = "";
          for (;;) {
            const k = s.indexOf('"', j);
            if (k < 0) { if (!eof) return recStart; val += s.slice(seg); i = n; break; }
            if (k + 1 >= n) { if (!eof) return recStart; val += s.slice(seg, k); i = n; break; }
            if (s.charCodeAt(k + 1) === 34) { val += s.slice(seg, k + 1); j = k + 2; seg = j; continue; }
            val += s.slice(seg, k); i = k + 1;
            const c = s.charCodeAt(i);
            if (c !== D && c !== 10 && c !== 13) { /* stray text after the closing quote: keep it */
              let m = i;
              while (m < n) { const d = s.charCodeAt(m); if (d === D || d === 10 || d === 13) break; m++; }
              if (m >= n && !eof) return recStart;
              val += s.slice(i, m); i = m;
            }
            break;
          }
        } else {
          let j = i;
          while (j < n) { const c = s.charCodeAt(j); if (c === D || c === 10 || c === 13) break; j++; }
          if (j >= n && !eof) return recStart;
          val = s.slice(i, j); i = j;
        }
        rec.push(val);
        if (i >= n) break;
        const c = s.charCodeAt(i);
        if (c === D) { i++; if (i >= n) { if (!eof) return recStart; rec.push(""); break; } continue; }
        if (c === 13) { if (i + 1 >= n && !eof) return recStart; i += s.charCodeAt(i + 1) === 10 ? 2 : 1; }
        else i++;
        break;
      }
      if (rec.length === 1 && rec[0] === "") continue; /* blank line */
      emit(rec);
    }
    return n;
  }

  function createCsvParser(onRecord, opts) {
    opts = opts || {};
    let carry = "", first = true, D = opts.delimiter ? opts.delimiter.charCodeAt(0) : 0;
    return {
      push(text) {
        let s = carry + text;
        if (first && s.length) { if (s.charCodeAt(0) === 0xfeff) s = s.slice(1); first = false; }
        if (!D) {
          if (s.indexOf("\n") < 0 && s.length < 65536) { carry = s; return; }
          D = detectDelimiter(s).charCodeAt(0);
        }
        carry = s.slice(parseRecords(s, false, D, onRecord));
      },
      end() {
        const s = carry; carry = "";
        if (!s) return;
        if (!D) D = detectDelimiter(s).charCodeAt(0);
        parseRecords(s, true, D, onRecord);
      },
      get delimiter() { return D ? String.fromCharCode(D) : ","; },
    };
  }

  /* ------------------------------------------------------------------ dataset builder (dictionary-encoded columns) */
  function createDataset() {
    let cols = null, n = 0, ragged = 0, header = null;
    const ds = {
      headers: null, warnings: [],
      addRecord(rec) {
        if (!cols) {
          const seen = new Map();
          header = rec.map((h, i) => {
            h = String(h).trim() || "col_" + (i + 1);
            const k = h.toLowerCase();
            const c = (seen.get(k) || 0) + 1; seen.set(k, c);
            return c > 1 ? h + "_" + c : h;
          });
          ds.headers = header;
          cols = header.map(() => ({ map: new Map(), dict: [], codes: new Uint32Array(1024) }));
          return true;
        }
        if (rec.length !== cols.length) { ragged++; }
        if (n >= cols[0].codes.length) for (const c of cols) { const t = new Uint32Array(c.codes.length * 2); t.set(c.codes); c.codes = t; }
        for (let k = 0; k < cols.length; k++) {
          const v = k < rec.length ? rec[k] : "";
          const c = cols[k];
          let code = c.map.get(v);
          if (code === undefined) { code = c.dict.length; c.dict.push(v); c.map.set(v, code); }
          c.codes[n] = code;
        }
        n++;
        return true;
      },
      get rows() { return n; },
      finish() {
        if (ragged) ds.warnings.push(ragged + " row(s) had a different number of fields than the header; they were padded or truncated.");
        return {
          n, headers: header || [], warnings: ds.warnings,
          cols: (cols || []).map((c, i) => ({ name: header[i], dict: c.dict, codes: c.codes.slice(0, n) })),
        };
      },
    };
    return ds;
  }

  function parseCsvText(text, opts) {
    const ds = createDataset();
    const p = createCsvParser((r) => ds.addRecord(r), opts);
    p.push(text); p.end();
    const out = ds.finish(); out.delimiter = p.delimiter;
    return out;
  }

  /* ------------------------------------------------------------------ IP helpers */
  function parseIP(str) {
    if (str == null) return null;
    let s = String(str).trim();
    if (!s) return null;
    s = s.replace(/^\[|\]$/g, "");
    const pct = s.indexOf("%"); if (pct > 0) s = s.slice(0, pct);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      const p = s.split(".").map(Number);
      if (p.some((x) => x > 255)) return null;
      return { f: 4, v: (BigInt(p[0]) << 24n) | (BigInt(p[1]) << 16n) | (BigInt(p[2]) << 8n) | BigInt(p[3]) };
    }
    if (s.indexOf(":") < 0 || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
    let tail = null;
    const m = s.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (m) {
      const v4 = parseIP(m[2]); if (!v4) return null;
      const hi = Number(v4.v >> 16n).toString(16), lo = Number(v4.v & 0xffffn).toString(16);
      s = m[1] + hi + ":" + lo; tail = true;
    }
    const dbl = s.split("::");
    if (dbl.length > 2) return null;
    const head = dbl[0] ? dbl[0].split(":") : [];
    const rest = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
    let groups;
    if (dbl.length === 2) {
      if (head.length + rest.length > 7) return null;
      groups = head.concat(new Array(8 - head.length - rest.length).fill("0"), rest);
    } else { groups = head; if (groups.length !== 8) return null; }
    let v = 0n;
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      v = (v << 16n) | BigInt(parseInt(g, 16));
    }
    void tail;
    return { f: 6, v };
  }
  function parseCIDR(str) {
    const s = String(str).trim();
    const i = s.indexOf("/");
    const ip = parseIP(i < 0 ? s : s.slice(0, i));
    if (!ip) return null;
    const bits = ip.f === 4 ? 32 : 128;
    let len = bits;
    if (i >= 0) {
      const t = s.slice(i + 1);
      if (!/^\d{1,3}$/.test(t)) return null;
      len = parseInt(t, 10);
      if (len > bits) return null;
    }
    const host = BigInt(bits - len);
    const lo = (ip.v >> host) << host;
    const hi = lo | ((1n << host) - 1n);
    return { f: ip.f, lo, hi, len, cidr: i >= 0 };
  }

  /* ------------------------------------------------------------------ time helpers */
  const pad2 = (x) => (x < 10 ? "0" : "") + x;
  function parseTime(s, naive) {
    if (s == null) return NaN;
    s = String(s).trim();
    if (!s) return NaN;
    let m = s.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?$/i);
    if (m) {
      const y = +m[1], mo = +m[2] - 1, d = +m[3], h = +(m[4] || 0), mi = +(m[5] || 0), se = +(m[6] || 0);
      const ms = m[7] ? Math.round(parseFloat("0." + m[7]) * 1000) : 0;
      const tz = m[8];
      if (tz) {
        let off = 0;
        if (!/^(Z|UTC)$/i.test(tz)) { const sg = tz[0] === "-" ? -1 : 1; const t = tz.replace(/[^\d]/g, ""); off = sg * (+t.slice(0, 2) * 60 + +t.slice(2, 4)); }
        return Date.UTC(y, mo, d, h, mi, se, ms) - off * 60000;
      }
      return naive === "local" ? new Date(y, mo, d, h, mi, se, ms).getTime() : Date.UTC(y, mo, d, h, mi, se, ms);
    }
    if (/^\d{9,10}(\.\d+)?$/.test(s)) return Math.round(parseFloat(s) * 1000);
    if (/^\d{12,13}$/.test(s)) return parseInt(s, 10);
    m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
    if (m) { const mo = +m[1] - 1, d = +m[2], y = +m[3], h = +(m[4] || 0), mi = +(m[5] || 0), se = +(m[6] || 0); return naive === "local" ? new Date(y, mo, d, h, mi, se).getTime() : Date.UTC(y, mo, d, h, mi, se); }
    const t = Date.parse(s);
    return isNaN(t) ? NaN : t;
  }
  function fmtTime(ms, tz) {
    if (ms == null || isNaN(ms)) return "";
    const d = new Date(ms);
    if (tz === "utc") return d.getUTCFullYear() + "-" + pad2(d.getUTCMonth() + 1) + "-" + pad2(d.getUTCDate()) + " " + pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes()) + ":" + pad2(d.getUTCSeconds());
    return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
  }
  const fmtIso = (ms) => (isNaN(ms) ? "" : new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z"));

  /* ------------------------------------------------------------------ roles, labels and aliases */
  const norm = (s) => String(s).toLowerCase().replace(/[^a-z0-9]/g, "");
  const ROLE_ALIASES = {
    time: ["timestamp", "time", "eventtime", "eventtimestamp", "timegenerated", "generatedtime", "receivetime", "utctimestamp", "datetime", "date"],
    host: ["hostname", "computername", "devicename", "host", "endpoint", "machine", "device", "computer"],
    action: ["ruleaction", "action", "firewallaction", "disposition", "verdict"],
    monitor: ["monitorflag", "flagsmonitor", "monitormode", "monitor", "testmode", "watchmode"],
    direction: ["connectiondirection", "direction", "dir", "trafficdirection"],
    protocol: ["protocol", "proto", "ipprotocol", "protocolname"],
    localAddr: ["localaddress", "localip", "localipaddress", "localaddr"],
    remoteAddr: ["remoteaddress", "remoteip", "remoteipaddress", "remoteaddr", "remoteaddressstring"],
    localPort: ["localport", "lport"],
    remotePort: ["remoteport", "rport"],
    srcAddr: ["srcip", "sourceip", "sourceaddress", "srcaddress", "srcaddr", "sourceipaddress", "clientip", "src", "source"],
    dstAddr: ["dstip", "destinationip", "destip", "destinationaddress", "dstaddress", "dstaddr", "destinationipaddress", "serverip", "dst", "destination"],
    srcPort: ["srcport", "sourceport", "sport"],
    dstPort: ["dstport", "destinationport", "destport", "dport"],
    rule: ["rulename", "rule", "firewallrulename"],
    ruleGroup: ["rulegroupname", "rulegroup"],
    policy: ["policyname", "policy"],
    process: ["imagefilename", "processname", "process", "image", "imagepath", "exe", "application", "app", "filename"],
    cmdline: ["commandline", "cmdline", "command"],
    event: ["eventtype", "eventsimplename", "eventname", "event"],
    platform: ["platform", "platformname", "ostype", "os"],
    user: ["username", "user", "account", "accountname"],
  };
  const ROLE_LABELS = {
    time: "Time", host: "Host", action: "Action (raw)", monitor: "Monitor flag (true = monitor-only)", direction: "Direction (raw)", protocol: "Protocol (raw)",
    localAddr: "Local address", remoteAddr: "Remote address", localPort: "Local port", remotePort: "Remote port",
    srcAddr: "Source address (explicit)", dstAddr: "Destination address (explicit)", srcPort: "Source port (explicit)", dstPort: "Destination port (explicit)",
    rule: "Rule name", ruleGroup: "Rule group", policy: "Policy", process: "Process / image path", cmdline: "Command line", event: "Event type", platform: "Platform", user: "User",
  };
  const DEFAULT_LABELS = {
    action: "1=allow, 2=deny, 0=invalid",
    direction: "0=outbound, 1=inbound, 2=neither, 3=both",
    profile: "0=invalid, 1=domain, 2=public, 4=private, 255=any",
    protocol: "1=icmp, 2=igmp, 6=tcp, 17=udp, 41=ipv6, 47=gre, 50=esp, 51=ah, 58=icmpv6, 89=ospf, 132=sctp, 0=hopopt",
  };
  const FIELD_ALIASES = {
    srcip: "src_ip", src: "src_ip", source: "src_ip", addrsrc: "src_ip", sourceip: "src_ip", sip: "src_ip", srcaddr: "src_ip", srcaddress: "src_ip", sourceaddress: "src_ip",
    dstip: "dst_ip", dst: "dst_ip", destination: "dst_ip", addrdst: "dst_ip", destip: "dst_ip", destinationip: "dst_ip", dip: "dst_ip", dstaddr: "dst_ip", dstaddress: "dst_ip", destinationaddress: "dst_ip",
    sport: "src_port", portsrc: "src_port", srcport: "src_port", sourceport: "src_port",
    dport: "dst_port", portdst: "dst_port", dstport: "dst_port", destport: "dst_port", destinationport: "dst_port",
    direction: "dir", app: "process", application: "process", image: "process", exe: "process",
    receivetime: "time", generatedtime: "time", eventtime: "time", datetime: "time", timestamp: "time",
    protocol: "proto", ruleaction: "action", connectiondirection: "dir",
    hostname: "@host", host: "@host", rule: "@rule", rulename: "@rule", policy: "@policy", policyname: "@policy", event: "@event", eventtype: "@event",
    eff: "effective", result: "effective", enforcement: "mode", monitormode: "mode",
    platform: "@platform", os: "@platform", user: "@user", username: "@user", cmdline: "@cmdline", commandline: "@cmdline", rulegroup: "@ruleGroup", rulegroupname: "@ruleGroup",
  };
  const DERIVED = {
    time: "Time", src_ip: "Source IP", src_port: "Source port", dst_ip: "Destination IP", dst_port: "Destination port",
    action: "Action", effective: "Effective", mode: "Mode", dir: "Direction", proto: "Protocol", process: "Process",
  };
  /* Monitor vs enforced. Meaning of the flag is an interpretation, see README "Monitor mode vs enforced". */
  const DEFAULT_MONITOR = { monitor: "flag", monitorValues: "true,1,yes", inferBlock: "" };
  /* Policy mode override (toolbar): "auto" reads the monitor flag from the file, "monitor" treats every row as monitor-mode, "enforce" as enforced. */
  const POLICY_MODES = ["auto", "monitor", "enforce"];
  const DEFAULT_INFER_PATTERN = "block|deny";
  const EFFECTIVE_VALUES = ["allowed", "blocked", "would-block", "would-allow"];

  function detectRoles(headers) {
    const nh = headers.map(norm), roles = {}, used = new Set();
    for (const role of Object.keys(ROLE_ALIASES)) {
      roles[role] = "";
      for (const a of ROLE_ALIASES[role]) {
        const i = nh.findIndex((x, k) => x === a && !used.has(k));
        if (i >= 0) { roles[role] = headers[i]; used.add(i); break; }
      }
    }
    return roles;
  }
  function defaultSettings(headers) {
    return Object.assign({ roles: detectRoles(headers), srcdst: "auto", labels: Object.assign({}, DEFAULT_LABELS), naiveTz: "utc" }, DEFAULT_MONITOR);
  }
  function parseLabels(text) {
    const m = Object.create(null);
    String(text || "").split(/[,;\n]/).forEach((p) => { const i = p.indexOf("="); if (i > 0) m[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim(); });
    return m;
  }
  const SYN_ALLOW = new Set(["allow", "allowed", "permit", "permitted", "accept", "accepted", "pass", "passed"]);
  const SYN_BLOCK = new Set(["block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected", "reset", "would be blocked"]);
  function canonAction(s) {
    const l = String(s).trim().toLowerCase();
    return SYN_ALLOW.has(l) ? "allow" : SYN_BLOCK.has(l) ? "block" : l;
  }
  function canonDir(s) {
    const l = String(s).trim().toLowerCase();
    return l === "in" || l === "ingress" || l === "inbound" ? "inbound" : l === "out" || l === "egress" || l === "outbound" ? "outbound" : l;
  }
  const basename = (s) => { const m = String(s).match(/[^\\/]*$/); return m ? m[0] : s; };

  /* ------------------------------------------------------------------ view: raw + derived columns */
  function analyzeDict(dict) {
    let ne = 0, ip = 0, num = 0;
    const lim = Math.min(dict.length, 4000), step = dict.length > lim ? dict.length / lim : 1;
    for (let k = 0; k < lim; k++) {
      const s = dict[Math.floor(k * step)];
      if (!s) continue;
      ne++;
      if (/^-?\d+(\.\d+)?$/.test(s)) num++;
      else if (parseIP(s)) ip++;
    }
    return { ip: ne > 0 && ip / ne >= 0.8, num: ne > 0 && num / ne >= 0.95 };
  }
  function remap(col, n, fn) {
    const m = new Map(), dict = [], alt = [], map = new Uint32Array(col.dict.length);
    for (let k = 0; k < col.dict.length; k++) {
      const s = fn(col.dict[k]);
      let c = m.get(s);
      if (c === undefined) { c = dict.length; dict.push(s); alt.push([]); m.set(s, c); }
      alt[c].push(col.dict[k]);
      map[k] = c;
    }
    const codes = new Uint32Array(n);
    for (let i = 0; i < n; i++) codes[i] = map[col.codes[i]];
    return { dict, codes, alt };
  }
  function fromStrings(n, get) {
    const m = new Map(), dict = [], codes = new Uint32Array(n);
    for (let i = 0; i < n; i++) {
      const s = get(i);
      let c = m.get(s);
      if (c === undefined) { c = dict.length; dict.push(s); m.set(s, c); }
      codes[i] = c;
    }
    return { dict, codes, alt: null };
  }

  function view_warn(ds, msg) { if (ds.warnings && ds.warnings.indexOf(msg) < 0) ds.warnings.push(msg); }
  function buildView(ds, settings) {
    const n = ds.n, st = settings || defaultSettings(ds.headers);
    const hIdx = new Map(ds.headers.map((h, i) => [h.toLowerCase(), i]));
    const roleIdx = {};
    const autoRoles = detectRoles(ds.headers);
    for (const r of Object.keys(ROLE_ALIASES)) { const h = r in st.roles ? st.roles[r] : autoRoles[r]; /* settings saved by an older version lack newer roles */ roleIdx[r] = h && hIdx.has(h.toLowerCase()) ? hIdx.get(h.toLowerCase()) : -1; }
    const L = {
      action: parseLabels(st.labels.action), direction: parseLabels(st.labels.direction),
      protocol: parseLabels(st.labels.protocol), profile: parseLabels(st.labels.profile),
    };
    const cols = [];
    const rawCols = ds.cols.map((c, i) => {
      const a = analyzeDict(c.dict);
      const col = { id: "r" + i, name: c.name, label: c.name, kind: "dict", dict: c.dict, codes: c.codes, alt: null, derived: false, ip: a.ip, num: a.num, raw: i };
      return col;
    });
    const addAlt = (col, fn) => { col.alt = col.dict.map((s) => { const d = fn(s); return d !== s && d !== "" ? [d] : []; }); };
    const decodeWith = (map, canon) => (s) => { const v = map[String(s).trim().toLowerCase()]; return canon(v !== undefined ? v : s); };
    const idLabel = (map) => (s) => { const v = map[String(s).trim().toLowerCase()]; return v !== undefined ? v : s; };
    const decAction = decodeWith(L.action, canonAction);
    const decDir = decodeWith(L.direction, canonDir);
    const decProto = decodeWith(L.protocol, (x) => String(x).toLowerCase());
    const prof = rawCols.findIndex((c) => norm(c.name) === "networkprofile");
    if (prof >= 0) addAlt(rawCols[prof], idLabel(L.profile));
    if (roleIdx.action >= 0) addAlt(rawCols[roleIdx.action], decAction);
    if (roleIdx.direction >= 0) addAlt(rawCols[roleIdx.direction], decDir);
    if (roleIdx.protocol >= 0) addAlt(rawCols[roleIdx.protocol], decProto);

    /* derived columns (listed first so they win name lookups) */
    const mk = (name, r) => Object.assign({ id: "d_" + name, name, label: DERIVED[name], kind: "dict", derived: true, ip: false, num: false, raw: -1 }, r);
    let timeCol = null;
    if (roleIdx.time >= 0) {
      const rc = rawCols[roleIdx.time];
      const tsd = new Float64Array(rc.dict.length);
      for (let k = 0; k < tsd.length; k++) tsd[k] = parseTime(rc.dict[k], st.naiveTz);
      const ts = new Float64Array(n);
      for (let i = 0; i < n; i++) ts[i] = tsd[rc.codes[i]];
      timeCol = mk("time", { kind: "time", ts, dict: null, codes: null, alt: null, sourceCol: roleIdx.time });
      cols.push(timeCol);
    }
    const haveLR = roleIdx.localAddr >= 0 && roleIdx.remoteAddr >= 0;
    const haveSD = roleIdx.srcAddr >= 0 && roleIdx.dstAddr >= 0;
    let srcdst = st.srcdst;
    if (srcdst === "auto") srcdst = haveSD ? "explicit" : haveLR ? (roleIdx.direction >= 0 ? "direction" : "local") : "none";
    if (srcdst === "explicit" && !haveSD) srcdst = haveLR ? "local" : "none";
    if (srcdst !== "explicit" && srcdst !== "none" && !haveLR) srcdst = haveSD ? "explicit" : "none";
    const srcInfo = { mode: srcdst };
    if (srcdst === "explicit") {
      const share = (name, idx, ip) => { if (idx >= 0) { const c = rawCols[idx]; cols.push(mk(name, { dict: c.dict, codes: c.codes, alt: c.alt, ip: ip || c.ip, num: !ip && c.num, searchSkip: true })); } };
      share("src_ip", roleIdx.srcAddr, true); share("src_port", roleIdx.srcPort, false); share("dst_ip", roleIdx.dstAddr, true); share("dst_port", roleIdx.dstPort, false);
    } else if (srcdst !== "none") {
      const LA = rawCols[roleIdx.localAddr], RA = rawCols[roleIdx.remoteAddr];
      const LP = roleIdx.localPort >= 0 ? rawCols[roleIdx.localPort] : null, RP = roleIdx.remotePort >= 0 ? rawCols[roleIdx.remotePort] : null;
      let inb;
      if (srcdst === "direction" && roleIdx.direction >= 0) {
        const dc = rawCols[roleIdx.direction];
        const flag = new Uint8Array(dc.dict.length);
        for (let k = 0; k < flag.length; k++) flag[k] = decDir(dc.dict[k]) === "inbound" ? 1 : 0;
        inb = (i) => flag[dc.codes[i]] === 1;
      } else if (srcdst === "remote") inb = () => true;
      else inb = () => false;
      const g = (c, i) => (c ? c.dict[c.codes[i]] : "");
      const add = (name, flags, get) => cols.push(mk(name, Object.assign(fromStrings(n, get), flags, { searchSkip: true })));
      add("src_ip", { ip: true }, (i) => (inb(i) ? g(RA, i) : g(LA, i)));
      add("src_port", { num: true }, (i) => (inb(i) ? g(RP, i) : g(LP, i)));
      add("dst_ip", { ip: true }, (i) => (inb(i) ? g(LA, i) : g(RA, i)));
      add("dst_port", { num: true }, (i) => (inb(i) ? g(LP, i) : g(RP, i)));
    }
    if (roleIdx.action >= 0) cols.push(mk("action", remap(rawCols[roleIdx.action], n, decAction)));
    /* monitor vs enforced: the flag says whether the match came from monitor/watch mode; the action says what the rule is set to do */
    const monMode = st.monitor || DEFAULT_MONITOR.monitor;
    const monSet = new Set(String(st.monitorValues == null ? DEFAULT_MONITOR.monitorValues : st.monitorValues).split(/[,;\s]+/).map((x) => x.toLowerCase()).filter(Boolean));
    const monState = (s) => { const v = String(s).trim().toLowerCase(); if (v === "") return -1; const t = monSet.has(v); return monMode === "inverted" ? (t ? 0 : 1) : t ? 1 : 0; };
    let inferRe = null;
    if (st.inferBlock) { try { inferRe = new RegExp(st.inferBlock, "i"); } catch (e) { view_warn(ds, "The block-rule pattern is not a valid regular expression and was ignored."); } }
    const pm = POLICY_MODES.indexOf(st.policyMode) > 0 ? st.policyMode : "auto";
    const ovWord = pm === "monitor" ? "monitor" : "enforced";
    const haveMon = roleIdx.monitor >= 0 && monMode !== "ignore";
    const MC = haveMon ? rawCols[roleIdx.monitor] : null;
    const AC0 = roleIdx.action >= 0 ? rawCols[roleIdx.action] : null;
    if (pm !== "auto") {
      /* override: every row that carries an action (or every row when there is no action column) is monitor or enforced */
      if (MC) addAlt(MC, (s) => (String(s).trim() === "" ? s : ovWord));
      const hasAct = AC0 ? AC0.dict.map((s) => decAction(s) !== "") : null;
      cols.push(mk("mode", fromStrings(n, (i) => (hasAct && !hasAct[AC0.codes[i]] ? "" : ovWord))));
    } else {
      if (MC) addAlt(MC, (s) => { const m = monState(s); return m === 1 ? "monitor" : m === 0 ? "enforced" : s; });
      if (MC) cols.push(mk("mode", remap(MC, n, (s) => { const m = monState(s); return m === 1 ? "monitor" : m === 0 ? "enforced" : ""; })));
    }
    if (roleIdx.action >= 0) {
      const AC = rawCols[roleIdx.action];
      const aFlag = AC.dict.map((s) => decAction(s));
      const mFlag = pm !== "auto" ? null : MC ? MC.dict.map((s) => monState(s) === 1) : null;
      let ruleHit = null;
      if (inferRe) {
        const texts = [roleIdx.rule >= 0 ? rawCols[roleIdx.rule] : null, rawCols.find((c) => norm(c.name) === "ruledescription") || null].filter(Boolean);
        const flags = texts.map((c) => c.dict.map((s) => inferRe.test(s)));
        ruleHit = (i) => { for (let t = 0; t < texts.length; t++) if (flags[t][texts[t].codes[i]]) return true; return false; };
      }
      cols.push(mk("effective", fromStrings(n, (i) => {
        const a = aFlag[AC.codes[i]];
        if (a === "") return "";
        const mon = pm === "monitor" ? true : mFlag ? mFlag[MC.codes[i]] : false;
        if (a === "allow") return mon ? (ruleHit && ruleHit(i) ? "would-block" : "would-allow") : "allowed";
        if (a === "block") return mon ? "would-block" : "blocked";
        return a;
      })));
    }
    if (roleIdx.direction >= 0) cols.push(mk("dir", remap(rawCols[roleIdx.direction], n, decDir)));
    if (roleIdx.protocol >= 0) cols.push(mk("proto", remap(rawCols[roleIdx.protocol], n, decProto)));
    if (roleIdx.process >= 0) cols.push(mk("process", remap(rawCols[roleIdx.process], n, basename)));
    for (const c of cols) if (c.name === "process") c.searchSkip = true; /* the full path column is searched */
    for (const c of rawCols) cols.push(c);
    cols.forEach((c, i) => { c.index = i; });

    const byName = new Map(), byNorm = new Map();
    for (const c of cols) { const k = c.name.toLowerCase(); if (!byName.has(k)) byName.set(k, c); const nk = norm(c.name); if (!byNorm.has(nk)) byNorm.set(nk, c); }
    const roleCols = {};
    for (const r of Object.keys(roleIdx)) roleCols[r] = roleIdx[r] >= 0 ? rawCols[roleIdx[r]] : null;
    const view = {
      n, cols, byName, byNorm, roleCols, settings: st, srcInfo, timeCol, rawCols,
      headers: ds.headers, warnings: ds.warnings, delimiter: ds.delimiter,
      findCol(name) {
        const l = String(name).toLowerCase();
        let c = byName.get(l);
        if (c) return c;
        const nk = norm(l), a = FIELD_ALIASES[nk];
        if (a) {
          if (a[0] === "@") { const rc = roleCols[a.slice(1)]; if (rc) return rc; }
          else if (byName.has(a)) return byName.get(a);
        }
        return byNorm.get(nk) || null;
      },
      fieldNames() {
        const out = new Set();
        for (const c of cols) out.add(c.name);
        for (const k of Object.keys(DERIVED)) if (byName.has(k)) out.add(k);
        return Array.from(out);
      },
    };
    return view;
  }

  /* ------------------------------------------------------------------ filter language */
  class FilterError extends Error {
    constructor(message, pos, end) { super(message); this.pos = pos == null ? 0 : pos; this.end = end == null ? this.pos + 1 : end; }
  }
  const OP_WORDS = {
    eq: "eq", neq: "neq", ne: "neq", contains: "contains", ncontains: "!contains", notcontains: "!contains", startswith: "startswith", endswith: "endswith",
    in: "in", nin: "notin", notin: "notin", gt: "gt", lt: "lt", geq: "geq", leq: "leq", gte: "geq", lte: "leq", ge: "geq", le: "leq",
    matches: "matches", regex: "matches", re: "matches", like: "contains",
  };
  const OP_SYMS = { "=": "eq", "==": "eq", "!=": "neq", "<>": "neq", ">": "gt", "<": "lt", ">=": "geq", "<=": "leq" };
  const OPS_LIST = ["eq", "neq", "contains", "!contains", "startswith", "endswith", "in", "notin", "gt", "lt", "geq", "leq", "matches"];

  function tokenize(src) {
    const toks = [];
    let i = 0;
    const n = src.length;
    while (i < n) {
      const c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === "(" || c === ")" || c === ",") { toks.push({ t: c, v: c, pos: i, end: i + 1 }); i++; continue; }
      if (c === '"' || c === "'") {
        let j = i + 1, v = "";
        for (;;) {
          if (j >= n) throw new FilterError("Missing closing " + c + " quote", i, n);
          if (src[j] === c) { if (src[j + 1] === c) { v += c; j += 2; continue; } break; }
          v += src[j++];
        }
        toks.push({ t: "str", v, pos: i, end: j + 1 }); i = j + 1; continue;
      }
      const two = src.substr(i, 2);
      if (two === "&&") { toks.push({ t: "word", v: "and", kw: true, pos: i, end: i + 2 }); i += 2; continue; }
      if (two === "||") { toks.push({ t: "word", v: "or", kw: true, pos: i, end: i + 2 }); i += 2; continue; }
      if (OP_SYMS[two]) { toks.push({ t: "op", v: OP_SYMS[two], pos: i, end: i + 2 }); i += 2; continue; }
      if (OP_SYMS[c]) { toks.push({ t: "op", v: OP_SYMS[c], pos: i, end: i + 1 }); i++; continue; }
      if (c === "!") { toks.push({ t: "word", v: "not", kw: true, pos: i, end: i + 1, bang: true }); i++; continue; }
      let j = i;
      while (j < n && !/[\s(),"'=<>!]/.test(src[j])) j++;
      if (j === i) j = i + 1;
      toks.push({ t: "word", v: src.slice(i, j), pos: i, end: j }); i = j;
    }
    return toks;
  }

  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    if (!m) return n; if (!n) return m;
    let prev = Array.from({ length: n + 1 }, (_, i) => i);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
    return prev[n];
  }
  function didYouMean(view, name) {
    const l = name.toLowerCase();
    let best = null, bd = 99;
    const fields = view.fieldNames(), cands = fields.concat(Object.keys(FIELD_ALIASES));
    for (const c of cands) { const d = levenshtein(l, c.toLowerCase()); if (d < bd) { bd = d; best = c; } }
    if (bd > Math.max(1, Math.floor(l.length / 3))) return null;
    if (!fields.includes(best) && FIELD_ALIASES[best]) { const a = FIELD_ALIASES[best]; const c = a[0] === "@" ? view.roleCols[a.slice(1)] : view.byName.get(a); return c ? c.name : best; }
    return best;
  }

  /* grammar: or := and ("or" and)*; and := not (("and")? not)*; not := ("not"|"!") not | primary; primary := "(" or ")" | cond | text */
  function parseFilter(src, view) {
    const toks = tokenize(src);
    let p = 0;
    const peek = (k) => toks[p + (k || 0)];
    const isKw = (t, w) => t && t.t === "word" && !t.quoted && t.v.toLowerCase() === w;
    const isOpTok = (t) => t && (t.t === "op" || (t.t === "word" && OP_WORDS[t.v.toLowerCase()] !== undefined));
    function parseOr() {
      let l = parseAnd();
      while (isKw(peek(), "or")) { p++; const r = parseAnd(); l = { type: "or", a: l, b: r }; }
      return l;
    }
    function startsOperand(t) { return t && !(t.t === ")" || t.t === "," || isKw(t, "or")); }
    function parseAnd() {
      let l = parseNot();
      for (;;) {
        const t = peek();
        if (isKw(t, "and")) { p++; const r = parseNot(); l = { type: "and", a: l, b: r }; }
        else if (startsOperand(t) && t.t !== "op") { const r = parseNot(); l = { type: "and", a: l, b: r }; } /* implicit AND */
        else break;
      }
      return l;
    }
    function parseNot() {
      const t = peek();
      if (isKw(t, "not")) {
        p++;
        if (!peek()) throw new FilterError("Expected something after not", t.pos, t.end);
        return { type: "not", a: parseNot() };
      }
      return parsePrimary();
    }
    function parsePrimary() {
      const t = peek();
      if (!t) throw new FilterError("Unexpected end of filter", src.length, src.length + 1);
      if (t.t === "(") {
        p++;
        const e = parseOr();
        const c = peek();
        if (!c || c.t !== ")") throw new FilterError("Missing closing parenthesis for the one opened here", t.pos, t.end);
        p++;
        return e;
      }
      if (t.t === ")") throw new FilterError("Unexpected )", t.pos, t.end);
      if (t.t === "," ) throw new FilterError("Unexpected comma", t.pos, t.end);
      if (t.t === "op") throw new FilterError("Operator with no field in front of it", t.pos, t.end);
      /* condition if next token is an operator (or "not"/"!" + operator word) */
      if ((t.t === "word" && !t.kw) || t.t === "str") {
        let n1 = peek(1), neg = false, opTok = null, skip = 1;
        if (n1 && isKw(n1, "not") && isOpTok(peek(2)) && peek(2).t === "word") { neg = true; opTok = peek(2); skip = 2; }
        else if (n1 && n1.t === "word" && n1.bang === undefined && isOpTok(n1)) opTok = n1;
        else if (n1 && n1.t === "op") opTok = n1;
        else if (n1 && n1.kw && n1.bang && isOpTok(peek(2)) && peek(2).t === "word") { neg = true; opTok = peek(2); skip = 2; }
        if (opTok) {
          const col = view.findCol(t.v);
          if (!col) {
            const dm = didYouMean(view, t.v);
            throw new FilterError("Unknown field '" + t.v + "'" + (dm ? ". Did you mean '" + dm + "'?" : ". Press Ctrl+Space or start typing for the field list."), t.pos, t.end);
          }
          let op = opTok.t === "op" ? opTok.v : OP_WORDS[opTok.v.toLowerCase()];
          p += skip + 1;
          if (neg) op = op === "eq" ? "neq" : op === "in" ? "notin" : op === "contains" ? "!contains" : op === "neq" ? "eq" : op === "notin" ? "in" : op === "!contains" ? "contains" : null;
          if (!op) throw new FilterError("'not' cannot be combined with this operator", opTok.pos, opTok.end);
          const vals = [];
          const isList = op === "in" || op === "notin";
          const getVal = () => {
            const v = peek();
            if (!v || v.t === ")" || v.t === "," || v.t === "op") throw new FilterError("Expected a value after '" + (opTok.v) + "'", v ? v.pos : src.length, v ? v.end : src.length + 1);
            p++;
            return { v: v.v, pos: v.pos, end: v.end, quoted: v.t === "str" };
          };
          if (isList) {
            if (peek() && peek().t === "(") {
              const lp = peek(); p++;
              for (;;) {
                const c = peek();
                if (!c) throw new FilterError("Missing closing parenthesis for the value list", lp.pos, lp.end);
                if (c.t === ")") { p++; break; }
                if (c.t === ",") { p++; continue; }
                vals.push(getVal());
              }
              if (!vals.length) throw new FilterError("Empty value list", lp.pos, lp.end + 1);
            } else {
              vals.push(getVal());
              while (peek() && peek().t === ",") { p++; vals.push(getVal()); }
            }
          } else {
            vals.push(getVal());
            if (op === "contains" || op === "!contains" || op === "eq" || op === "neq") {
              /* allow "eq a,b" as shorthand for "in a,b" */
              if (peek() && peek().t === ",") {
                while (peek() && peek().t === ",") { p++; vals.push(getVal()); }
                op = op === "eq" ? "in" : op === "neq" ? "notin" : op;
              }
            }
          }
          const node = { type: "cond", field: col.name, col, op, vals, pos: t.pos, end: vals[vals.length - 1].end };
          validateCond(node);
          return node;
        }
      }
      if (t.t === "word" && (t.v.toLowerCase() === "and" || t.v.toLowerCase() === "or")) throw new FilterError("'" + t.v + "' needs a condition on both sides", t.pos, t.end);
      p++;
      return { type: "text", v: t.v, pos: t.pos, end: t.end };
    }
    if (!toks.length) return null;
    const ast = parseOr();
    if (p < toks.length) {
      const t = toks[p];
      throw new FilterError(t.t === ")" ? "Unexpected closing parenthesis" : "Unexpected '" + t.v + "'", t.pos, t.end);
    }
    return ast;
  }

  /* value helpers per column type */
  function timeValue(v, naive) {
    const s = v.v.trim();
    const t = parseTime(s, naive);
    if (isNaN(t)) throw new FilterError("'" + s + "' is not a date/time. Use YYYY-MM-DD, YYYY-MM-DD HH:MM[:SS], or an ISO time with Z.", v.pos, v.end);
    let span = 1000;
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) span = 86400000;
    else if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}$/.test(s)) span = 60000;
    return { t, span };
  }
  function validateCond(node) {
    if (node.op === "matches") for (const v of node.vals) { try { new RegExp(v.v, "i"); } catch (e) { throw new FilterError("Invalid regular expression: " + e.message, v.pos, v.end); } }
    if (node.col.kind === "time" && !["contains", "!contains", "matches", "startswith", "endswith"].includes(node.op)) for (const v of node.vals) timeValue(v, "utc");
    if (["gt", "lt", "geq", "leq"].includes(node.op) && node.vals.length !== 1) throw new FilterError("This operator takes one value", node.pos, node.end);
  }

  function ipMatcher(v) {
    const c = parseCIDR(v);
    if (!c) return null;
    return (s) => { const ip = parseIP(s); return !!ip && ip.f === c.f && ip.v >= c.lo && ip.v <= c.hi; };
  }
  function eqMatcher(col, v, field) {
    const raw = v.v;
    if (raw === "") return (s) => s === "";
    if (col.ip) { const m = ipMatcher(raw); if (m) return m; }
    if (col.num && /^-?\d+(\.\d+)?$/.test(raw)) { const x = Number(raw); return (s) => s !== "" && Number(s) === x; }
    if (field === "action") { const x = canonAction(raw); return (s) => canonAction(s) === x; }
    if (field === "dir") { const x = canonDir(raw); return (s) => canonDir(s) === x; }
    const l = raw.toLowerCase();
    return (s) => s.toLowerCase() === l;
  }
  function cmpMatcher(col, v, op) {
    const raw = v.v;
    let fn;
    if (col.ip && parseIP(raw)) {
      const t = parseIP(raw);
      fn = (s) => { const ip = parseIP(s); if (!ip || ip.f !== t.f) return null; return ip.v < t.v ? -1 : ip.v > t.v ? 1 : 0; };
    } else if ((col.num || /^-?\d+(\.\d+)?$/.test(raw)) && /^-?\d+(\.\d+)?$/.test(raw)) {
      const x = Number(raw);
      fn = (s) => (s === "" || isNaN(Number(s)) ? null : Number(s) - x);
    } else { const l = raw.toLowerCase(); fn = (s) => { const q = s.toLowerCase(); return q < l ? -1 : q > l ? 1 : 0; }; }
    return (s) => { const c = fn(s); if (c === null) return false; return op === "gt" ? c > 0 : op === "lt" ? c < 0 : op === "geq" ? c >= 0 : c <= 0; };
  }
  function makeDictTest(node) {
    const { col, op, vals } = node;
    const field = col.name;
    let t;
    if (op === "eq" || op === "neq" || op === "in" || op === "notin") {
      const ms = vals.map((v) => eqMatcher(col, v, field));
      t = (s) => { for (const m of ms) if (m(s)) return true; return false; };
      if (op === "neq" || op === "notin") { const pos = t; t = (s) => !pos(s); /* negated below with alt handling */ return { fn: pos, negate: true }; }
    } else if (op === "contains" || op === "!contains") {
      const ls = vals.map((v) => v.v.toLowerCase());
      t = (s) => { const l = s.toLowerCase(); for (const x of ls) if (l.indexOf(x) >= 0) return true; return false; };
      if (op === "!contains") return { fn: t, negate: true };
    } else if (op === "startswith") {
      const ls = vals.map((v) => v.v.toLowerCase());
      t = (s) => { const l = s.toLowerCase(); for (const x of ls) if (l.startsWith(x)) return true; return false; };
    } else if (op === "endswith") {
      const ls = vals.map((v) => v.v.toLowerCase());
      t = (s) => { const l = s.toLowerCase(); for (const x of ls) if (l.endsWith(x)) return true; return false; };
    } else if (op === "matches") {
      const rs = vals.map((v) => new RegExp(v.v, "i"));
      t = (s) => { for (const r of rs) if (r.test(s)) return true; return false; };
    } else if (op === "gt" || op === "lt" || op === "geq" || op === "leq") t = cmpMatcher(col, vals[0], op);
    else throw new FilterError("Unknown operator " + op, node.pos, node.end);
    return { fn: t, negate: false };
  }
  function condMask(node, view, ctx) {
    const col = node.col, n = view.n, out = new Uint8Array(n);
    if (col.kind === "time") {
      const naive = ctx.tz;
      const ts = col.ts, op = node.op;
      if (op === "contains" || op === "!contains" || op === "startswith" || op === "endswith" || op === "matches") {
        const f = makeDictTest(node);
        for (let i = 0; i < n; i++) { const s = fmtTime(ts[i], ctx.tz); const r = f.fn(s); out[i] = (f.negate ? !r : r) ? 1 : 0; }
        return out;
      }
      const tv = node.vals.map((v) => timeValue(v, naive));
      const inRange = (x) => { for (const v of tv) if (x >= v.t && x < v.t + v.span) return true; return false; };
      for (let i = 0; i < n; i++) {
        const x = ts[i];
        if (x !== x) { out[i] = op === "neq" || op === "notin" ? 1 : 0; continue; }
        let r;
        if (op === "eq" || op === "in") r = inRange(x);
        else if (op === "neq" || op === "notin") r = !inRange(x);
        else if (op === "gt") r = x >= tv[0].t + tv[0].span;
        else if (op === "lt") r = x < tv[0].t;
        else if (op === "geq") r = x >= tv[0].t;
        else r = x < tv[0].t + tv[0].span;
        out[i] = r ? 1 : 0;
      }
      return out;
    }
    const f = makeDictTest(node);
    const tt = new Uint8Array(col.dict.length);
    for (let k = 0; k < tt.length; k++) {
      let r = f.fn(col.dict[k]);
      if (!r && col.alt && col.alt[k]) for (const a of col.alt[k]) if (f.fn(a)) { r = true; break; }
      tt[k] = (f.negate ? !r : r) ? 1 : 0;
    }
    const codes = col.codes;
    for (let i = 0; i < n; i++) out[i] = tt[codes[i]];
    return out;
  }

  /* free-text search over all (non-derived-duplicate) columns, case-insensitive substring */
  function lowerDict(col) {
    if (!col._lower) { col._lower = col.dict.map((s) => s.toLowerCase()); if (col.alt) col._altLower = col.alt.map((a) => (a || []).map((x) => x.toLowerCase())); }
    return col._lower;
  }
  function textMask(view, term) {
    const t = term.toLowerCase(), n = view.n, out = new Uint8Array(n);
    for (const col of view.cols) {
      if (col.kind !== "dict" || col.searchSkip) continue;
      const low = lowerDict(col);
      const tt = new Uint8Array(low.length);
      let any = false;
      for (let k = 0; k < low.length; k++) {
        let hit = low[k].indexOf(t) >= 0;
        if (!hit && col._altLower && col._altLower[k]) for (const a of col._altLower[k]) if (a.indexOf(t) >= 0) { hit = true; break; }
        if (hit) { tt[k] = 1; any = true; }
      }
      if (!any) continue;
      const codes = col.codes;
      for (let i = 0; i < n; i++) if (tt[codes[i]]) out[i] = 1;
    }
    return out;
  }
  function splitTerms(q) {
    const out = [], re = /"([^"]*)"|(\S+)/g;
    let m;
    while ((m = re.exec(q || ""))) { const v = m[1] !== undefined ? m[1] : m[2]; if (v) out.push(v); }
    return out;
  }
  function quickMask(view, q) {
    const terms = splitTerms(q);
    if (!terms.length) return null;
    let acc = null;
    for (const t of terms) {
      const neg = t.length > 1 && t[0] === "-" ;
      const m = textMask(view, neg ? t.slice(1) : t);
      if (neg) for (let i = 0; i < m.length; i++) m[i] = m[i] ? 0 : 1;
      if (!acc) acc = m; else for (let i = 0; i < acc.length; i++) acc[i] &= m[i];
    }
    return acc;
  }
  function evalAst(node, view, ctx) {
    ctx = ctx || { tz: "utc" };
    switch (node.type) {
      case "cond": return condMask(node, view, ctx);
      case "text": return textMask(view, node.v);
      case "not": { const m = evalAst(node.a, view, ctx); for (let i = 0; i < m.length; i++) m[i] = m[i] ? 0 : 1; return m; }
      case "and": { const a = evalAst(node.a, view, ctx), b = evalAst(node.b, view, ctx); for (let i = 0; i < a.length; i++) a[i] &= b[i]; return a; }
      case "or": { const a = evalAst(node.a, view, ctx), b = evalAst(node.b, view, ctx); for (let i = 0; i < a.length; i++) a[i] |= b[i]; return a; }
    }
    throw new Error("bad node");
  }

  /* ------------------------------------------------------------------ sorting, counting, export */
  function dictRank(col) {
    if (col._rank) return col._rank;
    const d = col.dict, idx = Array.from({ length: d.length }, (_, i) => i);
    let keyf;
    if (col.ip) { const keys = d.map((s) => parseIP(s)); keyf = (a, b) => { const x = keys[a], y = keys[b]; if (!x || !y) return x ? -1 : y ? 1 : d[a] < d[b] ? -1 : d[a] > d[b] ? 1 : 0; if (x.f !== y.f) return x.f - y.f; return x.v < y.v ? -1 : x.v > y.v ? 1 : 0; }; }
    else if (col.num) { const keys = d.map((s) => (s === "" || isNaN(Number(s)) ? Infinity : Number(s))); keyf = (a, b) => (keys[a] === keys[b] ? (d[a] < d[b] ? -1 : d[a] > d[b] ? 1 : 0) : keys[a] < keys[b] ? -1 : 1); }
    else { const lo = d.map((s) => s.toLowerCase()); keyf = (a, b) => (lo[a] < lo[b] ? -1 : lo[a] > lo[b] ? 1 : 0); }
    idx.sort(keyf);
    const rank = new Uint32Array(d.length);
    let r = 0;
    for (let k = 0; k < idx.length; k++) { if (k > 0 && keyf(idx[k - 1], idx[k]) !== 0) r = k; rank[idx[k]] = r; }
    col._rank = rank;
    return rank;
  }
  function sortOrder(view, col, dir) {
    const n = view.n, order = new Uint32Array(n);
    for (let i = 0; i < n; i++) order[i] = i;
    if (!col) return order;
    const sgn = dir === "desc" ? -1 : 1;
    if (col.kind === "time") {
      const ts = col.ts;
      order.sort((a, b) => { const x = ts[a], y = ts[b]; if (x !== x) return y !== y ? a - b : 1; if (y !== y) return -1; return x === y ? a - b : sgn * (x < y ? -1 : 1); });
    } else {
      const rank = dictRank(col), codes = col.codes;
      order.sort((a, b) => { const x = rank[codes[a]], y = rank[codes[b]]; return x === y ? a - b : sgn * (x < y ? -1 : 1); });
    }
    return order;
  }
  function cellText(view, col, i, tz) {
    if (col.kind === "time") return fmtTime(col.ts[i], tz);
    return col.dict[col.codes[i]];
  }
  function topCounts(view, col, idx, k) {
    if (col.kind !== "dict") return [];
    const counts = new Uint32Array(col.dict.length), codes = col.codes;
    for (let j = 0; j < idx.length; j++) counts[codes[idx[j]]]++;
    const arr = [];
    for (let c = 0; c < counts.length; c++) if (counts[c]) arr.push([c, counts[c]]);
    arr.sort((a, b) => b[1] - a[1] || (col.dict[a[0]] < col.dict[b[0]] ? -1 : 1));
    return arr.slice(0, k).map(([c, v]) => ({ value: col.dict[c], count: v }));
  }
  function csvField(s, protect) {
    s = String(s);
    if (protect && /^[=+@\t\r]/.test(s)) s = "'" + s;
    else if (protect && /^-/.test(s) && !/^-\d+(\.\d+)?$/.test(s)) s = "'" + s;
    return /[",\r\n]|^\s|\s$/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  /* Returns an array of string chunks (so large exports never build one huge string). */
  function exportCsv(view, idx, colList, opts) {
    opts = opts || {};
    const chunks = [], protect = !!opts.protect;
    chunks.push(colList.map((c) => csvField(c.kind === "time" ? "time_utc" : c.name, false)).join(",") + "\r\n");
    let buf = [];
    for (let j = 0; j < idx.length; j++) {
      const i = idx[j];
      buf.push(colList.map((c) => csvField(c.kind === "time" ? fmtIso(c.ts[i]) : c.dict[c.codes[i]], protect)).join(",") + "\r\n");
      if (buf.length >= 5000) { chunks.push(buf.join("")); buf = []; }
    }
    if (buf.length) chunks.push(buf.join(""));
    return chunks;
  }

  return {
    parseCsvText, createCsvParser, createDataset, parseRecords, detectDelimiter,
    parseIP, parseCIDR, parseTime, fmtTime, fmtIso,
    detectRoles, defaultSettings, buildView, parseLabels, canonAction, canonDir, basename, norm,
    ROLE_ALIASES, ROLE_LABELS, DEFAULT_LABELS, DEFAULT_MONITOR, POLICY_MODES, DEFAULT_INFER_PATTERN, EFFECTIVE_VALUES, DERIVED, OPS_LIST, FIELD_ALIASES,
    tokenize, parseFilter, evalAst, quickMask, textMask, splitTerms, FilterError,
    sortOrder, cellText, topCounts, exportCsv, csvField, dictRank,
  };
});
