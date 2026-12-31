// Optional official AWS Architecture Icons. The user downloads the Asset Package from
// https://aws.amazon.com/architecture/icons/ and selects the zip. SVGs are read locally only
// (no network) and remembered in IndexedDB. Nothing from the package is bundled with this tool.
(function (root) {
  const DB = "aws-account-mapper-icons", STORE = "packs", KEY = "official";
  let icons = {}; // slot -> svg text
  let listeners = [];

  // slot -> patterns, most specific first. Matched against the file name.
  const SLOTS = [
    ["tgwatt", [/transit[-_ ]?gateway[-_ ]?attachment/i]],
    ["tgw", [/transit[-_ ]?gateway/i]],
    ["gwlbe", [/gateway[-_ ]?load[-_ ]?balancer[-_ ]?endpoint/i]],
    ["gwlb", [/gateway[-_ ]?load[-_ ]?balancer/i]],
    ["alb", [/application[-_ ]?load[-_ ]?balancer/i]],
    ["nlb", [/network[-_ ]?load[-_ ]?balancer/i]],
    ["elb", [/elastic[-_ ]?load[-_ ]?balancing/i]],
    ["igw", [/internet[-_ ]?gateway/i]],
    ["nat", [/nat[-_ ]?gateway/i]],
    ["vpce", [/privatelink/i, /vpc[-_ ]?endpoint/i, /endpoints?_48/i]],
    ["dx", [/direct[-_ ]?connect/i]],
    ["vpn", [/site[-_ ]?to[-_ ]?site[-_ ]?vpn/i, /vpn[-_ ]?gateway/i]],
    ["cgw", [/customer[-_ ]?gateway/i]],
    ["vgw", [/vpn[-_ ]?gateway/i]],
    ["resolver", [/route[-_ ]?53[-_ ]?resolver/i, /route[-_ ]?53/i]],
    ["nfw", [/network[-_ ]?firewall/i]],
    ["ec2", [/amazon[-_ ]?ec2_64/i, /amazon[-_ ]?ec2_48/i, /amazon[-_ ]?ec2/i]],
    ["subnet", [/subnet/i]],
    ["vpc", [/virtual[-_ ]?private[-_ ]?cloud/i, /amazon[-_ ]?vpc_64/i]],
    ["onprem", [/corporate[-_ ]?data[-_ ]?center/i]],
    ["internet", [/internet[-_ ]?alt/i, /_internet/i]],
  ];
  // glyph kinds used by topology-diagram.js -> slot
  const KIND_SLOT = { vpc: "vpc", tgw: "tgw", dx: "dx", dxgw: "dx", nat: "nat", igw: "igw", vpce: "vpce", gwlbe: "gwlbe", ec2: "ec2", inst: "ec2", nfw: "nfw", fw: "nfw", alb: "alb", nlb: "nlb", gwlb: "gwlb", clb: "elb", lb: "elb", vpn: "vpn", vgw: "vgw", cgw: "cgw", onprem: "onprem", dc: "onprem", internet: "internet", resolver: "resolver", tgwatt: "tgwatt", subnet: "subnet", account: null, region: null };

  function openDb() {
    return new Promise((resolve, reject) => {
      if (!root.indexedDB) return reject(new Error("IndexedDB unavailable"));
      const req = root.indexedDB.open(DB, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbPut(value) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put(value, KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
  async function idbGet() {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readonly");
      const rq = tx.objectStore(STORE).get(KEY);
      rq.onsuccess = () => resolve(rq.result || null);
      rq.onerror = () => reject(rq.error);
    });
  }
  async function idbDelete() {
    const db = await openDb();
    return new Promise((resolve) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).delete(KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }

  function sanitize(svg) {
    // Drop scripts and external references; the icon is used as an <image>.
    return String(svg).replace(/<script[\s\S]*?<\/script>/gi, "").replace(/\son\w+="[^"]*"/gi, "");
  }
  function score(name) {
    // Prefer 64px architecture service icons, then 48px resource icons, light variants.
    let s = 0;
    if (/_64\.svg$/i.test(name)) s += 4;
    if (/Arch_/i.test(name)) s += 3;
    if (/_Dark/i.test(name)) s -= 5;
    if (/Squid|IoT|Light_/i.test(name)) s -= 1;
    return s;
  }
  function mapFiles(files) {
    const out = {};
    const best = {};
    for (const f of files) {
      const base = f.name.split("/").pop();
      if (!/\.svg$/i.test(base) || !/<svg[\s>]/i.test(f.text)) continue;
      for (const [slot, pats] of SLOTS) {
        if (out[slot] && best[slot] >= 100) continue;
        const idx = pats.findIndex((p) => p.test(base));
        if (idx < 0) continue;
        const sc = score(base) - idx * 2;
        if (best[slot] === undefined || sc > best[slot]) { best[slot] = sc; out[slot] = sanitize(f.text); }
        break;
      }
    }
    if (out.elb) { for (const s of ["alb", "nlb"]) if (!out[s]) out[s] = out.elb; }
    if (!out.gwlbe && out.vpce) out.gwlbe = out.vpce;
    return out;
  }

  async function loadZip(arrayBuffer) {
    const files = await root.MapperZip.unzipEntries(arrayBuffer, (n) => /\.svg$/i.test(n));
    const mapped = mapFiles(files);
    if (!Object.keys(mapped).length) throw new Error("No AWS icon SVG files were recognized in this zip. Select the AWS Architecture Icons Asset Package zip.");
    icons = mapped;
    try { await idbPut(mapped); } catch (e) { /* not persisted */ }
    listeners.forEach((fn) => fn());
    return Object.keys(mapped).sort();
  }
  async function restore() {
    try {
      const saved = await idbGet();
      if (saved && Object.keys(saved).length) { icons = saved; listeners.forEach((fn) => fn()); return Object.keys(saved).sort(); }
    } catch (e) { /* ignore */ }
    return [];
  }
  async function clear() {
    icons = {};
    await idbDelete();
    listeners.forEach((fn) => fn());
  }
  function dataUrl(slot) {
    const svg = icons[slot];
    if (!svg) return null;
    return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
  }
  function forKind(kind) {
    const slot = KIND_SLOT[kind] === undefined ? kind : KIND_SLOT[kind];
    return slot ? dataUrl(slot) : null;
  }
  function onChange(fn) { listeners.push(fn); }
  function loaded() { return Object.keys(icons).sort(); }

  root.MapperIconPack = { loadZip, restore, clear, forKind, onChange, loaded, mapFiles };
})(window);
