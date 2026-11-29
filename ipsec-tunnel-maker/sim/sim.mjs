#!/usr/bin/env node
// Cloud tunnel simulation (Linux, root): one network namespace for the on-prem device and one per cloud tunnel endpoint,
// strongSwan (swanctl/charon, XFRM interfaces = route-based) for IPsec and FRR bgpd for BGP.
//
// What it proves: the on-prem crypto, addressing, BGP ASNs/neighbors and redundancy the tool renders interoperate with
// a responder configured from the tool's *cloud-side* output (proposals parsed back out of the rendered aws/az/gcloud/
// oci/ibmcloud/Panorama commands, or Zscaler's documented fixed set) - IKE/ESP negotiate, BGP establishes on every tunnel,
// traffic flows, ECMP or floating static routes behave, and traffic survives losing the first tunnel.
// What it does not prove: the real vendor CLIs or the real cloud services (strongSwan + FRR stand in for both).
//
// Usage: sudo node sim/sim.mjs [scenario...]   (scenarios: the cloud-* samples x {best-practice, fips}; default all)
import { execSync, spawn } from "node:child_process";
import { mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const ITM = require("../src/core.js"), SAMPLES = require("../src/samples.js");
const ROOT = "/tmp/itmcs-sim";
const sh = (c, opt = {}) => { try { return execSync(c, { stdio: "pipe", encoding: "utf8", timeout: 20000, ...opt }); } catch (e) { if (opt.soft) return (e.stdout || "") + (e.stderr || ""); throw new Error(`${c}\n${e.stdout}${e.stderr}`); } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ipOnly = (s) => String(s).split("/")[0];

// ---- vocabularies -> strongSwan
const SW_ENC = { "aes-256-gcm": "aes256gcm16", "aes-128-gcm": "aes128gcm16", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128",
  "AES256-GCM-16": "aes256gcm16", "AES128-GCM-16": "aes128gcm16", AES256: "aes256", AES128: "aes128", GCMAES256: "aes256gcm16", GCMAES128: "aes128gcm16",
  "AES-GCM-16-256": "aes256gcm16", "AES-GCM-16-128": "aes128gcm16", "AES-CBC-256": "aes256", "AES-CBC-128": "aes128", AES_256_GCM: "aes256gcm16", AES_128_GCM: "aes128gcm16",
  AES_256_CBC: "aes256", AES_128_CBC: "aes128", aes256gcm16: "aes256gcm16", aes128gcm16: "aes128gcm16", aes256: "aes256", aes128: "aes128", "AES-256": "aes256", "AES-128": "aes128", "AES-256-GCM": "aes256gcm16" };
const SW_INT = { sha256: "sha256", sha384: "sha384", sha512: "sha512", "SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512", SHA256: "sha256", SHA384: "sha384",
  "HMAC-SHA2-256-128": "sha256", "HMAC-SHA2-384-192": "sha384", "HMAC-SHA2-512-256": "sha512", SHA2_256: "sha256", SHA2_384: "sha384", HMAC_SHA2_256_128: "sha256", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" };
const SW_PRF = { "PRF-HMAC-SHA2-256": "prfsha256", "PRF-HMAC-SHA2-384": "prfsha384", "PRF-HMAC-SHA2-512": "prfsha512" };
const SW_DH = { 14: "modp2048", 15: "modp3072", 16: "modp4096", 19: "ecp256", 20: "ecp384", 21: "ecp521", 24: "modp2048s256", 31: "curve25519", 2: "modp1024", 5: "modp1536" };
const dhNum = (x) => ({ ECP384: 20, ECP256: 19, DHGroup24: 24, PFS24: 24, DHGroup14: 14, DHGroup2048: 14, PFS2048: 14, PFS14: 14 })[x] || +String(x).replace(/\D+/g, "");
const aead = (e) => /gcm/.test(e);
function prop(enc, integ, dh, prf) { return aead(enc) ? [enc, prf || ("prf" + integ), dh].join("-") : [enc, integ, dh].join("-"); }
function espProp(enc, integ, dh) { return aead(enc) ? `${enc}-${dh}` : `${enc}-${integ}-${dh}`; }

// ---- the cloud side as configured by the tool's cloud output
function cloudCrypto(P, cloudOut) {
  // Negative control: NEGATIVE=1 leaves the cloud on its default crypto (AWS: the console defaults; Prisma: Others-IKE-Crypto-Default)
  // instead of the tool's output, so the on-prem profile must fail to negotiate.
  if (process.env.NEGATIVE) return P.cs.provider === "prisma" ? { ikeProps: "aes128-sha1-modp1024", espProps: "aes128-sha1-modp1024", life: { ike: 28800, esp: 3600 }, from: "Prisma default (negative control)" }
    : { ikeProps: "aes128-sha1-modp1024", espProps: "aes128-sha1-modp1024", life: { ike: 28800, esp: 3600 }, from: "provider default (negative control)" };
  const cli = cloudOut.cli, prov = P.cs.provider, e = P.eff;
  const pick = (re) => { const m = cli.match(re); return m ? m[1] : null; };
  let ike, esp, life = { ike: e.ike.life, esp: e.esp.life };
  if (prov === "aws") {
    const o = JSON.parse(pick(/--options '([^']+)'/)).TunnelOptions[0];
    const v = (k) => o[k][0].Value;
    ike = { enc: SW_ENC[v("Phase1EncryptionAlgorithms")], integ: SW_INT[v("Phase1IntegrityAlgorithms")], dh: SW_DH[v("Phase1DHGroupNumbers")] };
    esp = { enc: SW_ENC[v("Phase2EncryptionAlgorithms")], integ: SW_INT[v("Phase2IntegrityAlgorithms")], dh: SW_DH[v("Phase2DHGroupNumbers")] };
    life = { ike: o.Phase1LifetimeSeconds, esp: o.Phase2LifetimeSeconds };
  } else if (prov === "azure") {
    const f = (n) => pick(new RegExp(`--${n} (\\S+)`));
    ike = { enc: SW_ENC[f("ike-encryption")], integ: SW_INT[f("ike-integrity")], dh: SW_DH[dhNum(f("dh-group"))] };
    esp = { enc: SW_ENC[f("ipsec-encryption")], integ: SW_INT[f("ipsec-integrity")] || "sha256", dh: SW_DH[dhNum(f("pfs-group"))] };
    life = { ike: 28800, esp: +f("sa-lifetime") };
  } else if (prov === "gcp") {
    const f = (n) => pick(new RegExp(`--${n}=(\\S+)`));
    ike = { enc: SW_ENC[f("phase1-encryption")], integ: SW_INT[f("phase1-integrity")] || "sha384", prf: SW_PRF[f("phase1-prf")], dh: SW_DH[dhNum(f("phase1-dh"))] };
    esp = { enc: SW_ENC[f("phase2-encryption")], integ: SW_INT[f("phase2-integrity")] || "sha256", dh: SW_DH[dhNum(f("phase2-pfs"))] };
    life = { ike: 36000, esp: 10800 };
  } else if (prov === "oci") {
    const t = JSON.parse(pick(/--tunnel-configuration '([^']+)'/))[0];
    ike = { enc: SW_ENC[t.phaseOneConfig.encryptionAlgorithm], integ: SW_INT[t.phaseOneConfig.authenticationAlgorithm], dh: SW_DH[dhNum(t.phaseOneConfig.diffieHelmanGroup)] };
    esp = { enc: SW_ENC[t.phaseTwoConfig.encryptionAlgorithm], integ: SW_INT[t.phaseTwoConfig.authenticationAlgorithm] || "sha256", dh: SW_DH[dhNum(t.phaseTwoConfig.pfsDhGroup)] };
    life = { ike: t.phaseOneConfig.lifetimeInSeconds, esp: t.phaseTwoConfig.lifetimeInSeconds };
  } else if (prov === "ibm") {
    const a = cli.match(/ike-policy-create \S+ (\S+) (\d+) (\S+) 2 --key-lifetime (\d+)/), b = cli.match(/ipsec-policy-create \S+ (\S+) (\S+) group_(\d+) --key-lifetime (\d+)/);
    ike = { enc: SW_ENC[a[3]], integ: SW_INT[a[1]], dh: SW_DH[+a[2]] };
    esp = { enc: SW_ENC[b[2]], integ: b[1] === "disabled" ? "sha256" : SW_INT[b[1]], dh: SW_DH[+b[3]] };
    life = { ike: +a[4], esp: +b[4] };
  } else if (prov === "zscaler") {
    // Zscaler's fixed responder set (help.zscaler.com/zia/understanding-ipsec-vpns): IKEv2 AES-256/192/128-CBC, SHA-1/256/384/512
    // (384/512 only with DH 14), DH 2/5/14/19/20/21; ESP AES-GCM (subscription), AES-CBC, NULL. Offer all of them.
    const p1 = ["aes256-aes128-sha256-sha1-ecp384-ecp256-ecp521-modp2048-modp1536-modp1024", "aes256-aes128-sha512-sha384-modp2048"];
    const p2 = ["aes256gcm16-aes128gcm16-ecp384-ecp256-ecp521-modp2048-modp1536-modp1024-noesn", "aes256-aes128-sha256-sha1-ecp384-ecp256-modp2048-noesn"];
    return { ikeProps: p1.join(","), espProps: p2.join(","), life: { ike: 86400, esp: 28800 }, from: "Zscaler documented proposal set" };
  } else if (prov === "prisma") {
    const f = (re) => pick(re);
    ike = { enc: SW_ENC[f(/IKE encryption (\S+)/)], integ: SW_INT[f(/IKE hash (\S+)/)], dh: SW_DH[dhNum(f(/IKE dh-group (\S+)/))] };
    const au = f(/IPSEC esp authentication (\S+)/);
    esp = { enc: SW_ENC[f(/IPSEC esp encryption (\S+)/)], integ: au === "none" ? "sha256" : SW_INT[au], dh: SW_DH[dhNum(f(/IPSEC dh-group (\S+)/))] };
    const h = (re) => { const m = cli.match(re); return m ? (m[1] === "hours" ? +m[2] * 3600 : +m[2]) : 0; };
    life = { ike: h(/IKE lifetime (hours|seconds) (\d+)/), esp: h(/IPSEC lifetime (hours|seconds) (\d+)/) };
  }
  for (const [k, v] of Object.entries({ ...ike, ...esp })) if (v === undefined) throw new Error(`${prov}: could not map ${k} from the cloud output`);
  return { ikeProps: prop(ike.enc, ike.integ, ike.dh, ike.prf), espProps: espProp(esp.enc, esp.integ, esp.dh), life, from: `${prov} CLI output` };
}
function onpremCrypto(P) {
  const e = P.eff;
  return { ikeProps: prop(SW_ENC[e.ike.enc], SW_INT[e.ike.integ], SW_DH[e.ike.dh]), espProps: espProp(SW_ENC[e.esp.enc], SW_INT[e.esp.integ === "none" ? "sha256" : e.esp.integ], SW_DH[e.esp.pfs]), life: { ike: e.ike.life, esp: e.esp.life } };
}

// ---- namespace plumbing
const NS = (n) => `ip netns exec ${n} `;
// Only touches its own namespaces (prefix itmcs-) and the processes inside them: other simulations may share the box.
function cleanup() {
  const mine = sh("ip netns list", { soft: true }).split("\n").map((l) => l.split(" ")[0]).filter((x) => /^itmcs-/.test(x));
  for (const n of mine) for (const pid of sh(`ip netns pids ${n}`, { soft: true }).split(/\s+/).filter(Boolean)) sh(`kill ${pid}`, { soft: true });
  if (mine.length) execSync("sleep 1");
  for (const n of mine) sh(`ip netns del ${n}`, { soft: true });
  for (const n of mine) rmSync(`/var/run/frr/itmsim-${n}`, { recursive: true, force: true }), rmSync(`/etc/frr/itmsim-${n}`, { recursive: true, force: true });
  rmSync(ROOT, { recursive: true, force: true });
}
function startCharon(ns, dir) {
  writeFileSync(`${dir}/strongswan.conf`, `charon {\n  install_routes = no\n  install_virtual_ip = no\n  retransmit_timeout = 2\n  retransmit_tries = 3\n  filelog {\n    log { path = ${dir}/charon.log\n      default = 1\n      ike = 1\n      time_format = %T\n    }\n  }\n  plugins {\n    include /etc/strongswan.d/charon/*.conf\n  }\n}\n`);
  // private /run per namespace so each charon has its own pid file and vici socket
  const p = spawn("ip", ["netns", "exec", ns, "unshare", "-m", "sh", "-c", `mount -t tmpfs tmpfs /run && mkdir -p /run/itm && echo $$ > ${dir}/ns.pid && STRONGSWAN_CONF=${dir}/strongswan.conf exec /usr/lib/ipsec/charon`], { detached: true, stdio: "ignore" });
  p.unref();
}
const swanctl = (dir, args) => sh(`nsenter -t $(cat ${dir}/ns.pid) -m -n env STRONGSWAN_CONF=${dir}/strongswan.conf swanctl ${args}`, { soft: true });
function startFrr(ns, dir, conf) {
  const ps = `itmsim-${ns}`;
  mkdirSync(`/etc/frr/${ps}`, { recursive: true }); mkdirSync(`/var/run/frr/${ps}`, { recursive: true }); sh(`chown -R frr:frr /var/run/frr/${ps} /etc/frr/${ps}`, { soft: true });
  writeFileSync(`/etc/frr/${ps}/frr.conf`, conf); writeFileSync(`/etc/frr/${ps}/vtysh.conf`, "");
  writeFileSync(`/etc/frr/${ps}/daemons`, "");
  sh(`${NS(ns)}/usr/lib/frr/zebra -d --limit-fds 1024 -N ${ps} -f /etc/frr/${ps}/frr.conf >${dir}/zebra.log 2>&1 </dev/null`);
  execSync("sleep 1");
  sh(`${NS(ns)}/usr/lib/frr/bgpd -d --limit-fds 1024 -N ${ps} -f /etc/frr/${ps}/frr.conf >${dir}/bgpd.log 2>&1 </dev/null`);
}
const vtysh = (ns, cmd) => sh(`${NS(ns)}vtysh -N itmsim-${ns} -c "${cmd}"`, { soft: true });

// ---- one scenario
async function run(sampleKey, profile) {
  cleanup(); mkdirSync(ROOT, { recursive: true });
  const m = ITM.importModel(JSON.stringify(SAMPLES[sampleKey].model)); m.profile = profile;
  const P = ITM.plan(m), out = ITM.renderAll(m), errs = out.checks.filter((c) => c.level === "error");
  if (errs.length) return { ok: false, why: "pre-check errors: " + errs.map((c) => c.msg).join("; ") };
  const onC = onpremCrypto(P), clC = cloudCrypto(P, out.sides[1]);
  const T = P.tunnels, bgp = P.bgp, zs = P.cs.provider === "zscaler", onNets = P.on.localNets, clNets = zs ? ["192.0.2.0/24"] : P.cs.localNets;
  const onIp = ipOnly(P.on.underlayIp), lanIp = onNets[0].replace(/\.0\/(\d+)$/, ".1/$1");
  // wan bridge
  sh("ip netns add itmcs-wan"); sh(`${NS("itmcs-wan")}ip link add br0 type bridge`); sh(`${NS("itmcs-wan")}ip link set br0 up`);
  const attach = (ns, ifn) => { sh(`ip link add ${ifn} type veth peer name w${ifn}`); sh(`ip link set ${ifn} netns ${ns}`); sh(`ip link set w${ifn} netns itmcs-wan`); sh(`${NS("itmcs-wan")}ip link set w${ifn} master br0 up`); sh(`${NS(ns)}ip link set ${ifn} name eth0`); sh(`${NS(ns)}ip link set eth0 up`); sh(`${NS(ns)}ip link set lo up`); };
  // on-prem
  const on = "itmcs-on", onDir = `${ROOT}/on`; mkdirSync(onDir, { recursive: true });
  sh(`ip netns add ${on}`); attach(on, "icson");
  const onIps = [...new Set(T.map((t) => ipOnly(t.onpremIp)))];
  onIps.forEach((ip) => sh(`${NS(on)}ip addr add ${ip}/32 dev eth0`));
  T.forEach((t) => sh(`${NS(on)}ip route add ${t.publicIp}/32 dev eth0 src ${ipOnly(t.onpremIp)}`));
  sh(`${NS(on)}ip addr add ${lanIp} dev lo`); // no dummy module in every sandbox: LAN and cloud networks live on lo
  sh(`${NS(on)}sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.fib_multipath_hash_policy=1`);
  // per tunnel: cloud namespace + xfrm on both ends
  const psk = (k) => `sim-only-not-a-secret-${k + 1}`;
  const onConns = [], onSecrets = [];
  for (const t of T) {
    const k = t.k, cn = `itmcs-c${k + 1}`, cd = `${ROOT}/c${k + 1}`; mkdirSync(cd, { recursive: true });
    sh(`ip netns add ${cn}`); attach(cn, `icsc${k + 1}`);
    sh(`${NS(cn)}ip addr add ${t.publicIp}/32 dev eth0`); onIps.forEach((ip) => sh(`${NS(cn)}ip route add ${ip}/32 dev eth0 src ${t.publicIp}`));
    sh(`${NS(cn)}sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0`);
    clNets.forEach((n) => sh(`${NS(cn)}ip addr add ${n.replace(/\.0\/(\d+)$/, ".1/$1")} dev lo`));
    sh(`${NS(cn)}ip link add xfrm1 type xfrm dev eth0 if_id 1`); sh(`${NS(cn)}ip addr add ${t.cloudInside} dev xfrm1`); sh(`${NS(cn)}ip link set xfrm1 up`);
    sh(`${NS(on)}ip link add xfrm${k + 1} type xfrm dev eth0 if_id ${k + 1}`); sh(`${NS(on)}ip addr add ${t.peerInside} dev xfrm${k + 1}`); sh(`${NS(on)}ip link set xfrm${k + 1} up`);
    // cloud responder (configured from the cloud output)
    writeFileSync(`${cd}/swanctl.conf`, `connections {\n  t {\n    version = 2\n    local_addrs = ${t.publicIp}\n    remote_addrs = ${ipOnly(t.onpremIp)}\n    proposals = ${clC.ikeProps}\n    rekey_time = ${clC.life.ike}s\n    dpd_delay = 10s\n    if_id_in = 1\n    if_id_out = 1\n    local { auth = psk\n      id = ${t.publicIp} }\n    remote { auth = psk\n      id = ${ipOnly(t.onpremIp)} }\n    children {\n      t {\n        local_ts = 0.0.0.0/0\n        remote_ts = 0.0.0.0/0\n        esp_proposals = ${clC.espProps}\n        rekey_time = ${clC.life.esp}s\n        dpd_action = clear\n      }\n    }\n  }\n}\nsecrets {\n  ike-t {\n    id-a = ${t.publicIp}\n    id-b = ${ipOnly(t.onpremIp)}\n    secret = "${psk(k)}"\n  }\n}\n`);
    startCharon(cn, cd);
    onConns.push(`  t${k + 1} {\n    version = 2\n    local_addrs = ${ipOnly(t.onpremIp)}\n    remote_addrs = ${t.publicIp}\n    proposals = ${onC.ikeProps}\n    rekey_time = ${onC.life.ike}s\n    dpd_delay = 10s\n    if_id_in = ${k + 1}\n    if_id_out = ${k + 1}\n    local { auth = psk\n      id = ${ipOnly(t.onpremIp)} }\n    remote { auth = psk\n      id = ${t.publicIp} }\n    children {\n      t${k + 1} {\n        local_ts = 0.0.0.0/0\n        remote_ts = 0.0.0.0/0\n        esp_proposals = ${onC.espProps}\n        rekey_time = ${onC.life.esp}s\n        start_action = start\n        dpd_action = restart\n      }\n    }\n  }`);
    onSecrets.push(`  ike-t${k + 1} {\n    id-a = ${ipOnly(t.onpremIp)}\n    id-b = ${t.publicIp}\n    secret = "${psk(k)}"\n  }`);
  }
  writeFileSync(`${onDir}/swanctl.conf`, `connections {\n${onConns.join("\n")}\n}\nsecrets {\n${onSecrets.join("\n")}\n}\n`);
  startCharon(on, onDir);
  await sleep(1500);
  for (const t of T) swanctl(`${ROOT}/c${t.k + 1}`, `--load-all --file ${ROOT}/c${t.k + 1}/swanctl.conf`);
  swanctl(onDir, `--load-all --file ${onDir}/swanctl.conf`);
  // routing
  const lb = P.azureLoop ? ipOnly(P.cs.bgpLoopback || "169.254.21.250/32") : null;
  if (bgp) {
    if (lb) { sh(`${NS(on)}ip addr add ${lb}/32 dev lo`); T.forEach((t) => { sh(`${NS(on)}ip route add ${ipOnly(t.cloudInside)}/32 dev xfrm${t.k + 1}`); sh(`${NS(`itmcs-c${t.k + 1}`)}ip route add ${lb}/32 dev xfrm1`); }); }
    const nb = T.map((t) => lb ? ` neighbor ${ipOnly(t.cloudInside)} remote-as ${P.asCloud}\n neighbor ${ipOnly(t.cloudInside)} ebgp-multihop 2\n neighbor ${ipOnly(t.cloudInside)} update-source ${lb}\n neighbor ${ipOnly(t.cloudInside)} timers 3 9` : ` neighbor ${ipOnly(t.cloudInside)} remote-as ${P.asCloud}\n neighbor ${ipOnly(t.cloudInside)} timers 3 9`).join("\n");
    startFrr(on, onDir, `frr defaults traditional\nhostname onprem\nrouter bgp ${P.asOn}\n bgp router-id ${lb || ipOnly(T[0].peerInside)}\n no bgp ebgp-requires-policy\n no bgp network import-check\n bgp bestpath as-path multipath-relax\n${nb}\n address-family ipv4 unicast\n${onNets.map((n) => `  network ${n}`).join("\n")}\n  maximum-paths ${T.length}\n exit-address-family\n`);
    for (const t of T) {
      const cn = `itmcs-c${t.k + 1}`, peer = lb || ipOnly(t.peerInside);
      startFrr(cn, `${ROOT}/c${t.k + 1}`, `frr defaults traditional\nhostname cloud${t.k + 1}\nrouter bgp ${P.asCloud}\n bgp router-id ${ipOnly(t.cloudInside)}\n no bgp ebgp-requires-policy\n no bgp network import-check\n neighbor ${peer} remote-as ${P.asOn}\n neighbor ${peer} timers 3 9\n${lb ? ` neighbor ${peer} ebgp-multihop 2\n neighbor ${peer} update-source ${ipOnly(t.cloudInside)}\n` : ""} address-family ipv4 unicast\n${clNets.map((n) => `  network ${n}`).join("\n")}\n exit-address-family\n`);
    }
  } else {
    // static: the tool's design: primary tunnel metric 10 and floating standby (distance 20) on-prem; each cloud end routes the on-prem nets into its tunnel
    T.forEach((t) => clNets.forEach((n) => sh(`${NS(on)}ip route ${t.k === 0 ? "add" : "append"} ${zs ? n : n} dev xfrm${t.k + 1} metric ${t.k === 0 ? 10 : 20}`, { soft: true })));
    if (zs) T.forEach((t) => ["0.0.0.0/1", "128.0.0.0/1"].forEach((n) => sh(`${NS(on)}ip route add ${n} dev xfrm${t.k + 1} metric ${t.k === 0 ? 10 : 20}`, { soft: true })));
    T.forEach((t) => onNets.forEach((n) => sh(`${NS(`itmcs-c${t.k + 1}`)}ip route add ${n} dev xfrm1`)));
  }
  // ---- checks
  const res = { tunnels: [], bgp: [], ping: null, ecmp: null, failover: null, crypto: { onprem: onC, cloud: clC } };
  const deadline = Date.now() + 40000;
  let sas = "";
  const deadline2 = process.env.NEGATIVE ? Date.now() + 15000 : deadline;
  while (Date.now() < deadline2) { sas = swanctl(onDir, "--list-sas"); if ((sas.match(/INSTALLED/g) || []).length >= T.length) break; await sleep(1000); }
  // rekey every CHILD_SA once: PFS groups only show (and only have to agree) on a rekey
  T.forEach((t) => swanctl(onDir, `--rekey --child t${t.k + 1}`)); await sleep(2500); sas = swanctl(onDir, "--list-sas");
  T.forEach((t) => {
    const blk = sas.split(/\n(?=t\d+: #)/).find((b) => b.startsWith(`t${t.k + 1}:`)) || "";
    res.tunnels.push({ k: t.k + 1, up: /ESTABLISHED/.test(blk) && /INSTALLED/.test(blk), ike: (blk.match(/^\s+([A-Z0-9_-]+(?:\/[A-Z0-9_-]+)+)$/m) || [])[1] || "?",
      esp: [...blk.matchAll(/INSTALLED, TUNNEL, (ESP:\S+)/g)].map((x) => x[1]).pop() || "?", ikeRekey: +((blk.match(/established \d+s ago, rekeying in (\d+)s/) || [])[1] || 0) });
  });
  if (bgp) {
    let sum = ""; const d2 = Date.now() + 45000;
    while (Date.now() < d2) { sum = vtysh(on, "show bgp ipv4 unicast summary"); const est = T.filter((t) => new RegExp(`${ipOnly(t.cloudInside).replace(/\./g, "\\.")}\\s+4\\s+${P.asCloud}\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\S+\\s+\\d+`).test(sum)).length; if (est === T.length) break; await sleep(1500); }
    T.forEach((t) => res.bgp.push({ k: t.k + 1, peer: ipOnly(t.cloudInside), up: new RegExp(`${ipOnly(t.cloudInside).replace(/\./g, "\\.")}\\s+4\\s+${P.asCloud}\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\S+\\s+\\d+`).test(sum) }));
    await sleep(2000);
    const rt = sh(`${NS(on)}ip route show ${clNets[0]}`, { soft: true });
    res.ecmp = { routes: rt.trim(), nexthops: (rt.match(/nexthop/g) || []).length || (rt.trim() ? 1 : 0) };
  }
  const target = clNets[0].replace(/\.0\/(\d+)$/, ".1");
  res.ping = /0% packet loss/.test(sh(`${NS(on)}ping -c 3 -W 1 -I ${ipOnly(lanIp)} ${target}`, { soft: true })) && !/100% packet loss/.test(sh(`${NS(on)}ping -c 1 -W 1 -I ${ipOnly(lanIp)} ${target}`, { soft: true }));
  if (T.length > 1) {
    // lose tunnel 1: bring its XFRM interface down on both ends and terminate the SA
    sh(`${NS(on)}ip link set xfrm1 down`); sh(`${NS("itmcs-c1")}ip link set xfrm1 down`); swanctl(onDir, "--terminate --ike t1 --force");
    if (bgp) await sleep(11000); else await sleep(1000);
    const pg = sh(`${NS(on)}ping -c 3 -W 1 -I ${ipOnly(lanIp)} ${target}`, { soft: true });
    res.failover = / 0% packet loss/.test(pg) || /[12] received/.test(pg);
  }
  const ok = res.tunnels.every((t) => t.up) && res.bgp.every((b) => b.up) && res.ping && (res.failover !== false) && (!bgp || T.length < 2 || P.cs.provider === "aws" && P.variant === "vgw" || res.ecmp.nexthops === T.length);
  return { ok, res, P };
}

const want = process.argv.slice(2);
const scenarios = [];
for (const k of Object.keys(SAMPLES).filter((k) => k.startsWith("cloud-"))) for (const prof of ["best-practice", "fips"]) { const id = `${k}:${prof}`; if (!want.length || want.some((w) => id.includes(w))) scenarios.push([k, prof, id]); }
const report = [];
for (const [k, prof, id] of scenarios) {
  let r; try { r = await run(k, prof); } catch (e) { r = { ok: false, why: e.message.split("\n").slice(0, 4).join(" | ") }; }
  const line = r.res ? `${r.ok ? "PASS" : "FAIL"} ${id}: tunnels ${r.res.tunnels.map((t) => `${t.k}:${t.up ? "up" : "DOWN"}`).join(" ")}` +
    `${r.res.bgp.length ? `; BGP ${r.res.bgp.map((b) => `${b.peer}:${b.up ? "Established" : "DOWN"}`).join(" ")}` : "; static"}` +
    `${r.res.ecmp ? `; ${r.res.ecmp.nexthops} next hop(s) for the cloud prefix` : ""}; ping ${r.res.ping ? "ok" : "FAILED"}` +
    `${r.res.failover === null ? "" : `; after losing tunnel 1 ${r.res.failover ? "traffic still flows" : "traffic LOST"}`}` +
    `\n     on-prem IKE ${r.res.crypto.onprem.ikeProps} ESP ${r.res.crypto.onprem.espProps} | cloud (${r.res.crypto.cloud.from}) IKE ${r.res.crypto.cloud.ikeProps} ESP ${r.res.crypto.cloud.espProps}` +
    `\n     negotiated: ${r.res.tunnels.map((t) => `t${t.k} ${t.ike} / ${t.esp}`).join("; ")}` : `FAIL ${id}: ${r.why}`;
  console.log(line); report.push({ id, ok: r.ok, line });
  if (!r.ok && process.env.KEEP) break;
}
if (!process.env.KEEP) cleanup();
writeFileSync(new URL("./last-run.txt", import.meta.url), report.map((r) => r.line).join("\n") + "\n");
process.exit(report.every((r) => r.ok) ? 0 : 1);
