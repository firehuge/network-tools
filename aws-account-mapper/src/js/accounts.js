/* Account display names: "Name (123456789012)". User labels (localStorage) override collected names. */
(function (root) {
  "use strict";
  const KEY = "aws-account-mapper-account-labels";
  let labels = {};
  try { labels = JSON.parse(root.localStorage.getItem(KEY) || "{}") || {}; } catch (e) { labels = {}; }

  function save() { try { root.localStorage.setItem(KEY, JSON.stringify(labels)); } catch (e) { /* storage unavailable */ } }
  function cleanId(id) { return String(id || "").replace(/^acct:/, ""); }
  function userLabel(id) { return labels[cleanId(id)] || ""; }
  function setLabel(id, name) {
    id = cleanId(id);
    if (!/^\d{12}$/.test(id)) return false;
    name = String(name || "").trim();
    if (name) labels[id] = name; else delete labels[id];
    save();
    return true;
  }
  function allLabels() { return Object.assign({}, labels); }
  function nameOf(acct) {
    if (!acct) return "";
    if (typeof acct === "string") acct = { accountId: acct };
    return userLabel(acct.accountId) || acct.name || acct.alias || "";
  }
  function label(acctOrId, model) {
    let acct = acctOrId;
    if (typeof acct === "string" || acct == null) {
      const id = cleanId(acct);
      acct = (model && model.accounts && model.accounts.get(id)) || { accountId: id };
    }
    const id = cleanId(acct.accountId);
    const n = nameOf(acct);
    return n && n !== id ? n + " (" + id + ")" : id;
  }
  function searchText(acctOrId, model) {
    let acct = acctOrId;
    if (typeof acct === "string" || acct == null) {
      const id = cleanId(acct);
      acct = (model && model.accounts && model.accounts.get(id)) || { accountId: id };
    }
    return [acct.accountId, acct.alias, acct.name, acct.orgName, acct.friendlyName, userLabel(acct.accountId)].filter(Boolean).join(" ").toLowerCase();
  }
  // CSV: account_id,name  (header optional)
  function parseCsv(text) {
    const out = {};
    for (const line of String(text || "").split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const m = t.match(/^"?(\d{12})"?\s*,\s*"?(.*?)"?\s*$/);
      if (m) out[m[1]] = m[2].replace(/""/g, '"');
    }
    return out;
  }
  function importCsv(text, model) {
    const m = parseCsv(text);
    let n = 0;
    for (const [id, name] of Object.entries(m)) {
      if (setLabel(id, name)) n++;
      if (model && model.accounts && !model.accounts.has(id)) {
        model.accounts.set(id, { accountId: id, alias: "", name: "", loaded: false, regions: new Set(), vpcs: [], tgws: [], dxgws: [], vpns: [], partition: "" });
      }
    }
    return n;
  }
  function exportCsv(model) {
    const ids = new Set(Object.keys(labels));
    if (model && model.accounts) for (const a of model.accounts.values()) if (/^\d{12}$/.test(a.accountId)) ids.add(a.accountId);
    const rows = ["account_id,name"];
    for (const id of Array.from(ids).sort()) {
      const a = model && model.accounts && model.accounts.get(id);
      const n = userLabel(id) || (a && (a.name || a.alias)) || "";
      rows.push(id + "," + (/[",\n]/.test(n) ? '"' + n.replace(/"/g, '""') + '"' : n));
    }
    return rows.join("\n") + "\n";
  }
  root.MapperAccounts = { label, nameOf, userLabel, setLabel, allLabels, searchText, parseCsv, importCsv, exportCsv };
})(typeof window !== "undefined" ? window : globalThis);
