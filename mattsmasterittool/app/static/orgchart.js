/* Offline org chart helpers (no libraries): expand / collapse all and highlight-by-name. The tree itself is server-rendered <details>. */
(function () {
  var root = document.getElementById("orgchart"); if (!root) return;
  function all(open) { root.querySelectorAll("details").forEach(function (d) { d.open = open; }); }
  var e = document.getElementById("org-expand"), c = document.getElementById("org-collapse"), f = document.getElementById("org-find");
  if (e) e.addEventListener("click", function () { all(true); });
  if (c) c.addEventListener("click", function () { all(false); });
  if (f) f.addEventListener("input", function () {
    var t = f.value.trim().toLowerCase(), first = null;
    root.querySelectorAll(".onode").forEach(function (n) {
      var hit = t.length > 1 && n.getAttribute("data-name").indexOf(t) >= 0;
      n.classList.toggle("hit", hit);
      if (hit) { var p = n.parentElement; while (p && p !== root) { if (p.tagName === "DETAILS") p.open = true; p = p.parentElement; } if (!first) first = n; }
    });
    if (first) first.scrollIntoView({ block: "center", behavior: "smooth" });
  });
})();
