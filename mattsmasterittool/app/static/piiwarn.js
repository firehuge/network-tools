/* Non-blocking privacy hint on ticket forms: shows a warning when typed text looks like an SSN or a Luhn-valid card number. Never blocks submit. */
(function () {
  var hint = document.getElementById("pii-live"); if (!hint) return;
  function luhn(d) { var s = 0, alt = false; for (var i = d.length - 1; i >= 0; i--) { var n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; }
  function looks(t) {
    if (/\b\d{3}-\d{2}-\d{4}\b/.test(t)) return true;
    if (/(ssn|social\s*security|ss\s*#)/i.test(t) && /(^|[^\d-])\d{9}([^\d-]|$)/.test(t)) return true;
    var m = t.match(/\d(?:[ -]?\d){12,18}/g) || [];
    return m.some(function (x) { var d = x.replace(/\D/g, ""); return d.length >= 13 && d.length <= 19 && /(\d)(?!\1+$)/.test(d) && luhn(d); });
  }
  function check() { var t = ""; document.querySelectorAll("form input[type=text], form input:not([type]), form textarea").forEach(function (e) { t += " " + e.value; }); hint.hidden = !looks(t); }
  document.addEventListener("input", check);
})();
