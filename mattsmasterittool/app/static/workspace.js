/* MMIT compliance workspace: filter the tiles by title or link text. Offline, no external code. */
(function () {
  'use strict';
  document.addEventListener('DOMContentLoaded', function () {
    var box = document.getElementById('ws-filter'), none = document.getElementById('ws-none');
    if (!box) return;
    box.addEventListener('input', function () {
      var t = box.value.trim().toLowerCase(), shown = 0;
      document.querySelectorAll('.ws-tile').forEach(function (el) {
        var hit = !t || (el.getAttribute('data-text') || '').indexOf(t) !== -1;
        el.hidden = !hit; if (hit) shown++;
      });
      if (none) none.hidden = shown !== 0;
    });
  });
})();
