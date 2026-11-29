// All behaviour lives in this external file because our Content-Security-Policy blocks inline scripts.
// Nothing here is a security control: every check is repeated on the server.

document.addEventListener("submit", function (e) {                       // confirm + busy state
  var form = e.target, msg = form.dataset.confirm;
  if (msg && !window.confirm(msg)) { e.preventDefault(); return; }
  if (form.dataset.busy) {
    var btn = form.querySelector("button:not([type=button])");
    if (btn) {
      btn.classList.add("busy");
      var lbl = btn.querySelector(".btn-label");
      if (lbl) { lbl.textContent = form.dataset.busy; }
      setTimeout(function () { btn.disabled = true; }, 0);              // after the submit is sent
    }
  }
});

document.addEventListener("click", function (e) {
  if (e.target.closest("[data-nav-toggle]")) { document.body.classList.toggle("nav-open"); }  // mobile sidebar
  var t = e.target.closest("button, a");
  if (!t) { return; }
  if (t.matches("[data-toggle-password]")) {                              // show / hide password
    var input = t.parentElement.querySelector("input");
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    t.textContent = show ? "Hide" : "Show";
  }
  if (t.matches(".flash-x")) { dismiss(t.closest(".flash")); }            // dismiss flash message
  if (t.matches("[data-copy]")) {                                         // copy IDs
    var done = function () { var o = t.textContent; t.textContent = "Copied"; t.classList.add("copied");
      setTimeout(function () { t.textContent = o; t.classList.remove("copied"); }, 1400); };
    if (navigator.clipboard) { navigator.clipboard.writeText(t.dataset.copy).then(done, function () {}); }
  }
  if (t.matches("[data-expiry]")) {                                       // quick expiry chips
    var box = t.closest("form").querySelector("[name=expires_hours]");
    box.value = t.dataset.expiry;
    t.parentElement.querySelectorAll("[data-expiry]").forEach(function (b) { b.classList.toggle("on", b === t); });
  }
});

function dismiss(el) {
  if (!el || el.classList.contains("out")) { return; }
  el.classList.add("out");
  setTimeout(function () { el.remove(); }, 250);
}
document.querySelectorAll(".flash.ok").forEach(function (el) {            // success toasts fade out
  var timer = setTimeout(function () { dismiss(el); }, 6000);
  el.addEventListener("mouseenter", function () { clearTimeout(timer); el.classList.add("hold"); });
});

(function () {                                                           // key-in-memory countdown
  var el = document.querySelector("[data-key-timer]");
  if (!el) { return; }
  var left = parseInt(el.dataset.keyTimer, 10), txt = el.querySelector(".keytimer-txt");
  function tick() {
    if (left <= 0) { el.classList.add("expired"); txt.textContent = "Expired - log in again"; return; }
    var m = Math.floor(left / 60), s = left % 60;
    txt.textContent = m + ":" + (s < 10 ? "0" : "") + s + " left";
    el.classList.toggle("low", left < 300);
    left--; setTimeout(tick, 1000);
  }
  tick();
})();

document.addEventListener("keyup", function (e) {                        // Caps Lock warning
  if (!e.getModifierState || !e.target.matches || !e.target.matches("input[type=password], .pw input")) { return; }
  var w = e.target.closest("label").querySelector(".capswarn");
  if (w) { w.hidden = !e.getModifierState("CapsLock"); }
});

(function () {                                                           // password strength meter
  var pw = document.querySelector("[data-strength]");
  var meter = document.getElementById("meter");
  if (!pw || !meter) { return; }
  var text = meter.querySelector(".meter-text");
  var labels = ["Use at least 10 characters", "Weak", "Fair", "Good", "Strong"];
  var reqs = {
    len: function (v) { return v.length >= 10; },
    "case": function (v) { return /[a-z]/.test(v) && /[A-Z]/.test(v); },
    num: function (v) { return /\d/.test(v); },
    sym: function (v) { return /[^A-Za-z0-9]/.test(v); }
  };
  pw.addEventListener("input", function () {
    var v = pw.value, score = 0;
    if (v.length >= 10) { score++; }
    if (v.length >= 14) { score++; }
    if (reqs["case"](v)) { score++; }
    if (reqs.num(v) && reqs.sym(v)) { score++; }
    var s = Math.max(1, Math.min(4, score));
    meter.className = "meter" + (v.length >= 10 ? " s" + s : "");
    text.textContent = v.length < 10 && v.length ? "Too short (" + v.length + "/10)" : labels[v.length >= 10 ? s : 0];
    meter.querySelectorAll("[data-req]").forEach(function (li) { li.classList.toggle("met", reqs[li.dataset.req](v)); });
    checkMatch();
  });
  var conf = document.querySelector("[data-confirm-of]");
  function checkMatch() {
    if (!conf) { return; }
    var m = conf.parentElement.querySelector(".match");
    if (!conf.value) { m.hidden = true; return; }
    var same = conf.value === pw.value;
    m.hidden = false; m.textContent = same ? "Passwords match" : "Passwords do not match";
    m.className = "match small " + (same ? "yes" : "no");
  }
  if (conf) { conf.addEventListener("input", checkMatch); }
})();

(function () {                                                           // drag-and-drop upload
  var zone = document.getElementById("dropzone");
  var input = document.getElementById("file");
  if (!zone || !input) { return; }
  var name = zone.querySelector(".fname"), btn = document.getElementById("upload-btn");
  var MAX = 10 * 1024 * 1024;
  function chosen() {
    var f = input.files[0];
    zone.classList.remove("has-file", "too-big");
    if (!f) { name.textContent = ""; btn.disabled = true; return; }
    if (f.size > MAX) { name.textContent = f.name + " is larger than 10 MB"; zone.classList.add("too-big"); btn.disabled = true; return; }
    name.textContent = f.name + " (" + Math.max(1, Math.round(f.size / 1024)) + " KB) ready to encrypt";
    zone.classList.add("has-file"); btn.disabled = false;
  }
  input.addEventListener("change", chosen);
  ["dragenter", "dragover"].forEach(function (ev) {
    zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add("drag"); });
  });
  ["dragleave", "drop"].forEach(function (ev) {
    zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.remove("drag"); });
  });
  zone.addEventListener("drop", function (e) {
    if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; chosen(); }
  });
  chosen();
})();

(function () {                                                           // search + role filter
  var box = document.querySelector("[data-filter-input]");
  var rows = document.querySelectorAll("[data-search]");
  if (!rows.length) { return; }
  var none = document.getElementById("no-match"), shownEl = document.querySelector("[data-shown]");
  var role = "all";
  function apply() {
    var q = box ? box.value.trim().toLowerCase() : "", shown = 0;
    rows.forEach(function (r) {
      var roleOk = role === "all" || (role === "owner" ? r.dataset.role === "owner" : r.dataset.role !== "owner");
      var hit = roleOk && r.dataset.search.indexOf(q) !== -1;
      r.hidden = !hit; if (hit) { shown++; }
    });
    if (none) { none.hidden = shown !== 0; }
    if (shownEl) { shownEl.textContent = shown; }
  }
  if (box) { box.addEventListener("input", apply); }
  document.querySelectorAll("[data-role-filter]").forEach(function (b) {
    b.addEventListener("click", function () {
      role = b.dataset.roleFilter;
      document.querySelectorAll("[data-role-filter]").forEach(function (x) { x.classList.toggle("active", x === b); });
      apply();
    });
  });
  document.addEventListener("keydown", function (e) {                   // "/" focuses search
    if (box && e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); box.focus(); }
    if (box && e.key === "Escape" && document.activeElement === box) { box.value = ""; apply(); box.blur(); }
  });
})();

(function () {                                                           // sortable table columns
  var table = document.querySelector("[data-sortable]");
  if (!table) { return; }
  var tbody = table.querySelector("tbody");
  table.querySelectorAll("th[data-sort]").forEach(function (th) {
    th.tabIndex = 0;
    function sort() {
      var key = th.dataset.sort, num = th.dataset.type === "num";
      var dir = th.getAttribute("aria-sort") === "ascending" ? -1 : 1;
      table.querySelectorAll("th[data-sort]").forEach(function (x) { x.setAttribute("aria-sort", "none"); });
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      Array.prototype.slice.call(tbody.rows).sort(function (a, b) {
        var x = a.dataset[key], y = b.dataset[key];
        if (num) { return (parseFloat(x) - parseFloat(y)) * dir; }
        return x.localeCompare(y) * dir;
      }).forEach(function (r) { tbody.appendChild(r); });
    }
    th.addEventListener("click", sort);
    th.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sort(); } });
  });
})();
