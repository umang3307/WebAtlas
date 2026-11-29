// Apply the saved light/dark choice before first paint, so there's no flash of the wrong mode.
// Loaded as a blocking file (not inline) because the console's CSP forbids inline scripts.
(function () {
  try {
    var t = localStorage.getItem("webatlas.theme");
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  } catch (e) { /* storage may be unavailable (private window, blocked site data) */ }
})();
