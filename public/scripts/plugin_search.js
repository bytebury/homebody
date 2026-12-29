// Instant client-side search filter for Plugin Hub & Database Viewer (strict CSP safe).
(function () {
  function wireFilterRoot(root) {
    if (!root || root.dataset.filterWired === "1") return;
    const input = root.querySelector("[data-plugin-filter-input]");
    const items = Array.from(root.querySelectorAll("[data-plugin-search]"));
    const emptyEl = root.querySelector("[data-plugin-filter-empty]");
    const countEl = root.querySelector("[data-plugin-filter-count]");
    if (!input || items.length === 0) return;
    root.dataset.filterWired = "1";

    const unit = root.hasAttribute("data-plugin-filter-unit")
      ? root.getAttribute("data-plugin-filter-unit") || ""
      : "plugins";

    function applyFilter() {
      const terms = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      let visible = 0;

      for (const item of items) {
        const haystack = (item.getAttribute("data-plugin-search") || "").toLowerCase();
        const matches = terms.every((t) => haystack.includes(t));
        item.hidden = !matches;
        if (matches) visible++;
      }

      if (emptyEl) {
        emptyEl.hidden = visible > 0;
      }
      if (countEl) {
        if (terms.length === 0) {
          countEl.textContent = unit ? `${items.length} ${unit}` : String(items.length);
        } else {
          countEl.textContent = `${visible} of ${items.length}`;
        }
      }
    }

    input.addEventListener("input", applyFilter);
    applyFilter();
  }

  function wireAll() {
    document.querySelectorAll("[data-plugin-filter-root]").forEach(wireFilterRoot);
  }

  document.addEventListener("DOMContentLoaded", wireAll);
  document.addEventListener("htmx:afterSwap", wireAll);
  document.addEventListener("htmx:afterSettle", wireAll);
  wireAll();
})();
