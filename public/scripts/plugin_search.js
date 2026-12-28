// Instant client-side plugin search filter (strict CSP safe).
(function () {
  document.querySelectorAll("[data-plugin-filter-root]").forEach((root) => {
    const input = root.querySelector("[data-plugin-filter-input]");
    const items = Array.from(root.querySelectorAll("[data-plugin-search]"));
    const emptyEl = root.querySelector("[data-plugin-filter-empty]");
    const countEl = root.querySelector("[data-plugin-filter-count]");
    if (!input || items.length === 0) return;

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
        countEl.textContent =
          terms.length === 0 ? `${items.length} plugins` : `${visible} of ${items.length}`;
      }
    }

    input.addEventListener("input", applyFilter);
    applyFilter();
  });
})();
