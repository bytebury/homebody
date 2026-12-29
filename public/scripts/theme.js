// Toggles between Hearth & Linen (dark) and Daylight Paper (light) themes
// and persists the choice in the `hb_theme` cookie so SSR renders zero-flash HTML.
(function () {
  const COOKIE_NAME = "hb_theme";
  const THEME_COLORS = {
    dark: "#12100e",
    light: "#f7f3eb",
  };

  function currentTheme() {
    return document.documentElement.dataset.theme === "light" ? "light" : "dark";
  }

  function applyTheme(next) {
    const theme = next === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;

    const schemeMeta = document.querySelector('meta[name="color-scheme"]');
    if (schemeMeta) schemeMeta.setAttribute("content", theme);

    const colorMeta = document.querySelector('meta[name="theme-color"]');
    if (colorMeta) colorMeta.setAttribute("content", THEME_COLORS[theme]);

    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${COOKIE_NAME}=${theme}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;

    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      const isLight = theme === "light";
      btn.setAttribute("aria-pressed", isLight ? "true" : "false");
      btn.setAttribute(
        "title",
        isLight ? "Switch to dark theme (Hearth)" : "Switch to light theme (Daylight)"
      );
    });

    window.dispatchEvent(new CustomEvent("hb:themechange", { detail: { theme } }));
  }

  document.addEventListener("click", (event) => {
    const btn = event.target.closest("[data-theme-toggle]");
    if (!btn) return;
    applyTheme(currentTheme() === "light" ? "dark" : "light");
  });
})();
