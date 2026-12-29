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

  function syncStatusBar(theme) {
    const color = THEME_COLORS[theme] || THEME_COLORS.dark;
    // Remove and re-insert `<meta name="theme-color">` so Android Chrome /
    // standalone PWAs reliably re-tint the OS status bar on launch, resume,
    // and live theme toggles.
    document.querySelectorAll('meta[name="theme-color"]').forEach((el) => el.remove());
    const fresh = document.createElement("meta");
    fresh.setAttribute("name", "theme-color");
    fresh.setAttribute("content", color);
    document.head.appendChild(fresh);

    const iosBar = document.querySelector('meta[name="apple-mobile-web-app-status-bar-style"]');
    if (iosBar) {
      iosBar.setAttribute("content", theme === "light" ? "default" : "black-translucent");
    }
  }

  function applyTheme(next) {
    const theme = next === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;

    const schemeMeta = document.querySelector('meta[name="color-scheme"]');
    if (schemeMeta) schemeMeta.setAttribute("content", theme);

    syncStatusBar(theme);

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

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => syncStatusBar(currentTheme()));
  } else {
    syncStatusBar(currentTheme());
  }
  window.addEventListener("pageshow", () => syncStatusBar(currentTheme()));
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) syncStatusBar(currentTheme());
  });
})();
