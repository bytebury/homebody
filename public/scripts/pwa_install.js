// 1-click Mobile PWA install button on the homepage hero.
//
// - Hidden on desktop browsers and whenever the app is already running as an
//   installed standalone PWA.
// - On Android Chromium browsers, captures `beforeinstallprompt` so tapping
//   "Install app" triggers the native OS install sheet in a single click.
// - On iOS Safari (and mobile browsers without `beforeinstallprompt`), reveals
//   a compact inline step-by-step install hint when tapped.

(function () {
    "use strict";

    let deferredPrompt = null;

    function isStandalone() {
        return (
            (window.matchMedia &&
                window.matchMedia("(display-mode: standalone)").matches) ||
            window.navigator.standalone === true
        );
    }

    function isIOS() {
        const ua = navigator.userAgent || "";
        return (
            /iPhone|iPad|iPod/i.test(ua) ||
            (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)
        );
    }

    function isMobile() {
        if (navigator.userAgentData && typeof navigator.userAgentData.mobile === "boolean") {
            if (navigator.userAgentData.mobile) return true;
        }
        const ua = navigator.userAgent || "";
        if (/Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini|Mobile/i.test(ua)) {
            return true;
        }
        return (
            isIOS() ||
            (window.matchMedia &&
                window.matchMedia("(pointer: coarse) and (max-width: 900px)").matches)
        );
    }

    function isAndroid() {
        if (navigator.userAgentData && typeof navigator.userAgentData.platform === "string") {
            if (/android/i.test(navigator.userAgentData.platform)) return true;
        }
        return /Android/i.test(navigator.userAgent || "");
    }

    function detectPlatformIcon() {
        if (isIOS()) return "apple";
        if (isAndroid()) return "android";
        return "generic";
    }

    function updateInstallButtons() {
        const buttons = document.querySelectorAll("[data-pwa-install-btn]");
        if (!buttons.length) return;

        // Only show the mobile PWA install CTA on mobile devices (never on desktop).
        const show = !isStandalone() && isMobile();
        const platformIcon = detectPlatformIcon();

        buttons.forEach((btn) => {
            btn.hidden = !show;
            btn.querySelectorAll("[data-pwa-icon]").forEach((icon) => {
                icon.toggleAttribute(
                    "hidden",
                    icon.getAttribute("data-pwa-icon") !== platformIcon
                );
            });
        });

        // Promote Install app as the single primary orange CTA on mobile.
        document.querySelectorAll("[data-hero-primary-cta]").forEach((cta) => {
            cta.classList.toggle("btn-primary", !show);
            cta.classList.toggle("btn-secondary", show);
        });

        if (!show) {
            document.querySelectorAll("[data-pwa-install-guide]").forEach((el) => {
                el.hidden = true;
            });
        }
    }

    window.addEventListener("beforeinstallprompt", (event) => {
        if (!isMobile()) return;
        event.preventDefault();
        deferredPrompt = event;
        updateInstallButtons();
    });

    window.addEventListener("appinstalled", () => {
        deferredPrompt = null;
        updateInstallButtons();
        if (typeof showToast === "function") {
            showToast("Homebody installed to your home screen.", {
                title: "App installed",
                variant: "success",
            });
        }
    });

    document.addEventListener("click", async (event) => {
        const closeBtn = event.target.closest("[data-pwa-guide-close]");
        if (closeBtn) {
            const guide = closeBtn.closest("[data-pwa-install-guide]");
            if (guide) guide.hidden = true;
            return;
        }

        const btn = event.target.closest("[data-pwa-install-btn]");
        if (!btn) return;

        if (deferredPrompt) {
            btn.disabled = true;
            try {
                deferredPrompt.prompt();
                const choice = await deferredPrompt.userChoice;
                if (choice && choice.outcome === "accepted") {
                    deferredPrompt = null;
                    updateInstallButtons();
                }
            } catch {
                // Ignore cancelled or unavailable prompt errors.
            } finally {
                btn.disabled = false;
            }
            return;
        }

        // Fallback for iOS Safari or mobile browsers that don't fire beforeinstallprompt.
        const guide = document.querySelector("[data-pwa-install-guide]");
        if (guide) {
            const iosCopy = guide.querySelector("[data-pwa-guide-ios]");
            const genericCopy = guide.querySelector("[data-pwa-guide-generic]");
            if (iosCopy && genericCopy) {
                const ios = isIOS();
                iosCopy.hidden = !ios;
                genericCopy.hidden = ios;
            }
            guide.hidden = !guide.hidden;
        }
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", updateInstallButtons);
    } else {
        updateInstallButtons();
    }
    document.addEventListener("htmx:afterSwap", updateInstallButtons);
})();
