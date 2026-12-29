// Mobile PWA & Web Push notification controls for /settings (strict CSP safe).
(function () {
  const root = document.querySelector("[data-push-root]");
  if (!root) return;

  const vapidKey = root.getAttribute("data-vapid-key") || "";
  const statusEl = root.querySelector("[data-push-status]");
  const hintEl = root.querySelector("[data-push-hint]");
  const toggleBtn = root.querySelector("[data-push-toggle]");
  const testBtn = root.querySelector("[data-push-test]");

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const raw = window.atob(base64);
    const output = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      output[i] = raw.charCodeAt(i);
    }
    return output;
  }

  function arrayBufferToBase64Url(buf) {
    const bytes = new Uint8Array(buf);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function detectDeviceLabel() {
    const ua = navigator.userAgent || "";
    const os = /iPhone|iPad|iPod/i.test(ua)
      ? "iOS"
      : /Android/i.test(ua)
        ? "Android"
        : /Mac/i.test(ua)
          ? "macOS"
          : /Windows/i.test(ua)
            ? "Windows"
            : "Linux";
    const browser = /Edg\//i.test(ua)
      ? "Edge"
      : /Firefox\//i.test(ua)
        ? "Firefox"
        : /Chrome\//i.test(ua)
          ? "Chrome"
          : /Safari\//i.test(ua)
            ? "Safari"
            : "Browser";
    const standalone =
      window.matchMedia("(display-mode: standalone)").matches ||
      window.navigator.standalone === true;
    return standalone ? `${os} PWA (${browser})` : `${os} ${browser}`;
  }

  function setStatus(text, ok) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = ok ? "badge-success" : "badge-neutral";
  }

  function setHint(text) {
    if (hintEl) hintEl.textContent = text;
  }

  function isIosOutsideStandalone() {
    const ua = navigator.userAgent || "";
    const isIos = /iPhone|iPad|iPod/i.test(ua);
    const standalone =
      window.matchMedia("(display-mode: standalone)").matches ||
      window.navigator.standalone === true;
    return isIos && !standalone;
  }

  async function refreshState() {
    if (!window.isSecureContext) {
      setStatus("https required", false);
      setHint("Open Homebody via your private Tailscale HTTPS URL (https://<host>.ts.net) or localhost to enable Web Push.");
      if (toggleBtn) toggleBtn.disabled = true;
      return;
    }

    if (isIosOutsideStandalone()) {
      setStatus("install pwa first", false);
      setHint("On iOS, tap Share -> Add to Home Screen, then open Homebody from your Home Screen to enable push alerts.");
      if (toggleBtn) toggleBtn.disabled = true;
      return;
    }

    if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
      setStatus("unsupported", false);
      setHint("This browser does not support Web Push notifications.");
      if (toggleBtn) toggleBtn.disabled = true;
      return;
    }

    try {
      const reg = await navigator.serviceWorker.register("/service-worker.js");
      await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.getSubscription();
      if (sub) {
        setStatus("enabled on this device", true);
        if (toggleBtn) {
          toggleBtn.textContent = "Disable on this device";
          toggleBtn.dataset.subscribed = "true";
          toggleBtn.disabled = false;
        }
        setHint("This device will receive push alerts when deploys finish or fail.");
      } else {
        setStatus("not enabled", false);
        if (toggleBtn) {
          toggleBtn.textContent = "Enable push alerts";
          toggleBtn.dataset.subscribed = "false";
          toggleBtn.disabled = false;
        }
        setHint("One click to receive instant deployment & crash alerts on this browser or phone.");
      }
    } catch (err) {
      setStatus("error", false);
      setHint("Could not initialize Service Worker: " + (err && err.message ? err.message : String(err)));
    }
  }

  async function handleToggle() {
    if (!toggleBtn) return;
    toggleBtn.disabled = true;
    try {
      const reg = await navigator.serviceWorker.ready;
      const existing = await reg.pushManager.getSubscription();

      if (existing && toggleBtn.dataset.subscribed === "true") {
        const endpoint = existing.endpoint;
        const delRes = await fetch("/settings/push/subscribe", {
          method: "DELETE",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken(),
          },
          body: JSON.stringify({ endpoint }),
        });
        if (!delRes.ok) {
          const errText = (await delRes.text().catch(() => "")).trim();
          throw new Error(errText || "Server rejected unsubscribe (" + delRes.status + ")");
        }
        await existing.unsubscribe();
        window.location.reload();
        return;
      }

      if (!vapidKey) {
        setHint("Push notifications are not configured on this server (missing VAPID key).");
        toggleBtn.disabled = false;
        return;
      }

      const permission = await Notification.requestPermission();
      if (permission !== "granted") {
        setStatus("permission blocked", false);
        setHint("Notifications were blocked by the browser. Allow notifications in site settings and try again.");
        toggleBtn.disabled = false;
        return;
      }

      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(vapidKey),
      });

      const p256dhBuf = sub.getKey("p256dh");
      const authBuf = sub.getKey("auth");
      if (!p256dhBuf || !authBuf) {
        throw new Error("Browser returned an incomplete push subscription.");
      }

      const res = await fetch("/settings/push/subscribe", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({
          endpoint: sub.endpoint,
          p256dh: arrayBufferToBase64Url(p256dhBuf),
          auth: arrayBufferToBase64Url(authBuf),
          device_label: detectDeviceLabel(),
        }),
      });
      if (!res.ok) {
        throw new Error("Server rejected push subscription (" + res.status + ")");
      }
      window.location.reload();
    } catch (err) {
      setHint("Push setup error: " + (err && err.message ? err.message : String(err)));
      toggleBtn.disabled = false;
    }
  }

  async function handleTest() {
    if (!testBtn) return;
    testBtn.disabled = true;
    const orig = testBtn.textContent;
    testBtn.textContent = "Sending...";
    try {
      const res = await fetch("/settings/push/test", {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrfToken(),
        },
      });
      if (!res.ok) {
        const errText = (await res.text().catch(() => "")).trim();
        setHint(errText || "Test push failed (" + res.status + ").");
        return;
      }
      const data = await res.json();
      setHint(
        "Test push sent: " +
          data.delivered +
          " delivered, " +
          data.failed +
          " failed" +
          (data.pruned > 0 ? ", " + data.pruned + " stale removed" : "") +
          "."
      );
    } catch (err) {
      setHint("Could not send test push: " + (err && err.message ? err.message : String(err)));
    } finally {
      testBtn.textContent = orig;
      testBtn.disabled = false;
    }
  }

  if (toggleBtn) toggleBtn.addEventListener("click", handleToggle);
  if (testBtn) testBtn.addEventListener("click", handleTest);
  refreshState();
})();
