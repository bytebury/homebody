// Surfaces server errors to the user. HTMX is configured to NOT swap error
// responses (responseHandling: `[45]..` => swap:false, error:true), so without
// this listener a 4xx/5xx body — e.g. a form validation message — is silently
// dropped and the form just appears to do nothing. We read the response body
// and show it in a transient danger toast.
//
// AppError responses are always plain-text bodies (see src/error.rs), so the
// message is assigned via textContent and never interpreted as HTML.

const CLOSE_ICON =
    '<svg width="12" height="12" viewBox="0 0 12 12" shape-rendering="crispEdges" class="pixel-art" aria-hidden="true">' +
    '<path fill="currentColor" d="M2 2h2v1h1v1h2V3h1V2h2v2H9v1H8v2h1v1h1v2H8V9H7V8H5v1H4v1H2V8h1V7h1V5H3V4H2V2z" />' +
    "</svg>";

// The base layout always renders it; the script is deferred, so it's parsed.
const toast = document.getElementById("toast");
let toastTimer = null;

document.body.addEventListener("htmx:responseError", function (event) {
    const xhr = event.detail.xhr;
    const elt = event.detail.elt;
    const triggerAttr = elt ? (elt.getAttribute("hx-trigger") || "") : "";
    const isBackgroundPoll = /\bevery\s+\d/.test(triggerAttr);
    const status = xhr ? xhr.status : 0;
    const contentType = (xhr && xhr.getResponseHeader("content-type")) || "";
    const raw = ((xhr && xhr.responseText) || "").trim();
    const looksLikeHtml =
        contentType.toLowerCase().includes("text/html") ||
        /^<!doctype\b|^<html\b|^<div\b/i.test(raw);
    const isTransientGateway = status === 0 || status === 502 || status === 503 || status === 504 || (status >= 520 && status <= 530);

    // Never spam raw gateway/HTML errors from background `every Ns` pollers.
    if (isBackgroundPoll && (isTransientGateway || looksLikeHtml)) {
        return;
    }

    let message;
    if (isTransientGateway || looksLikeHtml) {
        message = isTransientGateway
            ? "Server is temporarily busy or restarting. Please try again in a few seconds."
            : "Server returned an unexpected error (HTTP " + status + "). Please try again.";
    } else if (!raw) {
        message = "Something went wrong. Please try again.";
    } else {
        message = raw.length > 240 ? raw.slice(0, 237) + "..." : raw;
    }

    showToast(message);
});

function showToast(message, options) {
    const opts = options || {};
    const variant = opts.variant || "error";
    const defaultTitle =
        variant === "success" ? "Done" : variant === "info" ? "Notice" : "Something went wrong";

    const dot = document.createElement("span");
    dot.className = "toast-dot";
    dot.setAttribute("aria-hidden", "true");

    const body = document.createElement("div");
    body.className = "toast-body";

    const title = document.createElement("p");
    title.className = "toast-title";
    title.textContent = opts.title || defaultTitle;

    const text = document.createElement("p");
    text.className = "toast-message";
    text.textContent = message;

    body.append(title, text);

    const close = document.createElement("button");
    close.type = "button";
    close.className = "toast-close";
    close.setAttribute("aria-label", "Dismiss");
    close.innerHTML = CLOSE_ICON;
    close.addEventListener("click", hideToast);

    toast.classList.remove("toast-success", "toast-info");
    if (variant === "success") {
        toast.classList.add("toast-success");
        toast.setAttribute("role", "status");
    } else if (variant === "info") {
        toast.classList.add("toast-info");
        toast.setAttribute("role", "status");
    } else {
        toast.setAttribute("role", "alert");
    }

    toast.replaceChildren(dot, body, close);
    // Force a reflow so re-triggering an already-visible toast replays the
    // slide-in transition instead of snapping.
    toast.classList.remove("show");
    void toast.offsetWidth;
    toast.classList.add("show");

    clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, 6000);
}

function hideToast() {
    toast.classList.remove("show");
    clearTimeout(toastTimer);
}
