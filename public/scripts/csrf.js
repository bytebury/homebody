// Attaches the page's CSRF token (from `<meta name="csrf-token">`) to every
// HTMX request as `X-CSRF-Token`, pairing with the `HttpOnly` `csrf_token`
// cookie checked by `src/infra/csrf.rs`.
function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
}

document.addEventListener("htmx:configRequest", function (event) {
    const token = csrfToken();
    if (token) {
        event.detail.headers["X-CSRF-Token"] = token;
    }
});
