// Cloudflare Edge Error Worker for `*.homebody.nexus/*` and `homebody.cloud/*`
//
// 1. Retries transient origin blips (502/521/522/523) once on idempotent
//    GET/HEAD requests after 600ms so brief container cutovers stay invisible.
// 2. Catches Cloudflare-originated tunnel & origin errors (Error 1033 / HTTP
//    530, 502, 504, 521-524) and serves a Homebody-branded page instead of
//    Cloudflare's default white error page.

const EDGE_ERROR_STATUSES = new Set([502, 504, 521, 522, 523, 524, 530]);
const RETRYABLE_STATUSES = new Set([502, 521, 522, 523]);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isHubHost(host) {
  const h = String(host || "").toLowerCase();
  return h === "homebody.cloud" || h === "www.homebody.cloud";
}

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function prefersHtml(request) {
  const accept = (request.headers.get("accept") || "").toLowerCase();
  return accept.includes("text/html") || accept.includes("application/xhtml+xml");
}

function errorMeta(status, host) {
  if (isHubHost(host)) {
    return {
      code: String(status),
      pill: "updating",
      title: "Homebody is finishing an update",
      body: "Homebody Cloud is momentarily restarting or rolling out a new release. Refresh in a few seconds and you'll be right back in.",
    };
  }
  if (status === 530) {
    return {
      code: "1033",
      pill: "tunnel offline",
      title: "This Homebody server is offline",
      body: "The encrypted tunnel to this self-hosted machine isn't connected right now. The box may be powered off, rebooting, or reconnecting its tunnel.",
    };
  }
  return {
    code: String(status),
    pill: "unreachable",
    title: "This service is temporarily offline",
    body: "Homebody couldn't reach the upstream app behind this domain. It may be restarting, upgrading, or finishing a deployment.",
  };
}

function renderBrandedHtml(host, status) {
  const safeHost = escapeHtml(host);
  const meta = errorMeta(status, host);
  const secondaryAction = isHubHost(host)
    ? `<a class="btn btn-secondary" href="https://github.com/bytebury/homebody" rel="noopener noreferrer">GitHub Status</a>`
    : `<a class="btn btn-secondary" href="https://homebody.cloud/connect" rel="noopener noreferrer">Open Homebody</a>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#12100e">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f7f3eb">
<title>${meta.code} | ${meta.title} | Homebody</title>
<style>
:root{
  --bg:#12100e;--surface:#1b1714;--surface2:#0f0d0b;--border:#2e2822;--border-hi:#473e35;
  --text:#f5ede3;--muted:#b2a495;--dim:#96897b;
  --accent:#e59355;--accent-hover:#ee9f62;--accent-fg:#1b120b;--accent-soft:#271c14;--accent-border:#6b4326;
  --amber:#e2a447;--amber-soft:#241c11;--amber-border:#59431f;
  --btn-p-shadow:#7a4420;--btn-s-shadow:#090706;
  --cup:#f5ede3;--cup-dim:#cbbba8;--cup-shadow:#2c2620;
  color-scheme:dark;
}
@media (prefers-color-scheme:light){
  :root{
    --bg:#f7f3eb;--surface:#fffdf9;--surface2:#f1ebe0;--border:#dfd6c7;--border-hi:#c4b7a3;
    --text:#1c1917;--muted:#574f46;--dim:#6c6257;
    --accent:#c45d3a;--accent-hover:#ad4f30;--accent-fg:#fffdf9;--accent-soft:#f7e6de;--accent-border:#ddb2a0;
    --amber:#9a6700;--amber-soft:#faf0dc;--amber-border:#e3cb9b;
    --btn-p-shadow:#8c3d22;--btn-s-shadow:#cfc4b2;
    --cup:#2a2520;--cup-dim:#5c534a;--cup-shadow:#d8cfc2;
    color-scheme:light;
  }
}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:var(--bg);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{width:100%;max-width:460px;background:var(--surface);border:1px solid var(--border);border-radius:8px;box-shadow:0 12px 32px rgba(0,0,0,.22);padding:28px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px}
.brand{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:var(--text);font-family:Georgia,"Times New Roman",serif;font-weight:700;font-size:17px;letter-spacing:-0.015em}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:9999px;border:1px solid var(--amber-border);background:var(--amber-soft);color:var(--amber);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:500}
.dot{width:6px;height:6px;border-radius:9999px;background:var(--amber);display:inline-block}
h1{margin:0 0 8px;font-family:Georgia,"Times New Roman",serif;font-size:22px;font-weight:700;letter-spacing:-0.02em;line-height:1.25}
p{margin:0 0 16px;font-size:13.5px;line-height:1.6;color:var(--muted)}
.host{background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:10px 12px;margin:0 0 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--accent);overflow-wrap:anywhere}
.actions{display:flex;flex-wrap:wrap;gap:10px}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 14px;border-radius:3px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-weight:600;text-decoration:none;cursor:pointer;border:1px solid var(--border-hi)}
.btn-primary{background:var(--accent);color:var(--accent-fg);border-color:var(--accent);box-shadow:2px 2px 0 var(--btn-p-shadow)}
.btn-primary:hover{background:var(--accent-hover)}
.btn-secondary{background:var(--surface);color:var(--text);box-shadow:2px 2px 0 var(--btn-s-shadow)}
.btn-secondary:hover{border-color:var(--accent-border)}
.foot{margin-top:22px;padding-top:14px;border-top:1px solid var(--border);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:var(--dim);display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.foot a{color:var(--accent);text-decoration:none}
.foot a:hover{text-decoration:underline}
</style>
</head>
<body>
<main class="wrap">
  <div class="top">
    <a class="brand" href="https://homebody.cloud" rel="noopener noreferrer">
      <svg width="26" height="26" viewBox="0 0 16 16" shape-rendering="crispEdges" aria-hidden="true">
        <rect x="4" y="4" width="1" height="1" fill="var(--accent)"/>
        <rect x="5" y="3" width="1" height="1" fill="var(--accent)"/>
        <rect x="4" y="2" width="1" height="1" fill="var(--accent)"/>
        <rect x="7" y="4" width="1" height="1" fill="var(--accent)"/>
        <rect x="8" y="3" width="1" height="1" fill="var(--accent)"/>
        <rect x="7" y="2" width="1" height="1" fill="var(--accent)"/>
        <rect x="8" y="1" width="1" height="1" fill="var(--accent)"/>
        <rect x="10" y="4" width="1" height="1" fill="var(--accent)"/>
        <rect x="11" y="3" width="1" height="1" fill="var(--accent)"/>
        <rect x="10" y="2" width="1" height="1" fill="var(--accent)"/>
        <rect x="3" y="14" width="9" height="1" fill="var(--cup-shadow)"/>
        <rect x="12" y="7" width="2" height="1" fill="var(--cup)"/>
        <rect x="14" y="8" width="1" height="3" fill="var(--cup)"/>
        <rect x="12" y="11" width="2" height="1" fill="var(--cup)"/>
        <rect x="2" y="6" width="11" height="1" fill="var(--cup)"/>
        <rect x="2" y="7" width="1" height="5" fill="var(--cup)"/>
        <rect x="3" y="7" width="9" height="1" fill="var(--accent)"/>
        <rect x="12" y="7" width="1" height="5" fill="var(--cup)"/>
        <rect x="3" y="8" width="9" height="5" fill="var(--cup)"/>
        <rect x="11" y="8" width="1" height="4" fill="var(--cup-dim)"/>
        <rect x="10" y="12" width="2" height="1" fill="var(--cup-dim)"/>
        <rect x="6" y="9" width="1" height="1" fill="#d96b6b"/>
        <rect x="8" y="9" width="1" height="1" fill="#d96b6b"/>
        <rect x="6" y="10" width="3" height="1" fill="#d96b6b"/>
        <rect x="7" y="11" width="1" height="1" fill="#d96b6b"/>
        <rect x="1" y="13" width="13" height="1" fill="var(--cup)"/>
      </svg>
      <span>homebody</span>
    </a>
    <span class="pill"><span class="dot" aria-hidden="true"></span>${meta.code} &middot; ${meta.pill}</span>
  </div>
  <h1>${meta.title}</h1>
  <p>${meta.body}</p>
  <div class="host">${safeHost}</div>
  <div class="actions">
    <a class="btn btn-primary" href="">Try Again</a>
    ${secondaryAction}
  </div>
  <div class="foot">
    <span>Served by Homebody</span>
    <a href="https://homebody.cloud" rel="noopener noreferrer">homebody.cloud</a>
  </div>
</main>
</body>
</html>`;
}

function brandedResponse(request, status) {
  const url = new URL(request.url);
  const host = url.hostname || "homebody.nexus";
  const httpStatus = status === 530 ? 503 : status;
  if (prefersHtml(request)) {
    return new Response(renderBrandedHtml(host, status), {
      status: httpStatus,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-homebody-branded": "1",
      },
    });
  }
  const meta = errorMeta(status, host);
  return new Response(
    JSON.stringify({
      error: meta.title,
      detail: meta.body,
      code: meta.code,
      status: httpStatus,
      host,
      powered_by: "homebody",
    }),
    {
      status: httpStatus,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "x-homebody-branded": "1",
      },
    }
  );
}

export default {
  async fetch(request) {
    if ((request.headers.get("upgrade") || "").toLowerCase() === "websocket") {
      return fetch(request);
    }
    const canRetry = request.method === "GET" || request.method === "HEAD";
    try {
      let response = await fetch(request);
      if (
        canRetry &&
        RETRYABLE_STATUSES.has(response.status) &&
        response.headers.get("x-homebody-branded") !== "1"
      ) {
        await sleep(600);
        try {
          response = await fetch(request);
        } catch {
          return brandedResponse(request, 502);
        }
      }
      if (response.headers.get("x-homebody-branded") === "1") {
        return response;
      }
      if (EDGE_ERROR_STATUSES.has(response.status)) {
        return brandedResponse(request, response.status);
      }
      return response;
    } catch {
      if (canRetry) {
        await sleep(600);
        try {
          const retry = await fetch(request);
          if (
            retry.headers.get("x-homebody-branded") === "1" ||
            !EDGE_ERROR_STATUSES.has(retry.status)
          ) {
            return retry;
          }
          return brandedResponse(request, retry.status);
        } catch {
          return brandedResponse(request, 530);
        }
      }
      return brandedResponse(request, 530);
    }
  },
};
