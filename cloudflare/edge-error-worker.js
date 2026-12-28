// Cloudflare Edge Error Worker for *.homebody.nexus/*
//
// Catches Cloudflare-originated tunnel & origin errors BEFORE they reach the
// browser — including Error 1033 (HTTP 530, Cloudflare Tunnel offline) and
// 502/521-524 when a home server or cloudflared connector is powered off or
// restarting — and serves a Homebody-branded page instead of Cloudflare's
// default white error page.
//
// Deployed automatically by homebody.cloud (when HOMEBODY_CONNECT_CF_API_TOKEN
// includes Account: Workers Scripts: Edit and Zone: Workers Routes: Edit), or
// deployable manually in Cloudflare Dashboard -> Workers & Pages -> Route
// `*.homebody.nexus/*`.

const EDGE_ERROR_STATUSES = new Set([502, 521, 522, 523, 524, 530]);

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

function errorMeta(status) {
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
  const meta = errorMeta(status);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${meta.code} &mdash; ${meta.title} &middot; Homebody</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#09090c;color:#f3f3f6;font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{width:100%;max-width:460px;background:#111116;border:1px solid #272732;box-shadow:4px 4px 0 #050507;padding:28px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px}
.brand{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:#f3f3f6;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:700;font-size:14px;letter-spacing:-0.02em}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 8px;border:1px solid rgba(251,191,36,.35);background:rgba(251,191,36,.1);color:#fcd34d;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px}
.dot{width:7px;height:7px;background:#fbbf24;display:inline-block}
h1{margin:0 0 8px;font-size:20px;font-weight:600;letter-spacing:-0.02em}
p{margin:0 0 16px;font-size:13px;line-height:1.6;color:#a1a1aa}
.host{background:#0a0a0d;border:1px solid #23232e;padding:10px 12px;margin:0 0 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#6ee7b7;overflow-wrap:anywhere}
.actions{display:flex;flex-wrap:wrap;gap:10px}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 14px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-weight:600;text-decoration:none;cursor:pointer;border:1px solid #3c3c4e}
.btn-primary{background:#f3f3f6;color:#09090c;border-color:#f3f3f6;box-shadow:2px 2px 0 #34d399}
.btn-primary:hover{background:#ffffff}
.btn-secondary{background:#14141b;color:#d4d4d8}
.btn-secondary:hover{border-color:#525268;color:#ffffff}
.foot{margin-top:22px;padding-top:14px;border-top:1px solid #20202a;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#71717a;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.foot a{color:#6ee7b7;text-decoration:none}
.foot a:hover{text-decoration:underline}
</style>
</head>
<body>
<main class="wrap">
  <div class="top">
    <a class="brand" href="https://homebody.cloud" rel="noopener noreferrer">
      <svg width="26" height="26" viewBox="0 0 16 16" shape-rendering="crispEdges" aria-hidden="true">
        <rect x="7" y="1" width="2" height="2" fill="#34d399"/>
        <rect x="3" y="4" width="10" height="8" fill="#f3f3f6"/>
        <rect x="4" y="5" width="8" height="6" fill="#09090c"/>
        <rect x="5" y="7" width="2" height="2" fill="#34d399"/>
        <rect x="9" y="7" width="2" height="2" fill="#34d399"/>
        <rect x="2" y="6" width="1" height="4" fill="#a1a1aa"/>
        <rect x="13" y="6" width="1" height="4" fill="#a1a1aa"/>
        <rect x="5" y="12" width="2" height="2" fill="#a1a1aa"/>
        <rect x="9" y="12" width="2" height="2" fill="#a1a1aa"/>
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
    <a class="btn btn-secondary" href="https://homebody.cloud/connect" rel="noopener noreferrer">Open Homebody</a>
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
  const meta = errorMeta(status);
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
    try {
      const response = await fetch(request);
      if (response.headers.get("x-homebody-branded") === "1") {
        return response;
      }
      if (EDGE_ERROR_STATUSES.has(response.status)) {
        return brandedResponse(request, response.status);
      }
      return response;
    } catch {
      return brandedResponse(request, 530);
    }
  },
};
