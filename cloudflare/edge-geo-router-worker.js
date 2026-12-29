// Homebody $0 Cloudflare Edge Geo-Router Worker
// Routes incoming HTTPS requests to the geographically closest regional backend
// using Cloudflare's free `request.cf.continent` metadata, with automatic
// regional failover on 502/503/52x/530 or upstream network errors.
//
// Injected at deploy time: `__HOMEBODY_GEO_CONFIG__`

const CONFIG = __HOMEBODY_GEO_CONFIG__;
const HOP_HEADER = "x-homebody-geo-hop";

const CONTINENT_PRIORITY = {
  NA: ["us", "ca", "na", "mx", "sa", "eu", "ap", "oc", "af", "local"],
  SA: ["sa", "br", "us", "na", "eu", "af", "ap", "oc", "local"],
  EU: ["eu", "uk", "de", "fr", "nl", "af", "us", "na", "ap", "sa", "oc", "local"],
  AF: ["af", "eu", "me", "ap", "us", "na", "sa", "oc", "local"],
  AS: ["ap", "jp", "sg", "in", "kr", "au", "oc", "eu", "us", "na", "local"],
  OC: ["oc", "au", "nz", "ap", "sg", "jp", "us", "na", "eu", "local"],
};

function regionScore(region, continent) {
  const r = (region || "local").toLowerCase();
  const prefs = CONTINENT_PRIORITY[continent] || CONTINENT_PRIORITY.NA;
  for (let i = 0; i < prefs.length; i++) {
    const prefix = prefs[i];
    if (r === prefix || r.startsWith(prefix + "-") || r.startsWith(prefix + "_")) {
      return i;
    }
  }
  return prefs.length;
}

function matchRule(rules, pathname) {
  for (const rule of rules) {
    const p = rule.path_prefix || "/";
    if (p === "/") return rule;
    if (pathname === p || pathname.startsWith(p + "/")) return rule;
  }
  return rules[0] || null;
}

function orderBackends(backends, continent) {
  const primaries = backends.filter((b) => !b.is_backup);
  const backups = backends.filter((b) => b.is_backup);
  const sortByGeo = (list) =>
    list.slice().sort((a, b) => {
      const diff = regionScore(a.region, continent) - regionScore(b.region, continent);
      if (diff !== 0) return diff;
      return (b.weight || 100) - (a.weight || 100);
    });
  return [...sortByGeo(primaries), ...sortByGeo(backups)];
}

export default {
  async fetch(request) {
    const incomingHops = parseInt(request.headers.get(HOP_HEADER) || "0", 10);
    if (incomingHops >= 2) {
      return new Response("Geo-router loop detected.", { status: 508 });
    }

    const url = new URL(request.url);
    const rule = matchRule(CONFIG.rules || [], url.pathname);
    if (!rule || !rule.backends || rule.backends.length === 0) {
      return fetch(request);
    }

    const continent = (request.cf && request.cf.continent) || "NA";
    const ordered = orderBackends(rule.backends, continent);
    const canRetryBody = request.method === "GET" || request.method === "HEAD";
    let lastResponse = null;

    for (let i = 0; i < ordered.length; i++) {
      const backend = ordered[i];
      try {
        const target = new URL(url.pathname + url.search, backend.url);
        const headers = new Headers(request.headers);
        headers.set("host", target.host);
        headers.set("x-forwarded-host", url.host);
        headers.set("x-forwarded-proto", url.protocol.replace(":", ""));
        headers.set(HOP_HEADER, String(incomingHops + 1));

        const init = {
          method: request.method,
          headers,
          redirect: "manual",
        };
        if (!canRetryBody && request.body) {
          init.body = request.body;
        }

        const resp = await fetch(target.toString(), init);
        const isTransientOriginFailure =
          resp.status === 502 ||
          resp.status === 503 ||
          resp.status === 520 ||
          resp.status === 521 ||
          resp.status === 522 ||
          resp.status === 523 ||
          resp.status === 524 ||
          resp.status === 530;

        if (!isTransientOriginFailure || !canRetryBody || i === ordered.length - 1) {
          const outHeaders = new Headers(resp.headers);
          outHeaders.set("x-homebody-region", backend.region || "local");
          return new Response(resp.body, {
            status: resp.status,
            statusText: resp.statusText,
            headers: outHeaders,
          });
        }
        lastResponse = resp;
      } catch (_err) {
        if (!canRetryBody || i === ordered.length - 1) {
          break;
        }
      }
    }

    if (lastResponse) {
      return lastResponse;
    }
    return new Response("All regional backends are currently unreachable.", {
      status: 502,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  },
};
