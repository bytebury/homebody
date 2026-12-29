// Homebody $0 Cloudflare Edge Geo-Router Worker
// Routes incoming HTTPS requests to the geographically closest regional backend
// using Cloudflare's free `request.cf.continent` metadata, with automatic
// regional failover on 502/503/52x/530 or upstream network errors.

const CONFIG = __HOMEBODY_GEO_CONFIG__;
const HOP_HEADER = "x-homebody-geo-hop";
const MAX_RETRY_BODY_BYTES = 1024 * 1024;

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
  return null;
}

function weightedOrder(list) {
  const remaining = list.slice();
  const out = [];
  while (remaining.length > 0) {
    let total = 0;
    for (const item of remaining) total += Math.max(1, item.weight || 100);
    let pick = Math.random() * total;
    let chosen = 0;
    for (let i = 0; i < remaining.length; i++) {
      pick -= Math.max(1, remaining[i].weight || 100);
      if (pick <= 0) {
        chosen = i;
        break;
      }
    }
    out.push(remaining.splice(chosen, 1)[0]);
  }
  return out;
}

function orderBackends(backends, continent) {
  const sortByGeoAndWeight = (list) => {
    const buckets = new Map();
    for (const b of list) {
      const score = regionScore(b.region, continent);
      if (!buckets.has(score)) buckets.set(score, []);
      buckets.get(score).push(b);
    }
    const ordered = [];
    for (const score of Array.from(buckets.keys()).sort((a, b) => a - b)) {
      ordered.push(...weightedOrder(buckets.get(score)));
    }
    return ordered;
  };
  const primaries = backends.filter((b) => !b.is_backup);
  const backups = backends.filter((b) => b.is_backup);
  return [...sortByGeoAndWeight(primaries), ...sortByGeoAndWeight(backups)];
}

export default {
  async fetch(request) {
    const rawHop = request.headers.get(HOP_HEADER);
    let incomingHops = 0;
    if (rawHop !== null) {
      const trimmed = rawHop.trim();
      if (!/^\d+$/.test(trimmed)) {
        return new Response("Invalid geo-router hop header.", { status: 508 });
      }
      incomingHops = parseInt(trimmed, 10);
      if (incomingHops >= 2) {
        return new Response("Geo-router loop detected.", { status: 508 });
      }
    }

    const url = new URL(request.url);
    const rule = matchRule(CONFIG.rules || [], url.pathname);
    if (!rule || !rule.backends || rule.backends.length === 0) {
      return fetch(request);
    }

    const continent = (request.cf && request.cf.continent) || "NA";
    const ordered = orderBackends(rule.backends, continent);
    const isIdempotent =
      request.method === "GET" ||
      request.method === "HEAD" ||
      request.method === "OPTIONS" ||
      (request.method === "DELETE" && !request.body);
    const contentLen = parseInt(request.headers.get("content-length") || "0", 10);
    const canBufferBody =
      !isIdempotent &&
      request.body !== null &&
      Number.isFinite(contentLen) &&
      contentLen > 0 &&
      contentLen <= MAX_RETRY_BODY_BYTES;
    const bufferedBody = canBufferBody ? await request.arrayBuffer() : null;

    let lastResponse = null;

    for (let i = 0; i < ordered.length; i++) {
      const backend = ordered[i];
      let target;
      try {
        const base = new URL(backend.url);
        target = new URL(base.origin);
        target.pathname = url.pathname;
        target.search = url.search;
        if (target.origin !== base.origin) {
          continue;
        }
      } catch (_e) {
        continue;
      }

      try {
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
        if (bufferedBody !== null) {
          init.body = bufferedBody;
        } else if (!isIdempotent && request.body) {
          init.body = request.body;
        }

        const resp = await fetch(target.toString(), init);
        if (resp.status === 101 || resp.webSocket) {
          if (lastResponse && lastResponse.body) {
            try {
              await lastResponse.body.cancel();
            } catch (_e) {}
          }
          return resp;
        }

        const isConnectOutage =
          resp.status === 521 ||
          resp.status === 522 ||
          resp.status === 523 ||
          resp.status === 530;
        const isTransientOriginFailure =
          isConnectOutage ||
          resp.status === 502 ||
          resp.status === 503 ||
          resp.status === 520 ||
          resp.status === 524;

        const canFailoverThisStatus =
          i < ordered.length - 1 &&
          ((isIdempotent && isTransientOriginFailure) ||
            (bufferedBody !== null && isConnectOutage));

        if (!canFailoverThisStatus) {
          if (lastResponse && lastResponse.body) {
            try {
              await lastResponse.body.cancel();
            } catch (_e) {}
          }
          const outHeaders = new Headers(resp.headers);
          outHeaders.set("x-homebody-region", backend.region || "local");
          const loc = outHeaders.get("location");
          if (loc && loc.startsWith(target.origin)) {
            outHeaders.set("location", url.origin + loc.slice(target.origin.length));
          }
          return new Response(resp.body, {
            status: resp.status,
            statusText: resp.statusText,
            headers: outHeaders,
          });
        }

        if (lastResponse && lastResponse.body) {
          try {
            await lastResponse.body.cancel();
          } catch (_e) {}
        }
        lastResponse = resp;
      } catch (_err) {
        const canRetryNetwork =
          i < ordered.length - 1 && (isIdempotent || bufferedBody !== null);
        if (!canRetryNetwork) {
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
