// Draws clean, minimal dashed arrows from consumer services -> linked provider services (e.g. app -> postgres).
(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function parseLinks(card) {
    const raw = (card.getAttribute("data-service-link-labels") || "").trim();
    if (!raw) return [];
    const results = [];
    for (const part of raw.split(";")) {
      const idx = part.indexOf(":");
      if (idx <= 0) continue;
      const slug = part.slice(0, idx).trim();
      const vars = part
        .slice(idx + 1)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (slug) results.push({ slug, vars });
    }
    return results;
  }

  function buildPath(fromRect, toRect, stageRect, pairIndex, obstacles) {
    const fx = fromRect.left - stageRect.left;
    const fy = fromRect.top - stageRect.top;
    const fw = fromRect.width;
    const fh = fromRect.height;

    const tx = toRect.left - stageRect.left;
    const ty = toRect.top - stageRect.top;
    const tw = toRect.width;
    const th = toRect.height;

    const fCx = fx + fw / 2;
    const fCy = fy + fh / 2;
    const tCx = tx + tw / 2;
    const tCy = ty + th / 2;

    const sameRow = Math.abs(fCy - tCy) < Math.min(fh, th) * 0.55;
    const pad = 4;

    if (sameRow) {
      const goingRight = tCx >= fCx;
      const x1 = goingRight ? fx + fw + pad : fx - pad;
      const x2 = goingRight ? tx - pad : tx + tw + pad;
      const y = (fCy + tCy) / 2;

      const minX = Math.min(x1, x2) + 4;
      const maxX = Math.max(x1, x2) - 4;
      const blocked = obstacles.some((r) => {
        const ox = r.left - stageRect.left;
        const oy = r.top - stageRect.top;
        return ox < maxX && ox + r.width > minX && oy < y && oy + r.height > y;
      });

      if (!blocked) {
        return `M ${x1} ${y} L ${x2} ${y}`;
      }

      const topSpace = Math.min(fy, ty);
      const laneY = Math.max(6, topSpace - 22 - (pairIndex % 2) * 8);
      return `M ${fCx} ${fy - pad} L ${fCx} ${laneY} L ${tCx} ${laneY} L ${tCx} ${ty - pad}`;
    }

    const goingDown = tCy >= fCy;
    const y1 = goingDown ? fy + fh + pad : fy - pad;
    const y2 = goingDown ? ty - pad : ty + th + pad;
    const minY = Math.min(y1, y2) + 4;
    const maxY = Math.max(y1, y2) - 4;
    const minX = Math.min(fCx, tCx);
    const maxX = Math.max(fCx, tCx);

    const blocking = obstacles.filter((r) => {
      const ox = r.left - stageRect.left;
      const oy = r.top - stageRect.top;
      const verticallyBetween = oy < maxY && oy + r.height > minY;
      const crossesX = ox < maxX + 12 && ox + r.width > minX - 12;
      return verticallyBetween && crossesX;
    });

    if (blocking.length > 0) {
      // Route cleanly around intermediate cards along the side gutter instead
      // of cutting through the middle of stacked cards (e.g. mobile 1-col).
      const useLeft = pairIndex % 2 === 1;
      if (useLeft) {
        const leftEdge = Math.min(
          fx,
          tx,
          ...blocking.map((r) => r.left - stageRect.left)
        );
        const laneX = leftEdge - 10;
        const startX = fx - pad;
        const endX = tx - pad;
        return `M ${startX} ${fCy} L ${laneX} ${fCy} L ${laneX} ${tCy} L ${endX} ${tCy}`;
      }
      const rightEdge = Math.max(
        fx + fw,
        tx + tw,
        ...blocking.map((r) => r.right - stageRect.left)
      );
      const laneX = rightEdge + 10;
      const startX = fx + fw + pad;
      const endX = tx + tw + pad;
      return `M ${startX} ${fCy} L ${laneX} ${fCy} L ${laneX} ${tCy} L ${endX} ${tCy}`;
    }

    const midY = (y1 + y2) / 2;
    return `M ${fCx} ${y1} L ${fCx} ${midY} L ${tCx} ${midY} L ${tCx} ${y2}`;
  }

  function renderStage(stage) {
    const svg = stage.querySelector("[data-canvas-links]");
    if (!svg) return;

    const cards = Array.from(stage.querySelectorAll("[data-service-slug]"));
    const bySlug = new Map();
    for (const card of cards) {
      bySlug.set(card.getAttribute("data-service-slug"), card);
    }

    const stageRect = stage.getBoundingClientRect();
    if (stageRect.width === 0 || stageRect.height === 0) return;

    svg.setAttribute("viewBox", `0 0 ${stageRect.width} ${stageRect.height}`);
    svg.replaceChildren();

    const accentColor =
      getComputedStyle(document.documentElement)
        .getPropertyValue("--hb-accent")
        .trim() || "#e59355";

    // Minimal crisp chevron arrowhead
    const defs = el("defs");
    const marker = el("marker", {
      id: "hb-link-arrow",
      viewBox: "0 0 8 8",
      refX: "6",
      refY: "4",
      markerWidth: "6",
      markerHeight: "6",
      orient: "auto",
    });
    marker.appendChild(
      el("path", {
        d: "M 1.5 1.5 L 6 4 L 1.5 6.5",
        fill: "none",
        stroke: accentColor,
        "stroke-width": "1.4",
        "stroke-linecap": "round",
      })
    );
    defs.appendChild(marker);
    svg.appendChild(defs);

    let pairIndex = 0;
    const rectByCard = new Map();
    for (const c of cards) {
      rectByCard.set(c, c.getBoundingClientRect());
    }

    for (const consumerCard of cards) {
      const consumerSlug = consumerCard.getAttribute("data-service-slug");
      const links = parseLinks(consumerCard);
      const fromRect = rectByCard.get(consumerCard);

      for (const link of links) {
        const providerCard = bySlug.get(link.slug);
        if (!providerCard || providerCard === consumerCard) continue;

        const toRect = rectByCard.get(providerCard);
        const obstacles = [];
        for (const c of cards) {
          if (c !== consumerCard && c !== providerCard) {
            obstacles.push(rectByCard.get(c));
          }
        }

        // Arrow points from consumer (app) -> provider (database/plugin)
        const d = buildPath(fromRect, toRect, stageRect, pairIndex++, obstacles);

        const g = el("g", {
          class: "canvas-link-group",
          "data-from": consumerSlug,
          "data-to": link.slug,
        });

        const titleEl = el("title");
        titleEl.textContent = `${consumerSlug} → ${link.slug} (${link.vars.join(", ")})`;
        g.appendChild(titleEl);

        g.appendChild(
          el("path", {
            d,
            class: "canvas-link-path",
            fill: "none",
            "marker-end": "url(#hb-link-arrow)",
          })
        );

        svg.appendChild(g);
      }
    }

    for (const card of cards) {
      if (card.dataset.linkHoverWired === "true") continue;
      card.dataset.linkHoverWired = "true";
      const slug = card.getAttribute("data-service-slug");

      card.addEventListener("mouseenter", () => {
        const groups = stage.querySelectorAll(".canvas-link-group");
        if (groups.length === 0) return;
        for (const g of groups) {
          const touches =
            g.getAttribute("data-from") === slug || g.getAttribute("data-to") === slug;
          g.classList.toggle("is-active", touches);
          g.classList.toggle("is-dimmed", !touches);
        }
      });

      card.addEventListener("mouseleave", () => {
        const groups = stage.querySelectorAll(".canvas-link-group");
        for (const g of groups) {
          g.classList.remove("is-active", "is-dimmed");
        }
      });
    }
  }

  function renderAll() {
    document.querySelectorAll("[data-canvas-stage]").forEach(renderStage);
  }

  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(renderAll, 50);
  });
  document.addEventListener("htmx:afterSettle", () => requestAnimationFrame(renderAll));
  window.addEventListener("hb:themechange", () => requestAnimationFrame(renderAll));

  // Immediately flip matching service badges + LEDs to blinking amber `deploying`
  // the instant a Deploy button is clicked (mirrors server-side ServiceStatus::Deploying),
  // and roll them back cleanly if the deploy request fails (e.g. 409 capacity/budget error).
  document.addEventListener("htmx:beforeRequest", (event) => {
    const path = event.detail && event.detail.requestConfig && event.detail.requestConfig.path;
    if (!path) return;
    const match = path.match(/\/services\/(\d+)\/deploy(?:\?|$)/);
    if (!match) return;
    const serviceId = match[1];
    document.querySelectorAll(`[data-service-id="${serviceId}"]`).forEach((scope) => {
      const badge = scope.querySelector("[data-service-badge]");
      if (badge) {
        if (badge.dataset.prevBadgeClass === undefined) {
          badge.dataset.prevBadgeClass = badge.className;
          badge.dataset.prevBadgeText = badge.textContent || "";
        }
        badge.className = "badge-warning";
        badge.textContent = "deploying";
      }
      const led = scope.querySelector("[data-service-led]");
      if (led) {
        if (led.dataset.prevLedClass === undefined) {
          led.dataset.prevLedClass = led.className;
        }
        led.className = "led led-deploying";
      }
    });
  });

  document.addEventListener("htmx:afterRequest", (event) => {
    const path = event.detail && event.detail.requestConfig && event.detail.requestConfig.path;
    if (!path) return;
    const match = path.match(/\/services\/(\d+)\/deploy(?:\?|$)/);
    if (!match) return;
    const serviceId = match[1];
    const failed = !event.detail || !event.detail.successful;
    document.querySelectorAll(`[data-service-id="${serviceId}"]`).forEach((scope) => {
      const badge = scope.querySelector("[data-service-badge]");
      if (badge && badge.dataset.prevBadgeClass !== undefined) {
        if (failed) {
          badge.className = badge.dataset.prevBadgeClass;
          badge.textContent = badge.dataset.prevBadgeText || "";
        }
        delete badge.dataset.prevBadgeClass;
        delete badge.dataset.prevBadgeText;
      }
      const led = scope.querySelector("[data-service-led]");
      if (led && led.dataset.prevLedClass !== undefined) {
        if (failed) {
          led.className = led.dataset.prevLedClass;
        }
        delete led.dataset.prevLedClass;
      }
    });
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => requestAnimationFrame(renderAll));
  } else {
    requestAnimationFrame(renderAll);
  }
})();
