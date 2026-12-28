// Draws crisp orthogonal pixel-style emerald arrows between linked service cards on the project canvas.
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

  function buildPath(srcRect, dstRect, stageRect, pairIndex, obstacles) {
    const sx = srcRect.left - stageRect.left;
    const sy = srcRect.top - stageRect.top;
    const sw = srcRect.width;
    const sh = srcRect.height;

    const dx = dstRect.left - stageRect.left;
    const dy = dstRect.top - stageRect.top;
    const dw = dstRect.width;
    const dh = dstRect.height;

    const sCx = sx + sw / 2;
    const sCy = sy + sh / 2;
    const dCx = dx + dw / 2;
    const dCy = dy + dh / 2;

    const sameRow = Math.abs(sCy - dCy) < Math.min(sh, dh) * 0.55;
    const offset = (pairIndex % 3 - 1) * 10;

    if (sameRow) {
      const goingRight = dCx >= sCx;
      const x1 = goingRight ? sx + sw : sx;
      const x2 = goingRight ? dx : dx + dw;
      const y1 = sCy + offset;
      const y2 = dCy + offset;

      // Check if another card sits directly between src and dst on this row.
      const minX = Math.min(x1, x2) + 4;
      const maxX = Math.max(x1, x2) - 4;
      const blocked = obstacles.some((r) => {
        const ox = r.left - stageRect.left;
        const oy = r.top - stageRect.top;
        return ox < maxX && ox + r.width > minX && oy < Math.max(y1, y2) && oy + r.height > Math.min(y1, y2);
      });

      if (!blocked) {
        const midX = (x1 + x2) / 2;
        return {
          d: `M ${x1} ${y1} L ${midX} ${y1} L ${midX} ${y2} L ${x2} ${y2}`,
          x1,
          y1,
          labelX: midX,
          labelY: (y1 + y2) / 2,
        };
      }

      // Route cleanly along the gap above the row if a middle card sits between them.
      const laneY = Math.min(sy, dy) - 14 - (pairIndex % 3) * 8;
      const topX1 = sCx + offset;
      const topX2 = dCx + offset;
      return {
        d: `M ${topX1} ${sy} L ${topX1} ${laneY} L ${topX2} ${laneY} L ${topX2} ${dy}`,
        x1: topX1,
        y1: sy,
        labelX: (topX1 + topX2) / 2,
        labelY: laneY,
      };
    }

    // Different rows: exit bottom (or top) and elbow cleanly through the inter-row gap.
    const goingDown = dCy >= sCy;
    const x1 = sCx + offset;
    const y1 = goingDown ? sy + sh : sy;
    const x2 = dCx + offset;
    const y2 = goingDown ? dy : dy + dh;
    const midY = (y1 + y2) / 2 + offset * 0.4;

    return {
      d: `M ${x1} ${y1} L ${x1} ${midY} L ${x2} ${midY} L ${x2} ${y2}`,
      x1,
      y1,
      labelX: (x1 + x2) / 2,
      labelY: midY,
    };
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

    // Crisp pixel arrowhead marker
    const defs = el("defs");
    const marker = el("marker", {
      id: "hb-link-arrow",
      viewBox: "0 0 8 8",
      refX: "7",
      refY: "4",
      markerWidth: "7",
      markerHeight: "7",
      orient: "auto",
    });
    marker.appendChild(el("path", { d: "M 0 1 L 7 4 L 0 7 Z", fill: "#34d399" }));
    defs.appendChild(marker);

    const markerHi = el("marker", {
      id: "hb-link-arrow-hi",
      viewBox: "0 0 8 8",
      refX: "7",
      refY: "4",
      markerWidth: "8",
      markerHeight: "8",
      orient: "auto",
    });
    markerHi.appendChild(el("path", { d: "M 0 1 L 7 4 L 0 7 Z", fill: "#6ee7b7" }));
    defs.appendChild(markerHi);
    svg.appendChild(defs);

    const linkGroups = [];
    let pairIndex = 0;

    for (const dstCard of cards) {
      const dstSlug = dstCard.getAttribute("data-service-slug");
      const links = parseLinks(dstCard);
      const dstRect = dstCard.getBoundingClientRect();

      for (const link of links) {
        const srcCard = bySlug.get(link.slug);
        if (!srcCard || srcCard === dstCard) continue;

        const srcRect = srcCard.getBoundingClientRect();
        const obstacles = cards
          .filter((c) => c !== srcCard && c !== dstCard)
          .map((c) => c.getBoundingClientRect());

        const geom = buildPath(srcRect, dstRect, stageRect, pairIndex++, obstacles);
        const labelText =
          link.vars.length === 1 ? link.vars[0] : `${link.vars.length} vars`;

        const g = el("g", {
          class: "canvas-link-group",
          "data-from": link.slug,
          "data-to": dstSlug,
        });

        // Subtle dark halo behind path for crisp contrast over dot grid
        g.appendChild(
          el("path", {
            d: geom.d,
            class: "canvas-link-halo",
            fill: "none",
          })
        );

        // Animated dashed emerald flow line with pixel arrowhead
        g.appendChild(
          el("path", {
            d: geom.d,
            class: "canvas-link-path",
            fill: "none",
            "marker-end": "url(#hb-link-arrow)",
          })
        );

        // Crisp 6x6 emerald port square on the source card edge
        g.appendChild(
          el("rect", {
            x: geom.x1 - 3,
            y: geom.y1 - 3,
            width: 6,
            height: 6,
            class: "canvas-link-port",
          })
        );

        // Compact mono label pill centered along the arrow
        const pillW = Math.max(46, labelText.length * 6.4 + 14);
        const pillH = 18;
        g.appendChild(
          el("rect", {
            x: geom.labelX - pillW / 2,
            y: geom.labelY - pillH / 2,
            width: pillW,
            height: pillH,
            class: "canvas-link-label-bg",
          })
        );
        const txt = el("text", {
          x: geom.labelX,
          y: geom.labelY + 3.5,
          "text-anchor": "middle",
          class: "canvas-link-label",
        });
        txt.textContent = labelText;
        g.appendChild(txt);

        svg.appendChild(g);
        linkGroups.push(g);
      }
    }

    // Wire hover highlight on cards (idempotent via dataset flag)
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
  document.addEventListener("htmx:afterSwap", () => requestAnimationFrame(renderAll));
  document.addEventListener("htmx:afterSettle", () => requestAnimationFrame(renderAll));

  // Immediately flip matching service badges + LEDs to blinking amber `deploying`
  // the instant a Deploy button is clicked (mirrors server-side ServiceStatus::Deploying).
  document.addEventListener("htmx:beforeRequest", (event) => {
    const path = event.detail && event.detail.requestConfig && event.detail.requestConfig.path;
    if (!path) return;
    const match = path.match(/\/services\/(\d+)\/deploy$/);
    if (!match) return;
    const serviceId = match[1];
    document.querySelectorAll(`[data-service-id="${serviceId}"]`).forEach((scope) => {
      const badge = scope.querySelector("[data-service-badge]");
      if (badge) {
        badge.className = "badge-warning";
        badge.textContent = "deploying";
      }
      const led = scope.querySelector("[data-service-led]");
      if (led) {
        led.className = "led led-deploying";
      }
    });
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => requestAnimationFrame(renderAll));
  } else {
    requestAnimationFrame(renderAll);
  }
})();
