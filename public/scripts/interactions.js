// Delegated UI interactions that avoid inline event handlers and HTMX eval.

// One-click copy buttons (`data-copy-text="..."`) for CLI / installer snippets.
document.addEventListener("click", function (event) {
    const btn = event.target.closest("[data-copy-text]");
    if (!btn) {
        return;
    }
    const text = btn.getAttribute("data-copy-text") || "";
    if (!text || !navigator.clipboard) {
        return;
    }
    navigator.clipboard.writeText(text).then(function () {
        const original = btn.dataset.originalLabel || btn.textContent;
        btn.dataset.originalLabel = original;
        btn.textContent = "Copied!";
        clearTimeout(Number(btn.dataset.copyTimer || 0));
        btn.dataset.copyTimer = String(
            setTimeout(function () {
                btn.textContent = original;
            }, 1800)
        );
    }).catch(function () {});
});

// Clickable table rows (`data-href="/..."`) that still let inner links/buttons work.
document.addEventListener("click", function (event) {
    const row = event.target.closest("[data-href]");
    if (!row || event.target.closest("a, button, input, select, textarea, summary")) {
        return;
    }
    const href = row.dataset.href;
    if (href && href.startsWith("/") && !href.startsWith("//")) {
        window.location.href = href;
    }
});

// Checkboxes that optimistically toggle on change (`data-revert-on-error`)
// flip back if the server rejects the request.
document.addEventListener("htmx:afterRequest", function (event) {
    const el = event.detail.elt;
    if (el && el.matches("input[type='checkbox'][data-revert-on-error]") && !event.detail.successful) {
        el.checked = !el.checked;
    }
    if (el && el.matches("form.avatar-picker-form") && !event.detail.successful) {
        const preview = el.querySelector("[data-avatar-preview]");
        if (preview && preview.dataset.originalSrc) {
            preview.src = preview.dataset.originalSrc;
            delete preview.dataset.originalSrc;
        }
        const input = el.querySelector("input[type='file']");
        if (input) {
            input.value = "";
        }
    }
});

// Auto-submit file inputs marked with `data-auto-submit` and show an immediate
// local preview on `[data-avatar-preview]` inside the same form.
document.addEventListener("change", function (event) {
    const input = event.target.closest("input[type='file'][data-auto-submit]");
    if (!input || !input.files || input.files.length === 0) {
        return;
    }
    const form = input.closest("form");
    if (!form) {
        return;
    }
    const preview = form.querySelector("[data-avatar-preview]");
    if (preview) {
        if (!preview.dataset.originalSrc) {
            preview.dataset.originalSrc = preview.src;
        }
        const url = URL.createObjectURL(input.files[0]);
        const revoke = function () {
            URL.revokeObjectURL(url);
        };
        preview.addEventListener("load", revoke, { once: true });
        preview.addEventListener("error", revoke, { once: true });
        preview.src = url;
    }
    form.requestSubmit();
});

// Drag-and-drop image upload onto forms marked with `data-drop-file="<id>"`.
document.addEventListener("dragover", function (event) {
    const zone = event.target.closest("[data-drop-file]");
    if (!zone) {
        return;
    }
    event.preventDefault();
    zone.classList.add("is-dragging");
});

document.addEventListener("dragleave", function (event) {
    const zone = event.target.closest("[data-drop-file]");
    if (!zone || zone.contains(event.relatedTarget)) {
        return;
    }
    zone.classList.remove("is-dragging");
});

document.addEventListener("drop", function (event) {
    const zone = event.target.closest("[data-drop-file]");
    if (!zone) {
        return;
    }
    event.preventDefault();
    zone.classList.remove("is-dragging");
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    const input = document.getElementById(zone.dataset.dropFile);
    if (!file || !input) {
        return;
    }
    const dt = new DataTransfer();
    dt.items.add(file);
    input.files = dt.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
});

// Self-update restart watcher (`data-self-update-watch="<old-version>"`):
// polls `/api/version` after a 1-click container upgrade and reloads once the
// freshly started container responds.
function startSelfUpdateWatchers() {
    const el = document.querySelector("[data-self-update-watch]");
    if (!el || el.dataset.watching === "1") {
        return;
    }
    el.dataset.watching = "1";
    const oldVersion = el.getAttribute("data-self-update-watch") || "";
    const startedAt = Date.now();
    let sawRestart = false;

    const poll = function () {
        fetch("/api/version", { cache: "no-store" })
            .then(function (resp) {
                if (!resp.ok) {
                    sawRestart = true;
                    return null;
                }
                return resp.json();
            })
            .then(function (data) {
                if (!data || !data.ready) {
                    sawRestart = true;
                    return;
                }
                const elapsed = Date.now() - startedAt;
                const versionChanged =
                    data.version && oldVersion && data.version !== oldVersion;
                if (versionChanged || (sawRestart && elapsed >= 3000) || elapsed >= 20000) {
                    window.location.reload();
                }
            })
            .catch(function () {
                sawRestart = true;
            });
    };

    setInterval(poll, 2000);
}

document.addEventListener("DOMContentLoaded", startSelfUpdateWatchers);
document.addEventListener("htmx:afterSwap", startSelfUpdateWatchers);

// Keep deployment & container log viewers scrolled to the newest lines at the bottom.
function scrollLogsToBottom(root) {
    const scope = root && root.querySelectorAll ? root : document;
    scope.querySelectorAll("[data-scroll-bottom]").forEach(function (el) {
        el.scrollTop = el.scrollHeight;
    });
}

document.addEventListener("DOMContentLoaded", function () {
    scrollLogsToBottom(document);
});
document.addEventListener("htmx:afterSwap", function (event) {
    scrollLogsToBottom(event.target || document);
});

// Cooldown countdown for buttons like "Send a new code" (`data-cooldown="60"`),
// matching the server's 60-second resend window so clicks always land.
function initCooldowns() {
    document.querySelectorAll("button[data-cooldown]").forEach(function (btn) {
        if (btn.dataset.cooldownActive) {
            return;
        }
        const total = parseInt(btn.dataset.cooldown, 10);
        if (!total || total <= 0) {
            return;
        }
        btn.dataset.cooldownActive = "1";
        const label = btn.textContent.trim();
        let remaining = total;
        btn.disabled = true;
        btn.textContent = label + " (" + remaining + "s)";
        const timer = setInterval(function () {
            if (!btn.isConnected) {
                clearInterval(timer);
                return;
            }
            remaining -= 1;
            if (remaining <= 0) {
                clearInterval(timer);
                btn.disabled = false;
                btn.textContent = label;
            } else {
                btn.textContent = label + " (" + remaining + "s)";
            }
        }, 1000);
    });
}

document.addEventListener("htmx:afterSwap", initCooldowns);
initCooldowns();

// Interactive hover & touch-scrub crosshairs for SVG metric charts (`[data-metric-chart]`).
// Zero inline styles or inline handlers (strict CSP safe).
(function initMetricCharts() {
    function parseChartPoints(svg) {
        if (svg._hbChartPoints) {
            return svg._hbChartPoints;
        }
        try {
            const parsed = JSON.parse(svg.getAttribute("data-chart-points") || "[]");
            svg._hbChartPoints = Array.isArray(parsed) ? parsed : [];
        } catch (_) {
            svg._hbChartPoints = [];
        }
        return svg._hbChartPoints;
    }

    function formatClock(ts) {
        if (!ts) {
            return "";
        }
        try {
            return new Date(ts).toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit",
            });
        } catch (_) {
            return "";
        }
    }

    function setPanelHover(svg, active) {
        const panel = svg.closest("#service-usage-panel, #project-usage-panel");
        if (!panel) {
            return;
        }
        if (active) {
            panel.dataset.chartHovering = "1";
        } else {
            delete panel.dataset.chartHovering;
        }
    }

    function scrubChart(svg, clientX) {
        const points = parseChartPoints(svg);
        if (!points.length) {
            return;
        }
        const rect = svg.getBoundingClientRect();
        if (!rect.width) {
            return;
        }
        const svgX = Math.max(0, Math.min(240, ((clientX - rect.left) / rect.width) * 240));
        let best = points[0];
        let bestDist = Math.abs(best.x - svgX);
        for (let i = 1; i < points.length; i++) {
            const d = Math.abs(points[i].x - svgX);
            if (d < bestDist) {
                best = points[i];
                bestDist = d;
            }
        }

        const cursor = svg.querySelector("[data-chart-cursor]");
        const dot = svg.querySelector("[data-chart-dot]");
        if (cursor) {
            cursor.setAttribute("x1", String(best.x));
            cursor.setAttribute("x2", String(best.x));
            cursor.removeAttribute("hidden");
        }
        if (dot) {
            dot.setAttribute("cx", String(best.x));
            dot.setAttribute("cy", String(best.y));
            dot.removeAttribute("hidden");
        }

        const card = svg.closest("[data-metric-chart-card]");
        if (card) {
            const defEl = card.querySelector("[data-chart-default]");
            const readEl = card.querySelector("[data-chart-readout]");
            if (defEl) {
                defEl.classList.add("hidden");
            }
            if (readEl) {
                const parts = [best.v];
                const clock = formatClock(best.ts);
                if (clock) {
                    parts.push(clock);
                }
                if (best.m) {
                    parts.push(best.m);
                }
                readEl.textContent = parts.join(" · ");
                readEl.classList.remove("hidden");
            }
        }
        setPanelHover(svg, true);
    }

    function clearChart(svg) {
        const cursor = svg.querySelector("[data-chart-cursor]");
        const dot = svg.querySelector("[data-chart-dot]");
        if (cursor) {
            cursor.setAttribute("hidden", "");
        }
        if (dot) {
            dot.setAttribute("hidden", "");
        }
        const card = svg.closest("[data-metric-chart-card]");
        if (card) {
            const defEl = card.querySelector("[data-chart-default]");
            const readEl = card.querySelector("[data-chart-readout]");
            if (defEl) {
                defEl.classList.remove("hidden");
            }
            if (readEl) {
                readEl.classList.add("hidden");
                readEl.textContent = "";
            }
        }
        setPanelHover(svg, false);
    }

    document.addEventListener("pointermove", function (event) {
        const svg = event.target.closest && event.target.closest("[data-metric-chart]");
        if (!svg) {
            return;
        }
        scrubChart(svg, event.clientX);
    });

    document.addEventListener("pointerout", function (event) {
        const svg = event.target.closest && event.target.closest("[data-metric-chart]");
        if (!svg) {
            return;
        }
        if (event.relatedTarget && svg.contains(event.relatedTarget)) {
            return;
        }
        clearChart(svg);
    });

    document.addEventListener(
        "touchmove",
        function (event) {
            const svg = event.target.closest && event.target.closest("[data-metric-chart]");
            if (!svg || !event.touches || !event.touches.length) {
                return;
            }
            scrubChart(svg, event.touches[0].clientX);
        },
        { passive: true }
    );

    document.addEventListener("touchend", function (event) {
        const svg = event.target.closest && event.target.closest("[data-metric-chart]");
        if (svg) {
            clearChart(svg);
        }
    });

    // Pause 5s auto-refresh while the user is actively inspecting a chart spike.
    document.addEventListener("htmx:beforeRequest", function (event) {
        const elt = event.detail && event.detail.elt;
        if (elt && elt.dataset && elt.dataset.chartHovering === "1") {
            event.preventDefault();
        }
    });
})();
