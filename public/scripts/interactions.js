// Delegated UI interactions that avoid inline event handlers and HTMX eval.

function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.className = "sr-only";
        document.body.appendChild(ta);
        ta.select();
        try {
            const ok = document.execCommand("copy");
            document.body.removeChild(ta);
            if (ok) resolve();
            else reject(new Error("copy failed"));
        } catch (err) {
            document.body.removeChild(ta);
            reject(err);
        }
    });
}

// One-click copy buttons (`data-copy-text="..."`) for CLI / installer snippets.
document.addEventListener("click", function (event) {
    const btn = event.target.closest("[data-copy-text]");
    if (!btn) {
        return;
    }
    const text = btn.getAttribute("data-copy-text") || "";
    if (!text) {
        return;
    }
    copyTextToClipboard(text).then(function () {
        const labelEl = btn.querySelector("span") || btn;
        const original = btn.dataset.originalLabel || labelEl.textContent;
        btn.dataset.originalLabel = original;
        labelEl.textContent = "Copied!";
        clearTimeout(Number(btn.dataset.copyTimer || 0));
        btn.dataset.copyTimer = String(
            setTimeout(function () {
                labelEl.textContent = original;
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
    const file = input.files[0];
    const preview = form.querySelector("img[data-avatar-preview]");
    if (
        preview instanceof HTMLImageElement &&
        file &&
        /^image\/(png|jpeg|webp|gif|avif)$/i.test(file.type)
    ) {
        if (!preview.dataset.originalSrc) {
            preview.dataset.originalSrc = preview.src;
        }
        const url = URL.createObjectURL(file);
        if (url.startsWith("blob:")) {
            const revoke = function () {
                URL.revokeObjectURL(url);
            };
            preview.addEventListener("load", revoke, { once: true });
            preview.addEventListener("error", revoke, { once: true });
            preview.src = url;
        }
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

    const timer = setInterval(function () {
        if (!el.isConnected) {
            clearInterval(timer);
            return;
        }
        poll();
    }, 2000);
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
    const scope = event.target || document;
    scrollLogsToBottom(scope);
    // Focus dynamically swapped `[autofocus]` fields (such as OTP `#code`).
    if (scope && scope.querySelector) {
        const auto = scope.querySelector("[autofocus]");
        if (auto && typeof auto.focus === "function" && !scope.contains(document.activeElement)) {
            auto.focus();
        }
    }
});

// Cmd/Ctrl+Enter submits database SQL query forms from multiline textareas.
document.addEventListener("keydown", function (event) {
    if (!(event.metaKey || event.ctrlKey) || event.key !== "Enter") return;
    const target = event.target;
    if (!target || !target.matches || !target.matches("textarea[data-sql-submit-shortcut]")) return;
    const form = target.closest("form");
    if (!form) return;
    event.preventDefault();
    if (typeof form.requestSubmit === "function") {
        form.requestSubmit();
    } else {
        form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    }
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

    // Pause periodic HTMX pollers while hovering a chart, when the browser tab
    // is backgrounded, or when the poller lives inside a hidden tab/modal.
    document.addEventListener("htmx:beforeRequest", function (event) {
        const elt = event.detail && event.detail.elt;
        if (!elt) {
            return;
        }
        if (elt.dataset && elt.dataset.chartHovering === "1") {
            event.preventDefault();
            return;
        }
        const trigger = elt.getAttribute && (elt.getAttribute("hx-trigger") || "");
        if (trigger.indexOf("every ") !== -1) {
            if (document.hidden || elt.closest("[hidden]")) {
                event.preventDefault();
            }
        }
    });
})();

// Full-page tabbed navigation (`[data-page-tabs-root]`) with `?tab=` URL sync
// and legacy `#anchor` deep-link support. Zero inline handlers (strict CSP).
(function initPageTabs() {
    function activateTab(root, tabName, updateUrl) {
        const tabs = root.querySelectorAll("[data-page-tab]");
        const panels = root.querySelectorAll("[data-page-panel]");
        if (!tabs.length || !panels.length) {
            return;
        }
        let target = tabName;
        const hasTarget = Array.prototype.some.call(tabs, function (btn) {
            return btn.getAttribute("data-page-tab") === target;
        });
        if (!hasTarget) {
            target = tabs[0].getAttribute("data-page-tab");
        }
        tabs.forEach(function (btn) {
            const active = btn.getAttribute("data-page-tab") === target;
            btn.classList.toggle("modal-tab-active", active);
            btn.setAttribute("aria-selected", active ? "true" : "false");
        });
        panels.forEach(function (panel) {
            const active = panel.getAttribute("data-page-panel") === target;
            if (active) {
                panel.removeAttribute("hidden");
                if (window.htmx) {
                    panel.querySelectorAll("[hx-trigger*='hb-tab-activated']").forEach(function (el) {
                        if (el.dataset.tabLoaded !== "1") {
                            el.dataset.tabLoaded = "1";
                            window.htmx.trigger(el, "hb-tab-activated");
                        }
                    });
                }
            } else {
                panel.setAttribute("hidden", "");
            }
        });
        if (updateUrl && window.history && window.history.replaceState) {
            try {
                const url = new URL(window.location.href);
                if (target === root.getAttribute("data-default-tab")) {
                    url.searchParams.delete("tab");
                } else {
                    url.searchParams.set("tab", target);
                }
                url.hash = "";
                window.history.replaceState(null, "", url.pathname + url.search);
            } catch (_) {}
        }
    }

    document.addEventListener("click", function (event) {
        const btn = event.target.closest && event.target.closest("[data-page-tab]");
        if (!btn) {
            return;
        }
        const root = btn.closest("[data-page-tabs-root]");
        if (!root) {
            return;
        }
        event.preventDefault();
        activateTab(root, btn.getAttribute("data-page-tab"), true);
    });

    function syncHashTab() {
        const hash = (window.location.hash || "").replace(/^#/, "");
        if (!hash) {
            return;
        }
        const targetEl = document.getElementById(hash);
        if (!targetEl) {
            return;
        }
        const panel = targetEl.closest("[data-page-panel]");
        const root = targetEl.closest("[data-page-tabs-root]");
        if (panel && root) {
            activateTab(root, panel.getAttribute("data-page-panel"), false);
        }
    }

    document.addEventListener("DOMContentLoaded", syncHashTab);
    window.addEventListener("hashchange", syncHashTab);
})();

// Delivery channel radio-tile picker (`[data-channel-picker]`): swaps active
// tile styling and toggles Discord / Slack / Custom Webhook panels cleanly.
(function initChannelPicker() {
    function syncPicker(picker, selected) {
        picker.querySelectorAll("[data-channel-card]").forEach(function (card) {
            const isSelected = card.getAttribute("data-channel-card") === selected;
            card.classList.toggle("is-selected", isSelected);
        });
        picker.querySelectorAll("[data-channel-panel]").forEach(function (panel) {
            const isSelected = panel.getAttribute("data-channel-panel") === selected;
            if (isSelected) {
                panel.removeAttribute("hidden");
            } else {
                panel.setAttribute("hidden", "");
            }
        });
    }

    document.addEventListener("change", function (event) {
        const input = event.target;
        if (!input || input.name !== "channel_picker") {
            return;
        }
        const picker = input.closest("[data-channel-picker]");
        if (!picker) {
            return;
        }
        syncPicker(picker, input.value);
    });
})();

// Auto-growing textareas (`textarea[data-autogrow]`): smoothly expands up to
// a sensible max-height (352px / 22rem) on input, modal open, and tab switch.
(function initAutogrowTextareas() {
    const MAX_HEIGHT = 352;
    const MIN_HEIGHT = 120;

    function resize(el) {
        if (!el || el.offsetParent === null) return;
        el.style.height = "auto";
        const target = Math.max(MIN_HEIGHT, Math.min(el.scrollHeight + 2, MAX_HEIGHT));
        el.style.height = target + "px";
    }

    function resizeAll(root) {
        (root || document).querySelectorAll("textarea[data-autogrow]").forEach(resize);
    }

    document.addEventListener("input", function (event) {
        const target = event.target;
        if (target && target.matches && target.matches("textarea[data-autogrow]")) {
            resize(target);
        }
    });

    document.addEventListener("click", function (event) {
        if (event.target && event.target.closest && event.target.closest("[data-inspect-tab]")) {
            requestAnimationFrame(function () {
                resizeAll(document);
            });
        }
    });

    document.addEventListener("htmx:afterSwap", function (event) {
        requestAnimationFrame(function () {
            resizeAll(event.target);
        });
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () {
            resizeAll(document);
        });
    } else {
        resizeAll(document);
    }
})();

// Global `/` keyboard shortcut to focus `[data-search-shortcut]` inputs
// (and Escape to blur cleanly).
(function initSearchShortcut() {
    document.addEventListener("keydown", function (event) {
        if (event.metaKey || event.ctrlKey || event.altKey) return;
        const active = document.activeElement;
        const isTyping =
            active &&
            (active.tagName === "INPUT" ||
                active.tagName === "TEXTAREA" ||
                active.tagName === "SELECT" ||
                active.isContentEditable);

        if (event.key === "/" && !isTyping) {
            const target = document.querySelector("[data-search-shortcut]");
            if (!target) return;
            event.preventDefault();
            target.focus();
            if (typeof target.select === "function") target.select();
        } else if (
            event.key === "Escape" &&
            active &&
            active.matches &&
            active.matches("[data-search-shortcut]")
        ) {
            active.blur();
        }
    });
})();

// Automatically make inline status & alert banners dismissible with a crisp
// pixel close button across the whole app (excluding `#toast` and opted-out elements).
(function initDismissibleBanners() {
    const SELECTOR =
        '[role="status"]:not(#toast):not([data-no-dismiss]), [role="alert"]:not(#toast):not([data-no-dismiss])';

    function enhance(el) {
        if (!el || el.dataset.dismissWired === "1") return;
        if (el.querySelector("[data-banner-dismiss]")) return;
        // Skip tiny inline elements or empty containers
        if (!el.textContent || !el.textContent.trim()) return;
        if (el.tagName === "SPAN" || el.tagName === "P") return;

        el.dataset.dismissWired = "1";
        el.classList.add("banner-dismissible");

        const contentWrap = document.createElement("div");
        contentWrap.className = "min-w-0 flex-1";
        while (el.firstChild) {
            contentWrap.appendChild(el.firstChild);
        }

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "banner-dismiss-btn";
        btn.setAttribute("aria-label", "Dismiss message");
        btn.setAttribute("title", "Dismiss");
        btn.setAttribute("data-banner-dismiss", "1");

        const svgNS = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(svgNS, "svg");
        svg.setAttribute("width", "10");
        svg.setAttribute("height", "10");
        svg.setAttribute("viewBox", "0 0 10 10");
        svg.setAttribute("shape-rendering", "crispEdges");
        svg.setAttribute("aria-hidden", "true");
        svg.classList.add("pixel-art");
        const path = document.createElementNS(svgNS, "path");
        path.setAttribute("fill", "currentColor");
        path.setAttribute(
            "d",
            "M1 1h2v2H1V1zm6 0h2v2H7V1zM3 3h4v4H3V3zM1 7h2v2H1V7zm6 0h2v2H7V7z"
        );
        svg.appendChild(path);
        btn.appendChild(svg);

        btn.addEventListener("click", function () {
            el.remove();
        });

        el.appendChild(contentWrap);
        el.appendChild(btn);
    }

    function scan(root) {
        if (!root) return;
        if (root.matches && root.matches(SELECTOR)) {
            enhance(root);
        }
        if (root.querySelectorAll) {
            root.querySelectorAll(SELECTOR).forEach(enhance);
        }
    }

    document.addEventListener("htmx:afterSwap", function (event) {
        scan(event.target);
    });
    document.addEventListener("htmx:afterSettle", function (event) {
        scan(event.target);
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () {
            scan(document);
        });
    } else {
        scan(document);
    }
})();

// Automatically add a Copy button (and language badge) to `.prose pre` code blocks.
(function initCodeBlockCopyButtons() {
    function enhancePre(pre) {
        if (!pre || pre.dataset.copyWired === "1") return;
        const codeEl = pre.querySelector("code") || pre;
        const rawText = (codeEl.textContent || "").trim();
        if (!rawText) return;

        pre.dataset.copyWired = "1";

        const wrap = document.createElement("div");
        wrap.className = "code-block-wrap";
        pre.parentNode.insertBefore(wrap, pre);

        const bar = document.createElement("div");
        bar.className = "code-block-bar";

        const lang = (pre.getAttribute("data-lang") || "").trim();
        const langLabel = document.createElement("span");
        langLabel.className = "code-block-lang";
        langLabel.textContent = lang || "code";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "code-copy-btn";
        btn.setAttribute("data-copy-text", rawText);
        btn.setAttribute("aria-label", "Copy code snippet");

        const svgNS = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(svgNS, "svg");
        svg.setAttribute("width", "11");
        svg.setAttribute("height", "11");
        svg.setAttribute("viewBox", "0 0 12 12");
        svg.setAttribute("shape-rendering", "crispEdges");
        svg.setAttribute("aria-hidden", "true");
        svg.classList.add("pixel-art");
        const path = document.createElementNS(svgNS, "path");
        path.setAttribute("fill", "currentColor");
        path.setAttribute("d", "M4 1h7v7H4V1zm1 1v5h5V2H5zM1 4h2v1H2v5h5V9h1v2H1V4z");
        svg.appendChild(path);

        const label = document.createElement("span");
        label.textContent = "Copy";

        btn.appendChild(svg);
        btn.appendChild(label);

        bar.appendChild(langLabel);
        bar.appendChild(btn);
        wrap.appendChild(bar);
        wrap.appendChild(pre);
    }

    function isStandalonePwa() {
        return Boolean(
            (window.matchMedia &&
                window.matchMedia("(display-mode: standalone)").matches) ||
            window.navigator.standalone === true
        );
    }

    function enhanceExternalLinks(root) {
        if (!root || !root.querySelectorAll) return;
        const standalone = isStandalonePwa();

        // Inside an installed mobile PWA, opening a node dashboard in `_blank`
        // spawns a separate out-of-scope Custom Tab task so tapping X closes
        // the entire app instead of returning to homebody.cloud. Navigating
        // same-tab keeps the PWA task underneath so X returns to the main site.
        if (standalone) {
            root.querySelectorAll("a[data-pwa-same-tab]").forEach(function (a) {
                a.removeAttribute("target");
            });
        }

        root.querySelectorAll("a[href]").forEach(function (a) {
            if (a.hasAttribute("target")) return;
            if (standalone && a.hasAttribute("data-pwa-same-tab")) return;
            const raw = (a.getAttribute("href") || "").trim();
            if (
                !raw ||
                raw.startsWith("#") ||
                raw.startsWith("/") ||
                raw.startsWith("mailto:") ||
                raw.startsWith("tel:")
            ) {
                return;
            }
            try {
                const parsed = new URL(a.href, window.location.href);
                if (
                    (parsed.protocol === "http:" || parsed.protocol === "https:") &&
                    parsed.origin !== window.location.origin
                ) {
                    a.setAttribute("target", "_blank");
                    a.setAttribute("rel", "noopener noreferrer");
                }
            } catch {
                // Ignore malformed href values.
            }
        });
    }

    function syncS3Settings(box, providerChanged) {
        if (!box) return;
        const checked = box.querySelector("input[data-s3-provider]:checked");
        const provider = checked ? checked.value : "aws";

        const r2Wrap = box.querySelector('[data-s3-field="r2_account"]');
        const endpointWrap = box.querySelector('[data-s3-field="endpoint"]');
        const regionWrap = box.querySelector('[data-s3-field="region"]');
        const prefixWrap = box.querySelector('[data-s3-field="prefix"]');
        const summary = box.querySelector("[data-s3-summary]");

        const r2Input = box.querySelector("[data-r2-account-id]");
        const endpointInput = box.querySelector('input[name="s3_endpoint"]');
        const bucketInput = box.querySelector('input[name="s3_bucket"]');
        const regionInput = box.querySelector('input[name="s3_region"]');
        const prefixInput = box.querySelector('input[name="s3_prefix"]');
        const keyInput = box.querySelector('input[name="s3_access_key_id"]');
        const secretInput = box.querySelector('input[name="s3_secret_access_key"]');

        const regionLabel = box.querySelector("[data-s3-region-label]");
        const keyLabel = box.querySelector("[data-s3-key-label]");
        const secretLabel = box.querySelector("[data-s3-secret-label]");

        if (r2Wrap) r2Wrap.hidden = provider !== "r2";
        if (endpointWrap) endpointWrap.hidden = provider !== "custom";
        if (regionWrap) regionWrap.hidden = provider === "r2";
        if (prefixWrap) prefixWrap.hidden = provider !== "custom";
        if (summary) summary.hidden = provider === "custom";

        const keepSavedSecret =
            secretInput && secretInput.placeholder && secretInput.placeholder.indexOf("saved") !== -1;

        if (provider === "aws") {
            if (regionInput) {
                const cur = regionInput.value.trim();
                if (!cur || cur === "auto" || (providerChanged && /\d{3}$/.test(cur))) {
                    regionInput.value = "us-east-1";
                }
                regionInput.setAttribute("list", "s3_aws_regions");
                regionInput.placeholder = "us-east-1";
            }
            const region = regionInput ? regionInput.value.trim().toLowerCase() : "us-east-1";
            if (endpointInput) {
                endpointInput.value = region
                    ? "https://s3." + region + ".amazonaws.com"
                    : "";
            }
            if (regionLabel) regionLabel.textContent = "AWS Region";
            if (keyLabel) keyLabel.textContent = "Access Key ID";
            if (keyInput) keyInput.placeholder = "AKIA...";
            if (secretLabel) secretLabel.textContent = "Secret Access Key";
            if (secretInput && !keepSavedSecret) secretInput.placeholder = "Secret Access Key";
        } else if (provider === "r2") {
            if (regionInput) {
                regionInput.value = "auto";
                regionInput.removeAttribute("list");
            }
            const raw = r2Input ? r2Input.value.trim() : "";
            if (endpointInput) {
                if (/^https?:\/\//i.test(raw)) {
                    try {
                        const parsed = new URL(raw);
                        endpointInput.value = parsed.origin;
                        const pastedBucket = parsed.pathname.replace(/^\/+|\/+$/g, "");
                        if (pastedBucket && bucketInput && !bucketInput.value.trim()) {
                            bucketInput.value = pastedBucket;
                        }
                    } catch (_) {
                        endpointInput.value = raw.replace(/\/+$/, "");
                    }
                } else if (raw) {
                    const hostPart = raw.split("/")[0];
                    const cleanId = hostPart.replace(/\.r2\.cloudflarestorage\.com$/i, "");
                    endpointInput.value = "https://" + cleanId + ".r2.cloudflarestorage.com";
                } else if (providerChanged) {
                    endpointInput.value = "";
                }
            }
            if (keyLabel) keyLabel.textContent = "Access Key ID";
            if (keyInput) keyInput.placeholder = "R2 Access Key ID";
            if (secretLabel) secretLabel.textContent = "Secret Access Key";
            if (secretInput && !keepSavedSecret) secretInput.placeholder = "R2 Secret Access Key";
        } else if (provider === "b2") {
            if (regionInput) {
                const cur = regionInput.value.trim();
                if (!cur || cur === "auto" || (providerChanged && !/\d{3}$/.test(cur))) {
                    regionInput.value = "us-west-004";
                }
                regionInput.removeAttribute("list");
                regionInput.placeholder = "us-west-004";
            }
            const rawRegion = regionInput ? regionInput.value.trim() : "us-west-004";
            const region = rawRegion
                .replace(/^https?:\/\//i, "")
                .split("/")[0]
                .replace(/^s3\./i, "")
                .replace(/\.backblazeb2\.com$/i, "")
                .toLowerCase();
            if (endpointInput) {
                endpointInput.value = region
                    ? "https://s3." + region + ".backblazeb2.com"
                    : "";
            }
            if (regionLabel) regionLabel.textContent = "B2 Region";
            if (keyLabel) keyLabel.textContent = "Key ID";
            if (keyInput) keyInput.placeholder = "B2 Key ID";
            if (secretLabel) secretLabel.textContent = "Application Key";
            if (secretInput && !keepSavedSecret) secretInput.placeholder = "B2 Application Key";
        } else {
            if (regionInput) {
                regionInput.removeAttribute("list");
                regionInput.placeholder = "us-east-1 or auto";
            }
            if (regionLabel) regionLabel.textContent = "Region";
            if (keyLabel) keyLabel.textContent = "Access Key ID";
            if (keyInput) keyInput.placeholder = "Access Key ID";
            if (secretLabel) secretLabel.textContent = "Secret Access Key";
            if (secretInput && !keepSavedSecret) secretInput.placeholder = "Secret Access Key";
        }

        if (summary && provider !== "custom") {
            const ep =
                (endpointInput && endpointInput.value.trim()) ||
                (provider === "r2"
                    ? "https://<account-id>.r2.cloudflarestorage.com"
                    : "enter region above");
            const prefix = (prefixInput && prefixInput.value.trim()) || "homebody-backups";
            const regionText =
                provider === "r2" ? " · region: auto" : "";
            summary.textContent =
                "Auto-filled endpoint: " + ep + regionText + " · prefix: " + prefix;
        }
    }

    function syncCronForm(form) {
        if (!form) return;
        const checked = form.querySelector("input[data-cron-kind]:checked");
        const kind = checked ? checked.value : "service_command";
        form.querySelectorAll('[data-cron-section="service_command"]').forEach(function (el) {
            el.hidden = kind !== "service_command";
        });
        form.querySelectorAll('[data-cron-section="http_request"]').forEach(function (el) {
            el.hidden = kind !== "http_request";
        });
        const httpTarget = form.querySelector("[data-cron-http-target]");
        const httpUrl = form.querySelector("[data-cron-http-url]");
        if (httpUrl && httpTarget) {
            httpUrl.placeholder = httpTarget.value
                ? "/internal/tick"
                : "https://api.example.com/hook";
        }
    }

    function syncBuildsForm(form) {
        if (!form) return;
        const checked = form.querySelector("input[data-builds-backend]:checked");
        const backend = checked ? checked.value : "github_actions";
        form.querySelectorAll('[data-builds-section="aws_codebuild"]').forEach(function (el) {
            el.hidden = backend !== "aws_codebuild";
        });
        form.querySelectorAll('[data-builds-section="remote_buildkit"]').forEach(function (el) {
            el.hidden = backend !== "remote_buildkit";
        });
        form.querySelectorAll('[data-builds-section="registry"]').forEach(function (el) {
            el.hidden = backend === "github_actions";
        });
    }

    document.addEventListener("change", function (event) {
        const buildsBackend = event.target.closest("input[data-builds-backend]");
        if (buildsBackend) {
            syncBuildsForm(buildsBackend.closest("[data-builds-form]"));
            return;
        }
        const cronKind = event.target.closest("input[data-cron-kind]");
        if (cronKind) {
            syncCronForm(cronKind.closest("[data-cron-form]"));
            return;
        }
        const cronHttpTarget = event.target.closest("[data-cron-http-target]");
        if (cronHttpTarget) {
            syncCronForm(cronHttpTarget.closest("[data-cron-form]"));
            return;
        }
        const backendSelect = event.target.closest("select[data-backup-backend]");
        if (backendSelect && backendSelect.value === "s3") {
            const form = backendSelect.closest("form");
            const details = form && form.querySelector("details[data-s3-settings]");
            if (details) details.open = true;
            return;
        }
        const providerRadio = event.target.closest("input[data-s3-provider]");
        if (providerRadio) {
            syncS3Settings(providerRadio.closest("[data-s3-settings]"), true);
            return;
        }
        if (
            event.target.matches('[data-s3-settings] input[name="s3_region"]') ||
            event.target.matches('[data-s3-settings] input[name="s3_prefix"]') ||
            event.target.matches("[data-s3-settings] [data-r2-account-id]")
        ) {
            syncS3Settings(event.target.closest("[data-s3-settings]"), false);
        }
    });

    document.addEventListener("click", function (event) {
        const cronPreset = event.target.closest("[data-cron-preset]");
        if (cronPreset) {
            const form = cronPreset.closest("[data-cron-form]");
            const input = form && form.querySelector("[data-cron-schedule-input]");
            if (input) {
                input.value = cronPreset.getAttribute("data-cron-preset") || "";
                input.focus();
            }
            return;
        }
        const option = event.target.closest("[data-region-option]");
        if (!option) return;
        const picker = option.closest("[data-region-picker]");
        if (!picker) return;
        const valueInput = picker.querySelector("[data-region-value]");
        const labelEl = picker.querySelector("[data-region-label]");
        const flagEl = picker.querySelector("img[data-region-flag]");
        const region = option.getAttribute("data-region-option") || "";
        const flagSrc = option.getAttribute("data-region-flag-src") || "";
        const flagMatch = /^\/assets\/images\/flags\/([a-z0-9-]+)\.svg$/.exec(flagSrc);
        if (valueInput) valueInput.value = region;
        if (labelEl) labelEl.textContent = region;
        if (flagEl instanceof HTMLImageElement && flagMatch) {
            flagEl.src = "/assets/images/flags/" + encodeURIComponent(flagMatch[1]) + ".svg";
        }
    });

    document.addEventListener("input", function (event) {
        if (
            event.target.matches('[data-s3-settings] input[name="s3_region"]') ||
            event.target.matches("[data-s3-settings] [data-r2-account-id]")
        ) {
            syncS3Settings(event.target.closest("[data-s3-settings]"), false);
        }
    });

    function scan(root) {
        if (!root || !root.querySelectorAll) return;
        root.querySelectorAll(".prose pre").forEach(enhancePre);
        root.querySelectorAll("[data-s3-settings]").forEach(function (box) {
            syncS3Settings(box, false);
        });
        root.querySelectorAll("[data-cron-form]").forEach(syncCronForm);
        root.querySelectorAll("[data-builds-form]").forEach(syncBuildsForm);
        enhanceExternalLinks(root);
    }

    document.addEventListener("htmx:afterSwap", function (event) {
        scan(event.target);
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () {
            scan(document);
        });
    } else {
        scan(document);
    }
})();
