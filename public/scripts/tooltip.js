// Delegated from `document`, so elements HTMX swaps in need no rebinding.
const tooltipEl = document.getElementById("tooltip");
let activeTooltip = null;

document.addEventListener("mouseover", function (event) {
    const target = event.target.closest("[data-tooltip]");
    if (target && target !== activeTooltip) {
        showTooltip(target);
    }
});

document.addEventListener("mouseout", function (event) {
    if (activeTooltip && !activeTooltip.contains(event.relatedTarget)) {
        hideTooltip();
    }
});

// Keyboard focus shows the same tooltip as hovering, and Escape dismisses it.
document.addEventListener("focusin", function (event) {
    const target = event.target.closest("[data-tooltip]");
    if (target) {
        showTooltip(target);
    }
});

document.addEventListener("focusout", function (event) {
    if (activeTooltip && !activeTooltip.contains(event.relatedTarget)) {
        hideTooltip();
    }
});

document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
        hideTooltip();
    }
});

// A swap can remove the hovered element without a mouseout.
document.body.addEventListener("htmx:afterSwap", hideTooltip);

function showTooltip(target) {
    if (!tooltipEl) {
        return;
    }
    const isMobile = window.matchMedia("(max-width: 748px)").matches;
    const suppressOnMobile = target.hasAttribute("data-tooltip-no-mobile") ||
        target.matches("details.menu > summary");

    if (isMobile && suppressOnMobile) {
        return;
    }

    if (activeTooltip && activeTooltip !== target) {
        activeTooltip.removeAttribute("aria-describedby");
    }
    activeTooltip = target;
    // Screen readers read the tooltip as the element's description.
    activeTooltip.setAttribute("aria-describedby", "tooltip");
    tooltipEl.textContent = activeTooltip.dataset.tooltip;

    tooltipEl.style.top = "";
    tooltipEl.style.left = "";
    tooltipEl.classList.add("measure");
    const tooltipRect = tooltipEl.getBoundingClientRect();
    tooltipEl.classList.remove("measure");

    const rect = activeTooltip.getBoundingClientRect();
    const margin = 8;
    const fitsBelow = rect.bottom + 4 + tooltipRect.height + margin <= window.innerHeight;
    const finalTop = fitsBelow
        ? rect.bottom + window.scrollY + 4
        : Math.max(window.scrollY + margin, rect.top + window.scrollY - tooltipRect.height - 4);
    // Centred under (or above) the element, kept `margin` px inside the window.
    const centred = rect.left + rect.width / 2 - tooltipRect.width / 2;
    const widest = window.innerWidth - tooltipRect.width - margin;
    const finalLeft = window.scrollX + Math.max(margin, Math.min(centred, widest));

    tooltipEl.style.top = `${finalTop}px`;
    tooltipEl.style.left = `${finalLeft}px`;

    tooltipEl.setAttribute("role", "tooltip");
    tooltipEl.classList.add("show");
}

function hideTooltip() {
    if (!tooltipEl) {
        return;
    }
    tooltipEl.classList.remove("show");
    tooltipEl.style.top = "";
    tooltipEl.style.left = "";
    tooltipEl.removeAttribute("role");
    activeTooltip?.removeAttribute("aria-describedby");
    activeTooltip = null;
}
