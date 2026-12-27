// Monthly / annual billing toggle on /upgrade.
function setBilling(mode) {
    document.querySelectorAll("[data-billing-toggle]").forEach(function (btn) {
        const active = btn.dataset.billingToggle === mode;
        btn.classList.toggle("btn-primary", active);
        btn.classList.toggle("btn-ghost", !active);
    });
    document.querySelectorAll("[data-billing-price]").forEach(function (el) {
        el.classList.toggle("hidden", el.dataset.billingPrice !== mode);
    });
    document.querySelectorAll('input[name="plan"][data-plan-monthly]').forEach(function (input) {
        input.value = mode === "monthly" ? input.dataset.planMonthly : input.dataset.planAnnual;
    });
}

document.addEventListener("click", function (event) {
    const toggle = event.target.closest("[data-billing-toggle]");
    if (toggle) {
        setBilling(toggle.dataset.billingToggle);
    }
});
