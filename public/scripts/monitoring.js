// Polling and form handling for /admin/monitoring, avoiding HTMX eval filters.
(function () {
    const status = document.getElementById("monitoring-status");
    const logsForm = document.getElementById("monitoring-logs-form");
    const logsPaused = document.getElementById("logs-paused");

    if (logsForm) {
        logsForm.addEventListener("submit", function (event) {
            event.preventDefault();
        });
    }

    if (status) {
        setInterval(function () {
            if (document.visibilityState === "visible") {
                htmx.trigger(status, "poll");
            }
        }, 15000);
    }

    if (logsForm) {
        setInterval(function () {
            if (document.visibilityState === "visible" && (!logsPaused || !logsPaused.checked)) {
                htmx.trigger(logsForm, "poll");
            }
        }, 5000);
    }
})();
