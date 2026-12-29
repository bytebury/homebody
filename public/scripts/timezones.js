const timeFormat = new Intl.DateTimeFormat(navigator.language, {
    dateStyle: 'long',
    timeStyle: 'short'
});

const dateFormat = new Intl.DateTimeFormat(navigator.language, {
    dateStyle: 'long'
});

const logTimeFormat = new Intl.DateTimeFormat(navigator.language, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
});

const logFullFormat = new Intl.DateTimeFormat(navigator.language, {
    dateStyle: 'medium',
    timeStyle: 'medium'
});

document.body.addEventListener("htmx:afterSwap", renderTimes);

function renderTimes() {
    document.querySelectorAll('time[data-utc]').forEach(el => {
        const raw = el.getAttribute('data-utc');
        // Convert "2026-02-28 15:16:45.880682 UTC" to ISO format
        const iso = raw.replace(" ", "T").replace(" UTC", "Z");
        const date = new Date(iso);

        if (!isNaN(date)) {
            if (el.dataset.format === 'log-time') {
                el.textContent = logTimeFormat.format(date);
                el.setAttribute('title', logFullFormat.format(date));
            } else {
                const fmt = el.dataset.format === 'date' ? dateFormat : timeFormat;
                el.textContent = fmt.format(date);
            }
        }
    });
}

renderTimes();
