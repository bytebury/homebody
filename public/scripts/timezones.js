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

document.body.addEventListener("htmx:afterSwap", function (event) {
    renderTimes(event.target || document);
});

function formatRelativeTime(date) {
    const diffSecs = Math.round((Date.now() - date.getTime()) / 1000);
    if (diffSecs < 0) {
        return timeFormat.format(date);
    }
    if (diffSecs < 45) return 'just now';
    const diffMins = Math.round(diffSecs / 60);
    if (diffMins < 60) return `${diffMins}m ago`;
    const diffHours = Math.round(diffMins / 60);
    if (diffHours < 24) return `${diffHours}h ago`;
    const diffDays = Math.round(diffHours / 24);
    if (diffDays < 30) return `${diffDays}d ago`;
    return dateFormat.format(date);
}

function renderTimes(root) {
    const scope = root && root.querySelectorAll ? root : document;
    scope.querySelectorAll('time[data-utc]').forEach(el => {
        const raw = el.getAttribute('data-utc');
        if (!raw) return;
        // Convert "2026-02-28 15:16:45.880682 UTC" to ISO format
        const iso = raw.replace(" ", "T").replace(" UTC", "Z");
        const date = new Date(iso);

        if (!isNaN(date)) {
            if (el.dataset.format === 'log-time') {
                el.textContent = logTimeFormat.format(date);
                el.setAttribute('title', logFullFormat.format(date));
            } else if (el.dataset.format === 'relative') {
                el.textContent = formatRelativeTime(date);
                el.setAttribute('title', timeFormat.format(date));
            } else {
                const fmt = el.dataset.format === 'date' ? dateFormat : timeFormat;
                el.textContent = fmt.format(date);
            }
        }
    });
}

renderTimes();
