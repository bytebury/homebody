// "Insert image" and "Insert video" in the release notes editor: uploads the
// chosen file to POST /releases/images or POST /releases/videos and inserts
// `![Describe …](path)` at the cursor in the content textarea.

const IMAGE_ALT_PLACEHOLDER = "Describe the image";
const VIDEO_ALT_PLACEHOLDER = "Describe the video";

document.addEventListener("click", function (event) {
    const draftBtn = event.target.closest("[data-draft-github]");
    if (draftBtn) {
        draftReleaseFromGithub(draftBtn);
        return;
    }
    const imageBtn = event.target.closest("[data-insert-image]");
    if (imageBtn) {
        imageBtn.form.querySelector("[data-image-picker]").click();
        return;
    }
    const videoBtn = event.target.closest("[data-insert-video]");
    if (videoBtn) {
        videoBtn.form.querySelector("[data-video-picker]").click();
    }
});

async function draftReleaseFromGithub(button) {
    const modal = button.closest("#modal") || document;
    const box = button.closest("[data-github-draft-box]");
    const form = modal.querySelector("form[hx-put='/releases'], form[hx-patch^='/releases/']");
    if (!box || !form) return;

    const repoInput = box.querySelector("[data-draft-repo]");
    const fromInput = box.querySelector("[data-draft-from]");
    const statusEl = box.querySelector("[data-draft-status]");
    const titleInput = form.elements.title;
    const contentInput = form.elements.content;
    const contribInput = form.querySelector("[data-contributors-input]");
    const commitShaInput = form.querySelector("[data-commit-sha-input]");
    const contribWrap = form.querySelector("[data-contributors-wrap]");
    const contribPreview = form.querySelector("[data-contributors-preview]");

    const origLabel = button.textContent;
    button.disabled = true;
    button.textContent = "Pulling...";
    if (statusEl) {
        statusEl.hidden = false;
        statusEl.textContent = "Fetching commits and contributor avatars from GitHub...";
    }

    try {
        const headers = { "Content-Type": "application/json" };
        if (typeof csrfToken === "function") {
            const token = csrfToken();
            if (token) headers["X-CSRF-Token"] = token;
        }
        const resp = await fetch("/releases/draft-github", {
            method: "POST",
            headers,
            body: JSON.stringify({
                repo: repoInput ? repoInput.value.trim() : "",
                from_ref: fromInput ? fromInput.value.trim() : "",
                version: titleInput ? titleInput.value.trim() : "",
                limit: 30,
            }),
        });
        if (!resp.ok) {
            const errText = (await resp.text()).trim();
            if (statusEl) statusEl.textContent = errText || "Could not fetch commits from GitHub.";
            if (typeof showToast === "function") {
                showToast(errText || "Could not fetch commits from GitHub.");
            }
            return;
        }
        const data = await resp.json();
        if (titleInput && !titleInput.value.trim() && data.title) {
            titleInput.value = data.title;
        }
        if (contentInput && data.content) {
            contentInput.value = data.content;
        }
        if (contribInput && data.contributors_json) {
            contribInput.value = data.contributors_json;
        }
        if (commitShaInput && data.head_commit_sha) {
            commitShaInput.value = data.head_commit_sha;
        }
        if (contribPreview && contribWrap && Array.isArray(data.contributors)) {
            contribPreview.textContent = "";
            data.contributors.forEach((c) => {
                const chip = document.createElement("span");
                chip.className = "inline-flex items-center gap-1.5 border border-zinc-800 bg-zinc-900/70 px-2 py-1 font-mono text-[11px] text-zinc-200";
                const img = document.createElement("img");
                img.src = c.avatar_url;
                img.alt = "";
                img.width = 18;
                img.height = 18;
                img.className = "h-4.5 w-4.5 rounded-xs object-cover";
                img.referrerPolicy = "no-referrer";
                const handle = document.createElement("span");
                handle.textContent = "@" + c.login;
                const count = document.createElement("span");
                count.className = "text-zinc-500";
                count.textContent = String(c.commits || 1);
                chip.append(img, handle, count);
                contribPreview.append(chip);
            });
            contribWrap.hidden = data.contributors.length === 0;
        }
        if (statusEl) {
            const count = Array.isArray(data.contributors) ? data.contributors.length : 0;
            const sourceLabels = {
                github_release: "GitHub release",
                github_tag: "GitHub tag",
                cargo_toml: "Cargo.toml",
                semver_bump: "next version",
            };
            const sourceLabel = sourceLabels[data.version_source];
            const versionNote = sourceLabel && data.title ? ` · version ${data.title} (${sourceLabel})` : "";
            statusEl.textContent = `Drafted ${data.commit_count} change(s) from ${data.compare_range}${versionNote} with ${count} contributor(s).`;
        }
    } catch {
        if (statusEl) statusEl.textContent = "Failed to contact GitHub API.";
    } finally {
        button.disabled = false;
        button.textContent = origLabel;
    }
}

document.addEventListener("change", async function (event) {
    const imagePicker = event.target.closest("[data-image-picker]");
    if (imagePicker && imagePicker.files.length) {
        const button = imagePicker.form.querySelector("[data-insert-image]");
        await uploadMedia({
            picker: imagePicker,
            button,
            fieldName: "image",
            endpoint: "/releases/images",
            placeholder: IMAGE_ALT_PLACEHOLDER,
            formatPath: (path) => {
                const width = imagePicker.form.querySelector("[data-image-size]").value;
                return width ? `${path}?w=${width}` : path;
            },
        });
        return;
    }

    const videoPicker = event.target.closest("[data-video-picker]");
    if (videoPicker && videoPicker.files.length) {
        const button = videoPicker.form.querySelector("[data-insert-video]");
        await uploadMedia({
            picker: videoPicker,
            button,
            fieldName: "video",
            endpoint: "/releases/videos",
            placeholder: VIDEO_ALT_PLACEHOLDER,
            formatPath: (path) => path,
        });
    }
});

async function uploadMedia({ picker, button, fieldName, endpoint, placeholder, formatPath }) {
    const label = button.textContent;
    const body = new FormData();
    body.append(fieldName, picker.files[0]);
    picker.value = "";
    button.disabled = true;
    button.textContent = "Uploading…";
    try {
        const headers = {};
        if (typeof csrfToken === "function") {
            const token = csrfToken();
            if (token) headers["X-CSRF-Token"] = token;
        }
        const response = await fetch(endpoint, { method: "POST", headers, body });
        const text = (await response.text()).trim();
        if (!response.ok) {
            showToast(text || "Something went wrong. Please try again.");
            return;
        }
        insertMedia(picker.form.elements.content, formatPath(text), placeholder);
    } catch {
        showToast("The upload didn't go through. Check your connection and try again.");
    } finally {
        button.disabled = false;
        button.textContent = label;
    }
}

function insertMedia(textarea, path, placeholder) {
    const text = textarea.value;
    const at = outsideMedia(text, textarea.selectionStart);
    const before = text.slice(0, at);
    const after = text.slice(Math.max(at, textarea.selectionEnd));
    const lead = before === "" || before.endsWith("\n\n") ? "" : before.endsWith("\n") ? "\n" : "\n\n";
    const trail = after.startsWith("\n") ? "\n" : "\n\n";
    const snippet = `![${placeholder}](${path})`;
    textarea.value = before + lead + snippet + trail + after;
    const altStart = before.length + lead.length + 2;
    textarea.focus();
    textarea.setSelectionRange(altStart, altStart + placeholder.length);
}

function outsideMedia(text, at) {
    const start = text.lastIndexOf("![", at - 1);
    if (start === -1) return at;
    const end = text.indexOf(")", start);
    return end !== -1 && start < at && at <= end ? end + 1 : at;
}
