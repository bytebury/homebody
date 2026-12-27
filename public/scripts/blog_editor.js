// "Insert image" and "Insert video" in the blog editor: uploads the chosen file
// to POST /blogs/images or POST /blogs/videos and puts `![Describe …](path)`
// where the cursor is in the form's content textarea, with the placeholder
// caption selected so the author can type over it. A size picked in the "Size"
// dropdown goes on an image path as `?w=` (any of `SIZES` in src/infra/images.rs).
// Delegated from `document`, so it works in the editor modal after HTMX swaps it in.

const IMAGE_ALT_PLACEHOLDER = "Describe the image";
const VIDEO_ALT_PLACEHOLDER = "Describe the video";

document.addEventListener("click", function (event) {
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

document.addEventListener("change", async function (event) {
    const imagePicker = event.target.closest("[data-image-picker]");
    if (imagePicker && imagePicker.files.length) {
        const button = imagePicker.form.querySelector("[data-insert-image]");
        await uploadMedia({
            picker: imagePicker,
            button,
            fieldName: "image",
            endpoint: "/blogs/images",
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
            endpoint: "/blogs/videos",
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
    // Its own paragraph, so it renders as a block image/video.
    const lead = before === "" || before.endsWith("\n\n") ? "" : before.endsWith("\n") ? "\n" : "\n\n";
    const trail = after.startsWith("\n") ? "\n" : "\n\n";
    const snippet = `![${placeholder}](${path})`;
    textarea.value = before + lead + snippet + trail + after;
    const altStart = before.length + lead.length + 2;
    textarea.focus();
    textarea.setSelectionRange(altStart, altStart + placeholder.length);
}

// After typing a caption the cursor is still inside its `![…](…)`;
// inserting there would nest one media tag in another. Move past it instead.
function outsideMedia(text, at) {
    const start = text.lastIndexOf("![", at - 1);
    if (start === -1) return at;
    const end = text.indexOf(")", start);
    return end !== -1 && start < at && at <= end ? end + 1 : at;
}
