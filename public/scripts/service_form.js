// Progressive source tabs for the Add Service modal (strict CSP safe).
(function () {
  function wireServiceForm(root) {
    if (!root || root.dataset.wired === "true") return;
    root.dataset.wired = "true";

    const tabs = Array.from(root.querySelectorAll("[data-source-tab]"));
    const panels = Array.from(root.querySelectorAll("[data-source-panel]"));
    const kindInput = root.querySelector("input[name='source_kind']");
    const gitInput = root.querySelector("input[name='git_repo']");
    const imageInput = root.querySelector("input[name='image']");
    const branchWrap = root.querySelector("[data-branch-field]");
    const repoLabel = root.querySelector("[data-repo-label]");

    function activate(mode) {
      for (const tab of tabs) {
        const active = tab.getAttribute("data-source-tab") === mode;
        tab.className = active ? "filter-chip filter-chip-active" : "filter-chip";
        tab.setAttribute("aria-pressed", active ? "true" : "false");
      }

      if (kindInput) {
        kindInput.value = mode === "image" ? "image" : "git";
      }

      for (const panel of panels) {
        const target = panel.getAttribute("data-source-panel");
        panel.hidden =
          (mode === "image" && target !== "image") ||
          (mode !== "image" && target !== "code");
      }

      if (mode === "local") {
        if (repoLabel) repoLabel.textContent = "Local Folder Path";
        if (gitInput) {
          gitInput.placeholder = "/home/marcello/my-app";
          gitInput.required = true;
        }
        if (imageInput) {
          imageInput.value = "";
          imageInput.required = false;
        }
        if (branchWrap) branchWrap.hidden = true;
      } else if (mode === "git") {
        if (repoLabel) repoLabel.textContent = "Git Repository URL";
        if (gitInput) {
          gitInput.placeholder = "https://github.com/you/app";
          gitInput.required = true;
        }
        if (imageInput) {
          imageInput.value = "";
          imageInput.required = false;
        }
        if (branchWrap) branchWrap.hidden = false;
      } else {
        if (gitInput) {
          gitInput.value = "";
          gitInput.required = false;
        }
        if (imageInput) {
          imageInput.required = true;
        }
      }
    }

    for (const tab of tabs) {
      tab.addEventListener("click", () => {
        activate(tab.getAttribute("data-source-tab") || "git");
      });
    }

    activate("local");
  }

  document.addEventListener("htmx:afterSwap", function () {
    document.querySelectorAll("[data-new-service-form]").forEach(wireServiceForm);
  });
  document.querySelectorAll("[data-new-service-form]").forEach(wireServiceForm);
})();
