// Guided source tabs, native/server folder explorer, and GitHub repo picker (strict CSP safe).
(function () {
  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function applySelectedFolder(scope, path, name, tags) {
    const gitInput = scope.querySelector("input[name='git_repo']");
    const nameInput = scope.querySelector("input[name='name']");
    const stackBadge = scope.querySelector("[data-detected-stack]");
    const slot = scope.querySelector("[data-folder-browser-slot]");

    if (gitInput) gitInput.value = path;
    if (nameInput && !nameInput.value.trim() && name) {
      nameInput.value = name;
    }
    if (stackBadge) {
      if (tags && tags.trim()) {
        stackBadge.textContent = "Detected: " + tags.trim();
        stackBadge.classList.remove("hidden");
      } else {
        stackBadge.classList.add("hidden");
      }
    }
    if (slot) {
      slot.innerHTML = "";
    }
  }

  async function triggerNativeFolderPicker(btn, scope) {
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Waiting for folder...";
    try {
      const gitInput = scope.querySelector("input[name='git_repo']");
      const current = gitInput && gitInput.value.trim().startsWith("/") ? gitInput.value.trim() : "";
      const url = current
        ? "/projects/pick-local-folder?start=" + encodeURIComponent(current)
        : "/projects/pick-local-folder";
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrfToken(),
          Accept: "application/json",
        },
      });
      if (!res.ok) throw new Error("Picker unavailable");
      const data = await res.json();
      if (data.status === "selected") {
        const tags = Array.isArray(data.tags) ? data.tags.join(", ") : "";
        applySelectedFolder(scope, data.path || "", data.name || "", tags);
      } else if (data.status === "unavailable") {
        // Headless server or remote mobile browser — open built-in server folder browser seamlessly!
        const fallbackBtn = scope.querySelector("[data-open-server-browser]");
        if (fallbackBtn) fallbackBtn.click();
      }
    } catch (_) {
      const fallbackBtn = scope.querySelector("[data-open-server-browser]");
      if (fallbackBtn) fallbackBtn.click();
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  }

  function wireFolderBrowserScope(scope) {
    if (!scope || scope.dataset.folderWired === "true") return;
    scope.dataset.folderWired = "true";

    scope.addEventListener("click", function (ev) {
      const nativeBtn = ev.target.closest("[data-open-native-folder]");
      if (nativeBtn) {
        ev.preventDefault();
        triggerNativeFolderPicker(nativeBtn, scope);
        return;
      }

      const pickFolderBtn = ev.target.closest("[data-pick-folder-path]");
      if (pickFolderBtn) {
        ev.preventDefault();
        applySelectedFolder(
          scope,
          pickFolderBtn.getAttribute("data-pick-folder-path") || "",
          pickFolderBtn.getAttribute("data-pick-folder-name") || "",
          pickFolderBtn.getAttribute("data-pick-folder-tags") || ""
        );
        return;
      }

      const pickGhBtn = ev.target.closest("[data-pick-gh-url]");
      if (pickGhBtn) {
        ev.preventDefault();
        const url = pickGhBtn.getAttribute("data-pick-gh-url") || "";
        const name = pickGhBtn.getAttribute("data-pick-gh-name") || "";
        const branch = pickGhBtn.getAttribute("data-pick-gh-branch") || "main";
        const gitInput = scope.querySelector("input[name='git_repo']");
        const branchInput = scope.querySelector("input[name='git_branch']");
        const nameInput = scope.querySelector("input[name='name']");
        if (gitInput) gitInput.value = url;
        if (branchInput) branchInput.value = branch;
        if (nameInput && !nameInput.value.trim() && name) nameInput.value = name;

        scope.querySelectorAll("[data-pick-gh-url]").forEach(function (el) {
          el.classList.remove("bg-emerald-500/10");
        });
        pickGhBtn.classList.add("bg-emerald-500/10");
        return;
      }

      const pickImgBtn = ev.target.closest("[data-pick-image]");
      if (pickImgBtn) {
        ev.preventDefault();
        const image = pickImgBtn.getAttribute("data-pick-image") || "";
        const name = pickImgBtn.getAttribute("data-pick-image-name") || "";
        const imageInput = scope.querySelector("input[name='image']");
        const nameInput = scope.querySelector("input[name='name']");
        if (imageInput) imageInput.value = image;
        if (nameInput && !nameInput.value.trim() && name) nameInput.value = name;
      }
    });

    scope.addEventListener("input", function (ev) {
      const search = ev.target.closest("[data-gh-repo-search]");
      if (!search) return;
      const query = search.value.trim().toLowerCase();
      scope.querySelectorAll("[data-gh-repo-haystack]").forEach(function (row) {
        const hay = row.getAttribute("data-gh-repo-haystack") || "";
        row.hidden = query.length > 0 && !hay.includes(query);
      });
    });
  }

  function wireServiceForm(root) {
    if (!root || root.dataset.wired === "true") return;
    root.dataset.wired = "true";
    wireFolderBrowserScope(root);

    const tabs = Array.from(root.querySelectorAll("[data-source-tab]"));
    const panels = Array.from(root.querySelectorAll("[data-source-panel]"));
    const kindInput = root.querySelector("input[name='source_kind']");
    const gitInput = root.querySelector("input[name='git_repo']");
    const imageInput = root.querySelector("input[name='image']");
    const repoWrap = root.querySelector("[data-repo-wrap]");
    const branchWrap = root.querySelector("[data-branch-field]");
    const repoLabel = root.querySelector("[data-repo-label]");
    const localControls = root.querySelector("[data-local-controls]");
    const gitControls = root.querySelector("[data-git-controls]");
    const ghSlot = root.querySelector("[data-github-picker-slot]");

    function loadGithubPickerOnce() {
      if (!ghSlot || ghSlot.dataset.githubLoaded === "true") return;
      ghSlot.dataset.githubLoaded = "true";
      if (window.htmx) {
        window.htmx.ajax("GET", "/projects/github/repos", {
          target: ghSlot,
          swap: "innerHTML",
        });
      }
    }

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

      if (localControls) localControls.hidden = mode !== "local";
      if (gitControls) gitControls.hidden = mode !== "git";

      if (mode === "local") {
        if (repoLabel) repoLabel.textContent = "2. Selected Folder Path";
        if (repoWrap) {
          repoWrap.classList.remove("sm:col-span-8");
          repoWrap.classList.add("sm:col-span-12");
        }
        if (gitInput) {
          gitInput.placeholder = "Click Open File Explorer or Browse Server Folders above";
          gitInput.required = true;
        }
        if (imageInput) {
          imageInput.value = "";
          imageInput.required = false;
        }
        if (branchWrap) branchWrap.hidden = true;
      } else if (mode === "git") {
        if (repoLabel) repoLabel.textContent = "2. Git Repository URL (pick above or paste public URL)";
        if (repoWrap) {
          repoWrap.classList.remove("sm:col-span-12");
          repoWrap.classList.add("sm:col-span-8");
        }
        if (gitInput) {
          gitInput.placeholder = "https://github.com/you/app";
          gitInput.required = true;
        }
        if (imageInput) {
          imageInput.value = "";
          imageInput.required = false;
        }
        if (branchWrap) branchWrap.hidden = false;
        loadGithubPickerOnce();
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
        activate(tab.getAttribute("data-source-tab") || "local");
      });
    }

    activate("local");
  }

  function wireInspectTabs(root) {
    if (!root || root.dataset.tabsWired === "true") return;
    root.dataset.tabsWired = "true";

    const tabs = Array.from(root.querySelectorAll("[data-inspect-tab]"));
    const panels = Array.from(root.querySelectorAll("[data-inspect-panel]"));

    function selectTab(name) {
      for (const tab of tabs) {
        const active = tab.getAttribute("data-inspect-tab") === name;
        tab.className = active ? "modal-tab modal-tab-active" : "modal-tab";
        tab.setAttribute("aria-selected", active ? "true" : "false");
      }
      for (const panel of panels) {
        const isActive = panel.getAttribute("data-inspect-panel") === name;
        panel.hidden = !isActive;
        if (isActive && window.htmx) {
          const lazy = panel.querySelector("[data-lazy-load]");
          if (lazy && lazy.dataset.lazyLoaded !== "1") {
            lazy.dataset.lazyLoaded = "1";
            window.htmx.trigger(lazy, "hb-tab-activated");
          }
        }
      }
    }

    for (const tab of tabs) {
      tab.addEventListener("click", function () {
        selectTab(tab.getAttribute("data-inspect-tab") || "logs");
      });
    }
  }

  function wireProviderForm(root) {
    if (!root || root.dataset.providerWired === "true") return;
    root.dataset.providerWired = "true";

    const cards = Array.from(root.querySelectorAll("[data-provider-card]"));
    const panels = Array.from(root.querySelectorAll("[data-provider-panel]"));
    const nameInput = root.querySelector("input[name='name']");
    const defaults = {
      self_hosted: "In-House Docker",
      digitalocean: "DigitalOcean",
      aws: "AWS Production",
      gcp: "Google Cloud",
    };
    const activeCls =
      "flex cursor-pointer flex-col items-center gap-2 border border-emerald-400 bg-emerald-500/10 p-3 text-center shadow-[2px_2px_0_#34d399] transition-colors";
    const idleCls =
      "flex cursor-pointer flex-col items-center gap-2 border border-zinc-800 bg-[#0d0d11] p-3 text-center transition-colors hover:border-zinc-600";

    function selectKind(kind) {
      for (const card of cards) {
        const isSelected = card.getAttribute("data-provider-card") === kind;
        card.className = isSelected ? activeCls : idleCls;
        const radio = card.querySelector("input[type='radio']");
        if (radio) radio.checked = isSelected;
      }
      for (const panel of panels) {
        const show = panel.getAttribute("data-provider-panel") === kind;
        panel.hidden = !show;
        panel.querySelectorAll("input, textarea, select").forEach(function (el) {
          el.disabled = !show;
        });
      }
      if (nameInput) {
        const cur = nameInput.value.trim();
        if (!cur || Object.values(defaults).includes(cur)) {
          nameInput.value = defaults[kind] || "In-House Docker";
        }
        nameInput.placeholder = defaults[kind] || "My Compute Provider";
      }
    }

    for (const card of cards) {
      const kind = card.getAttribute("data-provider-card") || "self_hosted";
      card.addEventListener("click", function () {
        selectKind(kind);
      });
      const radio = card.querySelector("input[type='radio']");
      if (radio) {
        radio.addEventListener("change", function () {
          if (radio.checked) selectKind(kind);
        });
      }
    }
    selectKind("self_hosted");
  }

  function wireAll() {
    document.querySelectorAll("[data-new-service-form]").forEach(wireServiceForm);
    document.querySelectorAll("[data-source-editor]").forEach(wireFolderBrowserScope);
    document.querySelectorAll("[data-inspect-tabs-root]").forEach(wireInspectTabs);
    document.querySelectorAll("[data-new-provider-form]").forEach(wireProviderForm);
  }

  document.addEventListener("htmx:afterSwap", wireAll);
  document.addEventListener("htmx:afterSettle", wireAll);
  wireAll();
})();
