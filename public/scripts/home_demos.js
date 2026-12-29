// Lightweight scroll-reveal & interactive demo state controller for the homepage.
// Strict-CSP safe, respects prefers-reduced-motion, pauses offscreen timers.
(function () {
  const PHASES = ["sleeping", "waking", "awake"];
  const PHASE_MS = { sleeping: 2600, waking: 1400, awake: 2600 };

  function initDemos() {
    const revealEls = Array.from(document.querySelectorAll("[data-demo-reveal]"));
    if (revealEls.length === 0) return;

    const reducedMotion =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (reducedMotion || typeof IntersectionObserver === "undefined") {
      revealEls.forEach((el) => el.classList.add("is-visible"));
    } else {
      document.documentElement.classList.add("hb-js-ready");
      const observer = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.isIntersecting) {
              entry.target.classList.add("is-visible");
              observer.unobserve(entry.target);
            }
          }
        },
        { threshold: 0.14, rootMargin: "0px 0px -24px 0px" }
      );
      revealEls.forEach((el) => observer.observe(el));
    }

    const sleepStage = document.querySelector("[data-sleep-demo]");
    if (!sleepStage || sleepStage.dataset.sleepWired === "true") return;
    sleepStage.dataset.sleepWired = "true";

    let timer = null;
    let visible = false;
    let pausedByUser = false;

    function setPhase(phase) {
      sleepStage.setAttribute("data-demo-phase", phase);
    }

    function scheduleNext() {
      clearTimeout(timer);
      if (!visible || reducedMotion || pausedByUser) return;
      const current = sleepStage.getAttribute("data-demo-phase") || "sleeping";
      const idx = PHASES.indexOf(current);
      const next = PHASES[(idx + 1) % PHASES.length];
      timer = setTimeout(() => {
        setPhase(next);
        scheduleNext();
      }, PHASE_MS[current] || 2200);
    }

    sleepStage.addEventListener("click", (event) => {
      const trigger = event.target.closest("[data-sleep-trigger]");
      if (!trigger) return;
      const phase = trigger.getAttribute("data-sleep-trigger");
      if (!PHASES.includes(phase)) return;
      pausedByUser = true;
      clearTimeout(timer);
      setPhase(phase);
    });

    if (typeof IntersectionObserver !== "undefined") {
      const stageObserver = new IntersectionObserver(
        (entries) => {
          visible = entries.some((e) => e.isIntersecting);
          if (visible) {
            scheduleNext();
          } else {
            clearTimeout(timer);
          }
        },
        { threshold: 0.2 }
      );
      stageObserver.observe(sleepStage);
    } else {
      visible = true;
      scheduleNext();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initDemos);
  } else {
    initDemos();
  }
})();
