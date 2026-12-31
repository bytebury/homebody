// Lightweight scroll-reveal & interactive demo state controller for the homepage.
// Strict-CSP safe, respects prefers-reduced-motion, pauses offscreen timers.
(function () {
  const SLEEP_PHASES = ["sleeping", "waking", "awake"];
  const SLEEP_MS = { sleeping: 2600, waking: 1400, awake: 2600 };

  const INSURANCE_PHASES = ["standby", "failover", "handoff"];
  const INSURANCE_MS = { standby: 2800, failover: 2800, handoff: 2800 };
  const INSURANCE_LABELS = {
    standby: {
      home: "Serving traffic \u00b7 syncing DB",
      cloud: "Encrypted standby \u00b7 $0",
    },
    failover: {
      home: "Offline (power / ISP lost)",
      cloud: "Active \u00b7 latest DB restored",
    },
    handoff: {
      home: "Imported Cloud DB \u00b7 live",
      cloud: "Drained & stopped \u00b7 $0",
    },
  };

  function wireCycleStage(stage, phases, timings, triggerAttr, onPhase) {
    if (!stage || stage.dataset.demoWired === "true") return;
    stage.dataset.demoWired = "true";

    const reducedMotion =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let timer = null;
    let visible = false;
    let pausedByUser = false;

    function setPhase(phase) {
      stage.setAttribute("data-demo-phase", phase);
      if (onPhase) onPhase(phase);
    }

    function scheduleNext() {
      clearTimeout(timer);
      if (!visible || reducedMotion || pausedByUser) return;
      const current = stage.getAttribute("data-demo-phase") || phases[0];
      const idx = phases.indexOf(current);
      const next = phases[(idx + 1) % phases.length];
      timer = setTimeout(() => {
        setPhase(next);
        scheduleNext();
      }, timings[current] || 2400);
    }

    stage.addEventListener("click", (event) => {
      const trigger = event.target.closest("[" + triggerAttr + "]");
      if (!trigger) return;
      const phase = trigger.getAttribute(triggerAttr);
      if (!phases.includes(phase)) return;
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
      stageObserver.observe(stage);
    } else {
      visible = true;
      scheduleNext();
    }
  }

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

    const insuranceStage = document.querySelector("[data-insurance-demo]");
    if (insuranceStage) {
      const homeLabel = insuranceStage.querySelector("[data-insurance-home-label]");
      const cloudLabel = insuranceStage.querySelector("[data-insurance-cloud-label]");
      wireCycleStage(
        insuranceStage,
        INSURANCE_PHASES,
        INSURANCE_MS,
        "data-insurance-trigger",
        (phase) => {
          const copy = INSURANCE_LABELS[phase];
          if (!copy) return;
          if (homeLabel) homeLabel.textContent = copy.home;
          if (cloudLabel) cloudLabel.textContent = copy.cloud;
        }
      );
    }

    const sleepStage = document.querySelector("[data-sleep-demo]");
    if (sleepStage) {
      wireCycleStage(sleepStage, SLEEP_PHASES, SLEEP_MS, "data-sleep-trigger");
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initDemos);
  } else {
    initDemos();
  }
})();
