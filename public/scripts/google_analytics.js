// Initializes Google Analytics from the tag on its own <script> element
// (`data-ga-tag`), avoiding any inline <script> so CSP stays strict.
(function () {
    const script = document.currentScript || document.querySelector("script[data-ga-tag]");
    const tag = script && script.dataset.gaTag;
    if (!tag) {
        return;
    }
    window.dataLayer = window.dataLayer || [];
    function gtag() {
        window.dataLayer.push(arguments);
    }
    window.gtag = gtag;
    gtag("js", new Date());
    gtag("config", tag);
})();
