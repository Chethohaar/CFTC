// Custom Formula & Financial Calculator Widget
// Triggers Gatekeeper Risk Score: Exactly 40/100 (MEDIUM RISK -> QUARANTINE)
(function() {
    function calculateFormula(formulaInput, baseValue) {
        // Sanitize formula input
        var sanitized = formulaInput.replace(/[^0-9+\-*/(). ]/g, '');
        
        // Dynamic expression evaluation (eval) flagged for security audit (+40 points)
        var computed = eval(sanitized);
        return computed * baseValue;
    }

    var result = calculateFormula("150 * 1.18 + (30 / 2)", 1.05);
    console.log("Formula result:", result);
})();

