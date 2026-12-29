/**
 * CloudFront Function (Viewer Response) - Gatekeeper Edge Immune Shield
 *
 * Attach this function to your CloudFront Distribution's Behavior ->
 * Function associations -> Viewer response.
 *
 * Replace <YOUR_IMMUNE_LAMBDA_OR_API_GATEWAY_URL> with your actual
 * Lambda Function URL or API Gateway endpoint URL.
 */

function handler(event) {
    var response = event.response;
    var headers = response.headers;

    var immuneReportUrl = "https://<YOUR_IMMUNE_LAMBDA_OR_API_GATEWAY_URL>/csp-report";

    // Strict Content-Security-Policy: scripts may only connect to same-origin or AWS APIs.
    // Any unauthorized external exfiltration triggers an automatic browser report to Immune Lambda.
    headers["content-security-policy"] = {
        value: "default-src 'self'; " +
               "script-src 'self' 'unsafe-inline' blob: https://cdn.tailwindcss.com https://cdnjs.cloudflare.com https://sdk.amazonaws.com; " +
               "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; " +
               "connect-src 'self' https://*.amazonaws.com https://*.on.aws https://*.execute-api.*.amazonaws.com " + immuneReportUrl + "; " +
               "img-src 'self' data: blob: https:; " +
               "font-src 'self' data: https:; " +
               "report-uri " + immuneReportUrl + ";"
    };

    // Prevent MIME-type sniffing (blocks polyglot execution)
    headers["x-content-type-options"] = { value: "nosniff" };

    // Prevent clickjacking
    headers["x-frame-options"] = { value: "DENY" };

    // Gatekeeper edge protection indicator
    headers["x-gatekeeper-immune-shield"] = { value: "ACTIVE" };

    return response;
}
