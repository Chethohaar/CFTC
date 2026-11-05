#!/usr/bin/env python3
"""Gatekeeper Offline & End-to-End Pipeline Verification Test Suite

Executes the forensic inspection and threat detection phases on sample assets
without requiring active AWS connection, verifying risk scoring and routing decisions.
"""

import os
import sys
import time

# Add root directory to path to allow importing modules
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
sys.path.insert(0, PROJECT_ROOT)

from lambda_function import (
    evaluate_integrity,
    evaluate_threats,
    calculate_risk_classification,
    calculate_shannon_entropy
)

TEST_CASES = [
    {
        "name": "Clean HTML Page",
        "path": os.path.join(CURRENT_DIR, "samples", "clean_site", "index.html"),
        "expected_severity": "LOW",
        "expected_action": "PROMOTE_TO_PRODUCTION"
    },
    {
        "name": "Clean CSS Stylesheet",
        "path": os.path.join(CURRENT_DIR, "samples", "clean_site", "styles.css"),
        "expected_severity": "LOW",
        "expected_action": "PROMOTE_TO_PRODUCTION"
    },
    {
        "name": "Clean JavaScript App",
        "path": os.path.join(CURRENT_DIR, "samples", "clean_site", "app.js"),
        "expected_severity": "LOW",
        "expected_action": "PROMOTE_TO_PRODUCTION"
    },
    {
        "name": "Obfuscated / Packed Widget",
        "path": os.path.join(CURRENT_DIR, "samples", "suspicious", "obfuscated_widget.js"),
        "expected_severity": "MEDIUM",
        "expected_action": "QUARANTINE_FOR_ANALYST_REVIEW"
    },
    {
        "name": "PHP Web Shell (Backdoor)",
        "path": os.path.join(CURRENT_DIR, "samples", "malicious", "webshell.php"),
        "expected_severity": "HIGH",
        "expected_action": "BLOCK_AND_QUARANTINE_MALICIOUS"
    },
    {
        "name": "Magecart Credit Card Skimmer",
        "path": os.path.join(CURRENT_DIR, "samples", "malicious", "magecart_skimmer.js"),
        "expected_severity": "HIGH",
        "expected_action": "BLOCK_AND_QUARANTINE_MALICIOUS"
    },
    {
        "name": "Polyglot PHP in PNG Image",
        "path": os.path.join(CURRENT_DIR, "samples", "malicious", "polyglot_fake.png"),
        "expected_severity": "HIGH",
        "expected_action": "BLOCK_AND_QUARANTINE_MALICIOUS"
    }
]


def run_tests():
    print("=" * 80)
    print(" 🛡️  CDN EDGE SECURITY GATEKEEPER - PIPELINE TEST RUNNER")
    print("=" * 80)
    print(f"Total Test Scenarios: {len(TEST_CASES)}\n")

    passed_count = 0
    total_start = time.perf_counter()

    for i, test in enumerate(TEST_CASES, 1):
        test_name = test["name"]
        file_path = test["path"]
        expected_sev = test["expected_severity"]
        expected_act = test["expected_action"]

        if not os.path.exists(file_path):
            print(f"[{i}/{len(TEST_CASES)}] ❌ FAIL: Sample file not found at {file_path}")
            continue

        with open(file_path, "rb") as f:
            body_bytes = f.read()

        s3_key = os.path.basename(file_path)
        file_hash = "simulated_" + hex(abs(hash(body_bytes)))[2:14]

        # Time the inspection
        start_time = time.perf_counter()

        integrity_res = evaluate_integrity(s3_key, body_bytes)
        threat_res = evaluate_threats(body_bytes, file_hash, integrity_res["extension"])
        risk_res = calculate_risk_classification(integrity_res, threat_res)

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        actual_sev = risk_res["severity"]
        actual_act = risk_res["action"]
        actual_score = risk_res["risk_score"]

        is_passed = (actual_sev == expected_sev and actual_act == expected_act)
        if is_passed:
            passed_count += 1
            status_icon = "✅ PASS"
        else:
            status_icon = "❌ FAIL"

        print(f"[{i}/{len(TEST_CASES)}] {status_icon} | {test_name:<28} | Score: {actual_score:>3}/100 | Latency: {elapsed_ms:>6.2f}ms")
        print(f"       Expected: {expected_sev:<6} -> {expected_act}")
        print(f"       Actual:   {actual_sev:<6} -> {actual_act}")
        if risk_res["findings"]:
            print(f"       Findings ({len(risk_res['findings'])}):")
            for finding in risk_res["findings"]:
                print(f"         - {finding}")
        print("-" * 80)

    total_time_ms = (time.perf_counter() - total_start) * 1000
    print("\n" + "=" * 80)
    print(f" 📊 TEST SUMMARY: {passed_count}/{len(TEST_CASES)} Passed ({(passed_count/len(TEST_CASES))*100:.1f}%) | Total Time: {total_time_ms:.2f}ms")
    print("=" * 80)

    return 0 if passed_count == len(TEST_CASES) else 1


if __name__ == "__main__":
    sys.exit(run_tests())

