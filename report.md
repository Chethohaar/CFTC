# CDN Edge Security Gatekeeper — Project Report

---

## Table of Contents

- [ABSTRACT](#abstract)
- [1 INTRODUCTION](#1-introduction)
- [2 PROBLEM DEFINITION](#2-problem-definition)
  - [2.1 PROBLEM STATEMENT](#21-problem-statement)
  - [2.2 BACKGROUND INFORMATION (LITERATURE REVIEW)](#22-background-information-literature-review)
- [3 OBJECTIVES](#3-objectives)
  - [3.1 PRIMARY OBJECTIVES](#31-primary-objectives)
  - [3.2 SECONDARY OBJECTIVES](#32-secondary-objectives)
- [4 METHODOLOGY](#4-methodology)
  - [4.1 APPROACH](#41-approach)
  - [4.2 PROCEDURES](#42-procedures)
- [5 PROJECT EXECUTION](#5-project-execution)
  - [5.1 PLANNING AND DESIGN](#51-planning-and-design)
  - [5.2 IMPLEMENTATION](#52-implementation)
- [6 TOOLS AND TECHNIQUES USED](#6-tools-and-techniques-used)
  - [6.1 TOOLS](#61-tools)
  - [6.2 TECHNIQUES](#62-techniques)
- [7 RESULTS AND DISCUSSIONS](#7-results-and-discussions)
  - [7.1 FINAL RESULTS](#71-final-results)
  - [7.2 DISCUSSION](#72-discussion)
- [8 PROTOTYPE (HARDWARE/SOFTWARE)](#8-prototype-hardwaresoftware)
  - [8.1 PROTOTYPE DESCRIPTION](#81-prototype-description)
  - [8.2 DEVELOPMENT PROCESS](#82-development-process)
  - [8.3 TESTING AND VALIDATION](#83-testing-and-validation)
- [9 CONCLUSION](#9-conclusion)
  - [9.1 SUMMARY](#91-summary)
  - [9.2 PERSONAL REFLECTION](#92-personal-reflection)
- [10 VISUALS](#10-visuals)
- [11 REFERENCES](#11-references)

---

## ABSTRACT

Content Delivery Networks (CDNs) accelerate global web delivery by caching static assets across edge Points of Presence (PoPs). However, traditional CDN architectures lack automated pre-origin security inspection and runtime origin-tamper protection. If a compromised developer account, CI/CD pipeline, or third-party partner uploads a weaponized script (such as a Magecart credit card skimmer), a polyglot image carrying a PHP web shell, or an obfuscated dropper, the CDN edge caches and distributes the malicious payload worldwide.

This project presents **Gatekeeper**, an event-driven, zero-trust **CDN Edge Security Gatekeeper** built on AWS serverless infrastructure (`Amazon S3`, `AWS Lambda`, `Amazon DynamoDB`, `Amazon SNS`, `Amazon CloudFront` with Origin Access Control, and `AWS IAM`). Incoming assets land in an isolated **Ingest S3 bucket** and trigger a 4-phase forensic and threat-detection pipeline in Python (`lambda_function.py`). Based on a weighted risk score (`0–100`), clean assets (`0–29`) are stamped with a cryptographic **Origin Seal**, promoted to the **Production S3 bucket**, and synchronized globally via CloudFront cache invalidation. Suspicious assets (`30–69`) are isolated in a **Quarantine S3 bucket** with an investigation case opened in DynamoDB for human analyst review. Malicious assets (`70–100`) are permanently blocked, their `SHA-256` hashes are auto-learned into a **Threat Intelligence IOC** table, and urgent alerts are dispatched via Amazon SNS—while keeping the existing CloudFront edge cache untouched to prevent service disruption.

To extend protection beyond upload time, the system incorporates two active runtime defense mechanisms: (1) a **Closed-Loop Edge Immune System** using CloudFront `Content-Security-Policy` (CSP) violation telemetry and S3 Versioning auto-rollback, and (2) an **Origin Tamper Guard** that detects unauthorized direct writes to Production S3 and automatically restores the last Gatekeeper-sealed version. Finally, the project includes a **SOC Visual Security Dashboard** (`dashboard/`) and a live **LuxeStay Hotel Booking & Partner Service** (`hotel_portal/`) demonstrating real-world, end-to-end cloud protection.

---

## 1 INTRODUCTION

Modern web applications rely heavily on cloud object storage (such as Amazon S3) paired with global Content Delivery Networks (such as Amazon CloudFront) to serve HTML, CSS, JavaScript, and media assets with low latency. While CDNs excel at performance, caching, and DDoS absorption, they operate on an implicit trust model toward their origin: **whatever is placed in the origin bucket is assumed safe and is cached globally.**

In practice, this assumption is frequently violated through:
* **Supply-chain and third-party widget compromises** (e.g., Magecart JavaScript skimmers injected into checkout or booking pages).
* **Polyglot and MIME-confusion uploads** (e.g., PHP web shells hidden inside `.png` or `.jpg` image files).
* **Compromised deployment credentials** where an attacker bypasses CI/CD checks and modifies production origin files directly.
* **Zero-day client-side exfiltration** where a script appears benign during static analysis but contacts unauthorized external domains at runtime in a user's browser.

**Gatekeeper** solves this by placing an automated, serverless zero-trust inspection gate between asset ingestion and CDN edge delivery, backed by runtime telemetry, S3 Versioning self-healing, and a Security Operations Center (SOC) dashboard.

---

## 2 PROBLEM DEFINITION

### 2.1 PROBLEM STATEMENT

Standard static-site hosting and CDN pipelines suffer from four critical security gaps:
1. **No Pre-Origin Forensic Inspection:** Files uploaded to an origin bucket are immediately eligible for CloudFront caching without checking magic bytes, extensions, entropy, or malicious code patterns.
2. **Cache Poisoning & Outage Risk:** If a malicious file is promoted to Production and cached at the edge, global users receive the exploit until manual intervention occurs.
3. **Lack of Runtime Feedback (Static-Only Blind Spot):** Static scanners cannot always predict runtime browser behavior; if a deployed script attempts unauthorized data exfiltration in production, the CDN has no automated mechanism to revoke trust and roll back.
4. **Origin Bypass Vulnerability:** If an attacker obtains direct write access to the Production S3 bucket, they can bypass the upload pipeline entirely and overwrite live assets without detection.

### 2.2 BACKGROUND INFORMATION (LITERATURE REVIEW)

* **Origin Access Control (OAC) in CloudFront:** Restricts S3 origin access strictly to the CloudFront service principal, preventing direct public S3 URL access. However, OAC secures *read* access from edge to origin—it does not validate the *safety* of objects written into the origin.
* **Static Analysis & Shannon Entropy:** Research in malware detection shows that packed or obfuscated JavaScript exhibits significantly higher byte-level Shannon Entropy ($H(X) > 5.85$ bits/byte) compared to human-written source code ($3.5\text{–}5.3$). Combining entropy with AST/regex heuristics (e.g., `eval()`, hex/Unicode escapes, `navigator.sendBeacon`) enables fast, serverless detection within AWS Lambda's execution window.
* **Content-Security-Policy (CSP) & Runtime Telemetry:** W3C CSP `report-uri` directives allow browsers to enforce origin-bound network policies and automatically emit structured JSON violation reports when a script attempts unauthorized outbound connections.
* **S3 Versioning for Automated Recovery:** Enabling Bucket Versioning on S3 preserves immutable historical versions of every object, enabling programmatic `VersionId` rollback without external backup infrastructure.

---

## 3 OBJECTIVES

### 3.1 PRIMARY OBJECTIVES

1. **Build an Isolated 3-Bucket AWS Pipeline:** Separate untrusted uploads (**Ingest**), verified live assets (**Production**), and held/blocked evidence (**Quarantine**).
2. **Implement a 4-Phase Serverless Inspection Engine:** Perform forensic acquisition (`SHA-256`/`MD5`), integrity & magic-byte validation, threat & entropy analysis, and weighted risk scoring (`0–100`) in AWS Lambda.
3. **Automate Risk-Based Enforcement & CDN Sync:** Auto-promote clean files (`0–29`) with CloudFront invalidation, quarantine suspicious files (`30–69`) for human review, and hard-block malicious files (`70–100`) with SNS alerting and Threat Intel IOC auto-learning.
4. **Implement Runtime Self-Healing:** Deploy both the **Closed-Loop Edge Immune System** (CSP violation $\rightarrow$ S3 rollback + CloudFront purge) and **Origin Tamper Guard** (DynamoDB Seal verification on Production S3).

### 3.2 SECONDARY OBJECTIVES

1. **Develop a SOC Visual Dashboard:** Provide real-time visibility into uploads, forensic incident logs, quarantine case approvals/rejections, Threat Intel IOCs, and Light/Dark theme support.
2. **Build a Real-World Partner Web Service:** Create a functional **Hotel Booking & Partner Studio** (`LuxeStay`) where room images and business widgets are uploaded directly into the live AWS pipeline and only verified assets appear on the guest storefront.

---

## 4 METHODOLOGY

### 4.1 APPROACH

The system follows an **Event-Driven Zero-Trust Architecture**:
* **Decoupled Serverless Execution:** Every S3 `ObjectCreated` event triggers AWS Lambda asynchronously, requiring zero always-on servers.
* **Defense-in-Depth:** Combines upload-time static/forensic analysis, DynamoDB cryptographic seals, S3 Versioning, CloudFront OAC, and browser-enforced CSP headers.
* **Human-in-the-Loop for Ambiguous Threats:** Medium-risk assets are neither blindly published nor permanently destroyed; they are quarantined with a DynamoDB case ID for analyst adjudication.

### 4.2 PROCEDURES

1. **AWS Infrastructure Provisioning (`ap-south-1` Mumbai & Global CloudFront):**
   * Created 3 S3 buckets (`Ingest`, `Production` with Versioning enabled, `Quarantine` with Versioning enabled) with **Block Public Access** enabled and **SSE-S3** encryption.
   * Configured S3 **CORS** on the Ingest bucket to permit direct browser `PUT`/`HEAD` uploads.
   * Created 3 DynamoDB tables (`Gatekeeper-EvidenceMetadata`, `Gatekeeper-ThreatIntel-IOCs`, `Gatekeeper-QuarantineCases`) using On-Demand (`PAY_PER_REQUEST`) billing.
   * Created Amazon SNS topic `gatekeeper-security-alerts` with confirmed Email subscription.
   * Created CloudFront Distribution fronting Production S3 via **Origin Access Control (OAC)** and attached the `PolicyForCloudFrontPrivateContent` bucket policy.
   * Created IAM Role `GatekeeperLambdaRole` with `AWSLambdaBasicExecutionRole` and custom inline policy `GatekeeperExecutionPolicy` covering S3 (including `GetObjectVersion`, `DeleteObjectVersion`, `ListBucketVersions`), DynamoDB, SNS, and CloudFront invalidations.
2. **Lambda Deployment:**
   * Deployed `lambda_function.py` on **Python 3.12** (`512 MB` memory, `60s` timeout) with environment variables (`PROD_BUCKET`, `QUARANTINE_BUCKET`, `CLOUDFRONT_DISTRIBUTION_ID`, `SNS_ALERT_TOPIC_ARN`, and DynamoDB table names).
   * Attached S3 `ObjectCreated:*` triggers for Ingest (Gatekeeper scan) and Production (Origin Tamper Guard), plus a Lambda Function URL for runtime CSP reports.
3. **Frontend & Service Integration:**
   * Built the SOC Dashboard (`dashboard/`) and Hotel Booking Service (`hotel_portal/`) using `aws-sdk-js` v2 and Web Crypto API for live S3 uploads and DynamoDB synchronization.

---

## 5 PROJECT EXECUTION

### 5.1 PLANNING AND DESIGN

The project was structured into modular components documented in `implementation_plan.md`:
* `src/` — Modular Python package (`config.py`, `phase1_acquisition.py`, `phase2_integrity.py`, `phase3_threat_detection.py`, `phase4_risk_engine.py`, `decision_enforcer.py`, `handler.py`).
* `lambda_function.py` — Consolidated single-file deployment bundle for AWS Lambda.
* `infrastructure/` — IAM policy (`iam_policy.json`), CloudFront OAC policy (`s3_bucket_policies.json`), provisioning script (`setup_aws_resources.ps1`), and CloudFront Viewer Response CSP function (`cloudfront_csp_function.js`).
* `dashboard/` — SOC Visual Security Dashboard (`index.html`, `app.js`, `styles.css`).
* `hotel_portal/` — Standalone LuxeStay Hotel Booking & Partner Studio (`index.html`, `app.js`, `styles.css`).
* `admin_cli/` & `tests/` — CLI case reviewer (`review_cases.py`), live watcher (`upload_and_watch.ps1`), and test samples (`clean_site/`, `suspicious/`, `malicious/`).

### 5.2 IMPLEMENTATION

1. **Phase 1 — Forensic Acquisition (`acquire_file_data`):**
   * Reads object bytes from S3 Ingest, computes `SHA-256` and `MD5` digests, extracts metadata (`file_size`, `content_type`, `etag`, `timestamp`), and writes the initial `ACQUIRED` record to `Gatekeeper-EvidenceMetadata`.
2. **Phase 2 — Integrity & Sanitization (`evaluate_integrity`):**
   * Checks path traversal (`..`, `%2e%2e`, null bytes `\x00`), blocked server-side extensions (`.php`, `.jsp`, `.exe`, `.sh`), double extensions (e.g., `exploit.php.png`), binary magic bytes (`PNG`, `JPEG`, `GIF`, `MZ` PE, `ELF`), polyglot tags (`<?php`, `<script` inside images), and SVG XSS vectors.
3. **Phase 3 — Threat Detection & Entropy (`evaluate_threats`):**
   * Computes Shannon Entropy $H(X) = -\sum P(x_i)\log_2 P(x_i)$ (flagging $> 5.85$ as high obfuscation), detects hex/Unicode escape arrays, `eval()`, `Function()`, split-string evasion (`window['ev'+'al']`), Magecart payment-field skimming (`cc_number`, `cvv` + `sendBeacon`/`fetch`), and web shell signatures (`c99shell`, `eval(base64_decode(...))`, `system($_POST[...])`).
   * Queries `Gatekeeper-ThreatIntel-IOCs` for known malicious `SHA-256` hashes (`+100` points).
4. **Phase 4 — Risk Engine & Enforcement (`calculate_risk_classification`):**
   * Clamps total points to `0–100` and routes:
     * **LOW (`0–29`)**: Stamps `SEAL` in DynamoDB, copies to Production S3, deletes from Ingest, triggers `cloudfront:CreateInvalidation`.
     * **MEDIUM (`30–69`)**: Moves to `quarantine/{case_id}/`, logs case in `Gatekeeper-QuarantineCases` (`PENDING_REVIEW`), sends SNS alert.
     * **HIGH (`70–100`)**: Moves to `quarantine/blocked/{sha256}/`, auto-learns `SHA-256` into `Gatekeeper-ThreatIntel-IOCs`, sends critical SNS alert, leaves CloudFront cache untouched.
5. **Origin Tamper Guard & Edge Immune System:**
   * `handle_origin_tamper_check`: Validates Production S3 writes against DynamoDB `SEAL`; on mismatch, quarantines tampered version, deletes tampered `VersionId` via S3 Versioning, purges CloudFront, and alerts via SNS.
   * `handle_csp_violation_event`: Receives browser `csp-report` JSON over HTTP, quarantines the offending script, rolls back Production S3 `VersionId`, purges CloudFront, and blacklists the `SHA-256` in Threat Intel.

---

## 6 TOOLS AND TECHNIQUES USED

### 6.1 TOOLS

| Category | Tools / Services |
| :--- | :--- |
| **Cloud & CDN** | Amazon S3 (3-Bucket Isolation + Versioning + CORS), Amazon CloudFront (OAC + Functions), AWS Lambda (Python 3.12), Amazon DynamoDB, Amazon SNS, AWS IAM, Amazon CloudWatch |
| **Backend** | Python 3.12, `boto3`, `hashlib`, `re`, `math`, `urllib.parse` |
| **Frontend** | HTML5, Tailwind CSS, Vanilla JavaScript (ES6+), Font Awesome 6, `aws-sdk-2.1583.0.min.js`, Web Crypto API |
| **CLI & Testing** | AWS CLI v2, PowerShell, Python test runner (`run_pipeline_tests.py`) |

### 6.2 TECHNIQUES

* **Cryptographic Fingerprinting:** `SHA-256` and `MD5` hashing for immutable evidence tracking and origin sealing.
* **Information-Theoretic Anomaly Detection:** Byte-level Shannon Entropy calculation to detect packed/encrypted payloads.
* **Binary Magic-Byte & Polyglot Inspection:** Header verification against file extensions and embedded script scanning.
* **Behavioral Heuristic Matching:** Correlation of sensitive DOM selectors with exfiltration sinks (`navigator.sendBeacon`, `fetch`).
* **S3 Versioning Rollback:** Instant, loop-free restoration of prior clean objects by deleting compromised `VersionId`s.
* **Browser CSP Runtime Telemetry:** Viewer-response `Content-Security-Policy` `report-uri` enforcement.

---

## 7 RESULTS AND DISCUSSIONS

### 7.1 FINAL RESULTS

* **End-to-End Live Pipeline Verified:** Files uploaded from either the SOC Dashboard or the LuxeStay Hotel Portal are automatically consumed from S3 Ingest, inspected by AWS Lambda, logged in DynamoDB, and routed to Production or Quarantine within seconds.
* **Clean Asset Delivery:** Valid `.html`, `.css`, `.js`, `.png`, and `.jpg` files score `0/100`, receive an Origin Seal, are promoted to Production S3, and are served globally via CloudFront OAC.
* **Quarantine & Analyst Workflow:** Borderline scripts (e.g., `quarantine_sample.js` at `55/100`, `calculator_eval.js` at `40/100`) are held in Quarantine with a `CASE-XXXXX` ticket and can be approved or rejected from the SOC Dashboard or `admin_cli/review_cases.py`.
* **Malicious Interception:** Weaponized samples (`webshell.php`, `magecart_skimmer.js`, `polyglot_fake.png`) are blocked at `90–100/100`, quarantined, auto-learned into `Gatekeeper-ThreatIntel-IOCs`, and trigger SNS email alerts without affecting the live CDN cache.

### 7.2 DISCUSSION

* **Strengths:** Fully serverless (`PAY_PER_REQUEST` DynamoDB, Lambda free-tier friendly), zero-trust separation of buckets, binary-safe browser uploads (`ArrayBuffer`), and unified handling of upload-time, origin-tamper, and runtime CSP events.
* **Considerations:** Static regex and entropy heuristics can still be challenged by heavily encrypted zero-day payloads; pairing the existing **Closed-Loop Edge Immune System** with future headless-browser sandboxing addresses this gap.

---

## 8 PROTOTYPE (HARDWARE/SOFTWARE)

### 8.1 PROTOTYPE DESCRIPTION

The software prototype consists of three integrated layers:
1. **AWS Serverless Backend (`lambda_function.py`):** Event-driven inspection, DynamoDB persistence, S3 Versioning rollback, SNS alerting, and CloudFront invalidation.
2. **Gatekeeper SOC Visual Dashboard (`dashboard/`):**
   * **Live Ingest & Scanner:** Direct binary-safe S3 upload with 4-step live pipeline telemetry.
   * **Forensic Incident Log:** Synchronized with `Gatekeeper-EvidenceMetadata` (with 5-second Auto-Sync).
   * **Quarantine & Analyst Review:** Interactive Approve/Reject actions backed by `Gatekeeper-QuarantineCases` and S3.
   * **Threat Intel IOCs:** Live view and manual registration for `Gatekeeper-ThreatIntel-IOCs`.
   * **Edge Immune & Tamper Guard:** Live Origin Seal verification and runtime CSP violation tester.
   * **Pipeline Architecture & Light/Dark Theme Toggle.**
3. **LuxeStay Hotel Booking & Partner Studio (`hotel_portal/`):**
   * **Hotel Owner Studio:** Allows uploading room photography and business widgets directly into the AWS pipeline, displaying clean popup feedback (published vs. quarantined warning vs. malicious upload error) while hiding internal SOC complexity.
   * **Guest Booking Site:** Displays only Gatekeeper-verified rooms and widgets served via CloudFront.

### 8.2 DEVELOPMENT PROCESS

1. **Phase 1:** Designed architecture and AWS resource plan (`implementation_plan.md`).
2. **Phase 2:** Provisioned AWS S3 buckets, DynamoDB tables, SNS topic, IAM role, CloudFront OAC distribution, and Lambda function.
3. **Phase 3:** Implemented modular Python inspection engine (`src/`) and consolidated `lambda_function.py`.
4. **Phase 4:** Built the SOC Dashboard (`dashboard/`) with live AWS SDK integration and Light/Dark mode.
5. **Phase 5:** Added **Origin Tamper Guard** and **Closed-Loop Edge Immune System** (`cloudfront_csp_function.js`, S3 Versioning rollback, IAM version permissions).
6. **Phase 6:** Built the standalone **LuxeStay Hotel Booking Service** (`hotel_portal/`) and fixed composite-key DynamoDB queries and binary `ArrayBuffer` uploads.

### 8.3 TESTING AND VALIDATION

* **Clean Path Validation:** Verified with `tests/samples/clean_site/index.html`, `styles.css`, `app.js`, and valid room images—scored `0/100`, promoted to Production S3, sealed in DynamoDB, and served via CloudFront.
* **Suspicious Path Validation:** Verified with `tests/samples/suspicious/quarantine_sample.js` (`55/100`) and `calculator_eval.js` (`40/100`)—quarantined with `CASE-XXXXX` and approved/rejected via the SOC Dashboard.
* **Malicious Path Validation:** Verified with `tests/samples/malicious/webshell.php`, `magecart_skimmer.js`, and `polyglot_fake.png`—blocked (`90–100/100`), quarantined, hash blacklisted in `ThreatIntel-IOCs`, and SNS email delivered.
* **DOM & Integration Verification:** Verified all static and dynamic DOM element bindings across `dashboard/` and `hotel_portal/` and confirmed live DynamoDB/S3 synchronization.

---

## 9 CONCLUSION

### 9.1 SUMMARY

**Gatekeeper** successfully transforms a standard S3 + CloudFront static hosting setup into a **zero-trust, self-healing CDN security platform**. By combining pre-origin forensic inspection, weighted risk scoring, human-in-the-loop quarantine review, Origin Tamper Guard, and a Closed-Loop Edge Immune System, the system protects both end-users and CDN edge caches from supply-chain skimmers, polyglot exploits, and unauthorized origin tampering—demonstrated end-to-end through the **SOC Dashboard** and **LuxeStay Hotel Booking Service**.

### 9.2 PERSONAL REFLECTION

Building Gatekeeper highlighted the difference between *perimeter security* (checking uploads once) and *lifecycle security* (sealing the origin, monitoring runtime browser behavior via CSP, and automating S3 Versioning rollbacks). Integrating real AWS services—especially handling S3 OAC, CORS, IAM versioning permissions, and DynamoDB composite-key queries—provided practical experience in designing resilient, event-driven cloud security architectures.

---

## 10 VISUALS

* **System Architecture & 3-Branch Routing Flow:** Documented in `README.md` (Mermaid flowchart) and rendered interactively in the SOC Dashboard's **Pipeline Architecture** tab.
* **SOC Visual Dashboard (`dashboard/index.html`):** Live Ingest Scanner, Forensic Incident Log, Quarantine & Analyst Review, Threat Intel IOCs, and Edge Immune & Tamper Guard views (Light & Dark modes).
* **LuxeStay Hotel Booking Service (`hotel_portal/index.html`):** Hotel Owner Studio upload interface and Guest Booking Storefront displaying Gatekeeper-verified rooms and widgets.

---

## 11 REFERENCES

1. Amazon Web Services, *Amazon CloudFront Developer Guide — Origin Access Control (OAC) & CloudFront Functions*, AWS Documentation.
2. Amazon Web Services, *Amazon S3 Developer Guide — Using Versioning & Event Notifications*, AWS Documentation.
3. Amazon Web Services, *AWS Lambda & Amazon DynamoDB Developer Guides*, AWS Documentation.
4. W3C, *Content Security Policy Level 3 — Violation Reporting (`report-uri` / `csp-report`)*, World Wide Web Consortium.
5. MITRE Corporation, *MITRE ATT&CK® Framework — T1027 (Obfuscated Files), T1059.007 (JavaScript), T1505.003 (Web Shell), T1041 (Exfiltration)*, https://attack.mitre.org/.
6. Shannon, C. E., *A Mathematical Theory of Communication*, Bell System Technical Journal, 1948 (Shannon Entropy for obfuscation detection).
