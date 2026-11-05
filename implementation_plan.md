# Implementation Plan: Cloud-Native CDN Security Gatekeeper & Threat Detection Pipeline

## 1. Project Overview & System Architecture

This project implements an automated, cloud-native **Security Gatekeeper and Digital Forensics Pipeline** for static web content deployments. In standard modern web applications, static assets (HTML, CSS, JavaScript, SVG, and images) are distributed globally through a Content Delivery Network (CDN) like Amazon CloudFront backed by an Amazon S3 origin bucket. 

If an attacker compromises an administrator's credentials or developer CI/CD token, deploying malicious JavaScript (e.g., Magecart form-jackers, crypto-miners, web shells, or XSS vectors) directly to the production origin poisons the CDN cache globally, impacting all end-users.

This architecture introduces an **Isolated Security Gatekeeper** between content upload and CDN deployment:

```
[ Developer / Admin ]
        │  (Uploads HTML, CSS, JS, Images)
        ▼
[ S3 Ingest Bucket ]  (Private, Isolated, Zero CDN Access)
        │
        ▼ (S3:ObjectCreated Event)
[ AWS Lambda Gatekeeper Orchestrator ]
        │
        ├── Phase 1: Digital Forensic Acquisition (Hashing, Context, Metadata, Evidence Store)
        ├── Phase 2: File Integrity & Validity Analysis (MIME, Magic Bytes, Manifest, Structure)
        ├── Phase 3: Cyber Threat Detection (Static JS AST/Regex, YARA Signatures, Behavioral, Threat Intel)
        └── Phase 4: Risk Scoring & Classification (Multi-factor weighted risk engine: 0 - 100)
        │
   [ Security Decision ]
   ├── LOW RISK (Clean) ───────────► S3 Production Bucket ──► CloudFront Invalidation ──► Global Users
   ├── MEDIUM RISK (Suspicious) ───► Quarantine Isolation ──► SOC Analyst Review ──► Approve or Reject
   └── HIGH RISK (Malicious) ──────► Quarantine Bucket ──► Security Alerts (SNS) ──► CDN Cache Preserved
```

### Key Architectural Principles
1. **Zero CDN Direct Access**: Developers/deployers never upload directly to the production CDN origin bucket.
2. **Deterministic Forensic Chain of Custody**: Every sample is fingerprinted (SHA-256) and archived before analysis.
3. **Multi-Layered Cyber Threat Inspection**: Combines structural validation, static AST/regex analysis, YARA signatures, and IOC correlation.
4. **Fail-Safe CDN State**: Malicious files are halted prior to production promotion, preserving existing clean cache without disruption.

---

## 2. Detailed Technical Breakdown of Flowchart Phases

### Phase 1: Digital Forensic Acquisition
- **Preserve Original File**: Store an exact, immutable byte copy in the Forensic Evidence Store S3 prefix (`/evidence/{sha256}/original`).
- **Record Evidence Metadata**: Extract S3 key, object size in bytes, upload timestamp, S3 version ID, and ETag.
- **Identify Upload Context**: Inspect AWS CloudTrail / S3 event record for principal identity (IAM username, role ARN, source IP address, user agent).
- **Calculate SHA-256 Fingerprint**: Compute cryptographic hash (`hashlib.sha256`) as unique primary key for the sample.
- **Forensic Evidence Store**: Record audit document in Amazon DynamoDB (`Gatekeeper-EvidenceMetadata`) with retention policies.

### Phase 2: File Integrity & Validity Analysis
- **File Type & Signature Verification**:
  - Extension whitelist check (`.html`, `.htm`, `.css`, `.js`, `.mjs`, `.json`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.svg`, `.webp`, `.ico`).
  - Magic bytes inspection (verify file headers via binary inspection, preventing disguised executable files like `.exe` or `.elf` disguised as `.png`).
- **Integrity Verification**:
  - Optional comparison against a cryptographic build manifest (`manifest.json` containing pre-computed hashes from trusted CI/CD pipeline).
- **Structural & Polyglot Analysis**:
  - Detect polyglot files (e.g., GIF/JS polyglots or image headers containing executable code).
  - Malformed file checks (SVG XML parsing to prevent XML External Entity [XXE] attacks and embedded `<script>` payloads in image tags).
- **Content Policy Checks**:
  - File size limits (reject anomalous large files).
  - Path traversal checks (block paths with `../`, `%2e%2e`, illegal symbols, or hidden UNIX files like `.env`).

### Phase 3: Cyber Threat Detection
- **Static Malware & Script Analysis**:
  - Code obfuscation detection: Identify heavy usage of `eval()`, `Function()`, `unescape()`, `String.fromCharCode()`, packed code, and high Shannon entropy strings.
  - Web shell signature detection: Patterns for PHP, ASPX, JSP, and Python shells accidentally or maliciously uploaded to web roots.
- **Signature-Based Detection**:
  - YARA rules engine integration: Scan asset bytes against compiled YARA rule files targeting malicious JavaScript patterns (Magecart skimmers, Discord token stealers, crypto-miners).
- **Behavioral Indicators**:
  - Extraction of unauthorized external network calls (calls to unapproved domains, IP addresses, dynamic script injection via DOM manipulation).
- **Threat Intelligence Correlation**:
  - Check file SHA-256 against DynamoDB IOC database (`Gatekeeper-ThreatIntel-IOCs`).
  - Query reputation feeds / known malicious indicators.

### Phase 4: Risk Scoring & Threat Classification
- **Correlate Findings**: Aggregate risk scores across all inspection modules:
  - Format/Header Mismatch: +30 points
  - Path Traversal / Policy Violation: +50 points
  - Obfuscation / High Entropy Code: +35 points
  - Suspicious External C2 / Skimmer Call: +40 points
  - YARA Signature Match: +70 points
  - Known Malicious Hash Match: +100 points
- **Risk Classification**:
  - **Score 0 – 29 (LOW RISK)**: Automatically clean.
  - **Score 30 – 69 (MEDIUM RISK)**: Suspicious; requires human intervention.
  - **Score 70 – 100 (HIGH RISK)**: Malicious; immediate quarantine and alert.

### Routing & Enforcement Paths
1. **Clean Content Path**:
   - Copy object from Ingest S3 to Production S3 bucket (`s3:PutObject`).
   - Remove temporary file from Ingest S3.
   - Invoke CloudFront Invalidation API (`cloudfront:CreateInvalidation`) targeting the specific file path (e.g., `/assets/app.js`).
   - Check invalidation status; if failed, trigger deployment synchronization retry and log failure.
   - CloudFront Edge fetches approved content from origin; end-users receive verified content.
2. **Suspicious Content Path**:
   - Move object to Quarantine bucket under `/quarantine/{case_id}/`.
   - Preserve forensic evidence and metadata.
   - Create an investigation case in DynamoDB (`Gatekeeper-QuarantineCases`).
   - Security analyst reviews sample via CLI / Dashboard:
     - If Approved: routes to Clean Content Path.
     - If Rejected: routes to Malicious Content Path.
3. **Malicious Content Path**:
   - Block promotion to Production bucket completely.
   - Copy file into Quarantine S3 with strict access control.
   - Remove temporary ingest copy.
   - Send urgent security alert via Amazon SNS (Email / Webhook).
   - Generate Forensic Incident Report in DynamoDB.
   - Automatically ingest SHA-256 and detected IOCs into Threat Intel table.
   - **Crucial CDN Safety**: Do NOT invalidate CDN cache; existing safe cached content continues serving without outage or contamination.

---

## 3. Step-by-Step AWS Setup Guide (From Scratch)

Because you have not yet configured anything in AWS, follow these exact step-by-step instructions.

### Step 1: AWS Account Setup & Regional Selection
1. Create an AWS Free Tier account at [https://aws.amazon.com](https://aws.amazon.com).
2. Set your default AWS Region:
   - For users in India: **`ap-south-1` (Mumbai)** or **`us-east-1` (N. Virginia)**.
   - *Note*: CloudFront is a global service, but ACM SSL certificates for CloudFront and some global configs reside in `us-east-1`. Using `ap-south-1` or `us-east-1` for your S3 and Lambda resources works seamlessly.

### Step 2: Install and Configure AWS CLI on Windows
1. Open PowerShell on Windows and install the AWS CLI:
   ```powershell
   winget install Amazon.AWSCLI
   ```
2. Restart PowerShell and verify:
   ```powershell
   aws --version
   ```
3. In AWS Console, go to **IAM** -> **Users** -> **Create user**:
   - Name: `admin-cli`
   - Attach policy: `AdministratorAccess` (for initial provisioning)
   - Under **Security credentials**, generate **Access Key** (CLI use).
4. Run in your terminal:
   ```powershell
   aws configure
   ```
   - Enter your **AWS Access Key ID**.
   - Enter your **AWS Secret Access Key**.
   - Default region name: `ap-south-1` (or your chosen region).
   - Default output format: `json`.

### Step 3: Create the S3 Buckets
We require three distinct, isolated S3 buckets. Bucket names must be globally unique. Choose a prefix such as `gatekeeper-<yourname>`.

1. **Ingest Bucket** (e.g., `gatekeeper-ingest-chetho`):
   - Block all public access: **Enabled**
   - Bucket Versioning: **Enabled**
   - Server-side encryption: **SSE-S3 (Amazon S3 managed keys)**
2. **Production Bucket** (e.g., `gatekeeper-prod-chetho`):
   - Block all public access: **Enabled** (CloudFront will access it securely via OAC)
   - Bucket Versioning: **Enabled**
   - Server-side encryption: **SSE-S3**
3. **Quarantine & Evidence Bucket** (e.g., `gatekeeper-quarantine-chetho`):
   - Block all public access: **Enabled**
   - Bucket Versioning: **Enabled**
   - Server-side encryption: **SSE-S3**

### Step 4: Create Amazon DynamoDB Tables
Create three DynamoDB tables with On-Demand capacity (free-tier friendly):

1. **Table: `Gatekeeper-EvidenceMetadata`**
   - Partition key: `file_hash` (String)
   - Sort key: `timestamp` (Number)
2. **Table: `Gatekeeper-ThreatIntel-IOCs`**
   - Partition key: `ioc_type` (String) - e.g., `SHA256`, `DOMAIN`, `PATTERN`
   - Sort key: `ioc_value` (String)
3. **Table: `Gatekeeper-QuarantineCases`**
   - Partition key: `case_id` (String)

### Step 5: Create Amazon SNS Topic for Security Alerts
1. Open AWS Console -> **Amazon SNS** -> **Topics** -> **Create topic**.
2. Type: **Standard**.
3. Name: `gatekeeper-security-alerts`.
4. Click **Create subscription**:
   - Protocol: **Email**.
   - Endpoint: Your email address.
   - Go to your inbox and confirm the subscription.

### Step 6: Create Amazon CloudFront Distribution with Origin Access Control (OAC)
1. In AWS Console, go to **CloudFront** -> **Create distribution**.
2. **Origin domain**: Select your `gatekeeper-prod-chetho` S3 bucket.
3. **Origin access**:
   - Select **Origin access control settings (recommended)**.
   - Click **Create control setting** -> Name: `gatekeeper-oac` -> Create.
4. **Viewer protocol policy**: Redirect HTTP to HTTPS.
5. **Allowed HTTP methods**: `GET, HEAD`.
6. Click **Create distribution**.
7. Copy the S3 bucket policy suggested by CloudFront and attach it to your `gatekeeper-prod-chetho` bucket so only CloudFront OAC can read objects from the production bucket.

### Step 7: Create IAM Role for Lambda Gatekeeper
Create an IAM execution role named `GatekeeperLambdaRole`:
- Trusted entity: `lambda.amazonaws.com`
- Permissions Policy:
  - Amazon S3 read/write on the Ingest, Production, and Quarantine buckets.
  - Amazon DynamoDB read/write on the 3 tables.
  - Amazon SNS `sns:Publish` on `gatekeeper-security-alerts`.
  - CloudFront `cloudfront:CreateInvalidation` on your distribution.
  - CloudWatch Logs permissions (`logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`).

### Step 8: Create and Configure the Lambda Function
1. In AWS Console, go to **Lambda** -> **Create function**.
2. Name: `cdn-security-gatekeeper`.
3. Runtime: **Python 3.11** or **Python 3.12**.
4. Architecture: `x86_64`.
5. Execution Role: Use existing role `GatekeeperLambdaRole`.
6. Configuration:
   - Memory: 512 MB.
   - Timeout: 60 seconds.
7. Environment Variables:
   - `PROD_BUCKET`: `gatekeeper-prod-chetho`
   - `QUARANTINE_BUCKET`: `gatekeeper-quarantine-chetho`
   - `CLOUDFRONT_DISTRIBUTION_ID`: `<your-distribution-id>`
   - `SNS_ALERT_TOPIC_ARN`: `<your-sns-topic-arn>`
   - `DYNAMODB_EVIDENCE_TABLE`: `Gatekeeper-EvidenceMetadata`
   - `DYNAMODB_IOC_TABLE`: `Gatekeeper-ThreatIntel-IOCs`
   - `DYNAMODB_CASES_TABLE`: `Gatekeeper-QuarantineCases`
8. **Add Trigger**:
   - Source: **S3**.
   - Bucket: `gatekeeper-ingest-chetho`.
   - Event type: `All object create events` (`s3:ObjectCreated:*`).

---

## 4. Codebase Architecture

The project will be organized cleanly in your workspace `mainEL`:

```
mainEL/
│
├── infrastructure/               # AWS Automated Setup Scripts
│   ├── setup_aws_resources.ps1  # Automated CLI provisioning script
│   ├── iam_policy.json          # Lambda IAM policy definition
│   └── s3_bucket_policies.json  # CloudFront OAC S3 bucket policy
│
├── src/                          # Security Gatekeeper Lambda Source
│   ├── handler.py               # Main AWS Lambda entrypoint & S3 event handler
│   ├── config.py                # Environment configurations & threshold values
│   ├── phase1_acquisition.py    # Forensic acquisition, hashing, S3 metadata
│   ├── phase2_integrity.py      # File type magic bytes, manifest check, traversal check
│   ├── phase3_threat_detection.py # Static JS scanner, YARA rules, obfuscation, IOC correlation
│   ├── phase4_risk_engine.py    # Weighted risk calculation & classification
│   ├── decision_enforcer.py     # Clean vs Quarantine vs Malicious routing actions
│   └── rules/                   # Signature rules
│       └── webshell_rules.yar   # YARA rules for web shells & malicious scripts
│
├── admin_cli/                    # Security Analyst Review Tool
│   ├── review_cases.py          # CLI for viewing & approving/rejecting quarantine cases
│   └── test_uploader.py         # Test tool to upload files to Ingest S3
│
├── tests/                        # Comprehensive Test Suites & Test Samples
│   ├── samples/
│   │   ├── clean_site/          # Valid index.html, styles.css, app.js, logo.png
│   │   ├── malicious/           # Obfuscated Magecart script, PHP web shell
│   │   └── suspicious/          # Polyglot file, high entropy script with eval
│   └── run_pipeline_tests.py    # Automated test runner verifying all 3 branches
│
├── implementation_plan.md       # This implementation plan
└── README.md                    # Project documentation & runbook
```

---

## 5. Implementation Roadmap & Milestones

### Milestone 1: AWS Foundation & Automated Provisioning
- [ ] Create automated PowerShell script `setup_aws_resources.ps1` to provision all S3 buckets, DynamoDB tables, SNS topic, and IAM roles via AWS CLI.
- [ ] Configure S3 Event Notification trigger to Lambda.
- [ ] Configure CloudFront with Origin Access Control (OAC) to Production S3.

### Milestone 2: Core Forensic Engine (Phases 1 & 2)
- [ ] Implement `phase1_acquisition.py`: SHA-256 fingerprinting, stream capture, upload context logging, raw sample preservation in Forensic Evidence Store.
- [ ] Implement `phase2_integrity.py`: File extension whitelist, binary magic-byte detection, path traversal blocking, structural HTML/SVG checks.
- [ ] Implement manifest validation for build verification.

### Milestone 3: Threat Detection & Risk Scoring (Phases 3 & 4)
- [ ] Implement `phase3_threat_detection.py`:
  - JavaScript static code inspection (eval, unescape, hex encoding, document.write, high entropy).
  - YARA rule scanner for known malware/webshell patterns.
  - Threat intelligence lookups in DynamoDB IOC table.
- [ ] Implement `phase4_risk_engine.py`: Weighted risk matrix producing score (0–100) and severity assignment (`LOW`, `MEDIUM`, `HIGH`).

### Milestone 4: Decision Enforcement & Routing Paths
- [ ] Implement Clean Content Path: promotion to Production S3, temporary ingest deletion, CloudFront cache invalidation.
- [ ] Implement Suspicious Content Path: quarantine isolation, investigation case generation in DynamoDB.
- [ ] Implement Malicious Content Path: blocking promotion, quarantine archive, SNS alert dispatch, incident report generation, IOC auto-learning, CDN cache safety preservation.

### Milestone 5: Analyst Review Tool & Testing Framework
- [ ] Build `admin_cli/review_cases.py` allowing analysts to inspect cases, view forensic findings, and trigger manual Approve/Reject actions.
- [ ] Build end-to-end test suite (`tests/run_pipeline_tests.py`) testing Clean, Suspicious, and Malicious scenarios.
- [ ] Produce evaluation report with metrics (execution latency, detection accuracy, forensic preservation completeness).

---

## 6. Demonstration Scenarios for Your EL Project Submission

When submitting or presenting this project for your college/academic review, you will demonstrate three distinct live scenarios:

1. **Scenario 1: Legitimate Website Update (Clean Path)**
   - Developer uploads updated `index.html` and `styles.css`.
   - Gatekeeper processes files in < 1.5 seconds.
   - Risk score = 0 (Low Risk).
   - Validated files copied to Production S3, CloudFront invalidation fired for `/index.html`.
   - Edge locations update immediately; users view updated website.

2. **Scenario 2: Malicious Web Shell / Data Harvester (Malicious Path)**
   - Attacker attempts to upload a hidden PHP/JSP web shell or Magecart credit card exfiltration script masquerading as `analytics.js`.
   - Gatekeeper detects magic byte mismatch, YARA signature hit, and high entropy obfuscation.
   - Risk score = 95 (High Risk).
   - Promotion blocked immediately; file locked in Quarantine bucket.
   - SNS sends immediate high-priority alert to security team.
   - CDN cache is untouched, preventing site disruption.

3. **Scenario 3: Obfuscated Script / Anomaly (Suspicious Path)**
   - Developer uploads minified script with unusual external endpoint reference.
   - Gatekeeper flags medium risk (Score = 55).
   - File quarantined with investigation case opened.
   - Security analyst inspects evidence via review tool, validates or rejects deployment with full audit trail.
