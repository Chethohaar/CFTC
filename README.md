# 🛡️ CDN Edge Security Gatekeeper (MVP)

An intelligent, serverless zero-trust security gatekeeper that inspects, sanitizes, and quarantines web assets before they reach AWS CloudFront CDN distribution edges and production S3 origins.

---

## 🖥️ Live Visual SOC Dashboard & Real AWS Ingest Pipeline

The dashboard supports **Real AWS Ingest**: files uploaded in the dashboard can actually be dispatched into your live AWS S3 Ingest bucket (`gatekeeper-ingest-bucket`), triggering your live AWS Lambda function, DynamoDB logging, and CloudFront edge invalidation in real time!

* **To launch**: Double-click [`launch_dashboard.bat`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/launch_dashboard.bat) or open [`dashboard/index.html`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/dashboard/index.html) in any web browser.
* **Live AWS Integration Features**:
  1. **Direct S3 Ingest Dispatch**: Click **"UPLOAD TO S3 INGEST & RUN LIVE AWS PIPELINE"** to upload the asset straight to AWS.
  2. **Live Telemetry Stepper**: Real-time 4-step watcher tracking:
     - Step 1: Upload to S3 Ingest (`gatekeeper-ingest-bucket`)
     - Step 2: S3 event triggers Lambda `cdn-security-gatekeeper` (watches ingest deletion)
     - Step 3: Queries DynamoDB `Gatekeeper-EvidenceMetadata` for actual Lambda verdict
     - Step 4: Verifies promotion in `gatekeeper-prod-bucket` or isolation in `gatekeeper-quarantine-bucket`
  3. **Live CloudFront Preview Link**: For clean assets, click "View Live" to load the live URL through CloudFront CDN edge.
  4. **DynamoDB Synchronization**: Tabs 2, 3, and 4 feature **"Sync from DynamoDB"** buttons to fetch live forensic logs, quarantine cases, and threat intelligence IOCs directly from AWS.
  5. **Live Analyst Review in AWS**: Clicking "Approve & Deploy to CDN" moves the file in S3 from Quarantine to Production and updates DynamoDB.

---

### ⚠️ 1-Minute S3 Ingest CORS Setup (For Direct Browser Uploads)
Because the dashboard runs in your browser, S3 requires a simple CORS rule on `gatekeeper-ingest-bucket`:
1. In AWS Console, open **S3** $\rightarrow$ Click **`gatekeeper-ingest-bucket`**.
2. Click the **Permissions** tab $\rightarrow$ scroll to **Cross-origin resource sharing (CORS)** $\rightarrow$ click **Edit**.
3. Paste this exact JSON and save:
```json
[
  {
    "AllowedHeaders": ["*"],
    "AllowedMethods": ["GET", "PUT", "POST", "HEAD"],
    "AllowedOrigins": ["*"],
    "ExposeHeaders": ["ETag"]
  }
]
```

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    Dev([Developer / CI/CD Pipeline]) -->|1. Upload Raw Asset| IngestS3[(S3: Ingest Bucket)]
    IngestS3 -->|2. S3 ObjectCreated Event| LambdaGatekeeper[AWS Lambda Gatekeeper]
    
    subgraph InspectionEngine [4-Phase Forensic Inspection Engine]
        direction TB
        P1[Phase 1: Forensic Acquisition & SHA-256 Hashing]
        P2[Phase 2: Integrity, Path Traversal & Magic Bytes]
        P3[Phase 3: Threat Detection, Shannon Entropy & Magecart]
        P4[Phase 4: Weighted Risk Scoring 0-100]
        P1 --> P2 --> P3 --> P4
    end

    LambdaGatekeeper --> InspectionEngine
    
    P4 -->|Score 0-29: Clean| CleanPath[Clean Path: Auto-Promote]
    P4 -->|Score 30-69: Suspicious| SuspiciousPath[Suspicious Path: Quarantine & Review]
    P4 -->|Score 70-100: Malicious| MaliciousPath[Malicious Path: Block & Alert]

    CleanPath -->|Promote Object| ProdS3[(S3: Production Bucket)]
    CleanPath -->|Invalidate Edge Cache| CloudFront[AWS CloudFront CDN Edge]

    SuspiciousPath -->|Isolate Asset| QuarantineS3[(S3: Quarantine Bucket)]
    SuspiciousPath -->|Open Case| CasesDB[(DynamoDB: Cases Table)]
    SuspiciousPath -->|Notify Analyst| SNS[Amazon SNS Email Alerts]

    MaliciousPath -->|Lock Forensics| QuarantineS3
    MaliciousPath -->|Urgent Security Alert| SNS
    MaliciousPath -->|Auto-Ingest Threat IOC| IOCDB[(DynamoDB: Threat Intel IOCs)]
    MaliciousPath -.->|Preserve Untouched| CloudFront
```

---

## 🚀 How to Deploy the MVP to AWS Lambda (Takes 1 Minute)

You do **not** need complex zip build tools. The entire MVP is consolidated in [`lambda_function.py`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/lambda_function.py) using pure Python and built-in AWS SDK (`boto3`).

1. Open **[AWS Lambda Console](https://ap-south-1.console.aws.amazon.com/lambda/home?region=ap-south-1#/functions)** (ensure region is **Asia Pacific (Mumbai)**).
2. Click on your function: **`cdn-security-gatekeeper`**.
3. In the **Code** tab, open `lambda_function.py`.
4. Delete the default placeholder code.
5. Copy the entire contents of [`lambda_function.py`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/lambda_function.py) from this project and paste it into the editor.
6. Click the orange **"Deploy"** button.

---

## 🧪 Testing the 3 Core Demonstration Scenarios

### Scenario 1: Clean Web Asset (Clean Path)
* **Sample**: [`tests/samples/clean_site/index.html`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/tests/samples/clean_site/index.html)
* **What happens**:
  1. Uploaded to `gatekeeper-ingest-bucket`.
  2. Gatekeeper evaluates magic bytes, file extensions, and signatures.
  3. Risk Score: **0 / 100 (LOW RISK)**.
  4. Automatically moved to `gatekeeper-prod-bucket` and deleted from ingest.
  5. CloudFront invalidation is triggered for `/index.html`.

### Scenario 2: Suspicious Obfuscated Widget (Suspicious Path)
* **Sample**: [`tests/samples/suspicious/obfuscated_widget.js`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/tests/samples/suspicious/obfuscated_widget.js)
* **What happens**:
  1. Uploaded to `gatekeeper-ingest-bucket`.
  2. Gatekeeper flags high Shannon Entropy, dense hex escapes, and dynamic `eval()`.
  3. Risk Score: **~40-60 / 100 (MEDIUM RISK)**.
  4. File is isolated in `gatekeeper-quarantine-bucket/quarantine/CASE-XXXXX/`.
  5. Case registered in DynamoDB `Gatekeeper-QuarantineCases`.
  6. Email alert dispatched via SNS.

### Scenario 3: Malicious Web Shell / Magecart Harvester (Malicious Path)
* **Sample**: [`tests/samples/malicious/webshell.php`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/tests/samples/malicious/webshell.php) or [`magecart_skimmer.js`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/tests/samples/malicious/magecart_skimmer.js)
* **What happens**:
  1. Uploaded to `gatekeeper-ingest-bucket`.
  2. Gatekeeper detects blocked executable extension (`.php`) or Magecart credit card sniffing patterns.
  3. Risk Score: **90-100 / 100 (HIGH RISK)**.
  4. Promotion permanently blocked. File locked in quarantine.
  5. SHA-256 fingerprint auto-learned into DynamoDB `Gatekeeper-ThreatIntel-IOCs`.
  6. Urgent CRITICAL security alert sent to email.
  7. **CDN Cache Safety**: Production CDN edge cache is untouched, preventing service outage.

---

## 🛠️ Security Analyst Review CLI

Security analysts can review and approve/reject quarantined assets using the tool in [`admin_cli/`](file:///c:/Users/91734/Desktop/clgstuff/mainEL/admin_cli/):

```powershell
# List all pending quarantine cases
python admin_cli/review_cases.py list

# Approve a validated case (moves it to production)
python admin_cli/review_cases.py approve CASE-1730412345-AB12CD

# Reject a malicious file (ingests hash into Threat Intel)
python admin_cli/review_cases.py reject CASE-1730412345-AB12CD
```

