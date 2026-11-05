"""CDN Edge Security Gatekeeper - AWS Lambda Function

Consolidated standalone version for direct deployment in AWS Lambda Console.
Runtime: Python 3.11 / Python 3.12
Handler: lambda_function.lambda_handler
"""

import os
import re
import math
import time
import json
import uuid
import hashlib
import logging
import urllib.parse
from collections import Counter
import boto3
from botocore.exceptions import ClientError

# ==============================================================================
# 1. CONFIGURATION & CONSTANTS
# ==============================================================================
REGION = os.environ.get("AWS_REGION", "ap-south-1")
PROD_BUCKET = os.environ.get("PROD_BUCKET", "gatekeeper-prod-bucket")
QUARANTINE_BUCKET = os.environ.get("QUARANTINE_BUCKET", "gatekeeper-quarantine-bucket")
CLOUDFRONT_DISTRIBUTION_ID = os.environ.get("CLOUDFRONT_DISTRIBUTION_ID", "PENDING")
SNS_ALERT_TOPIC_ARN = os.environ.get("SNS_ALERT_TOPIC_ARN", "")

# DynamoDB Tables
DYNAMODB_EVIDENCE_TABLE = os.environ.get("DYNAMODB_EVIDENCE_TABLE", "Gatekeeper-EvidenceMetadata")
DYNAMODB_IOC_TABLE = os.environ.get("DYNAMODB_IOC_TABLE", "Gatekeeper-ThreatIntel-IOCs")
DYNAMODB_CASES_TABLE = os.environ.get("DYNAMODB_CASES_TABLE", "Gatekeeper-QuarantineCases")

# Risk Classification Thresholds
RISK_THRESHOLD_LOW = 29       # 0 - 29: Clean (Auto-promote)
RISK_THRESHOLD_MEDIUM = 69    # 30 - 69: Suspicious (Quarantine & Review)
                              # 70 - 100: Malicious (Block & Alert)

# Whitelisted Static Web Extensions
ALLOWED_EXTENSIONS = {
    ".html", ".htm", ".css", ".js", ".mjs", ".json",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".txt", ".map"
}

# Forbidden Executable / Server-Side Script Extensions
BLOCKED_EXTENSIONS = {
    ".php", ".phtml", ".php3", ".php4", ".php5", ".phps",
    ".jsp", ".jspx", ".asp", ".aspx", ".asa", ".asax",
    ".sh", ".bash", ".exe", ".dll", ".so", ".bin", ".bat",
    ".cmd", ".py", ".pl", ".cgi", ".jar", ".war", ".vbs"
}

# Known Binary Magic Bytes Signatures (Hex prefix)
MAGIC_SIGNATURES = {
    "png": b"\x89PNG\r\n\x1a\n",
    "jpeg": b"\xff\xd8\xff",
    "gif": b"GIF8",
    "pdf": b"%PDF",
    "pe_exe": b"MZ",        # Windows PE executable
    "elf_exe": b"\x7fELF",   # Linux Executable
    "zip": b"PK\x03\x04"     # Zip archive
}

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# AWS Service Clients
s3_client = boto3.client("s3", region_name=REGION)
dynamodb = boto3.resource("dynamodb", region_name=REGION)
sns_client = boto3.client("sns", region_name=REGION)
cloudfront_client = boto3.client("cloudfront", region_name="us-east-1")


# ==============================================================================
# 2. PHASE 1: FORENSIC ACQUISITION
# ==============================================================================
def acquire_file_data(bucket: str, key: str) -> dict:
    logger.info(f"[Phase 1] Acquiring object from s3://{bucket}/{key}")
    response = s3_client.get_object(Bucket=bucket, Key=key)
    body_bytes = response["Body"].read()

    sha256_hash = hashlib.sha256(body_bytes).hexdigest()
    md5_hash = hashlib.md5(body_bytes).hexdigest()
    file_size = len(body_bytes)
    content_type = response.get("ContentType", "application/octet-stream")
    etag = response.get("ETag", "").strip('"')
    now_ts = int(time.time())

    metadata = {
        "file_hash": sha256_hash,
        "timestamp": now_ts,
        "md5": md5_hash,
        "file_name": key.split("/")[-1],
        "s3_bucket": bucket,
        "s3_key": key,
        "file_size": file_size,
        "content_type": content_type,
        "etag": etag,
        "status": "ACQUIRED"
    }

    try:
        table = dynamodb.Table(DYNAMODB_EVIDENCE_TABLE)
        table.put_item(Item=metadata)
        logger.info(f"[Phase 1] Logged acquisition evidence for {sha256_hash}")
    except Exception as e:
        logger.warning(f"[Phase 1] DynamoDB Evidence table write skipped/error: {str(e)}")

    return {"body_bytes": body_bytes, "metadata": metadata}


# ==============================================================================
# 3. PHASE 2: INTEGRITY & SANITIZATION CHECKS
# ==============================================================================
def evaluate_integrity(s3_key: str, body_bytes: bytes) -> dict:
    logger.info(f"[Phase 2] Evaluating integrity for: {s3_key}")
    risk_points = 0
    findings = []
    file_name = s3_key.split("/")[-1]

    # 1. Path traversal check
    if ".." in s3_key or "%2e%2e" in s3_key.lower():
        risk_points += 60
        findings.append("Path traversal pattern ('..') detected in S3 key")
    if s3_key.startswith("/") or s3_key.startswith("\\"):
        risk_points += 20
        findings.append("Absolute path leading slash detected")
    if "\x00" in s3_key or "%00" in s3_key.lower():
        risk_points += 80
        findings.append("Null byte injection attempt in filename")

    # 2. Extension verification
    base_name, ext = os.path.splitext(file_name.lower())
    all_extensions = re.findall(r"\.[a-zA-Z0-9]+", file_name.lower())
    if len(all_extensions) > 1:
        for hidden_ext in all_extensions[:-1]:
            if hidden_ext in BLOCKED_EXTENSIONS:
                risk_points += 85
                findings.append(f"Hidden executable extension in double-extension: '{hidden_ext}'")

    if ext in BLOCKED_EXTENSIONS:
        risk_points += 90
        findings.append(f"Direct executable/server-side script extension blocked: '{ext}'")
    elif ext not in ALLOWED_EXTENSIONS:
        risk_points += 35
        findings.append(f"Unrecognized static asset extension: '{ext}'")

    # 3. Magic bytes inspection
    if body_bytes.startswith(MAGIC_SIGNATURES["pe_exe"]):
        risk_points += 95
        findings.append("Windows PE executable magic bytes ('MZ') detected in uploaded file")
    if body_bytes.startswith(MAGIC_SIGNATURES["elf_exe"]):
        risk_points += 95
        findings.append("Linux ELF executable magic bytes detected in uploaded file")

    if ext == ".png" and not body_bytes.startswith(MAGIC_SIGNATURES["png"]):
        risk_points += 75
        findings.append("Mismatched magic bytes: File has .png extension but lacks PNG signature")
    elif ext in [".jpg", ".jpeg"] and not body_bytes.startswith(MAGIC_SIGNATURES["jpeg"]):
        risk_points += 75
        findings.append("Mismatched magic bytes: File has .jpg/.jpeg extension but lacks JPEG signature")
    elif ext == ".gif" and not body_bytes.startswith(MAGIC_SIGNATURES["gif"]):
        risk_points += 75
        findings.append("Mismatched magic bytes: File has .gif extension but lacks GIF signature")

    # Polyglot check (PHP inside image/static assets)
    if ext in [".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".css"]:
        lower_bytes = body_bytes.lower()
        if b"<?php" in lower_bytes or b"<?=" in lower_bytes or b"<script" in lower_bytes:
            risk_points += 90
            findings.append(f"Embedded executable script tag (PHP/Script) found inside static asset ({ext})")

    # 4. SVG vector inspection
    if ext == ".svg":
        try:
            svg_content = body_bytes.decode("utf-8", errors="ignore").lower()
            if re.search(r"<script[\s>]", svg_content):
                risk_points += 65
                findings.append("Embedded <script> tag in SVG vector")
            if re.search(r"onload\s*=|onerror\s*=", svg_content):
                risk_points += 50
                findings.append("Inline event handler (onload/onerror) in SVG vector")
            if re.search(r"javascript\s*:", svg_content):
                risk_points += 60
                findings.append("javascript: pseudo-protocol URI in SVG")
        except Exception:
            pass

    return {
        "risk_points": risk_points,
        "findings": findings,
        "extension": ext
    }


# ==============================================================================
# 4. PHASE 3: THREAT DETECTION & ENTROPY ENGINE
# ==============================================================================
def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def evaluate_threats(body_bytes: bytes, file_hash: str, ext: str) -> dict:
    logger.info(f"[Phase 3] Evaluating threats for hash: {file_hash}")
    total_risk = 0
    findings = []

    # 1. Entropy calculation
    entropy = calculate_shannon_entropy(body_bytes)
    if ext in [".js", ".html", ".css", ".json", ".php", ".txt"]:
        if entropy > 5.85:
            total_risk += 35
            findings.append(f"High Shannon Entropy detected ({entropy} / 8.0) indicating heavy packing or obfuscation")
        elif entropy > 5.5:
            total_risk += 15
            findings.append(f"Elevated Shannon Entropy detected ({entropy} / 8.0)")

    # 2. Text inspection
    try:
        content = body_bytes.decode("utf-8", errors="ignore")
    except Exception:
        content = ""

    if content:
        # Hex/Unicode escape sequences
        hex_escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}", content))
        unicode_escapes = len(re.findall(r"\\u[0-9a-fA-F]{4}", content))
        if hex_escapes > 15:
            total_risk += 35
            findings.append(f"Dense hexadecimal string encoding detected ({hex_escapes} escape sequences)")
        if unicode_escapes > 15:
            total_risk += 35
            findings.append(f"Dense Unicode character escape obfuscation detected ({unicode_escapes} sequences)")

        # Dynamic execution
        eval_matches = len(re.findall(r"\beval\s*\(", content))
        if eval_matches > 0:
            total_risk += 40
            findings.append(f"Dangerous dynamic code execution 'eval()' found ({eval_matches} occurrences)")
        if len(re.findall(r"Function\s*\([^)]*\)\s*\(", content)) > 0:
            total_risk += 35
            findings.append("Dynamic 'Function()' constructor invocation detected")
        if re.search(r"window\s*\[\s*['\"]ev['\"]\s*\+\s*['\"]al['\"]\s*\]", content):
            total_risk += 55
            findings.append("Split-string evasion technique detected: window['ev'+'al']")
        if re.search(r"unescape\s*\(|String\.fromCharCode\s*\(", content):
            total_risk += 25
            findings.append("Payload decoding routine (unescape / String.fromCharCode) detected")

        # Magecart / Data theft inspection
        payment_fields = [
            r"cc_number", r"card_number", r"cardNumber", r"cvv", r"cvc",
            r"exp_month", r"exp_year", r"cardholder", r"creditcard", r"billing_address"
        ]
        targeted_fields = [p for p in payment_fields if re.search(r"\b" + p + r"\b", content, re.IGNORECASE)]
        has_exfil = bool(
            re.search(r"navigator\.sendBeacon\s*\(", content) or
            re.search(r"new\s+Image\s*\(\s*\)\.src\s*=", content) or
            re.search(r"fetch\s*\([^)]*(http|webhook|gate|drop|log|collect)", content, re.IGNORECASE)
        )
        has_input_sniffing = bool(
            re.search(r"addEventListener\s*\(\s*['\"](keydown|keyup|keypress|input|submit)['\"]", content, re.IGNORECASE) or
            re.search(r"document\.querySelectorAll\s*\(\s*['\"]input", content, re.IGNORECASE)
        )
        if targeted_fields and (has_exfil or has_input_sniffing):
            total_risk += 75
            findings.append(f"Magecart / Credit Card skimmer pattern detected: Sniffing {targeted_fields} with exfiltration mechanisms")
        elif len(targeted_fields) >= 3:
            total_risk += 30
            findings.append(f"Multiple payment form field selectors detected: {targeted_fields}")

        # Web shell signatures
        webshell_signatures = [
            (r"c99shell|r57shell|b374k|WSO\s*shell", "Known public web shell signature (c99/r57/b374k/WSO)", 95),
            (r"eval\s*\(\s*base64_decode\s*\(", "Obfuscated payload executor: eval(base64_decode())", 90),
            (r"assert\s*\(\s*\$_POST", "PHP assert POST backdoor", 90),
            (r"(passthru|shell_exec|exec|system|popen)\s*\(\s*\$_(GET|POST|REQUEST)", "Arbitrary OS command injection via HTTP input parameter", 95),
            (r"cmd\.exe|/bin/sh|/bin/bash", "Direct system shell executable invocation reference", 50),
            (r"nc\s+-e\s+|/dev/tcp/", "Reverse shell connection command detected", 85)
        ]
        for pattern, desc, points in webshell_signatures:
            if re.search(pattern, content, re.IGNORECASE):
                total_risk += points
                findings.append(desc)

    # 3. Threat Intel correlation from DynamoDB
    try:
        ioc_table = dynamodb.Table(DYNAMODB_IOC_TABLE)
        res = ioc_table.get_item(Key={"ioc_type": "SHA256", "ioc_value": file_hash})
        if "Item" in res:
            total_risk += 100
            threat_name = res["Item"].get("threat_name", "Known Threat Indicator")
            findings.append(f"Threat Intelligence Match: File SHA-256 matches known malicious indicator ({threat_name})")
    except Exception as e:
        logger.debug(f"[Phase 3] Threat Intel lookup skipped: {str(e)}")

    return {
        "risk_points": total_risk,
        "findings": findings,
        "entropy": entropy
    }


# ==============================================================================
# 5. PHASE 4: RISK CLASSIFICATION ENGINE
# ==============================================================================
def calculate_risk_classification(integrity_results: dict, threat_results: dict) -> dict:
    raw_score = integrity_results.get("risk_points", 0) + threat_results.get("risk_points", 0)
    final_score = min(max(raw_score, 0), 100)

    all_findings = []
    all_findings.extend(integrity_results.get("findings", []))
    all_findings.extend(threat_results.get("findings", []))

    if final_score <= RISK_THRESHOLD_LOW:
        severity = "LOW"
        action = "PROMOTE_TO_PRODUCTION"
        explanation = "File verified clean. Static asset conforms to security policy and contains no detected threats."
    elif final_score <= RISK_THRESHOLD_MEDIUM:
        severity = "MEDIUM"
        action = "QUARANTINE_FOR_ANALYST_REVIEW"
        explanation = "Suspicious characteristics or anomalous structure detected. Held in quarantine awaiting analyst review."
    else:
        severity = "HIGH"
        action = "BLOCK_AND_QUARANTINE_MALICIOUS"
        explanation = "High-risk threat detected (malicious script, webshell, or policy violation). Promotion permanently blocked."

    logger.info(f"[Phase 4] Risk complete: Score={final_score}/100, Tier={severity}, Action={action}")

    return {
        "risk_score": final_score,
        "severity": severity,
        "action": action,
        "explanation": explanation,
        "findings": all_findings,
        "entropy": threat_results.get("entropy", 0.0)
    }


# ==============================================================================
# 6. DECISION ENFORCEMENT & ROUTING
# ==============================================================================
def handle_clean_path(ingest_bucket: str, s3_key: str, metadata: dict, risk_report: dict) -> dict:
    logger.info(f"[Enforcer] Routing {s3_key} to CLEAN path -> Promotion to {PROD_BUCKET}")

    # Copy to Production S3
    s3_client.copy_object(
        CopySource={"Bucket": ingest_bucket, "Key": s3_key},
        Bucket=PROD_BUCKET,
        Key=s3_key,
        MetadataDirective="COPY"
    )

    # Delete from Ingest
    s3_client.delete_object(Bucket=ingest_bucket, Key=s3_key)

    # Invalidate CloudFront (if configured)
    invalidation_id = None
    if CLOUDFRONT_DISTRIBUTION_ID and CLOUDFRONT_DISTRIBUTION_ID not in ["PENDING", "NONE", ""]:
        try:
            inv_path = f"/{s3_key}" if not s3_key.startswith("/") else s3_key
            inv_res = cloudfront_client.create_invalidation(
                DistributionId=CLOUDFRONT_DISTRIBUTION_ID,
                InvalidationBatch={
                    "Paths": {"Quantity": 1, "Items": [inv_path]},
                    "CallerReference": f"gatekeeper-{int(time.time())}-{uuid.uuid4().hex[:6]}"
                }
            )
            invalidation_id = inv_res.get("Invalidation", {}).get("Id")
            logger.info(f"[Enforcer] CloudFront cache invalidation triggered: {invalidation_id}")
        except Exception as e:
            logger.warning(f"[Enforcer] CloudFront invalidation skipped: {str(e)}")

    _update_evidence_record(metadata["file_hash"], "PROMOTED_CLEAN", risk_report)

    return {
        "status": "PROMOTED",
        "destination": f"s3://{PROD_BUCKET}/{s3_key}",
        "invalidation_id": invalidation_id
    }


def handle_suspicious_path(ingest_bucket: str, s3_key: str, metadata: dict, risk_report: dict) -> dict:
    case_id = f"CASE-{int(time.time())}-{uuid.uuid4().hex[:6].upper()}"
    filename = s3_key.split("/")[-1]
    quarantine_key = f"quarantine/{case_id}/{filename}"

    logger.warning(f"[Enforcer] Routing {s3_key} to SUSPICIOUS path -> Quarantine as {case_id}")

    s3_client.copy_object(
        CopySource={"Bucket": ingest_bucket, "Key": s3_key},
        Bucket=QUARANTINE_BUCKET,
        Key=quarantine_key
    )
    s3_client.delete_object(Bucket=ingest_bucket, Key=s3_key)

    case_record = {
        "case_id": case_id,
        "created_at": int(time.time()),
        "file_hash": metadata["file_hash"],
        "file_name": filename,
        "original_s3_key": s3_key,
        "quarantine_s3_path": f"s3://{QUARANTINE_BUCKET}/{quarantine_key}",
        "risk_score": risk_report["risk_score"],
        "severity": "MEDIUM",
        "findings": risk_report["findings"],
        "status": "PENDING_REVIEW",
        "analyst_notes": "Awaiting security review."
    }

    try:
        cases_table = dynamodb.Table(DYNAMODB_CASES_TABLE)
        cases_table.put_item(Item=case_record)
        logger.info(f"[Enforcer] Investigation case {case_id} registered in DynamoDB")
    except Exception as e:
        logger.warning(f"[Enforcer] DynamoDB cases write skipped: {str(e)}")

    _update_evidence_record(metadata["file_hash"], "QUARANTINED_SUSPICIOUS", risk_report, case_id=case_id)

    _send_sns_alert(
        subject=f"[GATEKEEPER ALERT] Suspicious Upload Quarantined ({case_id})",
        message=(
            f"Gatekeeper Security Alert: SUSPICIOUS CONTENT QUARANTINED\n\n"
            f"Case ID: {case_id}\n"
            f"File: {filename}\n"
            f"Risk Score: {risk_report['risk_score']}/100\n"
            f"Findings:\n" + "\n".join(f" - {f}" for f in risk_report["findings"]) + "\n\n"
            f"Action Required: A security analyst must review case {case_id} via the Gatekeeper Admin CLI."
        )
    )

    return {
        "status": "QUARANTINED",
        "case_id": case_id,
        "quarantine_path": f"s3://{QUARANTINE_BUCKET}/{quarantine_key}"
    }


def handle_malicious_path(ingest_bucket: str, s3_key: str, metadata: dict, risk_report: dict) -> dict:
    file_hash = metadata["file_hash"]
    filename = s3_key.split("/")[-1]
    quarantine_key = f"quarantine/blocked/{file_hash}/{filename}"

    logger.error(f"[Enforcer] CRITICAL: File {s3_key} confirmed MALICIOUS. Promotion blocked.")

    s3_client.copy_object(
        CopySource={"Bucket": ingest_bucket, "Key": s3_key},
        Bucket=QUARANTINE_BUCKET,
        Key=quarantine_key
    )
    s3_client.delete_object(Bucket=ingest_bucket, Key=s3_key)

    try:
        ioc_table = dynamodb.Table(DYNAMODB_IOC_TABLE)
        ioc_table.put_item(
            Item={
                "ioc_type": "SHA256",
                "ioc_value": file_hash,
                "first_detected": int(time.time()),
                "file_name": filename,
                "threat_name": "Gatekeeper Auto-Detected Malicious Asset",
                "risk_score": risk_report["risk_score"],
                "reasons": risk_report["findings"]
            }
        )
        logger.info(f"[Enforcer] Malicious hash {file_hash} ingested into Threat Intel table")
    except Exception as e:
        logger.warning(f"[Enforcer] Threat Intel write skipped: {str(e)}")

    _update_evidence_record(file_hash, "BLOCKED_MALICIOUS", risk_report)

    _send_sns_alert(
        subject=f"[CRITICAL SECURITY ALERT] Malicious Deployment Blocked: {filename}",
        message=(
            f"🚨 CRITICAL SECURITY EVENT: MALICIOUS CONTENT BLOCKED 🚨\n\n"
            f"An unauthorized or weaponized file upload was intercepted and blocked by Gatekeeper.\n\n"
            f"File Name: {filename}\n"
            f"SHA-256 Fingerprint: {file_hash}\n"
            f"Risk Score: {risk_report['risk_score']}/100 (HIGH SEVERITY)\n"
            f"CDN Protection: Production S3 and CDN Cache remain SAFE and untouched.\n\n"
            f"Forensic Findings:\n" + "\n".join(f" ❌ {f}" for f in risk_report["findings"]) + "\n\n"
            f"Forensic evidence preserved at: s3://{QUARANTINE_BUCKET}/{quarantine_key}"
        )
    )

    return {
        "status": "BLOCKED",
        "file_hash": file_hash,
        "quarantine_path": f"s3://{QUARANTINE_BUCKET}/{quarantine_key}"
    }


def _update_evidence_record(file_hash: str, status: str, risk_report: dict, case_id: str = None):
    try:
        table = dynamodb.Table(DYNAMODB_EVIDENCE_TABLE)
        expr = "SET #s = :status, risk_score = :score, findings = :findings"
        names = {"#s": "status"}
        vals = {":status": status, ":score": risk_report["risk_score"], ":findings": risk_report["findings"]}
        if case_id:
            expr += ", case_id = :cid"
            vals[":cid"] = case_id
        table.update_item(
            Key={"file_hash": file_hash, "timestamp": int(time.time())},
            UpdateExpression=expr,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=vals
        )
    except Exception as e:
        logger.debug(f"[Enforcer] Evidence record update skipped: {str(e)}")


def _send_sns_alert(subject: str, message: str):
    if not SNS_ALERT_TOPIC_ARN:
        logger.warning("[Enforcer] SNS_ALERT_TOPIC_ARN not set. Notification skipped.")
        return
    try:
        sns_client.publish(TopicArn=SNS_ALERT_TOPIC_ARN, Subject=subject[:100], Message=message)
        logger.info(f"[Enforcer] SNS notification dispatched: {subject}")
    except Exception as e:
        logger.warning(f"[Enforcer] Failed to publish SNS notification: {str(e)}")


# ==============================================================================
# 7. MAIN AWS LAMBDA HANDLER
# ==============================================================================
def lambda_handler(event, context):
    logger.info(f"Gatekeeper invoked with event: {json.dumps(event)}")
    if "Records" not in event:
        return {"statusCode": 200, "body": json.dumps({"message": "No records to process"})}

    results = []
    for record in event["Records"]:
        if record.get("eventSource") != "aws:s3":
            continue

        ingest_bucket = record["s3"]["bucket"]["name"]
        raw_key = record["s3"]["object"]["key"]
        s3_key = urllib.parse.unquote_plus(raw_key)

        logger.info(f"--- [Gatekeeper Inspection Start] File: s3://{ingest_bucket}/{s3_key} ---")

        try:
            # 1. Acquisition
            acq = acquire_file_data(ingest_bucket, s3_key)
            body_bytes = acq["body_bytes"]
            metadata = acq["metadata"]
            file_hash = metadata["file_hash"]

            # 2. Integrity
            integrity = evaluate_integrity(s3_key, body_bytes)

            # 3. Threat detection
            threats = evaluate_threats(body_bytes, file_hash, integrity["extension"])

            # 4. Risk scoring
            risk = calculate_risk_classification(integrity, threats)
            severity = risk["severity"]

            # 5. Routing
            if severity == "LOW":
                outcome = handle_clean_path(ingest_bucket, s3_key, metadata, risk)
            elif severity == "MEDIUM":
                outcome = handle_suspicious_path(ingest_bucket, s3_key, metadata, risk)
            else:
                outcome = handle_malicious_path(ingest_bucket, s3_key, metadata, risk)

            summary = {
                "file_name": s3_key,
                "sha256": file_hash,
                "risk_score": risk["risk_score"],
                "severity": severity,
                "action": risk["action"],
                "findings": risk["findings"],
                "outcome": outcome
            }
            results.append(summary)
            logger.info(f"--- [Inspection Complete] Result: {json.dumps(summary)} ---")

        except Exception as e:
            logger.error(f"Error processing {s3_key}: {str(e)}", exc_info=True)
            results.append({"file_name": s3_key, "status": "ERROR", "error": str(e)})

    return {
        "statusCode": 200,
        "body": json.dumps({"message": f"Processed {len(results)} files.", "results": results})
    }

