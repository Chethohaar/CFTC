import urllib.parse
import json
import logging
import boto3
from . import config
from .phase1_acquisition import acquire_file_data
from .phase2_integrity import evaluate_integrity
from .phase3_threat_detection import evaluate_threats
from .phase4_risk_engine import calculate_risk_classification
from .decision_enforcer import (
    handle_clean_path,
    handle_suspicious_path,
    handle_malicious_path
)

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3_client = boto3.client("s3", region_name=config.REGION)


def lambda_handler(event, context):
    """AWS Lambda entry point for CDN Security Gatekeeper.

    Triggered by S3 ObjectCreated events on the Ingest bucket.
    Inspects incoming files across four forensic and threat phases,
    then executes Clean, Suspicious, or Malicious enforcement paths.
    """
    logger.info(f"Gatekeeper invoked with event: {json.dumps(event)}")

    # Verify event structure
    if "Records" not in event:
        logger.warning("No records found in event.")
        return {"statusCode": 200, "body": json.dumps({"message": "No records to process"})}

    results = []

    for record in event["Records"]:
        # Only process S3 event notifications
        if record.get("eventSource") != "aws:s3":
            logger.info(f"Skipping non-S3 event source: {record.get('eventSource')}")
            continue

        ingest_bucket = record["s3"]["bucket"]["name"]
        raw_key = record["s3"]["object"]["key"]
        s3_key = urllib.parse.unquote_plus(raw_key)

        logger.info(f"--- [Gatekeeper Inspection Start] File: s3://{ingest_bucket}/{s3_key} ---")

        try:
            # PHASE 1: Forensic Acquisition & Fingerprinting
            acq_result = acquire_file_data(s3_client, ingest_bucket, s3_key)
            body_bytes = acq_result["body_bytes"]
            metadata = acq_result["metadata"]
            file_hash = metadata["file_hash"]

            # PHASE 2: File Integrity, Path Sanitization & Magic Bytes
            integrity_result = evaluate_integrity(s3_key, body_bytes)
            ext = integrity_result["extension"]

            # PHASE 3: Threat Detection, Entropy Analysis & Threat Intel
            threat_result = evaluate_threats(body_bytes, file_hash, ext)

            # PHASE 4: Risk Scoring & Classification
            risk_report = calculate_risk_classification(integrity_result, threat_result)
            severity = risk_report["severity"]

            # DECISION ENFORCEMENT & ROUTING
            if severity == "LOW":
                outcome = handle_clean_path(s3_client, ingest_bucket, s3_key, metadata, risk_report)
            elif severity == "MEDIUM":
                outcome = handle_suspicious_path(s3_client, ingest_bucket, s3_key, metadata, risk_report)
            else:  # HIGH
                outcome = handle_malicious_path(s3_client, ingest_bucket, s3_key, metadata, risk_report)

            summary = {
                "file_name": s3_key,
                "sha256": file_hash,
                "risk_score": risk_report["risk_score"],
                "severity": severity,
                "action": risk_report["action"],
                "findings": risk_report["findings"],
                "outcome": outcome
            }
            results.append(summary)
            logger.info(f"--- [Inspection Complete] Result: {json.dumps(summary)} ---")

        except Exception as e:
            logger.error(f"Error processing {s3_key}: {str(e)}", exc_info=True)
            results.append({
                "file_name": s3_key,
                "status": "ERROR",
                "error": str(e)
            })

    return {
        "statusCode": 200,
        "body": json.dumps({
            "message": f"Processed {len(results)} files.",
            "results": results
        })
    }

