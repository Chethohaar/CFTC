import uuid
import time
import json
import logging
import boto3
from botocore.exceptions import ClientError
from . import config

logger = logging.getLogger(__name__)

dynamodb = boto3.resource("dynamodb", region_name=config.REGION)
sns_client = boto3.client("sns", region_name=config.REGION)
cloudfront_client = boto3.client("cloudfront", region_name="us-east-1")


def handle_clean_path(s3_client, ingest_bucket: str, s3_key: str, metadata: dict, risk_report: dict) -> dict:
    """Clean Content Path: Promotes validated asset to Production S3 and triggers CDN invalidation."""
    logger.info(f"[Enforcer] Routing {s3_key} to CLEAN path -> Promotion to {config.PROD_BUCKET}")

    # 1. Copy object from Ingest to Production S3
    copy_source = {"Bucket": ingest_bucket, "Key": s3_key}
    s3_client.copy_object(
        CopySource=copy_source,
        Bucket=config.PROD_BUCKET,
        Key=s3_key,
        MetadataDirective="COPY"
    )

    # 2. Remove temporary object from Ingest S3
    s3_client.delete_object(Bucket=ingest_bucket, Key=s3_key)

    # 3. Trigger CloudFront Invalidation (if configured and active)
    invalidation_id = None
    if config.CLOUDFRONT_DISTRIBUTION_ID and config.CLOUDFRONT_DISTRIBUTION_ID not in ["PENDING", "NONE", ""]:
        try:
            invalidation_path = f"/{s3_key}" if not s3_key.startswith("/") else s3_key
            inv_res = cloudfront_client.create_invalidation(
                DistributionId=config.CLOUDFRONT_DISTRIBUTION_ID,
                InvalidationBatch={
                    "Paths": {
                        "Quantity": 1,
                        "Items": [invalidation_path]
                    },
                    "CallerReference": f"gatekeeper-{int(time.time())}-{uuid.uuid4().hex[:6]}"
                }
            )
            invalidation_id = inv_res.get("Invalidation", {}).get("Id")
            logger.info(f"[Enforcer] CloudFront cache invalidation triggered: {invalidation_id}")
        except Exception as e:
            logger.warning(f"[Enforcer] CloudFront invalidation skipped/failed: {str(e)}")
    else:
        logger.info("[Enforcer] CloudFront distribution pending setup; cache invalidation bypassed.")

    # 4. Update DynamoDB Evidence record
    _update_evidence_record(metadata["file_hash"], "PROMOTED_CLEAN", risk_report)

    return {
        "status": "PROMOTED",
        "destination": f"s3://{config.PROD_BUCKET}/{s3_key}",
        "invalidation_id": invalidation_id
    }


def handle_suspicious_path(s3_client, ingest_bucket: str, s3_key: str, metadata: dict, risk_report: dict) -> dict:
    """Suspicious Content Path: Isolates file in Quarantine S3 and registers an investigation case."""
    case_id = f"CASE-{int(time.time())}-{uuid.uuid4().hex[:6].upper()}"
    filename = s3_key.split("/")[-1]
    quarantine_key = f"quarantine/{case_id}/{filename}"

    logger.warning(f"[Enforcer] Routing {s3_key} to SUSPICIOUS path -> Quarantine as {case_id}")

    # 1. Copy to Quarantine S3
    copy_source = {"Bucket": ingest_bucket, "Key": s3_key}
    s3_client.copy_object(
        CopySource=copy_source,
        Bucket=config.QUARANTINE_BUCKET,
        Key=quarantine_key
    )

    # 2. Remove temporary object from Ingest S3
    s3_client.delete_object(Bucket=ingest_bucket, Key=s3_key)

    # 3. Create investigation case in DynamoDB
    case_record = {
        "case_id": case_id,
        "created_at": int(time.time()),
        "file_hash": metadata["file_hash"],
        "file_name": filename,
        "original_s3_key": s3_key,
        "quarantine_s3_path": f"s3://{config.QUARANTINE_BUCKET}/{quarantine_key}",
        "risk_score": risk_report["risk_score"],
        "severity": "MEDIUM",
        "findings": risk_report["findings"],
        "status": "PENDING_REVIEW",
        "analyst_notes": "Awaiting security review."
    }

    try:
        cases_table = dynamodb.Table(config.DYNAMODB_CASES_TABLE)
        cases_table.put_item(Item=case_record)
        logger.info(f"[Enforcer] Investigation case {case_id} registered in DynamoDB")
    except Exception as e:
        logger.warning(f"[Enforcer] Could not write case to DynamoDB: {str(e)}")

    # 4. Update DynamoDB Evidence record
    _update_evidence_record(metadata["file_hash"], "QUARANTINED_SUSPICIOUS", risk_report, case_id=case_id)

    # 5. Dispatch SNS Alert
    _send_sns_alert(
        subject=f"[GATEKEEPER ALERT] Suspicious Upload Quarantined ({case_id})",
        message=(
            f"Gatekeeper Security Alert: SUSPICIOUS CONTENT QUARANTINED\n\n"
            f"Case ID: {case_id}\n"
            f"File: {filename}\n"
            f"Original S3 Path: s3://{ingest_bucket}/{s3_key}\n"
            f"Risk Score: {risk_report['risk_score']}/100\n"
            f"Findings:\n" + "\n".join(f" - {f}" for f in risk_report["findings"]) + "\n\n"
            f"Action Required: A security analyst must review case {case_id} via the Gatekeeper Admin CLI."
        )
    )

    return {
        "status": "QUARANTINED",
        "case_id": case_id,
        "quarantine_path": f"s3://{config.QUARANTINE_BUCKET}/{quarantine_key}"
    }


def handle_malicious_path(s3_client, ingest_bucket: str, s3_key: str, metadata: dict, risk_report: dict) -> dict:
    """Malicious Content Path: Blocks deployment, archives evidence, triggers SNS, and learns IOC."""
    file_hash = metadata["file_hash"]
    filename = s3_key.split("/")[-1]
    quarantine_key = f"quarantine/blocked/{file_hash}/{filename}"

    logger.error(f"[Enforcer] CRITICAL: File {s3_key} confirmed MALICIOUS. Blocking promotion.")

    # 1. Archive to Quarantine Bucket under blocked evidence store
    copy_source = {"Bucket": ingest_bucket, "Key": s3_key}
    s3_client.copy_object(
        CopySource=copy_source,
        Bucket=config.QUARANTINE_BUCKET,
        Key=quarantine_key
    )

    # 2. Immediately remove temporary object from Ingest S3
    s3_client.delete_object(Bucket=ingest_bucket, Key=s3_key)

    # 3. Auto-learn IOC into DynamoDB Threat Intel table
    try:
        ioc_table = dynamodb.Table(config.DYNAMODB_IOC_TABLE)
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
        logger.warning(f"[Enforcer] Threat Intel write failed: {str(e)}")

    # 4. Update DynamoDB Evidence record
    _update_evidence_record(file_hash, "BLOCKED_MALICIOUS", risk_report)

    # 5. Dispatch Urgent SNS Security Alert
    _send_sns_alert(
        subject=f"[CRITICAL SECURITY ALERT] Malicious Deployment Blocked: {filename}",
        message=(
            f"🚨 CRITICAL SECURITY EVENT: MALICIOUS CONTENT BLOCKED 🚨\n\n"
            f"An unauthorized or weaponized file upload was intercepted and permanently blocked by Gatekeeper.\n\n"
            f"File Name: {filename}\n"
            f"SHA-256 Fingerprint: {file_hash}\n"
            f"Risk Score: {risk_report['risk_score']}/100 (HIGH SEVERITY)\n"
            f"CDN Protection: Production S3 and CDN Cache remain SAFE and untouched.\n\n"
            f"Forensic Findings:\n" + "\n".join(f" ❌ {f}" for f in risk_report["findings"]) + "\n\n"
            f"Forensic evidence preserved at: s3://{config.QUARANTINE_BUCKET}/{quarantine_key}"
        )
    )

    return {
        "status": "BLOCKED",
        "file_hash": file_hash,
        "quarantine_path": f"s3://{config.QUARANTINE_BUCKET}/{quarantine_key}"
    }


def _update_evidence_record(file_hash: str, status: str, risk_report: dict, case_id: str = None):
    """Updates the status and findings in the DynamoDB Evidence Table."""
    try:
        table = dynamodb.Table(config.DYNAMODB_EVIDENCE_TABLE)
        update_expr = "SET #s = :status, risk_score = :score, findings = :findings"
        expr_attr_names = {"#s": "status"}
        expr_attr_values = {
            ":status": status,
            ":score": risk_report["risk_score"],
            ":findings": risk_report["findings"]
        }
        if case_id:
            update_expr += ", case_id = :cid"
            expr_attr_values[":cid"] = case_id

        # Update item by partition key
        table.update_item(
            Key={"file_hash": file_hash, "timestamp": int(time.time())},
            UpdateExpression=update_expr,
            ExpressionAttributeNames=expr_attr_names,
            ExpressionAttributeValues=expr_attr_values
        )
    except Exception as e:
        logger.debug(f"[Enforcer] Evidence record update skipped/failed: {str(e)}")


def _send_sns_alert(subject: str, message: str):
    """Sends an alert notification via Amazon SNS."""
    if not config.SNS_ALERT_TOPIC_ARN:
        logger.warning("[Enforcer] SNS_ALERT_TOPIC_ARN not set. Notification skipped.")
        return

    try:
        sns_client.publish(
            TopicArn=config.SNS_ALERT_TOPIC_ARN,
            Subject=subject[:100],  # SNS Subject max 100 chars
            Message=message
        )
        logger.info(f"[Enforcer] SNS notification dispatched: {subject}")
    except Exception as e:
        logger.warning(f"[Enforcer] Failed to publish SNS notification: {str(e)}")

