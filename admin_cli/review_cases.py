#!/usr/bin/env python3
"""Gatekeeper Security Analyst Investigation CLI

Allows security personnel to review quarantined assets, inspect forensic evidence,
and approve or reject deployments with an audit trail.
"""

import sys
import os
import json
import time
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "ap-south-1")
QUARANTINE_BUCKET = os.environ.get("QUARANTINE_BUCKET", "gatekeeper-quarantine-bucket")
PROD_BUCKET = os.environ.get("PROD_BUCKET", "gatekeeper-prod-bucket")
CASES_TABLE = os.environ.get("DYNAMODB_CASES_TABLE", "Gatekeeper-QuarantineCases")
IOC_TABLE = os.environ.get("DYNAMODB_IOC_TABLE", "Gatekeeper-ThreatIntel-IOCs")

dynamodb = boto3.resource("dynamodb", region_name=REGION)
s3_client = boto3.client("s3", region_name=REGION)


def list_pending_cases():
    print(f"\n🔍 Querying Pending Cases from DynamoDB: {CASES_TABLE}...")
    try:
        table = dynamodb.Table(CASES_TABLE)
        response = table.scan()
        items = response.get("Items", [])
    except Exception as e:
        print(f"❌ Error connecting to DynamoDB: {str(e)}")
        return []

    pending = [i for i in items if i.get("status") == "PENDING_REVIEW"]

    print("=" * 80)
    print(f" 📂 PENDING QUARANTINE CASES ({len(pending)})")
    print("=" * 80)

    if not pending:
        print("  🎉 No pending cases found. All assets reviewed.")
        return []

    for item in pending:
        print(f" Case ID:      {item.get('case_id')}")
        print(f" File Name:    {item.get('file_name')}")
        print(f" Risk Score:   {item.get('risk_score')}/100 ({item.get('severity')})")
        print(f" Created At:   {time.ctime(item.get('created_at', 0))}")
        print(f" S3 Location:  {item.get('quarantine_s3_path')}")
        print(" Findings:")
        for f in item.get("findings", []):
            print(f"   - {f}")
        print("-" * 80)

    return pending


def approve_case(case_id: str, analyst_name: str = "Admin"):
    table = dynamodb.Table(CASES_TABLE)
    res = table.get_item(Key={"case_id": case_id})
    if "Item" not in res:
        print(f"❌ Case {case_id} not found.")
        return

    item = res["Item"]
    quarantine_path = item["quarantine_s3_path"]  # s3://bucket/key
    parts = quarantine_path.replace("s3://", "").split("/", 1)
    q_bucket, q_key = parts[0], parts[1]
    filename = item["file_name"]

    print(f"🚀 Promoting approved asset {filename} to Production S3 ({PROD_BUCKET})...")
    s3_client.copy_object(
        CopySource={"Bucket": q_bucket, "Key": q_key},
        Bucket=PROD_BUCKET,
        Key=filename
    )
    s3_client.delete_object(Bucket=q_bucket, Key=q_key)

    # Update case status
    table.update_item(
        Key={"case_id": case_id},
        UpdateExpression="SET #s = :status, reviewed_by = :analyst, reviewed_at = :ts",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":status": "APPROVED",
            ":analyst": analyst_name,
            ":ts": int(time.time())
        }
    )
    print(f"✅ Case {case_id} marked as APPROVED. File deployed to production.")


def reject_case(case_id: str, analyst_name: str = "Admin"):
    table = dynamodb.Table(CASES_TABLE)
    res = table.get_item(Key={"case_id": case_id})
    if "Item" not in res:
        print(f"❌ Case {case_id} not found.")
        return

    item = res["Item"]
    file_hash = item.get("file_hash")
    filename = item.get("file_name")

    print(f"🛑 Rejecting case {case_id} as MALICIOUS...")

    # Ingest into Threat Intel
    try:
        ioc_table = dynamodb.Table(IOC_TABLE)
        ioc_table.put_item(
            Item={
                "ioc_type": "SHA256",
                "ioc_value": file_hash,
                "first_detected": int(time.time()),
                "file_name": filename,
                "threat_name": "Analyst Confirmed Malicious Asset",
                "risk_score": 100,
                "reasons": item.get("findings", [])
            }
        )
        print(f"🛡️ File hash {file_hash} added to Threat Intel IOC table.")
    except Exception as e:
        print(f"⚠️ Could not write to Threat Intel table: {str(e)}")

    table.update_item(
        Key={"case_id": case_id},
        UpdateExpression="SET #s = :status, reviewed_by = :analyst, reviewed_at = :ts",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":status": "REJECTED_MALICIOUS",
            ":analyst": analyst_name,
            ":ts": int(time.time())
        }
    )
    print(f"✅ Case {case_id} permanently REJECTED.")


def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python review_cases.py list")
        print("  python review_cases.py approve <CASE_ID>")
        print("  python review_cases.py reject <CASE_ID>")
        return

    cmd = sys.argv[1].lower()
    if cmd == "list":
        list_pending_cases()
    elif cmd == "approve" and len(sys.argv) >= 3:
        approve_case(sys.argv[2])
    elif cmd == "reject" and len(sys.argv) >= 3:
        reject_case(sys.argv[2])
    else:
        print("Invalid command.")


if __name__ == "__main__":
    main()

