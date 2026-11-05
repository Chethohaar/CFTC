import hashlib
import time
import logging
import boto3
from botocore.exceptions import ClientError
from . import config

logger = logging.getLogger(__name__)

dynamodb = boto3.resource("dynamodb", region_name=config.REGION)


def acquire_file_data(s3_client, bucket: str, key: str) -> dict:
    """Phase 1: Forensic Acquisition

    Fetches the uploaded file from S3 Ingest bucket, calculates cryptographic hashes,
    captures metadata, and records an evidence acquisition entry in DynamoDB.
    """
    logger.info(f"[Phase 1] Acquiring object from s3://{bucket}/{key}")

    # Fetch object stream
    response = s3_client.get_object(Bucket=bucket, Key=key)
    body_bytes = response["Body"].read()

    # Calculate cryptographic fingerprints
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

    # Store initial forensic record in DynamoDB Evidence Table
    try:
        table = dynamodb.Table(config.DYNAMODB_EVIDENCE_TABLE)
        table.put_item(Item=metadata)
        logger.info(f"[Phase 1] Logged acquisition evidence for {sha256_hash}")
    except ClientError as e:
        logger.warning(f"[Phase 1] Could not write to DynamoDB Evidence table ({e.response['Error']['Message']}). Continuing scan...")
    except Exception as e:
        logger.warning(f"[Phase 1] DynamoDB error: {str(e)}. Continuing scan...")

    return {
        "body_bytes": body_bytes,
        "metadata": metadata
    }

