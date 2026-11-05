#!/usr/bin/env python3
"""Gatekeeper Test Sample Uploader

Uploads test assets (clean, suspicious, or malicious) to the S3 Ingest bucket
to trigger the live AWS Lambda inspection pipeline and observe real-time routing.
"""

import os
import sys
import boto3

REGION = os.environ.get("AWS_REGION", "ap-south-1")
INGEST_BUCKET = os.environ.get("INGEST_BUCKET", "gatekeeper-ingest-bucket")

s3_client = boto3.client("s3", region_name=REGION)
SAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "samples")


def upload_sample(relative_path: str, destination_name: str = None):
    local_path = os.path.join(SAMPLES_DIR, relative_path)
    if not os.path.exists(local_path):
        print(f"❌ File not found: {local_path}")
        return

    dest_key = destination_name or os.path.basename(local_path)
    print(f"📤 Uploading {dest_key} -> s3://{INGEST_BUCKET}/{dest_key}...")
    try:
        s3_client.upload_file(local_path, INGEST_BUCKET, dest_key)
        print(f"✅ Uploaded successfully! Lambda trigger will now process this file.")
    except Exception as e:
        print(f"❌ Upload failed: {str(e)}")


def main():
    if len(sys.argv) < 2:
        print("Gatekeeper Test Uploader")
        print("Usage:")
        print("  python test_uploader.py clean         (Uploads clean index.html)")
        print("  python test_uploader.py suspicious    (Uploads obfuscated JS widget)")
        print("  python test_uploader.py webshell      (Uploads PHP webshell)")
        print("  python test_uploader.py skimmer       (Uploads Magecart credit card skimmer)")
        print("  python test_uploader.py polyglot      (Uploads PNG with hidden PHP shell)")
        print("  python test_uploader.py all           (Uploads all samples sequentially)")
        return

    choice = sys.argv[1].lower()

    if choice == "clean":
        upload_sample("clean_site/index.html")
    elif choice == "suspicious":
        upload_sample("suspicious/obfuscated_widget.js")
    elif choice == "webshell":
        upload_sample("malicious/webshell.php")
    elif choice == "skimmer":
        upload_sample("malicious/magecart_skimmer.js")
    elif choice == "polyglot":
        upload_sample("malicious/polyglot_fake.png")
    elif choice == "all":
        print("🚀 Uploading all test samples...")
        upload_sample("clean_site/index.html")
        upload_sample("suspicious/obfuscated_widget.js")
        upload_sample("malicious/webshell.php")
        upload_sample("malicious/magecart_skimmer.js")
        upload_sample("malicious/polyglot_fake.png")
    else:
        print(f"Unknown option: {choice}")


if __name__ == "__main__":
    main()

