import os

# AWS Resource Configuration
REGION = os.environ.get("AWS_REGION", "ap-south-1")
PROD_BUCKET = os.environ.get("PROD_BUCKET", "gatekeeper-prod-bucket")
QUARANTINE_BUCKET = os.environ.get("QUARANTINE_BUCKET", "gatekeeper-quarantine-bucket")
CLOUDFRONT_DISTRIBUTION_ID = os.environ.get("CLOUDFRONT_DISTRIBUTION_ID", "PENDING")
SNS_ALERT_TOPIC_ARN = os.environ.get("SNS_ALERT_TOPIC_ARN", "")

# DynamoDB Table Names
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

# Maximum Scan Size (files larger than 10MB get flagged for deep scan)
MAX_INLINE_SCAN_SIZE = 10 * 1024 * 1024

