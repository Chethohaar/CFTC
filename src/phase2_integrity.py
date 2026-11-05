import os
import re
import logging
from . import config

logger = logging.getLogger(__name__)


def check_path_traversal(s3_key: str) -> tuple[int, list[str]]:
    """Checks for path traversal attacks and illegal path separators."""
    risk_points = 0
    findings = []

    # Detect directory traversal patterns: .., %2e%2e, double slashes, null bytes
    if ".." in s3_key or "%2e%2e" in s3_key.lower():
        risk_points += 60
        findings.append("Path traversal pattern ('..') detected in S3 key")

    if s3_key.startswith("/") or s3_key.startswith("\\"):
        risk_points += 20
        findings.append("Absolute path / root-relative leading slash detected")

    if "\x00" in s3_key or "%00" in s3_key.lower():
        risk_points += 80
        findings.append("Null byte injection attempt in filename")

    if "\\" in s3_key:
        risk_points += 15
        findings.append("Backslash path separator detected (non-standard for S3/Unix web origins)")

    return risk_points, findings


def check_file_extension(file_name: str) -> tuple[int, list[str], str]:
    """Validates file extension against allowed whitelist and dangerous blacklist."""
    risk_points = 0
    findings = []

    base_name, ext = os.path.splitext(file_name.lower())

    # Check for multiple extensions (e.g. exploit.php.png)
    all_extensions = re.findall(r"\.[a-zA-Z0-9]+", file_name.lower())
    if len(all_extensions) > 1:
        for hidden_ext in all_extensions[:-1]:
            if hidden_ext in config.BLOCKED_EXTENSIONS:
                risk_points += 85
                findings.append(f"Hidden executable extension detected in double-extension: '{hidden_ext}'")

    if ext in config.BLOCKED_EXTENSIONS:
        risk_points += 90
        findings.append(f"Direct executable/server-side script extension blocked: '{ext}'")
    elif ext not in config.ALLOWED_EXTENSIONS:
        risk_points += 35
        findings.append(f"Unrecognized static asset extension: '{ext}'")

    return risk_points, findings, ext


def check_magic_bytes(body_bytes: bytes, ext: str) -> tuple[int, list[str]]:
    """Validates binary magic bytes to prevent polyglot and spoofed extension attacks."""
    risk_points = 0
    findings = []

    # Check for executable headers disguised as web assets
    if body_bytes.startswith(config.MAGIC_SIGNATURES["pe_exe"]):
        risk_points += 95
        findings.append("Windows PE executable magic bytes ('MZ') detected in uploaded file")

    if body_bytes.startswith(config.MAGIC_SIGNATURES["elf_exe"]):
        risk_points += 95
        findings.append("Linux ELF executable magic bytes detected in uploaded file")

    # Verify expected magic bytes for image extensions
    if ext == ".png":
        if not body_bytes.startswith(config.MAGIC_SIGNATURES["png"]):
            risk_points += 75
            findings.append("Mismatched magic bytes: File has .png extension but lacks PNG header signature")
    elif ext in [".jpg", ".jpeg"]:
        if not body_bytes.startswith(config.MAGIC_SIGNATURES["jpeg"]):
            risk_points += 75
            findings.append("Mismatched magic bytes: File has .jpg/.jpeg extension but lacks JPEG header signature")
    elif ext == ".gif":
        if not body_bytes.startswith(config.MAGIC_SIGNATURES["gif"]):
            risk_points += 75
            findings.append("Mismatched magic bytes: File has .gif extension but lacks GIF header signature")

    # Check for PHP tags inside image or non-PHP files (Polyglot / Web Shell in image)
    if ext in [".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".css"]:
        lower_bytes = body_bytes.lower()
        if b"<?php" in lower_bytes or b"<?=" in lower_bytes or b"<script" in lower_bytes:
            risk_points += 90
            findings.append(f"Embedded executable script tag (PHP/Script) found inside static asset ({ext})")

    return risk_points, findings


def check_svg_security(body_bytes: bytes, ext: str) -> tuple[int, list[str]]:
    """Checks SVG files for dangerous embedded JavaScript and XSS vectors."""
    risk_points = 0
    findings = []

    if ext != ".svg":
        return 0, findings

    try:
        content = body_bytes.decode("utf-8", errors="ignore").lower()
    except Exception:
        return 0, findings

    # SVG XSS vectors
    dangerous_patterns = [
        (r"<script[\s>]", "Embedded <script> tag in SVG vector", 65),
        (r"onload\s*=", "Inline event handler (onload) in SVG", 50),
        (r"onerror\s*=", "Inline event handler (onerror) in SVG", 50),
        (r"javascript\s*:", "javascript: pseudo-protocol URI in SVG attribute", 60),
        (r"<foreignobject[\s>]", "SVG <foreignObject> tag capable of embedding external HTML", 40)
    ]

    for pattern, desc, points in dangerous_patterns:
        if re.search(pattern, content):
            risk_points += points
            findings.append(desc)

    return risk_points, findings


def evaluate_integrity(s3_key: str, body_bytes: bytes) -> dict:
    """Phase 2: Comprehensive File Integrity & Sanitization Validation."""
    logger.info(f"[Phase 2] Evaluating integrity for: {s3_key}")

    total_risk = 0
    all_findings = []

    file_name = s3_key.split("/")[-1]

    # 1. Path traversal check
    pt_risk, pt_findings = check_path_traversal(s3_key)
    total_risk += pt_risk
    all_findings.extend(pt_findings)

    # 2. Extension validation
    ext_risk, ext_findings, ext = check_file_extension(file_name)
    total_risk += ext_risk
    all_findings.extend(ext_findings)

    # 3. Magic bytes validation
    mb_risk, mb_findings = check_magic_bytes(body_bytes, ext)
    total_risk += mb_risk
    all_findings.extend(mb_findings)

    # 4. SVG vector check
    svg_risk, svg_findings = check_svg_security(body_bytes, ext)
    total_risk += svg_risk
    all_findings.extend(svg_findings)

    return {
        "risk_points": total_risk,
        "findings": all_findings,
        "extension": ext
    }

