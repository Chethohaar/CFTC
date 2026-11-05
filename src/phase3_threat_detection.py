import math
import re
import logging
from collections import Counter
import boto3
from botocore.exceptions import ClientError
from . import config

logger = logging.getLogger(__name__)

dynamodb = boto3.resource("dynamodb", region_name=config.REGION)


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculates Shannon Entropy of a byte stream.

    Values closer to 8.0 indicate high randomness, encryption, or heavy packing/obfuscation.
    Typical plain JavaScript files score between 4.2 - 5.3.
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 4)


def inspect_obfuscation_and_eval(content: str) -> tuple[int, list[str]]:
    """Detects advanced JS obfuscators, packed scripts, and dangerous dynamic code execution."""
    risk_points = 0
    findings = []

    # Hex/Unicode escape sequences in JS (e.g. \x65\x76\x61\x6c or \u0065)
    hex_escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}", content))
    unicode_escapes = len(re.findall(r"\\u[0-9a-fA-F]{4}", content))

    if hex_escapes > 15:
        risk_points += 35
        findings.append(f"Dense hexadecimal string encoding detected ({hex_escapes} hex escape sequences)")

    if unicode_escapes > 15:
        risk_points += 35
        findings.append(f"Dense Unicode character escape obfuscation detected ({unicode_escapes} sequences)")

    # Dynamic code execution constructs
    eval_matches = len(re.findall(r"\beval\s*\(", content))
    if eval_matches > 0:
        risk_points += 40
        findings.append(f"Dangerous dynamic code execution 'eval()' found ({eval_matches} occurrences)")

    func_constructor = len(re.findall(r"Function\s*\([^)]*\)\s*\(", content))
    if func_constructor > 0:
        risk_points += 35
        findings.append("Dynamic 'Function()' constructor invocation detected")

    if re.search(r"window\s*\[\s*['\"]ev['\"]\s*\+\s*['\"]al['\"]\s*\]", content):
        risk_points += 55
        findings.append("Split-string evasion technique detected: window['ev'+'al']")

    # Unescape / String.fromCharCode payload decoding
    if re.search(r"unescape\s*\(|String\.fromCharCode\s*\(", content):
        risk_points += 25
        findings.append("Payload decoding routine (unescape / String.fromCharCode) detected")

    # JSFuck or extreme punctuation obfuscation
    if content.count("[![]]+") > 2 or content.count("([][[]]+)") > 2:
        risk_points += 60
        findings.append("JSFuck / esoteric non-alphanumeric JavaScript obfuscation detected")

    return risk_points, findings


def inspect_magecart_and_data_theft(content: str) -> tuple[int, list[str]]:
    """Detects Magecart, credit card skimmers, and unauthorized form exfiltration patterns."""
    risk_points = 0
    findings = []

    # Payment form field targeting keywords
    payment_field_patterns = [
        r"cc_number", r"card_number", r"cardNumber", r"cvv", r"cvc",
        r"exp_month", r"exp_year", r"cardholder", r"creditcard", r"billing_address"
    ]

    targeted_fields = [p for p in payment_field_patterns if re.search(r"\b" + p + r"\b", content, re.IGNORECASE)]

    # Exfiltration indicators
    has_exfil = bool(
        re.search(r"navigator\.sendBeacon\s*\(", content) or
        re.search(r"new\s+Image\s*\(\s*\)\.src\s*=", content) or
        re.search(r"fetch\s*\([^)]*(http|webhook|gate|drop|log|collect)", content, re.IGNORECASE)
    )

    # Keylogger / Input listener
    has_input_sniffing = bool(
        re.search(r"addEventListener\s*\(\s*['\"](keydown|keyup|keypress|input|submit)['\"]", content, re.IGNORECASE) or
        re.search(r"document\.querySelectorAll\s*\(\s*['\"]input", content, re.IGNORECASE)
    )

    if targeted_fields and (has_exfil or has_input_sniffing):
        risk_points += 75
        findings.append(f"Magecart / Credit Card skimmer behavioral pattern detected: Sniffing fields {targeted_fields} with exfiltration mechanisms")
    elif len(targeted_fields) >= 3:
        risk_points += 30
        findings.append(f"Multiple payment form field selectors detected: {targeted_fields}")

    return risk_points, findings


def inspect_webshell_signatures(content: str) -> tuple[int, list[str]]:
    """Matches known web shell command execution strings and backdoors."""
    risk_points = 0
    findings = []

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
            risk_points += points
            findings.append(desc)

    return risk_points, findings


def query_threat_intel_iocs(file_hash: str) -> tuple[int, list[str]]:
    """Checks the DynamoDB Threat Intelligence IOC table for known malicious hashes."""
    risk_points = 0
    findings = []

    try:
        table = dynamodb.Table(config.DYNAMODB_IOC_TABLE)
        response = table.get_item(
            Key={
                "ioc_type": "SHA256",
                "ioc_value": file_hash
            }
        )
        if "Item" in response:
            item = response["Item"]
            risk_points += 100
            malware_name = item.get("threat_name", "Known Malicious Asset")
            findings.append(f"Threat Intelligence Match: File SHA-256 matches known malicious indicator ({malware_name})")
    except ClientError as e:
        logger.warning(f"[Phase 3] Threat Intel table query skipped: {e.response['Error']['Message']}")
    except Exception as e:
        logger.warning(f"[Phase 3] Threat Intel error: {str(e)}")

    return risk_points, findings


def evaluate_threats(body_bytes: bytes, file_hash: str, ext: str) -> dict:
    """Phase 3: Deep Threat Detection, Entropy Analysis & IOC Correlation."""
    logger.info(f"[Phase 3] Evaluating threats for file with hash: {file_hash}")

    total_risk = 0
    all_findings = []

    # 1. Entropy calculation
    entropy = calculate_shannon_entropy(body_bytes)
    if ext in [".js", ".html", ".css", ".json", ".php", ".txt"]:
        if entropy > 5.85:
            total_risk += 35
            all_findings.append(f"High Shannon Entropy detected ({entropy} / 8.0) indicating heavy packing or obfuscation")
        elif entropy > 5.5:
            total_risk += 15
            all_findings.append(f"Elevated Shannon Entropy detected ({entropy} / 8.0)")

    # 2. Text inspection (if text-based or script)
    try:
        content = body_bytes.decode("utf-8", errors="ignore")
    except Exception:
        content = ""

    if content:
        # Check obfuscation
        obf_risk, obf_findings = inspect_obfuscation_and_eval(content)
        total_risk += obf_risk
        all_findings.extend(obf_findings)

        # Check Magecart
        mc_risk, mc_findings = inspect_magecart_and_data_theft(content)
        total_risk += mc_risk
        all_findings.extend(mc_findings)

        # Check webshells
        ws_risk, ws_findings = inspect_webshell_signatures(content)
        total_risk += ws_risk
        all_findings.extend(ws_findings)

    # 3. Threat Intel correlation
    ioc_risk, ioc_findings = query_threat_intel_iocs(file_hash)
    total_risk += ioc_risk
    all_findings.extend(ioc_findings)

    return {
        "risk_points": total_risk,
        "findings": all_findings,
        "entropy": entropy
    }

