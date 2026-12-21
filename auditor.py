import re
import zipfile

from androguard.core.apk import APK
from loguru import logger

logger.disable("androguard")

NS = "{http://schemas.android.com/apk/res/android}"
ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
MAX_ENTRY = 50 * 1024 * 1024
MAX_TOTAL = 500 * 1024 * 1024
RISKY = {"READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_CALL_LOG",
         "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "READ_EXTERNAL_STORAGE",
         "MANAGE_EXTERNAL_STORAGE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"}
SECRETS = [
    ("AWS access key ID", "high", rb"AKIA[0-9A-Z]{16}"),
    ("Google API key", "medium", rb"AIza[0-9A-Za-z_\-]{35}"),
    ("Private key block", "high", rb"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("Slack token", "high", rb"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    ("Stripe live secret key", "high", rb"sk_live_[0-9A-Za-z]{20,}"),
    ("Firebase database URL", "low", rb"https://[a-z0-9\-]+\.firebaseio\.com"),
]


def finding(severity, title, owasp, detail, fix):
    return dict(severity=severity, title=title, owasp=owasp, detail=detail, fix=fix)


def check_manifest(apk):
    out = []
    root = apk.get_android_manifest_xml()
    target = int(apk.get_target_sdk_version() or apk.get_min_sdk_version() or 1)
    app = root.find("application")
    if app is None:
        return out
    if app.get(NS + "debuggable") == "true":
        out.append(finding("high", "App is debuggable", "M8", "android:debuggable is true.",
                           "Remove the flag from release builds."))
    if app.get(NS + "allowBackup") != "false":
        out.append(finding("medium", "Backup is allowed", "M9", "App data may be included in backups.",
                           "Set android:allowBackup=\"false\" or define backup rules."))
    clear = app.get(NS + "usesCleartextTraffic")
    has_config = app.get(NS + "networkSecurityConfig") is not None
    if clear == "true" or (clear is None and target < 28 and not has_config):
        out.append(finding("medium", "Cleartext traffic is permitted", "M5", "Unencrypted HTTP may be used.",
                           "Set android:usesCleartextTraffic=\"false\"."))
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in app.findall(tag):
            exported = node.get(NS + "exported")
            if exported is None:
                implicit = target < 17 if tag == "provider" else (
                    target < 31 and node.find("intent-filter") is not None)
                exported = "true" if implicit else "false"
            launcher = any(c.get(NS + "name") == "android.intent.category.LAUNCHER"
                           for c in node.iter("category"))
            if exported != "true" or launcher:
                continue
            guarded = node.get(NS + "permission") or app.get(NS + "permission")
            out.append(finding("info" if guarded else "medium", f"Exported {tag}", "M3",
                               f"{node.get(NS + 'name')}" + (f" (permission: {guarded})" if guarded else ""),
                               "Set android:exported=\"false\" or require a signature permission."))
    return out


def check_files(path):
    out, seen = [], set()
    with zipfile.ZipFile(path) as z:
        for item in z.infolist():
            name = item.filename
            if not (name.endswith((".dex", ".so", ".xml", ".json", ".properties", ".js", ".arsc", ".pem"))
                    or name.startswith("assets/")):
                continue
            if item.file_size > MAX_ENTRY:
                out.append(finding("info", "Large file skipped", "M8", name, "Review this file manually."))
                continue
            data = z.read(item)
            for label, severity, pattern in SECRETS:
                for match in re.findall(pattern, data):
                    if (label, match) in seen:
                        continue
                    seen.add((label, match))
                    text = match.decode(errors="replace")
                    masked = text if "://" in text or "BEGIN" in text else text[:6] + "..." + text[-4:]
                    out.append(finding(severity, label, "M1", f"{masked} in {name}",
                                       "Confirm it is real, rotate it, and keep secrets on the server."))
    return out


def audit(path):
    with zipfile.ZipFile(path) as z:
        if sum(i.file_size for i in z.infolist()) > MAX_TOTAL:
            raise ValueError("APK is too large when unpacked.")
    apk = APK(path)
    if not apk.is_valid_APK():
        raise ValueError("This file is not a valid APK.")
    findings = check_manifest(apk) + check_files(path)
    for permission in apk.get_permissions():
        if permission.split(".")[-1] in RISKY:
            findings.append(finding("info", "Sensitive permission", "M6", permission,
                                    "Keep it only if a feature needs it."))
    if not apk.is_signed():
        findings.append(finding("high", "APK is not signed", "M7", "No signature found.", "Sign the release."))
    elif not (apk.is_signed_v2() or apk.is_signed_v3()):
        findings.append(finding("medium", "Only v1 signature", "M7", "v2/v3 signing is missing.",
                                "Enable v2 or v3 signing."))
    if any("Android Debug" in c.subject.human_friendly for c in apk.get_certificates()):
        findings.append(finding("high", "Signed with debug certificate", "M7", "Debug key in use.",
                                "Sign with a private release key."))
    findings.sort(key=lambda f: ORDER[f["severity"]])
    return {"package": apk.get_package(), "version": apk.get_androidversion_name(),
            "min_sdk": apk.get_min_sdk_version(), "target_sdk": apk.get_target_sdk_version(),
            "summary": {s: sum(f["severity"] == s for f in findings) for s in ORDER},
            "findings": findings}
