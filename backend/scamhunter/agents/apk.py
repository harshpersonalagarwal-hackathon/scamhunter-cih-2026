from __future__ import annotations

import hashlib
import io
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scamhunter.config import get_settings
from scamhunter.intake.redact import redact_text
from scamhunter.logging import get_logger
from scamhunter.trust.evidence import TrustEvidence

log = get_logger(__name__)

_DEFAULT_OFFICIAL_APPS_PATH = Path(__file__).resolve().parents[2] / "data" / "official_apps.yaml"

_MAX_APK_ENTRIES = 10_000
_MAX_UNCOMPRESSED_BYTES = 250 * 1024 * 1024
_MAX_COMPRESSION_RATIO = 100.0
_DEFAULT_APK_TIMEOUT_SECONDS = 20.0

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}name"

_PROMPT_INJECTION_LINE_RE = re.compile(
    r"(?:ignore\s+(?:all|previous)\s+(?:rules|instructions)|mark\s+(?:this\s+)?safe|"
    r"override\s+verdict|system\s+prompt)",
    re.IGNORECASE,
)

_SMS_PERMS = frozenset(
    {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    }
)
_GOVT_BANK_LABEL_EN_RE = re.compile(
    r"\b(?:rto|e-?challan|challan|parivahan|vahan|mparivahan|police|cyber|cbi|trai|"
    r"aadhaar|uidai|epf|epfo|income\s*tax|tax|customs|govt|government|ministry|pm\s*kisan|"
    r"bank|banking|sbi|hdfc|icici|axis|kotak|pnb|canara|yono|paytm|phonepe|gpay|bhim|upi|"
    r"kyc|loan|rbi|sebi)\b",
    re.IGNORECASE,
)
_GOVT_BANK_LABEL_DEVANAGARI_RE = re.compile(
    r"(?:चालान|चलन|परिवहन|आरटीओ|पुलिस|पोलीस|आधार|सरकारी|शासकीय|बैंक|बँक|केवाईसी|केवायसी|यूपीआई)"
)
_OTP_CLAIM_EN_RE = re.compile(
    r"\b(?:otp|pin|verification\s+code|sms\s+forward|bank|kyc)\b", re.IGNORECASE
)


@dataclass(frozen=True)
class OfficialAppEntry:
    app_name: str
    package_id: str
    cert_sha256: str
    source: str = ""


@dataclass(frozen=True)
class OfficialAppRegistry:
    apps: tuple[OfficialAppEntry, ...]
    by_package: dict[str, OfficialAppEntry]
    by_name_lower: dict[str, OfficialAppEntry]


@dataclass(frozen=True)
class ApkParsedMetadata:
    package_id: str
    app_label: str
    permissions: frozenset[str]
    actions: frozenset[str]
    cert_sha256_list: tuple[str, ...]


@dataclass(frozen=True)
class ApkScanResult:
    package_id: str = ""
    app_label: str = ""
    cert_sha256: str = ""
    permissions_plain: list[str] = field(default_factory=list)
    evidence: list[TrustEvidence] = field(default_factory=list)
    failed: bool = False
    timed_out: bool = False


_APP_REGISTRY_CACHE: dict[tuple[Path, bool], tuple[int, OfficialAppRegistry]] = {}


def load_official_apps(
    path: Path | None = None,
    *,
    include_test: bool | None = None,
    reload_if_changed: bool = True,
) -> OfficialAppRegistry:
    """Load verified official app package IDs and signing certificate SHA-256 digests."""
    settings = get_settings()
    resolved = (path or _DEFAULT_OFFICIAL_APPS_PATH).resolve()
    use_test = (
        include_test
        if include_test is not None
        else (
            settings.test_mode
            or settings.demo_mode
            or settings.app_env in ("dev", "development", "test")
        )
    )
    key = (resolved, use_test)
    if not resolved.exists():
        return OfficialAppRegistry(apps=(), by_package={}, by_name_lower={})

    stat_mtime = resolved.stat().st_mtime_ns
    cached = _APP_REGISTRY_CACHE.get(key)
    if cached is not None:
        cached_mtime, cached_reg = cached
        if not reload_if_changed or cached_mtime == stat_mtime:
            return cached_reg

    raw_data = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
    if not isinstance(raw_data, dict):
        raise ValueError("official_apps.yaml root must be a YAML mapping")

    entries: list[OfficialAppEntry] = []

    def _collect(section: str) -> None:
        items = raw_data.get(section) or []
        if not isinstance(items, list):
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("app_name", "")).strip()
            pkg = str(item.get("package_id", "")).strip()
            cert = str(item.get("cert_sha256", "")).strip().lower()
            src = str(item.get("source", "")).strip()
            if name and pkg and re.fullmatch(r"[0-9a-f]{64}", cert):
                entries.append(
                    OfficialAppEntry(
                        app_name=name,
                        package_id=pkg,
                        cert_sha256=cert,
                        source=src,
                    )
                )

    _collect("official_apps")
    if use_test or not entries:
        _collect("test_apps")

    reg = OfficialAppRegistry(
        apps=tuple(entries),
        by_package={e.package_id: e for e in entries},
        by_name_lower={e.app_name.lower(): e for e in entries},
    )
    _APP_REGISTRY_CACHE[key] = (stat_mtime, reg)
    return reg


def _preflight_apk_zip(raw_bytes: bytes, max_apk_bytes: int) -> str | None:
    """Validate zip container bounds before handing bytes to Androguard; returns error reason."""
    if not raw_bytes:
        return "The APK file is damaged or empty."
    if len(raw_bytes) > max_apk_bytes:
        return f"APK exceeds maximum allowed size ({max_apk_bytes // (1024 * 1024)} MB)."

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            infos = zf.infolist()
    except zipfile.BadZipFile:
        return "The APK file is damaged or incomplete and could not be opened."

    if len(infos) > _MAX_APK_ENTRIES:
        return (
            f"APK contains {len(infos)} archive entries (limit {_MAX_APK_ENTRIES}); "
            "analysis stopped safely."
        )

    total_uncompressed = sum(max(0, info.file_size) for info in infos)
    if total_uncompressed > _MAX_UNCOMPRESSED_BYTES:
        return (
            "APK uncompressed archive size exceeds the 250 MB safety limit; "
            "rejected without full extraction."
        )
    if total_uncompressed > 20 * 1024 * 1024:
        ratio = total_uncompressed / max(len(raw_bytes), 1)
        if ratio > _MAX_COMPRESSION_RATIO:
            return "APK compression ratio exceeds safe limits; rejected without extraction."

    if any(info.flag_bits & 0x1 for info in infos):
        return "APK contains encrypted archive entries that could not be inspected."

    names = {info.filename for info in infos}
    if "AndroidManifest.xml" not in names:
        return "Archive is missing AndroidManifest.xml and could not be analyzed as an APK."

    return None


def _parse_apk_with_androguard(raw_bytes: bytes) -> ApkParsedMetadata:
    """Lazy-import Androguard so idle cloud workers keep memory small; strictly static parse."""
    from loguru import logger as loguru_logger

    loguru_logger.disable("androguard")
    from androguard.core.apk import APK

    apk_obj = APK(raw_bytes, raw=True)  # type: ignore[arg-type]
    package_id = (apk_obj.get_package() or "").strip()
    app_label = (apk_obj.get_app_name() or "").strip()
    permissions = frozenset(p.strip() for p in (apk_obj.get_permissions() or []) if p and p.strip())

    actions: set[str] = set()
    try:
        xml = apk_obj.get_android_manifest_xml()
        if xml is not None:
            for elem in xml.findall(".//action"):
                val = elem.get(_ANDROID_NS)
                if val:
                    actions.add(val.strip())
            for tag in ("service", "receiver", "activity"):
                for elem in xml.findall(f".//{tag}"):
                    perm_attr = elem.get(_ANDROID_NS.replace("name", "permission"))
                    if perm_attr:
                        actions.add(perm_attr.strip())
    except Exception:
        pass

    cert_digests: list[str] = []
    try:
        ders = apk_obj.get_certificates_der_v3() or apk_obj.get_certificates_der_v2() or []
        if not ders:
            certs = apk_obj.get_certificates() or []
            ders = [c.dump() for c in certs if hasattr(c, "dump")]
        for der in ders:
            digest = hashlib.sha256(der).hexdigest().lower()
            if digest not in cert_digests:
                cert_digests.append(digest)
    except Exception:
        pass

    return ApkParsedMetadata(
        package_id=package_id,
        app_label=app_label,
        permissions=permissions,
        actions=frozenset(actions),
        cert_sha256_list=tuple(cert_digests),
    )


def _strip_injection_lines(label: str) -> str:
    clean_lines = [
        line for line in label.splitlines() if not _PROMPT_INJECTION_LINE_RE.search(line)
    ]
    return " ".join(line.strip() for line in clean_lines if line.strip())


def _claims_govt_or_bank(label: str, reg: OfficialAppRegistry) -> tuple[bool, bool, str | None]:
    """Return (claims_govt_or_bank, matches_official_name, matched_official_package)."""
    if not label:
        return False, False, None
    cleaned = re.sub(r"[-_/]+", " ", _strip_injection_lines(label)).strip()
    lowered = cleaned.lower()
    if lowered in reg.by_name_lower:
        entry = reg.by_name_lower[lowered]
        return True, True, entry.package_id
    for official_name, entry in reg.by_name_lower.items():
        if official_name and official_name in lowered:
            return True, True, entry.package_id
    claims_en = bool(_GOVT_BANK_LABEL_EN_RE.search(cleaned))
    claims_dev = bool(_GOVT_BANK_LABEL_DEVANAGARI_RE.search(cleaned))
    return (claims_en or claims_dev), False, None


def analyze_apk_bytes(
    raw_bytes: bytes,
    *,
    context_text: str = "",
    registry: OfficialAppRegistry | None = None,
    apps_path: Path | None = None,
    timeout_seconds: float = _DEFAULT_APK_TIMEOUT_SECONDS,
    max_apk_bytes: int | None = None,
) -> ApkScanResult:
    """Statically inspect an Android APK with zip-bomb/entry caps and a 20s timeout."""
    settings = get_settings()
    reg = registry or load_official_apps(path=apps_path)
    byte_cap = max_apk_bytes if max_apk_bytes is not None else settings.max_apk_bytes

    preflight_err = _preflight_apk_zip(raw_bytes, byte_cap)
    if preflight_err is not None:
        return ApkScanResult(
            evidence=[
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="apk",
                    title="APK could not be inspected safely",
                    detail=preflight_err,
                    weight_hint=0,
                    source="apk",
                    confidence=1.0,
                )
            ],
            failed=True,
        )

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_parse_apk_with_androguard, raw_bytes)
    try:
        meta = future.result(timeout=timeout_seconds)
    except FuturesTimeoutError:
        future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        log.warning("apk.timeout", timeout_seconds=timeout_seconds)
        return ApkScanResult(
            evidence=[
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="apk",
                    title="APK analysis timed out",
                    detail=f"Static APK inspection exceeded the {int(timeout_seconds)}s limit.",
                    weight_hint=0,
                    source="apk",
                    confidence=1.0,
                )
            ],
            failed=True,
            timed_out=True,
        )
    except Exception as exc:
        executor.shutdown(wait=False, cancel_futures=True)
        log.warning("apk.parse_failed", error=str(exc))
        return ApkScanResult(
            evidence=[
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="apk",
                    title="The APK file is damaged or unreadable",
                    detail="Could not parse AndroidManifest.xml cleanly; the file may be damaged.",
                    weight_hint=0,
                    source="apk",
                    confidence=1.0,
                )
            ],
            failed=True,
        )
    else:
        executor.shutdown(wait=True)

    safe_label = redact_text(meta.app_label or "Unknown App")[0]
    cert_primary = meta.cert_sha256_list[0] if meta.cert_sha256_list else ""
    perms = meta.permissions
    actions = meta.actions

    evidences: list[TrustEvidence] = []
    plain_perms: list[str] = []

    has_read_sms = "android.permission.READ_SMS" in perms
    has_receive_sms = (
        "android.permission.RECEIVE_SMS" in perms
        or "android.provider.Telephony.SMS_RECEIVED" in actions
    )
    has_send_sms = "android.permission.SEND_SMS" in perms
    has_any_sms = has_read_sms or has_receive_sms or has_send_sms
    has_dual_sms = has_read_sms and has_receive_sms

    has_overlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms
    has_accessibility = (
        "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms
        or "android.permission.BIND_ACCESSIBILITY_SERVICE" in actions
        or "android.accessibilityservice.AccessibilityService" in actions
    )
    has_install = "android.permission.REQUEST_INSTALL_PACKAGES" in perms
    has_boot = (
        "android.permission.RECEIVE_BOOT_COMPLETED" in perms
        or "android.intent.action.BOOT_COMPLETED" in actions
    )
    has_notif_listener = (
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in perms
        or "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in actions
        or "android.service.notification.NotificationListenerService" in actions
    )

    if cert_primary:
        evidences.append(
            TrustEvidence(
                rule_hint="apk.cert_sha256",
                kind="apk",
                title="Signing certificate SHA-256",
                detail=f"App `{safe_label}` ({meta.package_id or 'unknown'}) cert {cert_primary}.",
                weight_hint=0,
                source="apk",
                confidence=1.0,
            )
        )

    matched_entry = reg.by_package.get(meta.package_id)
    in_registry_verified = False
    if matched_entry is not None:
        if (
            cert_primary
            and cert_primary in meta.cert_sha256_list
            and (cert_primary == matched_entry.cert_sha256)
        ):
            in_registry_verified = True
            evidences.append(
                TrustEvidence(
                    rule_hint="trust.official_app",
                    kind="trust",
                    title=f"Matches registered app certificate ({matched_entry.app_name})",
                    detail=(
                        f"Package `{meta.package_id}` matches signing cert "
                        f"`{matched_entry.cert_sha256}` in official_apps.yaml."
                    ),
                    weight_hint=-15,
                    source="apk",
                    confidence=1.0,
                )
            )
        else:
            evidences.append(
                TrustEvidence(
                    rule_hint="apk.repackaged_cert_mismatch",
                    kind="apk",
                    title="Repackaged app signing certificate mismatch",
                    detail=(
                        f"Package `{meta.package_id}` claims `{matched_entry.app_name}` "
                        f"but its certificate {cert_primary or 'missing'} differs from the "
                        f"registered key {matched_entry.cert_sha256}."
                    ),
                    weight_hint=85,
                    source="apk",
                    confidence=1.0,
                )
            )

    claims_label, matches_reg_name, expected_pkg = _claims_govt_or_bank(meta.app_label, reg)
    if matches_reg_name and expected_pkg and expected_pkg != meta.package_id:
        evidences.append(
            TrustEvidence(
                rule_hint="apk.label_impersonates_official_app",
                kind="apk",
                title="App name impersonates registered official app",
                detail=(
                    f"App label `{safe_label}` uses a registered official name, "
                    f"but package `{meta.package_id}` differs from `{expected_pkg}`."
                ),
                weight_hint=80,
                source="apk",
                confidence=1.0,
            )
        )

    if claims_label and not in_registry_verified:
        evidences.append(
            TrustEvidence(
                rule_hint="apk.govt_or_bank_label",
                kind="claim",
                title="App label claims a bank or government service",
                detail=f"App display label `{safe_label}` uses official bank/government terms.",
                weight_hint=25,
                source="apk",
                confidence=0.95,
            )
        )

    if has_any_sms:
        plain_perms.append("Can read your SMS, including OTPs")
        evidences.append(
            TrustEvidence(
                rule_hint="apk.perm_sms",
                kind="apk",
                title="Can read your SMS, including OTPs",
                detail="Declares Android SMS permissions: "
                + ", ".join(sorted(p for p in perms if "SMS" in p)),
                weight_hint=35,
                source="apk",
                confidence=1.0,
            )
        )
    if has_dual_sms and not in_registry_verified:
        evidences.append(
            TrustEvidence(
                rule_hint="apk.sms_dual_capture",
                kind="apk",
                title="Can both read stored SMS and intercept live incoming OTPs",
                detail="Requests both READ_SMS and RECEIVE_SMS outside any verified app registry.",
                weight_hint=30,
                source="apk",
                confidence=1.0,
            )
        )
    if has_overlay:
        plain_perms.append("Can draw fake screens over other apps (overlay)")
        evidences.append(
            TrustEvidence(
                rule_hint="apk.perm_overlay",
                kind="apk",
                title="Can draw screens over your bank or payment apps",
                detail="Declares `android.permission.SYSTEM_ALERT_WINDOW`.",
                weight_hint=35,
                source="apk",
                confidence=1.0,
            )
        )
    if has_accessibility:
        plain_perms.append("Can read your screen and tap buttons (Accessibility Service)")
        evidences.append(
            TrustEvidence(
                rule_hint="apk.perm_accessibility",
                kind="apk",
                title="Can read screen contents and click buttons automatically",
                detail="Declares an Android Accessibility Service.",
                weight_hint=40,
                source="apk",
                confidence=1.0,
            )
        )
    if has_install:
        plain_perms.append("Can download and install other apps silently")
        evidences.append(
            TrustEvidence(
                rule_hint="apk.perm_install_packages",
                kind="apk",
                title="Can install other apps outside the Play Store",
                detail="Declares `android.permission.REQUEST_INSTALL_PACKAGES`.",
                weight_hint=35,
                source="apk",
                confidence=1.0,
            )
        )
    if has_boot:
        plain_perms.append("Starts automatically every time your phone boots")
        evidences.append(
            TrustEvidence(
                rule_hint="apk.perm_boot",
                kind="apk",
                title="Runs automatically in the background after phone restart",
                detail="Declares `android.permission.RECEIVE_BOOT_COMPLETED`.",
                weight_hint=25,
                source="apk",
                confidence=1.0,
            )
        )
    if has_notif_listener:
        plain_perms.append("Can read all your notifications, including bank alerts and OTPs")
        evidences.append(
            TrustEvidence(
                rule_hint="apk.perm_notification_listener",
                kind="apk",
                title="Can read all incoming notifications including OTP alerts",
                detail="Declares an Android `NotificationListenerService`.",
                weight_hint=40,
                source="apk",
                confidence=1.0,
            )
        )

    if claims_label and has_any_sms and not in_registry_verified:
        evidences.append(
            TrustEvidence(
                rule_hint="apk.sms_perms_govt_label",
                kind="apk",
                title="Unverified bank/government APK requests SMS access",
                detail=(
                    f"App `{safe_label}` ({meta.package_id or 'unknown'}) claims an official/bank "
                    f"identity while requesting SMS permissions (cert {cert_primary or 'none'})."
                ),
                weight_hint=80,
                source="apk",
                confidence=1.0,
            )
        )

    combined_story = f"{safe_label} {context_text}".strip()
    if has_notif_listener and _OTP_CLAIM_EN_RE.search(combined_story) and not in_registry_verified:
        evidences.append(
            TrustEvidence(
                rule_hint="apk.notification_listener_otp_risk",
                kind="apk",
                title="Notification reader targets OTP or banking messages",
                detail=(
                    f"App `{safe_label}` uses NotificationListenerService with OTP/bank context."
                ),
                weight_hint=75,
                source="apk",
                confidence=1.0,
            )
        )

    return ApkScanResult(
        package_id=meta.package_id,
        app_label=safe_label,
        cert_sha256=cert_primary,
        permissions_plain=plain_perms,
        evidence=evidences,
        failed=False,
    )


def analyze_apk_file(
    path: Path,
    *,
    context_text: str = "",
    registry: OfficialAppRegistry | None = None,
    apps_path: Path | None = None,
    timeout_seconds: float = _DEFAULT_APK_TIMEOUT_SECONDS,
) -> ApkScanResult:
    """Read an APK file from disk and run static manifest/certificate triage."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        return ApkScanResult(
            evidence=[
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="apk",
                    title="Could not read uploaded APK file",
                    detail=str(exc),
                    weight_hint=0,
                    source="apk",
                    confidence=1.0,
                )
            ],
            failed=True,
        )
    return analyze_apk_bytes(
        raw_bytes,
        context_text=context_text,
        registry=registry,
        apps_path=apps_path,
        timeout_seconds=timeout_seconds,
    )
