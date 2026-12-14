from dataclasses import dataclass
from pathlib import Path

import yaml

from scamhunter.config import get_settings
from scamhunter.logging import get_logger

log = get_logger(__name__)

_DEFAULT_BRANDS_PATH = Path(__file__).resolve().parents[2] / "data" / "brands.yaml"


@dataclass(frozen=True)
class BrandEntry:
    name: str
    aliases: tuple[str, ...]
    official_domains: tuple[str, ...]
    sender_ids: tuple[str, ...]
    kind: str


@dataclass(frozen=True)
class BrandRegistry:
    brands: tuple[BrandEntry, ...]
    shorteners: frozenset[str]
    risky_tlds: frozenset[str]
    all_aliases: frozenset[str]
    all_official_domains: frozenset[str]
    sender_to_brand: dict[str, BrandEntry]


_REGISTRY_CACHE: dict[tuple[Path, bool], tuple[int, BrandRegistry]] = {}


def _as_str_tuple(raw: object) -> tuple[str, ...] | None:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        return None
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            return None
        cleaned = item.strip().lower()
        if cleaned:
            out.append(cleaned)
    return tuple(out)


def _parse_brand_entry(raw: object, section: str, idx: int) -> BrandEntry | None:
    if not isinstance(raw, dict):
        log.warning(
            "trust.brands_invalid_entry", section=section, index=idx, reason="not a mapping"
        )
        return None
    name = raw.get("name")
    kind = raw.get("kind", "other")
    aliases = _as_str_tuple(raw.get("aliases", []))
    domains = _as_str_tuple(raw.get("official_domains", []))
    senders_raw = raw.get("sender_ids", [])
    if not isinstance(name, str) or not name.strip() or not isinstance(kind, str):
        log.warning(
            "trust.brands_invalid_entry", section=section, index=idx, reason="bad name/kind"
        )
        return None
    if aliases is None or domains is None or not isinstance(senders_raw, list):
        log.warning("trust.brands_invalid_entry", section=section, index=idx, reason="bad lists")
        return None
    senders: list[str] = []
    for sender in senders_raw:
        if not isinstance(sender, str):
            log.warning(
                "trust.brands_invalid_entry", section=section, index=idx, reason="bad sender_id"
            )
            return None
        if sender.strip():
            senders.append(sender.strip().upper())
    if not aliases and not domains and not senders:
        log.warning(
            "trust.brands_invalid_entry", section=section, index=idx, reason="empty brand fields"
        )
        return None
    return BrandEntry(
        name=name.strip(),
        aliases=aliases,
        official_domains=domains,
        sender_ids=tuple(senders),
        kind=kind.strip().lower(),
    )


def _build_registry(data: object, include_test: bool) -> BrandRegistry:
    if not isinstance(data, dict):
        raise ValueError("brands.yaml root must be a YAML mapping")

    entries: list[BrandEntry] = []
    raw_brands = data.get("brands") or []
    if not isinstance(raw_brands, list):
        raise ValueError("brands section must be a list")
    for idx, item in enumerate(raw_brands):
        parsed = _parse_brand_entry(item, "brands", idx)
        if parsed is not None:
            entries.append(parsed)

    raw_test = data.get("test_brands") or []
    if (include_test or not entries) and isinstance(raw_test, list):
        for idx, item in enumerate(raw_test):
            parsed = _parse_brand_entry(item, "test_brands", idx)
            if parsed is not None:
                entries.append(parsed)

    shorteners: set[str] = set()
    for key in ("shorteners", "test_shorteners"):
        if key == "test_shorteners" and not include_test and (data.get("shorteners") or []):
            continue
        items = data.get(key) or []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, str) and item.strip():
                    shorteners.add(item.strip().lower())

    risky_tlds: set[str] = set()
    raw_tlds = data.get("risky_tlds") or []
    if isinstance(raw_tlds, list):
        for item in raw_tlds:
            if isinstance(item, str) and item.strip():
                risky_tlds.add(item.strip().lower().lstrip("."))

    all_aliases = frozenset(alias for b in entries for alias in b.aliases)
    all_official_domains = frozenset(dom for b in entries for dom in b.official_domains)
    sender_to_brand = {sid: b for b in entries for sid in b.sender_ids}

    return BrandRegistry(
        brands=tuple(entries),
        shorteners=frozenset(shorteners),
        risky_tlds=frozenset(risky_tlds),
        all_aliases=all_aliases,
        all_official_domains=all_official_domains,
        sender_to_brand=sender_to_brand,
    )


def load_registry(
    path: Path | None = None,
    *,
    include_test: bool | None = None,
    reload_if_changed: bool = True,
) -> BrandRegistry:
    """Load brands, shorteners, and risky TLDs from YAML, hot-reloading on mtime changes."""
    settings = get_settings()
    resolved = (path or _DEFAULT_BRANDS_PATH).resolve()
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

    stat_mtime = resolved.stat().st_mtime_ns
    cached = _REGISTRY_CACHE.get(key)
    if cached is not None:
        cached_mtime, cached_reg = cached
        if not reload_if_changed or cached_mtime == stat_mtime:
            return cached_reg

    with resolved.open("r", encoding="utf-8") as fh:
        raw_data = yaml.safe_load(fh)
    registry = _build_registry(raw_data, include_test=use_test)
    _REGISTRY_CACHE[key] = (stat_mtime, registry)
    return registry
