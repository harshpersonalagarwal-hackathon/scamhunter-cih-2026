from dataclasses import dataclass, field


@dataclass(frozen=True)
class TrustEvidence:
    rule_hint: str
    kind: str
    title: str
    detail: str
    weight_hint: int
    source: str
    confidence: float = 1.0


@dataclass(frozen=True)
class TrustResult:
    evidence: list[TrustEvidence] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)
    urls_checked: list[str] = field(default_factory=list)
    skipped_urls: list[str] = field(default_factory=list)
