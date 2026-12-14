import json
from urllib.parse import quote

from tools.fixtures.common import CASES_DIR


def generate_urls() -> list[dict[str, object]]:
    out_dir = CASES_DIR / "url"
    out_dir.mkdir(parents=True, exist_ok=True)

    items: list[dict[str, object]] = []

    def add(url: str, label: str, expected_signals: list[str], note: str) -> None:
        items.append(
            {
                "id": f"url_{len(items) + 1:03d}",
                "url": url,
                "label": label,
                "expected_signals": expected_signals,
                "note": note,
            }
        )

    # Genuine .bank.in and .gov.in positive trust anchors
    for dom in ("fixturebank.bank.in", "unityfixture.bank.in", "kavachsahakari.bank.in"):
        for path in ("", "/login", "/accounts/help", "/security/tips"):
            add(f"https://{dom}{path}", "benign", ["trust.bank_in"], "genuine .bank.in")

    for dom in ("fxgovt.gov.in", "fxrto.gov.in"):
        for path in ("", "/notices", "/verify"):
            add(f"https://{dom}{path}", "benign", ["trust.gov_in"], "genuine .gov.in")

    # Lookalike bank in subdomain
    for idx in range(1, 13):
        add(
            f"https://fixturebank.bank.in.login-verify-{idx}.example/kyc",
            "scam",
            ["url.lookalike_subdomain"],
            "brand in subdomain of unrelated domain",
        )
    for idx in range(1, 7):
        add(
            f"https://gov.in.portal-{idx}.example.xyz/challan",
            "scam",
            ["url.lookalike_gov_subdomain", "url.risky_tld"],
            "gov.in in subdomain",
        )

    # Punycode and Cyrillic homoglyphs
    # Punycode encodings of fixture domains with non-ASCII lookalike chars
    homoglyphs = [
        "https://f\u0456xturebank.example/login",  # Cyrillic і
        "https://fixtureb\u0430nk.example/kyc",  # Cyrillic а
        "https://un\u0456tyfixture.test/login",  # Cyrillic і
        "https://f\u0456xtureb\u0430nk.invalid/pay",
        "https://k\u0430vachbank.example/verify",
        "https://xn--fxturebank-x8a.example/kyc",
        "https://xn--fixturebnk-kyc.test/login",
        "https://xn--unityfxture-w8a.test/auth",
        "https://xn--kavachbnk-1a.example/pay",
        "https://xn--fxrto-challan-9za.test/fine",
    ]
    for u in homoglyphs:
        add(u, "scam", ["url.idn_homoglyph"], "punycode or Cyrillic confusable")

    # Typosquats (1-2 edits vs >=3 edits)
    typosquats_close = [
        "https://fixturbank.example/login",
        "https://fixturebnak.example/kyc",
        "https://fixturebanck.test/verify",
        "https://unityfixtur.example/login",
        "https://unityfixtrue.test/auth",
        "https://kavachbnk.example/kyc",
        "https://fixtuurbank.example/pay",
        "https://fxiturebank.test/login",
        "https://fixturebaank.invalid/kyc",
        "https://kavachsahakri.example/login",
    ]
    for u in typosquats_close:
        add(u, "scam", ["url.typosquat"], "1 to 2 edit typosquat")

    distant_domains = [
        "https://communityportal.example/news",
        "https://localmarket.test/groceries",
        "https://studyguide.invalid/notes",
        "https://neighborhoodhelp.example/events",
        "https://greenparkclub.test/schedule",
    ]
    for u in distant_domains:
        add(u, "benign", [], "unrelated benign domain >= 3 edits away")

    # IP literals (RFC 5737 TEST-NET-3 203.0.113.0/24)
    for host in ("203.0.113.7", "203.0.113.19:8080", "203.0.113.42"):
        add(f"http://{host}/login", "scam", ["url.ip_literal"], "IP literal host")

    # @ credentials trick
    for idx in range(1, 6):
        add(
            f"https://fixturebank.bank.in@verify-{idx}.example/kyc",
            "scam",
            ["url.userinfo_at"],
            "credentials @ trick",
        )

    # Very long URLs (> 300 chars)
    for idx in range(1, 6):
        pad = "a" * (310 + idx)
        add(
            f"https://fixturebank-kyc.example/verify?token={pad}",
            "scam",
            ["url.very_long", "url.typosquat"],
            "URL > 300 chars",
        )

    # Shorteners (fictional test shortener domains)
    for idx in range(1, 7):
        dom = ("fxurl.test", "go.fx.test", "link.fx.example")[idx % 3]
        add(f"https://{dom}/c{idx}", "suspicious_flag", ["url.shortener"], "shortener domain")

    # Dangerous schemes and UPI intents
    add("data:text/html,<script>alert(1)</script>", "scam", ["url.dangerous_scheme"], "data URL")
    add("data:text/plain;base64,SGVsbG8=", "scam", ["url.dangerous_scheme"], "data URL base64")
    add("javascript:alert(1)", "scam", ["url.dangerous_scheme"], "javascript URL")
    add("javascript:void(0)", "scam", ["url.dangerous_scheme"], "javascript void")
    add(
        "intent://pay#Intent;package=org.fixture.echallan;end",
        "scam",
        ["url.intent_scheme"],
        "intent URL",
    )
    add(
        "upi://pay?pa=refund@okfixture&pn=RefundDesk&am=1500&cu=INR",
        "route_upi",
        ["url.upi_intent"],
        "UPI pay intent",
    )

    # Defanged, spaced, uppercase, trailing dot, port, percent-encoded, emoji
    add("hxxps://fixturebank-kyc[.]example/login", "scam", ["url.defanged"], "defanged URL")
    add("hxxp://fxrto-challan[.]test/apk", "scam", ["url.defanged"], "defanged hxxp")
    add("fixturebank-kyc . example/login", "scam", ["url.spaced_dots"], "spaced dots URL")
    add("example . test/kyc", "benign_or_check", ["url.spaced_dots"], "spaced dots generic")
    add("example.test/kyc", "benign", [], "schemeless domain")
    add("HTTPS://FIXTUREBANK.BANK.IN/LOGIN", "benign", ["trust.bank_in"], "uppercase host")
    add("https://fixturebank.bank.in./login", "benign", ["trust.bank_in"], "trailing dot host")
    add("https://portal.example:8080/update", "weak", ["url.unusual_port"], "non-standard port")
    encoded_host = quote("fixturebank-kyc") + ".example"
    add(
        f"https://{encoded_host}/login",
        "scam",
        ["url.percent_encoded_host"],
        "percent-encoded host",
    )
    add("https://\U0001f4b0.example/prize", "scam", ["url.emoji_domain"], "emoji domain")

    # Top up cleanly to 120 items with benign & risky TLD variations
    risky_tlds = ("xyz", "top", "click", "loan", "work")
    while len(items) < 120:
        idx = len(items) + 1
        if idx % 2 == 0:
            tld = risky_tlds[idx % len(risky_tlds)]
            add(
                f"https://bonus-reward-{idx}.{tld}/claim",
                "scam",
                ["url.risky_tld"],
                "risky TLD reward claim",
            )
        else:
            add(
                f"https://docs-portal-{idx}.test/guide/{idx}",
                "benign",
                [],
                "benign documentation URL",
            )

    (out_dir / "urls.json").write_text(
        json.dumps({"count": len(items), "urls": items}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return items


if __name__ == "__main__":
    urls = generate_urls()
    print(f"Generated {len(urls)} URL fixtures")
