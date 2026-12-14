from pathlib import Path

SEED = 20261214

REPO_DIR = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_DIR / "fixtures"
CASES_DIR = FIXTURES_DIR / "cases"
EXPECTED_DIR = FIXTURES_DIR / "expected"
TRAIN_DIR = FIXTURES_DIR / "train"
KEYS_DIR = FIXTURES_DIR / "keys"

FIRST_NAMES = (
    "Rohan",
    "Priya",
    "Amit",
    "Neha",
    "Suresh",
    "Kavita",
    "Vikram",
    "Anjali",
    "Rajesh",
    "Meera",
)

FIXTURE_BANKS = (
    "Fixture Bank",
    "Unity Fixture Bank",
    "Kavach Sahakari Bank",
)

GENUINE_DOMAINS = (
    "fixturebank.bank.in",
    "unityfixture.bank.in",
    "kavachsahakari.bank.in",
    "fxgovt.gov.in",
    "fxrto.gov.in",
)

LOOKALIKE_DOMAINS = (
    "fixturebank-kyc.example",
    "fixturebank.bank.in.verify-now.test",
    "unityfixture-alert.invalid",
    "kavach-kyc.example",
    "xn--fixturebnk-kyc.test",
    "fxrto-challan.example",
)

FIXTURE_PHONES = tuple(f"90000000{i:02d}" for i in range(1, 100))

FIXTURE_UPI_HANDLES = (
    "help@okfixture",
    "refund@fixtureupi",
    "verify@okfixture",
    "freshmart@fixtureupi",
    "support@okfixture",
)

FIXTURE_SENDERS = {
    "govt_genuine": ("VM-FXGOVT-G", "JD-FXRTO-G"),
    "govt_fake": ("VM-FXGOVT-P", "JD-FXRTO-S"),
    "bank_genuine": ("AD-FXBANK-T", "AD-UNTYFX-T"),
    "bank_promo": ("AD-FXBANK-P", "AD-KAVACH-P"),
}
