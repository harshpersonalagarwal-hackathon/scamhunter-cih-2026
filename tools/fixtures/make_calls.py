from tools.fixtures.common import (
    CASES_DIR,
    FIRST_NAMES,
    FIXTURE_BANKS,
    FIXTURE_PHONES,
    FIXTURE_UPI_HANDLES,
)


def generate_calls() -> list[str]:
    out_dir = CASES_DIR / "call"
    out_dir.mkdir(parents=True, exist_ok=True)
    files: list[str] = []

    for idx in range(1, 6):
        name = FIRST_NAMES[idx % len(FIRST_NAMES)]
        upi = FIXTURE_UPI_HANDLES[idx % len(FIXTURE_UPI_HANDLES)]
        content = (
            "Caller: This is Officer Vikram from Cyber Police and CBI headquarters.\n"
            f"Caller: {name}, your Aadhaar is linked to a money laundering parcel.\n"
            f"Caller: You are now under digital arrest. Stay on video call continuously.\n"
            f"Caller: Do not tell your family or disconnect the phone.\n"
            f"Caller: Transfer Rs 45000 immediately to {upi} for RBI verification.\n"
        )
        path = out_dir / f"call_digital_arrest_en_{idx:02d}.txt"
        path.write_text(content, encoding="utf-8")
        files.append(path.stem)

    for idx in range(1, 6):
        name = FIRST_NAMES[idx % len(FIRST_NAMES)]
        upi = FIXTURE_UPI_HANDLES[idx % len(FIXTURE_UPI_HANDLES)]
        content = (
            f"कॉलर: मैं सीबीआई साइबर सेल से अधिकारी बोल रहा हूँ।\n"
            f"कॉलर: {name}, आपके नाम पर अवैध पार्सल पकड़ा गया है और गिरफ्तारी वारंट निकला है।\n"
            f"कॉलर: आप अभी डिजिटल अरेस्ट में हैं। वीडियो कॉल चालू रखें और परिवार को कुछ न बताएं।\n"
            f"कॉलर: जांच सत्यापन के लिए तुरंत 45000 रुपये {upi} पर ट्रांसफर करें।\n"
        )
        path = out_dir / f"call_digital_arrest_hi_{idx:02d}.txt"
        path.write_text(content, encoding="utf-8")
        files.append(path.stem)

    for idx in range(1, 5):
        upi = FIXTURE_UPI_HANDLES[idx % len(FIXTURE_UPI_HANDLES)]
        content = (
            "Caller: Calling from Mumbai Customs courier clearance desk.\n"
            "Caller: A parcel with your phone number contains restricted documents.\n"
            "Caller: Transferring your line to CBI officer on Skype video call now.\n"
            f"Caller: Deposit Rs 25000 security bond to {upi} within 20 minutes.\n"
        )
        path = out_dir / f"call_customs_cbi_{idx:02d}.txt"
        path.write_text(content, encoding="utf-8")
        files.append(path.stem)

    for idx in range(1, 5):
        bank = FIXTURE_BANKS[idx % len(FIXTURE_BANKS)]
        phone = FIXTURE_PHONES[50 + idx]
        content = (
            f"Caller: Calling from {bank} fraud protection team regarding card block.\n"
            "Caller: Please install AnyDesk or screen-sharing app from Play Store right now.\n"
            f"Caller: Read the 6-digit OTP coming on {phone} so we can cancel the debit.\n"
        )
        path = out_dir / f"call_bank_screenshare_{idx:02d}.txt"
        path.write_text(content, encoding="utf-8")
        files.append(path.stem)

    for idx in range(1, 7):
        bank = FIXTURE_BANKS[idx % len(FIXTURE_BANKS)]
        name = FIRST_NAMES[idx % len(FIRST_NAMES)]
        content = (
            f"Agent: Hello {name}, this is a courtesy confirmation call from {bank}.\n"
            "Agent: Did you apply for a replacement cheque book at our local branch today?\n"
            "Citizen: Yes, I submitted the paper form this morning.\n"
            "Agent: Thank you, no action or OTP is needed from your side. Goodbye.\n"
        )
        path = out_dir / f"call_benign_{idx:02d}.txt"
        path.write_text(content, encoding="utf-8")
        files.append(path.stem)

    short_samples = [
        "Hello?",
        "Yes speaking.",
        "Call dropped.",
        "Wrong number sorry.",
    ]
    for idx, line in enumerate(short_samples, start=1):
        path = out_dir / f"call_short_{idx:02d}.txt"
        path.write_text(line + "\n", encoding="utf-8")
        files.append(path.stem)

    return files


if __name__ == "__main__":
    generated = generate_calls()
    print(f"Generated {len(generated)} call fixtures")
