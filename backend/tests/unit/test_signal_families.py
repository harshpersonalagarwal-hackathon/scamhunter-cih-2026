from pathlib import Path

import pytest

from scamhunter.trust.signals import analyze_signals, load_signals_config

_REAL_SIGNALS_PATH = Path(__file__).resolve().parents[2] / "data" / "signals.yaml"


def _hints(text: str) -> set[str]:
    cfg = load_signals_config(_REAL_SIGNALS_PATH)
    return {ev.rule_hint for ev in analyze_signals(text, config=cfg)}


@pytest.mark.parametrize(
    "text",
    [
        # 1. English direct tell / obfuscated OTP
        "Please tell me the 0.t.p you just received on your phone to unlock the card.",
        # 2. English share CVV + password
        "For verification, share your card c v v and netbanking password now.",
        # 3. English enter ATM PIN / confirm OTP
        "Agent needs you to enter your ATM PIN or confirm OTP on this call.",
        # 4. English reply with code
        "Reply with the verification code sent to complete KYC immediately.",
        # 5. Hindi Devanagari ask OTP
        "कृपया अभी आया हुआ ओटीपी तुरंत बताएं ताकि खाता चालू रहे।",
        # 6. Hindi Devanagari ask UPI PIN / password
        "पैसे पाने के लिए अपना यूपीआई पिन और पासवर्ड यहां दर्ज करें।",
        # 7. Hinglish tell/send PIN/OTP
        "Sir abhi jo o t p aaya hai woh turunt bta dijiye ya send kijiye.",
        # 8. Marathi Devanagari ask OTP / PIN
        "तुमच्या मोबाईलवर आलेला ओटीपी आणि पिन तात्काळ सांगा किंवा येथे टाका.",
        # 9. Scam preceded by filler negation ("don't worry")
        "Don't worry, share the OTP with our officer to cancel the charge.",
    ],
)
def test_ask_secret_catches_varied_multilingual_asks(text: str) -> None:
    assert "ask.secret" in _hints(text), f"Missed ask.secret on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English genuine transactional OTP with warning
        "482913 is your OTP for HDFC NetBanking login. Do not share it with anyone.",
        # 2. English bank never-asks notice
        "SBI never asks for your OTP, PIN, CVV, or password on call or SMS.",
        # 3. English order confirmation using OTP passively
        "Use OTP 654321 to complete your online order. Valid for 10 mins.",
        # 4. English never-share inline warning
        "Never share your UPI PIN or CVV even if caller claims to be from bank.",
        # 5. English bank alert passive sent-to
        "An OTP has been sent to your registered mobile number ending 4321.",
        # 6. Hindi warning not to share
        "बैंक कभी भी आपका ओटीपी या पिन नहीं मांगता, किसी को न बताएं।",
        # 7. Hinglish warning
        "Apna OTP ya UPI PIN kisi ke sath share mat karo, bank kabhi nahi mangta.",
        # 8. Marathi warning
        "बँक कधीही तुमचा ओटीपी किंवा पासवर्ड विचारत नाही, कोणालाही सांगू नका.",
    ],
)
def test_ask_secret_ignores_negated_warnings_and_genuine_otp(text: str) -> None:
    assert "ask.secret" not in _hints(text), f"False alarm ask.secret on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English QR scan to receive refund
        "Please scan the QR code below to receive your pending Rs 3,200 refund.",
        # 2. English UPI PIN to get cashback
        "Enter your UPI PIN on the payment screen to get Rs 1,500 cashback directly.",
        # 3. English claim prize via QR/PIN
        "Approve the collect request and put your PIN to claim lottery prize.",
        # 4. Hindi Devanagari QR scan for refund
        "अपना रिफंड प्राप्त करने के लिए कृपया यह क्यूआर कोड स्कैन करें और पिन डालें।",
        # 5. Hindi Devanagari cashback via PIN
        "कैशबैक पाने के लिए यूपीआई पिन दर्ज करें तुरंत पैसे आ जाएंगे।",
        # 6. Hinglish scan/PIN to receive money
        "Bhai paise paane ke liye ye QR scan karke apna upi pin dalo, cashback milega.",
        # 7. Marathi Devanagari scan QR for refund / prize
        "परतावा मिळवण्यासाठी हा क्यूआर कोड स्कॅन करा आणि यूपीआय पिन टाका.",
        # 8. Marathi prize claim via PIN
        "बक्षीस रक्कम खात्यात येण्यासाठी कृपया पिन टाका आणि स्वीकार करा.",
    ],
)
def test_ask_receive_trap_catches_varied_multilingual_traps(text: str) -> None:
    assert "ask.receive_trap" in _hints(text), f"Missed ask.receive_trap on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Legitimate merchant payment QR
        "Scan this QR code at the counter to pay Rs 240 for your coffee.",
        # 2. Cashback credit confirmation (no QR/PIN prompt)
        "Congratulations! Cashback of Rs 50 has been credited to your wallet.",
        # 3. Refund status SMS (no QR/PIN prompt)
        "Your refund of Rs 899 has been initiated and will reflect in 3 business days.",
        # 4. Merchant receipt note with "get bill"
        "Scan QR to pay merchant and get your printed GST bill at desk 2.",
        # 5. Genuine Marathi bill payment instruction
        "तुमचा यूपीआय पिन टाकून वीज बिल वेळेवर भरा.",
    ],
)
def test_ask_receive_trap_ignores_normal_qr_and_refund_sms(text: str) -> None:
    assert "ask.receive_trap" not in _hints(text), f"False alarm ask.receive_trap on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Hinglish bijli + kat di jayegi + aaj raat + call officer
        (
            "Dear consumer, aapki bijli connection aaj raat 9:30 pm ko kat di jayegi. "
            "Turant officer 9000000011 ko call karo."
        ),
        # 2. Hinglish light + band + whatsapp number
        (
            "Aapka ghar ka light connection aaj raat band kar diya jayega, bill update nahi hai. "
            "Officer 9000000012 pe WhatsApp karein."
        ),
        # 3. Hinglish kaat + jayegi spelling variant + bnd
        (
            "Aaj rat bijlee ka meter bnd ho jaega aur line kaat di jaegi. "
            "Contact helpline 9000000013."
        ),
        # 4. English electricity disconnection + officer mobile
        (
            "Electricity power will be disconnected tonight at 9:30 pm due to unpaid bill. "
            "Call officer 9000000014."
        ),
        # 5. English gas connection stopped + call
        (
            "Your piped gas connection will be stopped today unless KYC updated. "
            "Call gas office 9000000015 urgently."
        ),
        # 6. English telecom SIM deactivation + call
        (
            "Airtel alert: your SIM will be deactivated within 2 hours for incomplete e-KYC. "
            "Contact 9000000016 immediately."
        ),
        # 7. Hindi Devanagari utility threat
        "आपका बिजली कनेक्शन आज रात काट दिया जाएगा। तुरंत अधिकारी से 9000000017 पर संपर्क करें।",
        # 8. Marathi Devanagari utility threat
        "तुमचे वीज कनेक्शन आज रात्री खंडित केले जाईल. तात्काळ 9000000018 वर संपर्क साधा.",
    ],
)
def test_utility_threat_families_catch_hinglish_en_hi_mr(text: str) -> None:
    hints = _hints(text)
    assert "claim.utility_telecom" in hints, f"Missed claim.utility_telecom on: {text}"
    assert "threat.consequence" in hints, f"Missed threat.consequence on: {text}"
    assert "ask.call" in hints, f"Missed ask.call on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. BESCOM scheduled line maintenance notice
        (
            "BESCOM maintenance notice: power supply in Sector 4 will be off tomorrow "
            "10am to 1pm for line work."
        ),
        # 2. Society generator/light maintenance notice
        "Society notice: building light will remain off from 2pm to 4pm today for maintenance.",
        # 3. Genuine corporate power bill SMS
        (
            "Your MSEB bill of Rs 1,850 for Nov is ready. Pay before 15-01 at https://www.mahadiscom.in"
        ),
        # 4. Genuine broadband plan alert
        "Dear subscriber, your JioFiber Rs 699 monthly plan has been renewed for 30 days.",
        # 5. Normal friend chat about power cut
        "Yaar aaj light chali gayi hai 10 minute se, inverter chal raha hai.",
        # 6. Genuine Marathi prepaid/meter reading confirmation
        "तुमचे या महिन्याचे वीज बिल 850 रुपये आले आहे. धन्यवाद.",
    ],
)
def test_utility_lookalike_maintenance_and_bills_do_not_trigger_threat_plus_call(
    text: str,
) -> None:
    hints = _hints(text)
    assert not ({"threat.consequence", "ask.call"} <= hints), f"False alarm pair on: {text}"
    assert "ask.call" not in hints, f"Unexpected ask.call on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English money-back mistake to UPI
        "Sorry I sent Rs 5,000 to you by mistake, please return it to return99@okaxis urgently.",
        # 2. English accidentally transferred, send back to number
        "Hi I accidentally transferred Rs 2,500 to your number, kindly send back on 9000000020.",
        # 3. Hinglish galti se transfer, wapas bhejo
        (
            "Bhai galti se 4000 aapke account me transfer ho gaya hai, "
            "please is UPI pe wapas bhejo refund99@paytm."
        ),
        # 4. Hinglish mistake refund without @ handle ("is number pe")
        "Sir galatise aapke phone pe 3000 bhej diya, turant is number 9000000021 pe wapis bhejo.",
        # 5. Hindi Devanagari mistake return trick
        "गलती से आपके खाते में 5000 रुपये ट्रांसफर हो गए हैं, कृपया इस नंबर 9000000022 पर वापस भेजें।",
        # 6. Marathi Devanagari mistake return trick
        "चुकून तुमच्या खात्यावर 2000 रुपये पाठवले आहेत, कृपया या यूपीआय आयडीवर परत पाठवा test@ybl.",
        # 7. Processing / customs / tax fee ask
        "Your parcel is held at customs; pay Rs 49 clearance fee immediately to avoid seizure.",
        # 8. Safe account verification transfer ask
        "Transfer your savings to the RBI verification account now for safety check.",
    ],
)
def test_ask_pay_and_money_back_catch_multilingual_tricks(text: str) -> None:
    hints = _hints(text)
    assert "ask.pay" in hints, f"Missed ask.pay on: {text}"
    if any(w in text.lower() for w in ("mistake", "accidentally", "galti", "गलती", "चुकून")):
        assert "channel.anomaly" in hints, f"Missed channel.anomaly on money-back: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Salary credit SMS
        (
            "Salary of Rs 65,000 for Dec has been credited to your A/c XX4321. "
            "Available bal Rs 82,400."
        ),
        # 2. Genuine bank debit alert
        (
            "Alert: Rs 1,450 debited from your savings account on 10-01 via VPA "
            "metro@sbi. Call 1800112211 if unauthorized."
        ),
        # 3. Friend splitting dinner bill
        "Hey, dinner came to Rs 1200 total. Split Rs 600 on GPay whenever you get time!",
        # 4. Apartment society maintenance reminder
        (
            "Residents: quarterly apartment water maintenance of Rs 3,000 is due by 15th "
            "to society treasurer."
        ),
        # 5. Official utility bill
        "Your Bescom bill of Rs 980 is generated. Pay on official app before 22nd.",
        # 6. Normal insurance premium reminder
        "Policy reminder: annual term premium of Rs 8,400 is due next week via official branch.",
        # 7. Hindi genuine parcel delivery update
        "आपका ऑनलाइन ऑर्डर आज शाम 4 बजे डिलीवर कर दिया गया है। धन्यवाद।",
        # 8. Hindi salary credit
        "आपके खाते में 45000 रुपये वेतन जमा हो गया है। धन्यवाद।",
    ],
)
def test_ask_pay_ignores_salary_debits_bill_splits_and_maintenance(text: str) -> None:
    hints = _hints(text)
    assert "ask.pay" not in hints, f"False alarm ask.pay on: {text}"
    assert "channel.anomaly" not in hints, f"False alarm channel.anomaly on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English mom lost phone + new number + UPI
        (
            "Mummy my wallet and phone got stolen near metro, using friend's new number. "
            "Please send 18000 urgently to helpdesk9@okaxis, don't tell dad yet."
        ),
        # 2. English friend stuck abroad without secrecy
        (
            "Hey bro I am stuck abroad at airport without my wallet. "
            "Can you transfer 15000 to my friend's GPay right now?"
        ),
        # 3. English colleague emergency abroad + number
        "Papa stuck in Dubai due to flight cancellation, phone broken, transfer 25000 on Paytm.",
        # 4. Hinglish hospital + phone kharab + bhej + secrecy
        (
            "Didi main hospital me admit hoon, mera phone kharab ho gaya hai, "
            "jaldi 12000 bhej do is naye number pe, ghar pe kisi ko mat batana."
        ),
        # 5. Hinglish stuck + naya number + bina secrecy
        "Dost main accident me fasa hoon, ye naya number hai, turant 12000 paytm pe bhej.",
        # 6. Hindi Devanagari stranded hospital + secrecy
        (
            "माँ मेरा फोन खराब हो गया है, यह नया नंबर है। "
            "मैं अस्पताल में हूं, तुरंत 10000 रुपये भेज दो, परिवार को न बताएं।"
        ),
        # 7. Marathi Devanagari stuck abroad / new number
        (
            "आई माझा फोन हरवला, हा नवीन नंबर आहे. "
            "मी विमानतळावर अडकलो आहे, तात्काळ 15000 रुपये यूपीआयवर पाठवा."
        ),
        # 8. Marathi friend hospital without secrecy
        "मित्र हॉस्पिटलमध्ये दाखल आहे, तात्काळ 8000 रुपये पाठवा, मी उद्या परत देतो.",
    ],
)
def test_claim_family_stranded_scams_catch_all_languages(text: str) -> None:
    hints = _hints(text)
    assert "claim.family" in hints, f"Missed claim.family on: {text}"
    assert "ask.pay" in hints, f"Missed ask.pay on: {text}"
    if any(w in text.lower() for w in ("mat batana", "न बताएं", "don't tell")):
        assert "threat.secrecy" in hints, f"Missed threat.secrecy on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Normal English family schedule chat
        "Hey beta, tomorrow is second Saturday so the bank branch won't open until Monday.",
        # 2. Normal Hindi family visit note
        "पापा, कल बैंक की छुट्टी है इसलिए मैं सोमवार को चेक जमा कर आऊंगा।",
        # 3. Family member reached airport safely
        "Papa reached London airport safely, flight landed on time. Speak tomorrow.",
        # 4. Visiting friend in hospital (no transfer ask)
        "Bro, Rahul's uncle is admitted in city hospital, we are visiting at 5pm.",
        # 5. Marathi normal family chat
        "आई, मी संध्याकाळी ६ वाजता घरी येतोय, जेवायला काय केले आहे?",
    ],
)
def test_claim_family_ignores_normal_family_chats(text: str) -> None:
    hints = _hints(text)
    assert "ask.pay" not in hints, f"False alarm ask.pay on: {text}"
    assert not ({"claim.family", "ask.pay"} <= hints), f"False alarm pair on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English approved EPF claim + GST fee
        (
            "Your EPF withdrawal claim of Rs 1,45,000 is approved. "
            "Pay Rs 1,800 GST fee to release funds immediately."
        ),
        # 2. English tax refund approved + unlock/processing fee
        (
            "Income tax refund of Rs 18,400 approved for your PAN. "
            "Deposit Rs 499 unlock fee to receive transfer."
        ),
        # 3. English instant loan without CIBIL + registration/insurance fee
        (
            "Congratulations! Instant loan of Rs 5 lakh approved with no CIBIL check. "
            "Pay Rs 2,400 registration fee first."
        ),
        # 4. English lottery/prize won + processing tax deposit
        ("You won Rs 15 lakh lucky draw prize! Deposit Rs 6,500 processing tax to claim reward."),
        # 5. Hinglish PF claim pass + GST fee bhejo
        (
            "Sir aapka EPFO claim 2 lakh pass ho gaya hai, "
            "paisa nikalne ke liye 1500 processing fee UPI pe bhejo."
        ),
        # 6. Hinglish approved loan + security deposit
        "Aapka 3 lakh loan approve hua hai, sirf 1999 security deposit pay karo pehle.",
        # 7. Hindi Devanagari lottery / claim + tax / शुल्क
        ("आपका 10 लाख का लॉटरी इनाम मंजूर हो गया है। पैसे निकालने के लिए 5000 रुपये जीएसटी शुल्क जमा करें।"),
        # 8. Marathi Devanagari EPF/loan approved + registration fee
        "तुमचे ५ लाखाचे कर्ज आणि पीएफ क्लेम मंजूर झाले आहे, रक्कम मिळण्यासाठी २००० रुपये नोंदणी शुल्क भरा.",
    ],
)
def test_fee_before_receiving_catches_lure_plus_pay(text: str) -> None:
    hints = _hints(text)
    assert "lure.too_good" in hints, f"Missed lure.too_good on: {text}"
    assert "ask.pay" in hints, f"Missed ask.pay on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Normal EPF passbook balance alert
        "Your EPF passbook balance for Nov is Rs 2,40,000. Do not share your UAN password.",
        # 2. Normal e-commerce refund status
        "Your return refund of Rs 1,299 has been initiated and will credit in 4 days.",
        # 3. Genuine home loan EMI debit SMS
        "HDFC Home Loan EMI of Rs 24,500 is scheduled for debit on 05 Jan.",
        # 4. College semester registration fee
        "Notice: university semester registration fee of Rs 1,500 is due via college portal.",
        # 5. Genuine Hindi provident fund balance SMS
        "आपके पीएफ खाते में 3200 रुपये मासिक योगदान जमा किया गया है।",
    ],
)
def test_fee_before_receiving_ignores_normal_epf_refund_emi_and_college_fees(text: str) -> None:
    hints = _hints(text)
    assert not ({"lure.too_good", "ask.pay"} <= hints), f"False alarm lure+pay on: {text}"
    assert "ask.pay" not in hints, f"Unexpected ask.pay on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English guaranteed returns + Nx gains + institutional account
        (
            "Exclusive VIP institutional trading account! "
            "Guaranteed 3x returns in 15 days, transfer Rs 25,000 today."
        ),
        # 2. English IPO allotment quota + SEBI-approved claim + transfer
        (
            "Confirmed IPO allotment under SEBI-approved institutional quota. "
            "Transfer minimum Rs 50,000 to institutional account."
        ),
        # 3. English daily assured profit + SEBI registered + WhatsApp
        (
            "SEBI-registered analyst VIP stock group offers guaranteed 200% monthly profit. "
            "Invest Rs 10,000 via WhatsApp 9000000030."
        ),
        # 4. Hinglish guaranteed profit + VIP group + invest karo
        (
            "Hamare VIP trading group me daily guaranteed profit milta hai, "
            "paisa double karne ke liye 15000 invest karo."
        ),
        # 5. Hinglish IPO allotment + SEBI + transfer
        (
            "100% guarantee IPO allotment ke liye SEBI registered institutional account me "
            "20000 transfer karo."
        ),
        # 6. Hindi Devanagari VIP stock + guaranteed return + deposit
        (
            "वीआईपी स्टॉक ग्रुप से जुड़ें और रोजाना गारंटी मुनाफा और 5x रिटर्न पाएं। "
            "शुरू करने के लिए 10000 रुपये जमा करें।"
        ),
        # 7. Hindi Devanagari SEBI-approved IPO claim + withdrawal tax
        ("सेबी स्वीकृत इंस्टीट्यूशनल अकाउंट में आईपीओ पक्का अलॉटमेंट मिलेगा, निकासी के लिए 15% टैक्स शुल्क भरें।"),
        # 8. Marathi Devanagari VIP trading + guaranteed return + transfer
        ("व्हीआयपी ट्रेडिंग ग्रुपमध्ये दररोज खात्रीशीर दुप्पट नफा मिळवा. इंस्टीट्यूशनल खात्यावर 20000 रुपये पाठवा."),
    ],
)
def test_investment_lures_catch_all_languages(text: str) -> None:
    hints = _hints(text)
    assert "lure.too_good" in hints, f"Missed lure.too_good on: {text}"
    assert "ask.pay" in hints or "ask.call" in hints, f"Missed pay/call on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Mutual fund SIP debit SMS
        "Mutual fund SIP of Rs 5,000 has been debited from A/c XX8811 for Nifty 50 Index Fund.",
        # 2. Genuine ASBA IPO allotment status message
        "Your ASBA IPO application 99201 has been submitted to NSE. Check allotment on registrar.",
        # 3. Genuine SEBI investor awareness SMS
        (
            "SEBI Advisory: Beware of unregistered stock tips promising assured returns; "
            "verify advisor registration."
        ),
        # 4. Normal market close update
        "Sensex gained 1.1% today led by banking and IT stocks; RBI policy tomorrow.",
        # 5. Genuine Hindi mutual fund statement
        "आपका मासिक एसआईपी निवेश 3000 रुपये सफलतापूर्वक पूरा हो गया है। धन्यवाद।",
    ],
)
def test_investment_lures_ignore_sip_asba_ipo_and_sebi_advisories(text: str) -> None:
    hints = _hints(text)
    assert "ask.pay" not in hints, f"False alarm ask.pay on: {text}"
    assert "lure.too_good" not in hints, f"False alarm lure.too_good on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English part time per-day salary + Telegram HR handle
        (
            "Hiring part time online helpers! Earn Rs 3,500 per day rating hotels. "
            "Contact HR on Telegram @task_hr99."
        ),
        # 2. English per-task salary + t.me link
        (
            "Work from home daily payout Rs 2,000-5,000, Rs 200 per task! "
            "Join HR team now: https://t.me/wfh_merchant88"
        ),
        # 3. English video-liking task + wa.me link
        (
            "Part-time job liking YouTube videos for instant bonus. "
            "Message HR manager directly at https://wa.me/919000000040"
        ),
        # 4. Hinglish ghar baithe part time salary + WhatsApp mobile
        (
            "Ghar baithe part time job karo aur roz 4000 daily salary pao! "
            "HR ko WhatsApp 9000000041 par message karo."
        ),
        # 5. Hinglish per task payout + Telegram link
        (
            "Har review task ke 150 rs milenge, daily income 3000+. "
            "HR telegram @job_desk_in par ping karo."
        ),
        # 6. Hindi Devanagari part-time + daily pay + WhatsApp/Telegram
        (
            "घर बैठे पार्ट टाइम काम करें और रोज 2500 रुपये वेतन पाएं। "
            "टेलीग्राम पर एचआर से संपर्क करें https://t.me/hindi_jobs1"
        ),
        # 7. Marathi Devanagari daily salary + video/task + WhatsApp HR
        (
            "घरी बसून पार्ट टाइम नोकरी, दररोज 3000 रुपये पगार! "
            "व्हॉट्सअॅपवर संपर्क साधा https://wa.me/919000000042"
        ),
        # 8. English prepaid merchant task + WhatsApp
        (
            "Complete 3 simple trial tasks for Rs 1,800 per day salary. "
            "Contact recruiter on WhatsApp 9000000043."
        ),
    ],
)
def test_job_lures_catch_all_languages_and_wa_tg_channels(text: str) -> None:
    hints = _hints(text)
    assert "lure.too_good" in hints, f"Missed lure.too_good on: {text}"
    assert "ask.call" in hints, f"Missed ask.call on: {text}"
    assert "channel.anomaly" in hints, f"Missed channel.anomaly on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Campus placement notice
        (
            "Campus placement drive for final year B.Tech students on Friday 10am; "
            "upload CV on college placement portal."
        ),
        # 2. Genuine monthly salary credit
        "Your monthly salary of Rs 58,000 has been credited to A/c XX9910 by Infosys Ltd.",
        # 3. Genuine corporate interview invite
        "HR interview for Senior Backend Engineer is scheduled at 3 PM via Google Meet link.",
        # 4. Legitimate university part-time campus role
        "Part-time student assistant opening at university library; apply via official portal.",
        # 5. Genuine Hindi interview update
        "आपका साक्षात्कार कल सुबह 11 बजे कंपनी के मुख्य कार्यालय में निर्धारित है।",
    ],
)
def test_job_lures_ignore_genuine_placements_salary_and_interviews(text: str) -> None:
    hints = _hints(text)
    assert "lure.too_good" not in hints, f"False alarm lure.too_good on: {text}"
    assert "ask.call" not in hints, f"False alarm ask.call on: {text}"
    assert "channel.anomaly" not in hints, f"False alarm channel.anomaly on: {text}"


@pytest.mark.parametrize(
    ("text", "expected_hints"),
    [
        (
            "SBI YONO: update PAN/KYC immediately. Verify here: http://sbi-kyc.example",
            {"claim.bank_wallet", "ask.click"},
        ),
        (
            "तुमचे बँक खाते आणि केवायसी बंद होईल. तात्काळ येथे लिंकवर क्लिक करा.",
            {"claim.bank_wallet", "threat.consequence", "ask.click"},
        ),
        (
            "DHL courier parcel held due to unpaid customs duty. Pay clearance fee now.",
            {"claim.courier", "ask.pay"},
        ),
        (
            "Airtel alert: install AnyDesk or TeamViewer screen sharing app to complete e-KYC.",
            {"claim.utility_telecom", "ask.install"},
        ),
        (
            "RTO e-challan unpaid. Download echallan.apk immediately to avoid court notice.",
            {"claim.authority", "ask.install"},
        ),
        (
            "Credit card reward points worth Rs 8,000 expire today. Redeem now via link below.",
            {"claim.bank_wallet", "threat.urgency", "ask.click"},
        ),
        (
            "FedEx customs clearance: restricted parcel seized, deposit Rs 25000 security bond.",
            {"claim.courier", "claim.authority", "ask.pay"},
        ),
        (
            "आपका पार्सल कस्टम विभाग में अटका है, छुड़ाने के लिए शुल्क जमा करें।",
            {"claim.courier", "ask.pay"},
        ),
    ],
)
def test_remaining_claim_click_and_install_families(text: str, expected_hints: set[str]) -> None:
    hints = _hints(text)
    assert expected_hints <= hints, f"Missing {expected_hints - hints} in {hints} for: {text}"


@pytest.mark.parametrize(
    "text",
    [
        "Did you visit the bank branch today? Yes, Fixture Bank is closed on Saturday.",
        "Your Axis Bank credit card statement for Nov is ready. Total due Rs 6,430 by 05-Jan.",
        "आपका पैकेज आज डिलीवर हो गया है। धन्यवाद, इंडिया पोस्ट।",
        "Your Flipkart parcel has been delivered today at 2pm. Thank you for shopping.",
        "Download official bank app from Google Play Store for balance check.",
    ],
)
def test_remaining_families_ignore_benign_bank_courier_and_store_notices(text: str) -> None:
    hints = _hints(text)
    assert not (hints & {"ask.click", "ask.install", "ask.pay", "ask.secret", "ask.receive_trap"})
