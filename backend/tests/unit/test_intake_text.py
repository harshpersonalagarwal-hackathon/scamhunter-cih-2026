from scamhunter.api.checks import normalize_content_hash
from scamhunter.intake.lang import detect_language
from scamhunter.intake.text_norm import (
    decode_text_bytes,
    extract_urls,
    is_enough_text,
    normalize_whitespace,
    strip_zero_width,
)


def test_empty_after_trim_fails_enough_text__int_01() -> None:
    assert normalize_whitespace("   \t\n\u200b  ") == ""
    assert is_enough_text("   \t\n\u200b  ") is False


def test_only_emojis_fails_enough_text__int_02() -> None:
    assert is_enough_text("😀🚨🔥💸") is False
    assert is_enough_text("hi") is False
    assert is_enough_text("Please update KYC immediately") is True


def test_non_utf8_bytes_decoded_with_replacement__int_03() -> None:
    raw = b"Dear user \xff\xfe verify KYC now"
    decoded = decode_text_bytes(raw)
    assert "\ufffd" in decoded
    assert "verify KYC now" in decoded


def test_zero_width_chars_inside_url_still_found__int_04() -> None:
    text = "Verify at https://ex\u200bamp\u200cle\ufeff.test/kyc"
    assert strip_zero_width(text) == "Verify at https://example.test/kyc"
    extracted = extract_urls(text)
    assert extracted.urls == ["https://example.test/kyc"]


def test_defanged_url_refanged_and_found__int_05() -> None:
    extracted = extract_urls(
        "Open hxxps://example[.]com/login and hxxp[:]//example(.)test[:]8080/a"
    )
    assert extracted.defanged_count >= 4
    assert "https://example.com/login" in extracted.urls
    assert "http://example.test:8080/a" in extracted.urls


def test_spaced_dot_url_joined_and_found__int_06() -> None:
    extracted = extract_urls("Visit example . com/login now")
    assert extracted.spaced_count == 1
    assert extracted.urls == ["example.com/login"]


def test_split_line_url_joined_and_found__int_07() -> None:
    text = "Click https://fixture-portal.example/kyc/\nupdate?id=12 to proceed"
    extracted = extract_urls(text)
    assert extracted.split_count == 1
    assert extracted.urls == ["https://fixture-portal.example/kyc/update?id=12"]


def test_max_10_urls_analyzed_rest_skipped__int_08() -> None:
    urls = [f"https://link{i}.example/path" for i in range(50)]
    extracted = extract_urls(" ".join(urls))
    assert len(extracted.urls) == 10
    assert len(extracted.skipped_urls) == 40
    assert extracted.urls[0] == "https://link0.example/path"
    assert extracted.skipped_urls[0] == "https://link10.example/path"


def test_dedupe_hash_invariant_to_whitespace__int_19() -> None:
    h1 = normalize_content_hash("Update   KYC \n urgently", None)
    h2 = normalize_content_hash("  Update KYC urgently  ", None)
    assert h1 == h2


def test_detect_english__lang_01() -> None:
    res = detect_language("Your bank account KYC is suspended today. Click the link below.")
    assert res.detected_lang == "en"
    assert res.explanation_lang == "en"


def test_detect_hindi_devanagari__lang_02() -> None:
    res = detect_language("आपका केवाईसी तुरंत अपडेट करें वरना खाता आज बंद हो जाएगा।", ui_lang="en")
    assert res.detected_lang == "hi"
    assert res.explanation_lang == "en"


def test_detect_marathi_devanagari__lang_03() -> None:
    res = detect_language(
        "तुमचे वीज बिल थकीत आहे त्यामुळे आज रात्री कनेक्शन बंद होणार आहे.",
        ui_lang="mr",
    )
    assert res.detected_lang == "mr"
    assert res.explanation_lang == "mr"


def test_detect_hinglish_latin__lang_04() -> None:
    res = detect_language("Bhai aaj hi apna khata verify karo warna paise nahi nikalne denge")
    assert res.detected_lang == "hi-Latn"


def test_short_three_word_message_falls_back_to_ui_lang__lang_05() -> None:
    res = detect_language("Update KYC now", ui_lang="hi")
    assert res.detected_lang == "hi"
    assert res.explanation_lang == "hi"


def test_mixed_en_hi_picks_dominant_and_keeps_ui_lang__lang_06() -> None:
    res = detect_language(
        "आपका केवाईसी आज ही पूरा करें वरना आपका खाता तुरंत बंद हो जाएगा link",
        ui_lang="mr",
    )
    assert res.detected_lang == "hi"
    assert res.explanation_lang == "mr"


def test_normalize_for_matching_obfuscation_confusables_and_hinglish() -> None:
    from scamhunter.intake.text_norm import normalize_for_matching, tokenize_for_matching

    raw = "URGENT: b@nk acc0unt k.y.c & 0 t p ver1fy baaaank bnd turunt pese रहul@okaxis खाता"
    norm = normalize_for_matching(raw)
    toks = [tok.text for tok in tokenize_for_matching(raw).tokens]

    assert "bank" in toks
    assert "account" in toks
    assert "kyc" in toks
    assert "otp" in toks
    assert "verify" in toks
    assert "band" in toks
    assert "turant" in toks
    assert "paise" in toks
    # Preserves Devanagari matras without stripping vowel signs.
    assert "खाता" in norm
    # Preserves spaced single-letter p i n and dotted o.t.p.
    assert [t.text for t in tokenize_for_matching("share p i n and o.t.p").tokens] == [
        "share",
        "pin",
        "and",
        "otp",
    ]


def test_normalize_preserves_cyrillic_skeleton_and_upi_handles() -> None:
    from scamhunter.intake.text_norm import tokenize_for_matching

    msg = "Send Rs 5000 to rahul.k99@okaxis a/c 0tp \u0430cc\u043eunt fr33 freeee 10min"
    toks = [tok.text for tok in tokenize_for_matching(msg).tokens]
    assert toks[:3] == ["send", "rs", "5000"]
    assert "okaxis" in toks
    assert "account" in toks
    assert "otp" in toks
    assert "free" in toks
    # Multi-digit numeric strings like 10min and 5000 are not mangled by leet mapping.
    assert "10min" in toks
    assert "5000" in toks


def test_extract_urls_recovers_ocr_garbled_schemes() -> None:
    from scamhunter.intake.text_norm import extract_urls

    msg = "Click hitps://bit.ly/3hdfckyc or nttos://sbi-kyc.in/update"
    extracted = extract_urls(msg)
    assert extracted.urls == ["https://bit.ly/3hdfckyc", "https://sbi-kyc.in/update"]
    assert extracted.defanged_count == 0
