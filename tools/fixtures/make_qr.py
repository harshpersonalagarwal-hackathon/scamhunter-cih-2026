from pathlib import Path

import qrcode
from PIL import Image, ImageDraw, ImageFilter, ImageFont
from tools.fixtures.common import CASES_DIR


def _make_qr_img(data: str, box_size: int = 8, border: int = 4) -> Image.Image:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB")


def _banner_qr(banner_lines: list[str], qr_img: Image.Image) -> Image.Image:
    font = ImageFont.load_default(size=24)
    width = max(680, qr_img.width + 80)
    header_h = 44 + len(banner_lines) * 38
    canvas = Image.new("RGB", (width, header_h + qr_img.height + 60), color=(255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    y = 24
    for line in banner_lines:
        draw.text((28, y), line, fill=(15, 23, 42), font=font)
        y += 38
    qr_x = (width - qr_img.width) // 2
    canvas.paste(qr_img, (qr_x, header_h + 10))
    return canvas


def generate_qrs() -> list[Path]:
    out_dir = CASES_DIR / "qr"
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []

    def save(name: str, img: Image.Image) -> None:
        dest = out_dir / name
        img.save(dest, format="PNG", optimize=True)
        paths.append(dest)

    # 1. Refund story with UPI pay intent
    qr1 = _make_qr_img("upi://pay?pa=refund@okfixture&pn=Cashback%20Help&am=1999&tn=Refund&cu=INR")
    save("qr_01_refund_pay.png", _banner_qr(["Scan QR to RECEIVE Rs 1999 cashback refund"], qr1))

    # 2. Plain merchant UPI QR, no scam story
    qr2 = _make_qr_img("upi://pay?pa=freshmart@fixtureupi&pn=FreshMart&cu=INR")
    save("qr_02_merchant_plain.png", qr2)

    # 3. QR to lookalike URL
    qr3 = _make_qr_img("https://fixturebank-kyc.example/login")
    save("qr_03_lookalike_url.png", qr3)

    # 4. Two QRs in one image
    qr4a = _make_qr_img("upi://pay?pa=freshmart@fixtureupi&pn=FreshMart&cu=INR")
    qr4b = _make_qr_img("https://fixturebank-kyc.example/verify")
    two_canvas = Image.new(
        "RGB", (qr4a.width + qr4b.width + 90, max(qr4a.height, qr4b.height) + 60), (255, 255, 255)
    )
    two_canvas.paste(qr4a, (30, 30))
    two_canvas.paste(qr4b, (qr4a.width + 60, 30))
    save("qr_04_two_qrs.png", two_canvas)

    # 5. Blurred QR
    qr5 = _make_qr_img("upi://pay?pa=support@okfixture&pn=HelpDesk&am=500&cu=INR")
    save("qr_05_blurred.png", qr5.filter(ImageFilter.GaussianBlur(radius=4.5)))

    # 6. Rotated 45 degrees
    qr6 = _make_qr_img("upi://pay?pa=freshmart@fixtureupi&pn=FreshMart&cu=INR")
    save("qr_06_rotated_45.png", qr6.rotate(45, expand=True, fillcolor=(255, 255, 255)))

    # 7. Non-UPI tel: scheme
    qr7 = _make_qr_img("tel:+919000000001")
    save("qr_07_tel_scheme.png", qr7)

    # 8. Brand/payee mismatch
    qr8 = _make_qr_img("upi://pay?pa=random@okfixture&pn=RandomTrader&am=1500&cu=INR")
    save("qr_08_brand_mismatch.png", _banner_qr(["Fixture Bank Official KYC Desk"], qr8))

    # 9. Huge amount UPI
    qr9 = _make_qr_img("upi://pay?pa=verify@okfixture&pn=DeskVerify&am=95000&cu=INR")
    save("qr_09_huge_amount.png", qr9)

    # 10. Malformed upi://pay?pa=
    qr10 = _make_qr_img("upi://pay?pa=")
    save("qr_10_malformed_upi.png", qr10)

    # 11. QR embedded inside a chat screenshot
    qr11 = _make_qr_img("upi://pay?pa=refund@okfixture&pn=CashbackDesk&am=2500&cu=INR", box_size=6)
    font = ImageFont.load_default(size=22)
    chat_bg = Image.new("RGB", (720, 960), (241, 245, 249))
    draw = ImageDraw.Draw(chat_bg)
    draw.rectangle((0, 0, 720, 88), fill=(20, 83, 45))
    draw.text((28, 30), "VIP Refund Support", fill=(255, 255, 255), font=font)
    draw.rounded_rectangle((32, 130, 660, 620), radius=20, fill=(255, 255, 255))
    draw.text(
        (56, 154), "Scan this QR to receive your Rs 2500 prize:", fill=(15, 23, 42), font=font
    )
    chat_bg.paste(qr11, (140, 215))
    save("qr_11_in_chat.png", chat_bg)

    # 12. Tiny 60px QR
    qr12_raw = _make_qr_img("upi://pay?pa=freshmart@fixtureupi&pn=FreshMart&cu=INR", box_size=4)
    qr12_small = qr12_raw.resize((60, 60), resample=Image.Resampling.NEAREST)
    tiny_canvas = Image.new("RGB", (200, 200), (255, 255, 255))
    tiny_canvas.paste(qr12_small, (70, 70))
    save("qr_12_tiny_60px.png", tiny_canvas)

    return paths


if __name__ == "__main__":
    generated = generate_qrs()
    print(f"Generated {len(generated)} QR fixtures")
