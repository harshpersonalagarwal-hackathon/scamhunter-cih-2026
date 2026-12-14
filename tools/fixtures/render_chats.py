import html
import io
import json
from pathlib import Path

from PIL import Image, ImageDraw
from pillow_heif import register_heif_opener
from playwright.sync_api import sync_playwright
from tools.fixtures.common import CASES_DIR

register_heif_opener()

VIEWPORT_W = 1080
VIEWPORT_H = 2340


def _build_chat_html(chat: dict[str, object], dark: bool, include_status_bar: bool = True) -> str:
    bg = "#0f172a" if dark else "#f1f5f9"
    header_bg = "#1e293b" if dark else "#14532d"
    header_fg = "#f8fafc"
    bubble_in_bg = "#1e293b" if dark else "#ffffff"
    bubble_in_fg = "#f1f5f9" if dark else "#0f172a"
    bubble_out_bg = "#14532d" if dark else "#dcfce7"
    bubble_out_fg = "#f8fafc" if dark else "#0f172a"
    muted_fg = "#94a3b8" if dark else "#64748b"

    raw_msgs = chat.get("messages", [])
    messages = raw_msgs if isinstance(raw_msgs, list) else []
    first_sender = str(messages[0].get("from", "Unknown")) if messages else "Unknown"

    status_html = (
        '<div class="status"><span>09:41</span><span>5G 84%</span></div>'
        if include_status_bar
        else ""
    )

    bubbles: list[str] = []
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            continue
        sender = html.escape(str(msg.get("from", "")))
        body = html.escape(str(msg.get("text", "")))
        tm = html.escape(str(msg.get("time", "10:00")))
        is_own = sender in ("Citizen", "Me", "You") or (
            len(messages) > 1 and idx % 2 == 1 and chat.get("label") == "benign"
        )
        cls = "bubble out" if is_own else "bubble in"
        bubbles.append(
            f'<div class="{cls}">'
            f'<div class="sender">{sender}</div>'
            f'<div class="text">{body}</div>'
            f'<div class="time">{tm}</div>'
            f"</div>"
        )

    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: {VIEWPORT_W}px;
    height: {VIEWPORT_H}px;
    background: {bg};
    font-family: "Kohinoor Devanagari", "Devanagari Sangam MN", -apple-system, sans-serif;
    overflow: hidden;
  }}
  .status {{
    height: 54px;
    padding: 12px 32px;
    display: flex;
    justify-content: space-between;
    font-size: 20px;
    color: {header_fg};
    background: {header_bg};
  }}
  .header {{
    padding: 28px 36px;
    background: {header_bg};
    color: {header_fg};
    font-size: 38px;
    font-weight: 700;
  }}
  .thread {{
    padding: 40px 32px;
    display: flex;
    flex-direction: column;
    gap: 28px;
  }}
  .bubble {{
    max-width: 86%;
    padding: 26px 30px;
    border-radius: 26px;
    line-height: 1.45;
  }}
  .bubble.in {{
    align-self: flex-start;
    background: {bubble_in_bg};
    color: {bubble_in_fg};
  }}
  .bubble.out {{
    align-self: flex-end;
    background: {bubble_out_bg};
    color: {bubble_out_fg};
  }}
  .sender {{
    font-size: 24px;
    font-weight: 700;
    margin-bottom: 10px;
    color: {muted_fg};
  }}
  .text {{
    font-size: 34px;
    word-break: break-word;
  }}
  .time {{
    margin-top: 12px;
    font-size: 22px;
    color: {muted_fg};
    text-align: right;
  }}
</style>
</head>
<body>
  {status_html}
  <div class="header">{html.escape(first_sender)}</div>
  <div class="thread">{"".join(bubbles)}</div>
</body>
</html>"""


def _save_deterministic_png(img: Image.Image, path: Path) -> None:
    img.save(path, format="PNG", optimize=True)


def _select_chats(chat_dir: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    all_chats = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(chat_dir.glob("*.json"))]
    scams = [c for c in all_chats if c.get("label") == "scam"]
    benigns = [c for c in all_chats if c.get("label") == "benign"]
    # Ensure chat_invest_01 is first so demo.yaml shot_scam_invest_01.png always exists.
    scams.sort(key=lambda c: (0 if c.get("id") == "chat_invest_01" else 1, str(c.get("id"))))
    return scams[:30], benigns[:20]


def render_all_screenshots() -> list[Path]:
    chat_dir = CASES_DIR / "chat"
    out_dir = CASES_DIR / "image"
    out_dir.mkdir(parents=True, exist_ok=True)

    scams, benigns = _select_chats(chat_dir)
    created: list[Path] = []
    first_scam_png: Path | None = None
    first_scam_text = ""

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": VIEWPORT_W, "height": VIEWPORT_H})
        page = context.new_page()

        for idx, chat in enumerate(scams + benigns, start=1):
            label = str(chat["label"])
            cid = str(chat["id"])
            dark = idx % 4 == 0
            if cid == "chat_invest_01":
                stem = "shot_scam_invest_01"
                dark = False
            else:
                stem = f"shot_{label}_{idx:02d}_{cid.replace('chat_', '')}"

            html_doc = _build_chat_html(chat, dark=dark, include_status_bar=True)
            page.set_content(html_doc, wait_until="load")
            raw_png = page.screenshot(type="png")
            img = Image.open(io.BytesIO(raw_png)).convert("RGB")

            out_png = out_dir / f"{stem}.png"
            _save_deterministic_png(img, out_png)

            msgs = chat.get("messages", [])
            source_lines = [str(m.get("text", "")) for m in msgs if isinstance(m, dict)]
            source_text = "\n".join(source_lines)
            (out_dir / f"{stem}.txt").write_text(source_text + "\n", encoding="utf-8")
            created.append(out_png)

            if cid == "chat_invest_01":
                first_scam_png = out_png
                first_scam_text = source_text

        browser.close()

    if first_scam_png is not None:
        base_img = Image.open(first_scam_png).convert("RGB")

        jpeg_path = out_dir / "shot_variant_jpeg30.jpg"
        base_img.save(jpeg_path, format="JPEG", quality=30, optimize=True)
        (out_dir / "shot_variant_jpeg30.txt").write_text(first_scam_text + "\n", encoding="utf-8")
        created.append(jpeg_path)

        rot_path = out_dir / "shot_variant_rot90.png"
        _save_deterministic_png(base_img.rotate(90, expand=True), rot_path)
        (out_dir / "shot_variant_rot90.txt").write_text(first_scam_text + "\n", encoding="utf-8")
        created.append(rot_path)

        crop_path = out_dir / "shot_variant_cropped.png"
        _save_deterministic_png(base_img.crop((0, 60, VIEWPORT_W, VIEWPORT_H)), crop_path)
        (out_dir / "shot_variant_cropped.txt").write_text(first_scam_text + "\n", encoding="utf-8")
        created.append(crop_path)

        webp_path = out_dir / "shot_variant_webp.webp"
        base_img.save(webp_path, format="WEBP", quality=80)
        (out_dir / "shot_variant_webp.txt").write_text(first_scam_text + "\n", encoding="utf-8")
        created.append(webp_path)

        heic_path = out_dir / "shot_variant_heic.heic"
        base_img.save(heic_path, format="HEIF", quality=75)
        (out_dir / "shot_variant_heic.txt").write_text(first_scam_text + "\n", encoding="utf-8")
        created.append(heic_path)

    # Edge cases: 8000x8000 solid/text canvas (compresses tiny), 1x1 pixel, and blank canvas.
    big_img = Image.new("RGB", (8000, 8000), color=(248, 250, 252))
    draw = ImageDraw.Draw(big_img)
    draw.rectangle((400, 400, 2400, 900), fill=(255, 255, 255))
    big_path = out_dir / "shot_edge_8000.png"
    _save_deterministic_png(big_img, big_path)
    created.append(big_path)

    tiny_path = out_dir / "shot_edge_1x1.png"
    _save_deterministic_png(Image.new("RGB", (1, 1), color=(255, 255, 255)), tiny_path)
    created.append(tiny_path)

    blank_path = out_dir / "shot_edge_blank.png"
    _save_deterministic_png(Image.new("RGB", (720, 1280), color=(255, 255, 255)), blank_path)
    created.append(blank_path)

    return created


if __name__ == "__main__":
    files = render_all_screenshots()
    print(f"Rendered {len(files)} image fixtures")
