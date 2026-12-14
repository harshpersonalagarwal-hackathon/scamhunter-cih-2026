import hashlib
import json
import os
from pathlib import Path
from typing import Annotated

import yaml
from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy.exc import SQLAlchemyError

from scamhunter.api.checks import db_unavailable_error, normalize_content_hash
from scamhunter.api.schemas import CheckCreateResponse, CheckStatus, DemoScenarioOut
from scamhunter.intake.redact import redact_text
from scamhunter.intake.upload import sniff_payload
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord
from scamhunter.worker import enqueue_or_run_inline

log = get_logger(__name__)
router = APIRouter()

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
DEMO_YAML_PATH = BACKEND_ROOT / "data" / "demo.yaml"


def _load_demo_configs() -> list[dict[str, object]]:
    if not DEMO_YAML_PATH.exists():
        return []
    raw = yaml.safe_load(DEMO_YAML_PATH.read_text(encoding="utf-8")) or {}
    scenarios = raw.get("scenarios", [])
    return [item for item in scenarios if isinstance(item, dict)]


def _read_demo_text(cfg: dict[str, object]) -> str:
    direct = cfg.get("text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    text_file = cfg.get("text_file")
    if isinstance(text_file, str) and text_file.strip():
        target = (REPO_ROOT / text_file.strip()).resolve()
        if target.exists():
            if target.suffix.lower() == ".json":
                payload = json.loads(target.read_text(encoding="utf-8"))
                lines = [
                    str(msg.get("text", "")).strip()
                    for msg in payload.get("messages", [])
                    if isinstance(msg, dict)
                ]
                return "\n".join(line for line in lines if line)
            return target.read_text(encoding="utf-8").strip()
    if cfg.get("attachment") and str(cfg.get("input_kind", "")) == "image":
        return ""
    title = str(cfg.get("title", "Demo scenario"))
    desc = str(cfg.get("description", ""))
    return f"{title}: {desc}".strip()


def _store_demo_attachment(
    cfg: dict[str, object], upload_dir: Path
) -> tuple[str | None, str | None, str | None]:
    attach_rel = cfg.get("attachment")
    if not isinstance(attach_rel, str) or not attach_rel.strip():
        return None, None, None
    target = (REPO_ROOT / attach_rel.strip()).resolve()
    if not target.exists():
        return None, None, None
    payload = target.read_bytes()
    kind, mime = sniff_payload(payload)
    digest = hashlib.sha256(payload).hexdigest()
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / digest
    dest.write_bytes(payload)
    os.chmod(dest, 0o600)
    return digest, mime, kind


@router.get("/demo/scenarios", response_model=list[DemoScenarioOut])
async def list_demo_scenarios() -> list[DemoScenarioOut]:
    configs = _load_demo_configs()
    return [
        DemoScenarioOut(
            name=str(item["name"]),
            title=str(item["title"]),
            description=str(item.get("description", "")),
            input_kind=str(item.get("input_kind", "text")),
        )
        for item in configs
    ]


@router.post("/demo/scenarios/{name}", status_code=202, response_model=CheckCreateResponse)
async def run_demo_scenario(
    name: str,
    request: Request,
    lang: Annotated[str, Query()] = "en",
) -> CheckCreateResponse:
    configs = _load_demo_configs()
    cfg = next((item for item in configs if item.get("name") == name), None)
    if cfg is None:
        raise HTTPException(status_code=404, detail="Demo scenario not found")

    ui_lang = lang if lang in ("en", "hi", "mr") else "en"
    raw_text = _read_demo_text(cfg)
    masked_text = redact_text(raw_text)[0] if raw_text else None
    attach_sha, attach_mime, attach_kind = _store_demo_attachment(
        cfg, request.app.state.settings.upload_path
    )
    input_kind = str(cfg.get("input_kind", attach_kind or "text"))
    if attach_kind == "image" and raw_text:
        input_kind = "mixed"
    content_hash = normalize_content_hash(raw_text, attach_sha or name, lang=ui_lang)

    try:
        async with request.app.state.session_factory() as session:
            record = CheckRecord(
                content_hash=content_hash,
                input_kind=input_kind,
                masked_text=masked_text,
                upload_sha256=attach_sha,
                upload_mime=attach_mime,
                status=CheckStatus.QUEUED.value,
            )
            session.add(record)
            await session.commit()
            check_id = record.id
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    await enqueue_or_run_inline(
        check_id=check_id,
        arq_pool=request.app.state.redis_client,
        session_factory=request.app.state.session_factory,
        settings=request.app.state.settings,
        notifier=request.app.state.notifier,
        pending_tasks=request.app.state.pending_tasks,
        run_inline=request.app.state.inline_worker,
        ui_lang=ui_lang,
    )
    return CheckCreateResponse(check_id=check_id, status=CheckStatus.QUEUED, cached=False)
