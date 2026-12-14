from fastapi import APIRouter, HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError

from scamhunter.api.checks import db_unavailable_error, normalize_content_hash
from scamhunter.api.schemas import CheckCreateResponse, CheckStatus, DemoScenarioOut
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord
from scamhunter.worker import enqueue_or_run_inline

log = get_logger(__name__)
router = APIRouter()

DEMO_SCENARIOS: list[DemoScenarioOut] = [
    DemoScenarioOut(
        name="echallan_apk",
        title="RTO e-Challan APK",
        description="SMS claiming traffic fine with an APK download link.",
        input_kind="apk",
    ),
    DemoScenarioOut(
        name="investment_chat",
        title="Investment WhatsApp group",
        description="Hinglish chat screenshot promising guaranteed trading returns.",
        input_kind="image",
    ),
    DemoScenarioOut(
        name="digital_arrest",
        title="Digital arrest call script",
        description="Hindi call transcript threatening immediate video verification.",
        input_kind="text",
    ),
    DemoScenarioOut(
        name="fake_kyc_link",
        title="Fake KYC link",
        description="Lookalike bank domain redirecting to an OTP and password page.",
        input_kind="text",
    ),
    DemoScenarioOut(
        name="refund_upi_qr",
        title="Refund UPI QR",
        description="QR code claiming refund with a UPI pay intent attached.",
        input_kind="image",
    ),
]


@router.get("/demo/scenarios", response_model=list[DemoScenarioOut])
async def list_demo_scenarios() -> list[DemoScenarioOut]:
    return DEMO_SCENARIOS


@router.post("/demo/scenarios/{name}", status_code=202, response_model=CheckCreateResponse)
async def run_demo_scenario(name: str, request: Request) -> CheckCreateResponse:
    scenario = next((item for item in DEMO_SCENARIOS if item.name == name), None)
    if scenario is None:
        raise HTTPException(status_code=404, detail="Demo scenario not found")

    sample_text = f"Demo scenario: {scenario.title}"
    content_hash = normalize_content_hash(sample_text, name)
    try:
        async with request.app.state.session_factory() as session:
            record = CheckRecord(
                content_hash=content_hash,
                input_kind=scenario.input_kind,
                masked_text=sample_text,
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
    )
    return CheckCreateResponse(check_id=check_id, status=CheckStatus.QUEUED, cached=False)
