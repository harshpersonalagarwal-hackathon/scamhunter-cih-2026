import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from slowapi.errors import RateLimitExceeded
from sqlalchemy.ext.asyncio import AsyncEngine

from scamhunter.api.checks import limiter
from scamhunter.api.routes import default_ocr_probe, default_ollama_probe, router
from scamhunter.config import Settings, get_settings
from scamhunter.db import Base, build_engine, build_session_factory, normalize_database_url, ping_db
from scamhunter.engine.fuse import load_rules
from scamhunter.events import EventNotifier
from scamhunter.intake.ocr import check_tesseract_langs
from scamhunter.logging import configure_logging, get_logger
from scamhunter.worker import create_arq_pool

log = get_logger(__name__)


def _rate_limit_handler(_request: Request, _exc: Exception) -> Response:
    return JSONResponse(
        status_code=429,
        content={"detail": "Rate limit exceeded. Please wait a minute before checking again."},
    )


def create_app(
    settings: Settings | None = None,
    *,
    engine: AsyncEngine | None = None,
    redis_client: Redis | None = None,
    manage_redis: bool = True,
    inline_worker: bool = False,
    rules_path: Path | None = None,
    db_probe: Callable[[AsyncEngine], object] | None = None,
    ollama_probe: Callable[[str], object] | None = None,
    ocr_probe: Callable[[], str] | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        load_rules(path=rules_path)
        _, missing_ocr_langs = check_tesseract_langs()
        if missing_ocr_langs:
            log.warning("ocr.missing_languages", missing=missing_ocr_langs)
        active_engine = engine or build_engine(cfg.database_url)
        if engine is None and normalize_database_url(cfg.database_url).startswith("sqlite"):
            import scamhunter.models  # noqa: F401

            async with active_engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        application.state.engine = active_engine
        application.state.session_factory = build_session_factory(active_engine)
        application.state.settings = cfg
        application.state.notifier = EventNotifier()
        application.state.pending_tasks = set()
        application.state.inline_worker = (
            inline_worker or cfg.queue.lower() == "inline" or cfg.offline_mode
        )
        application.state.db_probe = db_probe or ping_db
        application.state.ollama_probe = ollama_probe or default_ollama_probe
        application.state.ocr_probe = ocr_probe or default_ocr_probe

        owned_redis = False
        active_redis = redis_client
        if (
            active_redis is None
            and manage_redis
            and not application.state.inline_worker
            and cfg.redis_url.strip()
        ):
            active_redis = await create_arq_pool(cfg.redis_url)
            owned_redis = active_redis is not None
        application.state.redis_client = active_redis

        try:
            yield
        finally:
            pending: set[asyncio.Task[None]] = application.state.pending_tasks
            if pending:
                await asyncio.gather(*list(pending), return_exceptions=True)
            if owned_redis and active_redis is not None:
                await active_redis.aclose()
            if engine is None:
                await active_engine.dispose()

    application = FastAPI(title="ScamHunter API", version=cfg.app_version, lifespan=lifespan)
    storage = getattr(limiter, "_storage", None)
    if storage is not None and hasattr(storage, "storage"):
        storage.storage.clear()
        expirations = getattr(storage, "expirations", None)
        if isinstance(expirations, dict):
            expirations.clear()
    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, _rate_limit_handler)

    @application.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )
    application.include_router(router)
    return application


app = create_app()
