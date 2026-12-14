import asyncio
import contextlib
from typing import cast
from uuid import UUID

from arq import cron
from arq.connections import ArqRedis, RedisSettings, create_pool
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scamhunter.config import Settings, get_settings
from scamhunter.db import build_engine, build_session_factory
from scamhunter.events import EventNotifier
from scamhunter.intake.upload import cleanup_expired_uploads
from scamhunter.logging import configure_logging, get_logger
from scamhunter.pipeline import run_check_pipeline

log = get_logger(__name__)


async def run_check_job(
    ctx: dict[str, object],
    check_id_str: str,
    ui_lang: str = "en",
) -> None:
    settings = ctx["settings"]
    session_factory = ctx["session_factory"]
    if not isinstance(settings, Settings):
        raise RuntimeError("Worker settings missing")
    typed_factory = cast(async_sessionmaker[AsyncSession], session_factory)
    raw_redis = ctx.get("redis")
    redis_client = raw_redis if isinstance(raw_redis, ArqRedis) else None
    await run_check_pipeline(
        UUID(check_id_str),
        session_factory=typed_factory,
        settings=settings,
        notifier=None,
        redis_client=redis_client,
        ui_lang=ui_lang,
    )


async def cleanup_uploads_job(ctx: dict[str, object]) -> int:
    settings = ctx["settings"]
    if not isinstance(settings, Settings):
        return 0
    removed = cleanup_expired_uploads(
        settings.upload_path,
        max_age_hours=settings.upload_retention_hours,
    )
    log.info("cleanup.done", removed=removed)
    return removed


async def startup(ctx: dict[str, object]) -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    engine = build_engine(settings.database_url)
    ctx["settings"] = settings
    ctx["engine"] = engine
    ctx["session_factory"] = build_session_factory(engine)


async def shutdown(ctx: dict[str, object]) -> None:
    engine = ctx.get("engine")
    if isinstance(engine, AsyncEngine):
        await engine.dispose()


class WorkerSettings:
    functions = [run_check_job]
    cron_jobs = [cron(cleanup_uploads_job, minute=0)]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)


async def create_arq_pool(redis_url: str) -> ArqRedis | None:
    if not redis_url.strip():
        return None
    probe: Redis | None = None
    try:
        probe = Redis.from_url(redis_url, socket_connect_timeout=0.5, socket_timeout=0.5)
        await probe.ping()
        await probe.aclose()
        probe = None
        redis_settings = RedisSettings.from_dsn(redis_url)
        redis_settings.conn_retries = 0
        redis_settings.conn_retry_delay = 0
        pool = await create_pool(redis_settings)
        await pool.ping()
        return pool
    except (RedisError, OSError, TimeoutError):
        if probe is not None:
            with contextlib.suppress(Exception):
                await probe.aclose()
        return None


async def enqueue_or_run_inline(
    check_id: UUID,
    arq_pool: Redis | None,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    notifier: EventNotifier,
    pending_tasks: set[asyncio.Task[None]],
    run_inline: bool = False,
    ui_lang: str = "en",
) -> str:
    force_inline = run_inline or settings.queue.lower() == "inline"
    if isinstance(arq_pool, ArqRedis) and not force_inline:
        try:
            await arq_pool.enqueue_job("run_check_job", str(check_id), ui_lang)
            return "ok"
        except (RedisError, OSError):
            log.warning("queue.degraded", check_id=str(check_id))

    if arq_pool is None and not force_inline:
        log.warning("queue.degraded", check_id=str(check_id))

    task = asyncio.create_task(
        run_check_pipeline(
            check_id,
            session_factory=session_factory,
            settings=settings,
            notifier=notifier,
            redis_client=arq_pool,
            ui_lang=ui_lang,
        )
    )
    pending_tasks.add(task)
    task.add_done_callback(pending_tasks.discard)
    return "inline" if force_inline else ("ok" if arq_pool is not None else "degraded")
