from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(REPO_DIR / ".env"), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_version: str = "0.2.0"
    test_mode: bool = False
    demo_mode: bool = False
    offline_mode: bool = False
    queue: str = "auto"
    log_level: str = "INFO"

    database_url: str = "postgresql+psycopg://localhost/scamhunter"
    redis_url: str = "redis://localhost:6379/0"

    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b-instruct"
    ollama_fallback_model: str = "llama3.2:3b"
    ollama_timeout_seconds: float = 12.0

    chat_model: str = "tfidf"
    frontend_origin: str = "http://localhost:5173"
    cors_origins: str = ""
    fixture_site_url: str = "http://127.0.0.1:8787"

    upload_dir: str = "var/uploads"
    pack_dir: str = "var/packs"
    max_apk_mb: int = 50
    max_image_mb: int = 10
    max_text_chars: int = Field(default=20000, ge=1)
    ocr_timeout_seconds: float = 15.0
    upload_retention_hours: int = 24
    dedupe_window_seconds: int = 600
    rule_threshold_suspicious: int = 60

    @property
    def upload_path(self) -> Path:
        path = Path(self.upload_dir)
        return path if path.is_absolute() else BACKEND_DIR / path

    @property
    def pack_path(self) -> Path:
        path = Path(self.pack_dir)
        return path if path.is_absolute() else BACKEND_DIR / path

    @property
    def max_apk_bytes(self) -> int:
        return self.max_apk_mb * 1024 * 1024

    @property
    def max_image_bytes(self) -> int:
        return self.max_image_mb * 1024 * 1024

    @property
    def allowed_origins(self) -> list[str]:
        raw = ",".join(part for part in (self.frontend_origin, self.cors_origins) if part)
        origins = list(dict.fromkeys(o.strip() for o in raw.split(",") if o.strip()))
        return origins or ["http://localhost:5173"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
