from fastapi import APIRouter

from scamhunter.api.analyst import router as analyst_router
from scamhunter.api.checks import default_ocr_probe, default_ollama_probe
from scamhunter.api.checks import router as checks_router
from scamhunter.api.demo import router as demo_router
from scamhunter.api.packs import router as packs_router

router = APIRouter(prefix="/api")
router.include_router(checks_router)
router.include_router(packs_router)
router.include_router(analyst_router)
router.include_router(demo_router)

__all__ = ["default_ocr_probe", "default_ollama_probe", "router"]
