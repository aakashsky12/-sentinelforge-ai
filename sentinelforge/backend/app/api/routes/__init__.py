from fastapi import APIRouter

from app.api.routes.auth import router as auth_router
from app.api.routes.projects import router as projects_router
from app.api.routes.repositories import router as repositories_router
from app.api.routes.scans import router as scans_router
from app.api.routes.users import router as users_router

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth_router)
api_router.include_router(users_router)
api_router.include_router(projects_router)
api_router.include_router(repositories_router)
api_router.include_router(scans_router)

from app.api.routes.platform import router as platform_router
api_router.include_router(platform_router)
from app.api.routes.demo import router as demo_router
api_router.include_router(demo_router)
