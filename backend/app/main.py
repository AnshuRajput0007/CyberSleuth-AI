from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import get_settings
from contextlib import asynccontextmanager
import logging
from app.routes import health, auth, investigations, evidence, alerts, analysis, threats, timeline, reports, dashboard
from app.database import get_db, ping
from app.database.indexes import ensure_indexes
from app.utils.errors import register_error_handlers


@asynccontextmanager
async def lifespan(app):
    if ping():
        ensure_indexes(get_db())
    else:
        logging.getLogger("cybersleuth").warning("MongoDB unavailable at startup; indexes not created")
    yield


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(lifespan=lifespan, title="CyberSleuth AI", version="0.1.0",
                  description="AI-assisted cybercrime investigation platform")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.cors_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )
    register_error_handlers(app)
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(investigations.router)
    app.include_router(evidence.router)
    for r in (alerts, analysis, threats, timeline, reports, dashboard):
        app.include_router(r.router)
    return app


app = create_app()
