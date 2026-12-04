from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import get_settings
from app.routes import health
from app.utils.errors import register_error_handlers


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="CyberSleuth AI", version="0.1.0",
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
    return app


app = create_app()
