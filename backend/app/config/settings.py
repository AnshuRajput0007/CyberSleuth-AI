from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db: str = "cybersleuth"
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    cors_origins: str = "http://localhost:5173"
    max_upload_mb: int = 25
    upload_dir: str = "uploads"
    reports_dir: str = "reports"
    model_dir: str = "../ml/models"

    @property
    def base_dir(self) -> Path:
        return Path(__file__).resolve().parents[2]

    def _resolve(self, p: str) -> Path:
        path = Path(p)
        return (path if path.is_absolute() else self.base_dir / path).resolve()

    @property
    def upload_path(self) -> Path:
        d = self._resolve(self.upload_dir); d.mkdir(parents=True, exist_ok=True); return d

    @property
    def reports_path(self) -> Path:
        d = self._resolve(self.reports_dir); d.mkdir(parents=True, exist_ok=True); return d

    @property
    def model_path(self) -> Path:
        return self._resolve(self.model_dir)

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
