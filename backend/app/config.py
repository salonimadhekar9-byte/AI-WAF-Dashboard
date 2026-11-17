"""
config.py — Application settings loaded from environment variables.

All sensitive values come from the .env file. Defaults are safe for local development only.
"""
from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import field_validator

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    # Runtime: development | production
    environment: str = "development"

    # JWT
    secret_key: str = "dev_secret_key_change_in_production"
    access_token_expire_minutes: int = 60
    algorithm: str = "HS256"

    # Admin bootstrap (used on first start and by init_db.py)
    admin_username: str = "admin"
    admin_password: str = "changeme"

    # WAF behaviour
    waf_mode: str = "monitor"          # "monitor" or "blocking"
    waf_max_body_size: int = 102400    # bytes
    waf_rate_limit: int = 60           # requests/minute per IP
    waf_rate_window: int = 60          # seconds

    # CORS — comma-separated list of allowed frontend origins
    cors_origin: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Database (relative paths are resolved from the backend/ directory)
    database_url: str = "waf.db"

    @field_validator("waf_mode")
    @classmethod
    def validate_mode(cls, v: str) -> str:
        if v not in ("monitor", "blocking"):
            raise ValueError("waf_mode must be 'monitor' or 'blocking'")
        return v

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        value = v.strip().lower()
        if value not in ("development", "production"):
            raise ValueError("environment must be 'development' or 'production'")
        return value

    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origin.split(",") if origin.strip()]

    model_config = {
        "env_file": str(BACKEND_DIR / ".env"),
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }


settings = Settings()
