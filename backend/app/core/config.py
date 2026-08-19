"""Runtime configuration. Secrets come from environment variables only."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from typing_extensions import Annotated as _Annotated


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- app -----------------------------------------------------------------
    app_name: str = "CyberSentinel"
    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # --- database ------------------------------------------------------------
    database_url: str = "postgresql+asyncpg://cybersentinel:cybersentinel@localhost:5432/cybersentinel"
    db_echo: bool = False
    db_pool_size: int = 10

    # --- auth ----------------------------------------------------------------
    secret_key: str = Field(
        default="dev-only-insecure-change-me-please-32b", min_length=32
    )
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    allow_self_register: bool = True
    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: str | None = None

    # --- security ------------------------------------------------------------
    cors_origins: _Annotated[list[str], NoDecode] = ["http://localhost:5173", "http://localhost:3000"]
    rate_limit_default_per_min: int = 300
    rate_limit_login_per_min: int = 5
    rate_limit_scan_per_min: int = 20
    max_login_failures: int = 5
    lockout_minutes: int = 15
    mac_hash_salt: str = "change-me-per-deployment"
    service_token: str = "change-me-service-token"

    # --- scanning ------------------------------------------------------------
    scan_connect_timeout: float = 5.0
    scan_read_timeout: float = 8.0
    scan_max_redirects: int = 5
    scan_max_bytes: int = 512_000
    scan_user_agent: str = "CyberSentinel-Scanner/1.0 (+defensive-link-analysis)"
    allow_private_scan_targets: bool = False  # test fixtures only
    gateway_token_ttl_seconds: int = 900

    # --- reputation providers (names only; keys via env) ---------------------
    reputation_providers: _Annotated[list[str], NoDecode] = []
    urlhaus_enabled: bool = True

    # --- network monitor -----------------------------------------------------
    authorized_cidrs: _Annotated[list[str], NoDecode] = []
    monitor_heartbeat_stale_seconds: int = 180

    # --- llm -----------------------------------------------------------------
    # Two wire formats are supported: Anthropic's native Messages API, and any
    # OpenAI-compatible chat-completions endpoint (OpenRouter, vLLM, LM Studio).
    # "auto" picks whichever credentials are present, preferring an explicit
    # base URL so pointing at a gateway wins over a stray Anthropic key.
    llm_provider: Literal["auto", "anthropic", "openai"] = "auto"
    anthropic_api_key: str | None = None
    llm_api_key: str | None = None          # generic key for OpenAI-compatible endpoints
    llm_base_url: str | None = None         # e.g. https://openrouter.ai/api/v1
    llm_referer: str | None = None          # OpenRouter attribution header
    llm_model: str = "claude-opus-5"
    llm_max_tool_calls: int = 6
    llm_max_tokens: int = 4000
    llm_timeout_seconds: float = 60.0
    # Off by default. The security workflow — scanning, scoring, classification
    # and explanation — is fully deterministic and never calls a model. The agent
    # remains available for optional analyst-side investigation only, and must be
    # switched on explicitly.
    llm_enabled: bool = False

    # --- retention -----------------------------------------------------------
    retention_network_events_days: int = 30
    retention_traffic_days: int = 90
    retention_scans_days: int = 365

    @field_validator("cors_origins", "authorized_cidrs", "reputation_providers", mode="before")
    @classmethod
    def _split_csv(cls, v):
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return v

    @property
    def llm_available(self) -> bool:
        return bool(self.llm_enabled and (self.anthropic_api_key or self.llm_api_key))


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
