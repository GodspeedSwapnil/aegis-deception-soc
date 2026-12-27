import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    target_app_url: str = os.getenv("TARGET_APP_URL", "http://localhost:8001")
    frontend_origin: str = os.getenv("FRONTEND_ORIGIN", "http://localhost:3000")

    auto_tarpit_threshold: int = int(os.getenv("AUTO_TARPIT_THRESHOLD", "85"))
    tarpit_delay_seconds: float = float(os.getenv("TARPIT_DELAY_SECONDS", "0.5"))

    max_proxy_body_bytes: int = int(os.getenv("MAX_PROXY_BODY_BYTES", str(10 * 1024 * 1024)))
    max_policies: int = int(os.getenv("MAX_POLICIES", "5000"))
    max_inactive_traps: int = int(os.getenv("MAX_INACTIVE_TRAPS", "200"))

    # Optional. Off by default, so the backend makes no internet calls.
    tarpit_llm_enabled: bool = os.getenv("TARPIT_LLM_ENABLED", "false").lower() == "true"
    # Full URL of an OpenAI-compatible endpoint, ending in /chat/completions.
    tarpit_llm_url: str = os.getenv("TARPIT_LLM_URL", "")
    tarpit_llm_api_key: str = field(default=os.getenv("TARPIT_LLM_API_KEY", ""), repr=False)
    tarpit_llm_model: str = os.getenv("TARPIT_LLM_MODEL", "")


settings = Settings()
