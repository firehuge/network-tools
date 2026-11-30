"""Settings come from environment variables only (see .env.example). Nothing secret lives in the repo."""
import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(v: str | None, default: bool = False) -> bool:
    if v is None or v == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("ACR_DATA_DIR", "./data")))
    master_key_file: str = field(default_factory=lambda: os.environ.get("ACR_MASTER_KEY_FILE", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("ACR_MASTER_KEY", ""))
    admin_user: str = field(default_factory=lambda: os.environ.get("ACR_ADMIN_USER", "admin"))
    admin_password_file: str = field(default_factory=lambda: os.environ.get("ACR_ADMIN_PASSWORD_FILE", ""))
    api_token_file: str = field(default_factory=lambda: os.environ.get("ACR_API_TOKEN_FILE", ""))
    scheduler_enabled: bool = field(default_factory=lambda: _bool(os.environ.get("ACR_SCHEDULER"), True))
    scheduler_interval_s: int = field(default_factory=lambda: int(os.environ.get("ACR_SCHEDULER_INTERVAL", "3600")))
    # Global safety switch: when on, every deploy is a dry run no matter what the target says.
    dry_run_only: bool = field(default_factory=lambda: _bool(os.environ.get("ACR_DRY_RUN_ONLY"), True))
    # ACME
    acme_contact_email: str = field(default_factory=lambda: os.environ.get("ACR_ACME_EMAIL", ""))
    acme_ca_bundle: str = field(default_factory=lambda: os.environ.get("ACR_ACME_CA_BUNDLE", ""))  # for Pebble/private ACME
    # Route 53 (boto3 standard chain also works: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_PROFILE / role)
    route53_zone_id: str = field(default_factory=lambda: os.environ.get("ACR_ROUTE53_ZONE_ID", ""))
    # Optional: query these resolvers to confirm the TXT record is visible before telling the CA to check.
    dns_check_resolvers: str = field(default_factory=lambda: os.environ.get("ACR_DNS_CHECK_RESOLVERS", ""))
    session_secret: str = field(default_factory=lambda: os.environ.get("ACR_SESSION_SECRET", ""))
    secure_cookies: bool = field(default_factory=lambda: _bool(os.environ.get("ACR_SECURE_COOKIES"), False))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "acr.db"


def load() -> Settings:
    s = Settings()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    return s
