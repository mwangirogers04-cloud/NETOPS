import os
import pytest

from backend.app.database import (
    get_redacted_database_target,
    resolve_and_validate_database_url,
)


def test_missing_database_url_fails_in_development(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("INTERNAL_DATABASE_URL", raising=False)
    monkeypatch.setattr("backend.app.database.settings.database_url", "")
    with pytest.raises(RuntimeError, match="DATABASE_URL is required"):
        resolve_and_validate_database_url(raw_url="", app_env="development", allow_test_sqlite=False)


def test_missing_database_url_fails_in_production(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("INTERNAL_DATABASE_URL", raising=False)
    monkeypatch.setattr("backend.app.database.settings.database_url", "")
    with pytest.raises(RuntimeError, match="DATABASE_URL is required"):
        resolve_and_validate_database_url(raw_url="", app_env="production", allow_test_sqlite=False)


def test_sqlite_rejected_in_development_and_production():
    with pytest.raises(RuntimeError, match="SQLite is disabled"):
        resolve_and_validate_database_url(
            raw_url="sqlite:///./backend/netops.db",
            app_env="development",
            allow_test_sqlite=False,
        )
    with pytest.raises(RuntimeError, match="Production environment cannot use SQLite"):
        resolve_and_validate_database_url(
            raw_url="sqlite:///./backend/netops.db",
            app_env="production",
            allow_test_sqlite=True,
        )


def test_production_rejects_local_host_and_dev_db():
    with pytest.raises(RuntimeError, match="local/invalid database host"):
        resolve_and_validate_database_url(
            raw_url="postgresql://user:pass@127.0.0.1:5432/netops",
            app_env="production",
            allow_test_sqlite=False,
        )
    with pytest.raises(RuntimeError, match="development database"):
        resolve_and_validate_database_url(
            raw_url="postgresql://user:pass@dpg-abc123.frankfurt-postgres.render.com/netops_dev",
            app_env="production",
            allow_test_sqlite=False,
        )


def test_development_rejects_render_production_host():
    with pytest.raises(RuntimeError, match="remote/production database"):
        resolve_and_validate_database_url(
            raw_url="postgresql://netops:secret@dpg-abc123-a.frankfurt-postgres.render.com/netops",
            app_env="development",
            allow_test_sqlite=False,
        )


def test_valid_production_render_and_local_dev_urls():
    prod_url = resolve_and_validate_database_url(
        raw_url="postgres://netops:secret@dpg-abc123-a.frankfurt-postgres.render.com/netops",
        app_env="production",
        allow_test_sqlite=False,
    )
    assert prod_url.startswith("postgresql+psycopg://")

    dev_url = resolve_and_validate_database_url(
        raw_url="postgresql://netops_dev_user:secret@127.0.0.1:5432/netops_dev",
        app_env="development",
        allow_test_sqlite=False,
    )
    assert dev_url == "postgresql+psycopg://netops_dev_user:secret@127.0.0.1:5432/netops_dev"


def test_redacted_target_never_leaks_credentials():
    redacted = get_redacted_database_target(
        "postgresql+psycopg://secret_user:SuperSecretPass123!@127.0.0.1:5432/netops_dev"
    )
    assert "secret_user" not in redacted
    assert "SuperSecretPass123!" not in redacted
    assert redacted == "postgresql+psycopg://127.0.0.1:5432/netops_dev"


def test_cloud_sync_no_hardcoded_password_and_dev_prod_guard(monkeypatch):
    from agent import cloud_sync

    monkeypatch.delenv("LOCAL_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert cloud_sync._get_local_postgres_dsn() == ""

    monkeypatch.setenv("NETOPS_ENV", "development")
    monkeypatch.delenv("NETOPS_ALLOW_PROD_UPLOAD", raising=False)
    with pytest.raises(RuntimeError, match="Refusing to send development telemetry to production"):
        cloud_sync._validate_agent_target("https://api.netops.co.ke")

    # Local dev target passes cleanly
    cloud_sync._validate_agent_target("http://localhost:8000")
