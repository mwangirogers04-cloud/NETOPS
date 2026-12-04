import os
import sys
from urllib.parse import urlparse

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

_LOCAL_DB_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "db", "postgres", "host.docker.internal"}


def _is_test_runtime(app_env: str) -> bool:
    env_lower = (app_env or "").strip().lower()
    if env_lower in ("test", "testing"):
        return True
    if os.environ.get("ALLOW_SQLITE_FOR_TESTS", "").strip().lower() in ("1", "true", "yes"):
        return True
    if "pytest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
        return True
    return False


def get_redacted_database_target(url: str) -> str:
    """Return a safe, credential-free summary of a database URL for logs."""
    if not url:
        return "<unset>"
    if url.startswith("sqlite"):
        return url
    parsed = urlparse(url)
    host = parsed.hostname or "<unknown-host>"
    port = f":{parsed.port}" if parsed.port else ""
    db_name = (parsed.path or "").lstrip("/") or "<unknown-db>"
    return f"{parsed.scheme}://{host}{port}/{db_name}"


def resolve_and_validate_database_url(
    raw_url: str | None = None,
    app_env: str | None = None,
    *,
    allow_test_sqlite: bool | None = None,
) -> str:
    """
    Resolve and strictly validate the database URL against APP_ENV.
    Prevents silent SQLite fallbacks and cross-environment (dev <-> prod) database access.
    """
    effective_env = (app_env if app_env is not None else os.environ.get("APP_ENV") or settings.app_env or "development").strip().lower()
    is_prod = effective_env in ("production", "prod")
    is_dev = effective_env in ("development", "dev")
    is_test = _is_test_runtime(effective_env) if allow_test_sqlite is None else bool(allow_test_sqlite)

    resolved = (
        (raw_url if raw_url is not None else "").strip()
        or str(settings.database_url or "").strip()
        or os.environ.get("DATABASE_URL", "").strip()
        or os.environ.get("INTERNAL_DATABASE_URL", "").strip()
    )

    # During pytest/test execution, allow isolated in-memory SQLite if no DB URL was explicitly provided
    if not resolved:
        if is_test and not is_prod:
            return "sqlite:///:memory:"
        raise RuntimeError(
            f"[NETOPS-DB] DATABASE_URL is required for APP_ENV='{effective_env}'. "
            "Silent fallback to local SQLite is disabled. "
            "For local development, configure DATABASE_URL pointing to local PostgreSQL 'netops_dev' in .env. "
            "For production, configure DATABASE_URL in the Render dashboard."
        )

    # Normalize cloud-provided PostgreSQL connection strings (Render / Heroku / Neon use postgres:// or postgresql://)
    if resolved.startswith("postgres://"):
        resolved = "postgresql+psycopg://" + resolved[len("postgres://"):]
    elif resolved.startswith("postgresql://") and not resolved.startswith("postgresql+"):
        resolved = "postgresql+psycopg://" + resolved[len("postgresql://"):]

    if resolved.startswith("sqlite"):
        if is_prod:
            raise RuntimeError(
                "[NETOPS-DB] Production environment cannot use SQLite. "
                "Configure Render PostgreSQL via DATABASE_URL."
            )
        if not is_test:
            raise RuntimeError(
                f"[NETOPS-DB] SQLite is disabled for APP_ENV='{effective_env}'. "
                "Configure local PostgreSQL 'netops_dev' via DATABASE_URL in .env."
            )
        return resolved

    parsed = urlparse(resolved)
    host = (parsed.hostname or "").strip().lower()
    db_name = (parsed.path or "").lstrip("/").strip().lower()

    is_render_or_cloud_host = (
        "render.com" in host
        or host.startswith("dpg-")
        or "neon.tech" in host
        or "supabase.co" in host
        or "amazonaws.com" in host
    )
    is_local_host = host in _LOCAL_DB_HOSTS

    if is_prod:
        if is_local_host or not host:
            raise RuntimeError(
                f"[NETOPS-DB] Refusing to start production against local/invalid database host ({get_redacted_database_target(resolved)})."
            )
        if db_name == "netops_dev" or db_name.endswith("_dev"):
            raise RuntimeError(
                f"[NETOPS-DB] Refusing to start production against development database ({get_redacted_database_target(resolved)})."
            )
    elif is_dev:
        if is_render_or_cloud_host or (host and not is_local_host):
            raise RuntimeError(
                f"[NETOPS-DB] Refusing to connect development environment to remote/production database ({get_redacted_database_target(resolved)}). "
                "Use local PostgreSQL 'netops_dev' for development."
            )

    return resolved


db_url = resolve_and_validate_database_url()
DATABASE_TARGET = get_redacted_database_target(db_url)

if db_url.startswith("sqlite"):
    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False},
        pool_pre_ping=True,
    )
else:
    # PostgreSQL with psycopg (psycopg3):
    # Pool sizes are env-configurable (DB_POOL_SIZE / DB_MAX_OVERFLOW). Defaults are small
    # because Render's free/starter Postgres allows only a limited number of connections.
    # pool_pre_ping=True ensures dead connections are dropped before checkout
    # pool_recycle=300 refreshes pooled connections every 5 minutes to avoid stale sockets
    engine_kwargs = {
        "pool_pre_ping": True,
        "pool_size": int(os.environ.get("DB_POOL_SIZE", "10")),
        "max_overflow": int(os.environ.get("DB_MAX_OVERFLOW", "5")),
        "pool_recycle": 300,
        "pool_timeout": 10,
    }

    connect_args: dict = {"connect_timeout": 10}
    # Only pass server-side statement options if not running on external managed pooler
    if "pooler" not in db_url and "pgbouncer" not in db_url:
        connect_args["options"] = "-c idle_in_transaction_session_timeout=20000 -c statement_timeout=15000"
    engine_kwargs["connect_args"] = connect_args

    engine = create_engine(db_url, **engine_kwargs)


@event.listens_for(engine, "reset")
def on_pool_reset(dbapi_connection, connection_record, reset_state=None):
    """
    Ensure every connection returned to the pool is rolled back cleanly at the DBAPI level.
    This guarantees psycopg/psycopg2 never enters an 'invalid transaction' state or holds
    uncommitted locks across pool checkouts.
    """
    if dbapi_connection is not None:
        try:
            dbapi_connection.rollback()
        except Exception:
            pass

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    pass


def validate_database_connection() -> str:
    """Verify database connectivity at startup and return redacted target info."""
    with engine.connect() as conn:
        if db_url.startswith("sqlite"):
            conn.execute(text("SELECT 1"))
        else:
            row = conn.execute(text("SELECT current_database()")).scalar()
            effective_env = (os.environ.get("APP_ENV") or settings.app_env or "development").strip().lower()
            if effective_env in ("production", "prod") and str(row or "").lower() == "netops_dev":
                raise RuntimeError("[NETOPS-DB] Production connected to development database 'netops_dev'!")
    return DATABASE_TARGET


def get_db():
    db = SessionLocal()
    try:
        yield db
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            # Cleanly roll back any open transaction (including read-only queries) before closing
            if db.in_transaction():
                db.rollback()
        except Exception:
            pass
        try:
            db.close()
        except Exception:
            pass
