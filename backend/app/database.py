from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

import os

db_url = (
    str(settings.database_url or "").strip()
    or os.environ.get("DATABASE_URL", "").strip()
    or os.environ.get("INTERNAL_DATABASE_URL", "").strip()
    or "sqlite:///./backend/netops.db"
)

# Normalize cloud-provided PostgreSQL connection strings (Render / Heroku / Neon use postgres:// or postgresql://)
if db_url.startswith("postgres://"):
    db_url = "postgresql+psycopg://" + db_url[len("postgres://"):]
elif db_url.startswith("postgresql://") and not db_url.startswith("postgresql+"):
    db_url = "postgresql+psycopg://" + db_url[len("postgresql://"):]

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
