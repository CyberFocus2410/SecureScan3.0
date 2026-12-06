import sys
from pathlib import Path
from logging.config import fileConfig
from sqlalchemy import engine_from_config, event, pool
from alembic import context

# Add backend directory to sys.path
backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from app.core.config import settings
from app.core.db import Base, db_url
import app.models  # register models

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    raise RuntimeError("Offline migrations are unsupported. Use online Alembic with a live database for data checks.")


def run_migrations_online() -> None:
    configuration = config.get_section(config.config_ini_section) or {}
    chosen_url = config.get_main_option("sqlalchemy.url") or db_url
    configuration["sqlalchemy.url"] = chosen_url
    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    sqlite = connectable.dialect.name == "sqlite"
    if sqlite:
        @event.listens_for(connectable, "connect")
        def disable_legacy_transaction_control(dbapi_connection, connection_record):
            dbapi_connection.isolation_level = None

        @event.listens_for(connectable, "begin")
        def begin_sqlite_migration(connection):
            connection.exec_driver_sql("BEGIN IMMEDIATE")

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            transactional_ddl=True if sqlite else None,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

