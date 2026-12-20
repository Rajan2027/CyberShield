from logging.config import fileConfig
import os
os.environ.setdefault("CYBERSHIELD_AUTO_CREATE_SCHEMA", "0")
from alembic import context
from sqlalchemy import engine_from_config, pool
from backend.control_plane.identity import Base
# Register every table model before Alembic inspects target metadata. A module that is not
# imported here is invisible to `alembic check`, which then reports its tables as removed.
import backend.control_plane.account_links  # noqa: F401
import backend.control_plane.agents  # noqa: F401
import backend.control_plane.audit_chain  # noqa: F401
import backend.control_plane.learning  # noqa: F401
import backend.control_plane.totp  # noqa: F401
import backend.network_scanner.models  # noqa: F401
import backend.stego_forensics.models  # noqa: F401

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)
from backend.control_plane.identity import resolve_database_url  # anchors relative SQLite paths (DB-03)
url = resolve_database_url(os.getenv("CYBERSHIELD_DATABASE_URL") or config.get_main_option("sqlalchemy.url") or "")
config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline():
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"}, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connectable = engine_from_config(dict(config.get_section(config.config_ini_section) or {}), prefix="sqlalchemy.",
                                     poolclass=pool.NullPool, future=True)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
