"""Declarative base and portable column types.

Postgres is the deployment target; the `with_variant` fallbacks keep the models
usable under SQLite for fast unit tests without a container.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import ARRAY, BigInteger, DateTime, Integer, String, func
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID as PGUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from sqlalchemy.types import JSON

class GUID(TypeDecorator):
    """UUID everywhere: native on PostgreSQL, CHAR(36) elsewhere.

    A plain `with_variant(String(36))` is not enough — SQLite's driver cannot bind
    a `uuid.UUID` object, so the conversion has to happen in the type itself.
    """

    impl = String(36)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(PGUUID(as_uuid=True))
        return dialect.type_descriptor(String(36))

    def process_bind_param(self, value, dialect):
        if value is None or dialect.name == "postgresql":
            return value
        return str(value)

    def process_result_value(self, value, dialect):
        if value is None or isinstance(value, uuid.UUID):
            return value
        try:
            return uuid.UUID(str(value))
        except (ValueError, AttributeError):
            return value


UUIDType = GUID()
JSONType = JSONB().with_variant(JSON(), "sqlite")
INETType = INET().with_variant(String(45), "sqlite")
StrArrayType = ARRAY(String).with_variant(JSON(), "sqlite")
#: SQLite only autoincrements INTEGER PRIMARY KEY, so BIGSERIAL needs a variant.
BigIntPK = BigInteger().with_variant(Integer(), "sqlite")
class UTCDateTime(TypeDecorator):
    """Always hand back timezone-aware UTC datetimes.

    PostgreSQL returns aware values for TIMESTAMPTZ; SQLite does not. Without this
    every `now - stored` in the codebase would be a latent naive/aware TypeError
    that only shows up under one backend.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect):
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    def process_result_value(self, value: datetime | None, dialect):
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


TS = UTCDateTime()


class Base(DeclarativeBase):
    pass


def pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


def enum_col(py_enum, name: str):
    """Native PG enum keyed on the enum *value* (not the python member name)."""
    from sqlalchemy import Enum as SAEnum

    return SAEnum(py_enum, name=name, native_enum=True, values_callable=lambda e: [m.value for m in e])
