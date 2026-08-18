-- Extensions the schema relies on. Alembic creates the tables; this only makes
-- sure the extensions exist first.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
