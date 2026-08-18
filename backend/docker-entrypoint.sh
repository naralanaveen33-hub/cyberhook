#!/bin/sh
# Migrations run before the first request is ever served.
set -e

echo "{\"level\":\"INFO\",\"message\":\"waiting for database\"}"
python - <<'PY'
import asyncio, os, sys, time
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text

url = os.environ.get("DATABASE_URL", "")
deadline = time.time() + 60

async def wait():
    while time.time() < deadline:
        try:
            engine = create_async_engine(url)
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            await engine.dispose()
            return
        except Exception as exc:
            print(f'{{"level":"INFO","message":"database not ready: {type(exc).__name__}"}}')
            await asyncio.sleep(2)
    print('{"level":"ERROR","message":"database did not become ready"}', file=sys.stderr)
    sys.exit(1)

asyncio.run(wait())
PY

echo '{"level":"INFO","message":"running migrations"}'
alembic upgrade head

echo '{"level":"INFO","message":"starting api"}'
exec "$@"
