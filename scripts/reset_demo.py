"""Reset the demo data so the scenario can be run again from a clean state.

Deletes observational and analytical data. Deliberately does NOT delete users or
the audit log: the audit trail is append-only by design, and wiping it to make a
demo look tidy would defeat its purpose.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

# Ordered child-first so foreign keys are satisfied without relying on cascades.
TABLES = [
    "incident_events", "recommendations", "reports", "ai_analysis", "alerts",
    "threat_detections", "security_signals", "url_features", "url_scans",
    "anomalies", "incidents", "network_events", "traffic_statistics",
    "device_observations", "devices",
]

PRESERVED = ["users", "refresh_tokens", "audit_logs", "scoring_config", "tool_config"]


async def reset(database_url: str, yes: bool) -> int:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    if not yes:
        print("This deletes all scans, devices, incidents, alerts and reports.")
        print(f"Preserved: {', '.join(PRESERVED)}")
        if input("Type 'reset' to continue: ").strip() != "reset":
            print("aborted")
            return 1

    engine = create_async_engine(database_url)
    deleted: dict[str, int] = {}
    async with engine.begin() as conn:
        for table in TABLES:
            try:
                result = await conn.execute(text(f"DELETE FROM {table}"))
                if result.rowcount:
                    deleted[table] = result.rowcount
            except Exception as exc:  # a table may not exist on a fresh install
                print(f"  skipped {table}: {type(exc).__name__}")
    await engine.dispose()

    for table, count in deleted.items():
        print(f"  {table:<24} {count} row(s) removed")
    print(f"\nreset complete; {sum(deleted.values())} rows removed, audit log preserved")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    parser.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    args = parser.parse_args()
    if not args.database_url:
        print("DATABASE_URL is required (env var or --database-url)", file=sys.stderr)
        return 2
    return asyncio.run(reset(args.database_url, args.yes))


if __name__ == "__main__":
    raise SystemExit(main())
