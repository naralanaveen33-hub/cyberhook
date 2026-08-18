"""The controlled demo scenario, start to finish.

Runs against a live CyberSentinel stack and drives the full chain:

  1. a suspicious link is scanned and lands in the gateway
  2. the operator chooses BACK, and the decision is audited
  3. an unrecognised device appears on the authorized lab network
  4. a device with an established baseline shows an anomalous egress spike
     to a destination never seen on this network before
  5. correlation groups those as potentially related and raises one incident
  6. an alert is delivered
  7. the agent narrates the chain from stored evidence
  8. an incident report is produced with its evidence appendix

Everything is synthetic. No real network is observed and no real host is contacted.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "network-monitor" / "fixtures" / "demo_scenario.json"

BOLD, DIM, GREEN, YELLOW, RED, RESET = (
    "\033[1m", "\033[2m", "\033[32m", "\033[33m", "\033[31m", "\033[0m"
)


def step(n: int, title: str) -> None:
    print(f"\n{BOLD}[{n}] {title}{RESET}")


def ok(msg: str) -> None:
    print(f"    {GREEN}✓{RESET} {msg}")


def note(msg: str) -> None:
    print(f"    {DIM}{msg}{RESET}")


def warn(msg: str) -> None:
    print(f"    {YELLOW}!{RESET} {msg}")


def band_colour(band: str) -> str:
    return {"CRITICAL": RED, "HIGH": YELLOW, "MEDIUM": YELLOW, "LOW": GREEN}.get(band, DIM)


class Demo:
    def __init__(self, base: str, email: str, password: str, service_token: str,
                 decoy: str, timeout: float = 300.0) -> None:
        self.timeout = timeout
        self.base = base.rstrip("/")
        self.email = email
        self.password = password
        self.service_token = service_token
        self.decoy = decoy.rstrip("/")
        self.headers: dict[str, str] = {}

    async def run(self) -> int:
        # Generous: an LLM-backed investigation with tool calls can take minutes on
        # a slow or busy model, and timing out mid-demo tells you nothing useful.
        async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as http:
            self.http = http
            if not await self.wait_for_backend():
                return 1
            await self.sign_in()
            scan_id = await self.scan_suspicious_link()
            await self.gateway_decision(scan_id)
            await self.replay_network_capture()
            incident = await self.show_incident()
            await self.show_alerts()
            if incident:
                await self.investigate(incident)
                await self.generate_report(incident)
            await self.summary()
        return 0

    async def wait_for_backend(self) -> bool:
        step(0, "Waiting for the backend")
        for _ in range(30):
            try:
                res = await self.http.get(f"{self.base}/health")
                if res.status_code == 200:
                    ok(f"backend healthy ({res.json()['service']} {res.json()['version']})")
                    return True
            except httpx.HTTPError:
                pass
            await asyncio.sleep(2)
        print(f"{RED}backend did not become healthy at {self.base}{RESET}", file=sys.stderr)
        return False

    async def sign_in(self) -> None:
        step(1, "Signing in")
        res = await self.http.post(f"{self.base}/api/v1/auth/login",
                                   json={"email": self.email, "password": self.password})
        if res.status_code != 200:
            reg = await self.http.post(f"{self.base}/api/v1/auth/register", json={
                "email": self.email, "username": self.email.split("@")[0],
                "password": self.password,
            })
            if reg.status_code != 201:
                raise SystemExit(f"cannot sign in or register: {reg.text[:200]}")
            res = reg
        body = res.json()
        self.headers = {"Authorization": f"Bearer {body['access_token']}"}
        role = body["user"]["role"]
        ok(f"signed in as {body['user']['username']} ({role})")
        if role == "viewer":
            # Stop here rather than walking into a wall of 403s three steps later.
            warn("this account is a viewer; scanning, investigation and reporting need analyst+")
            warn("seed an admin instead of self-registering:")
            note("  BOOTSTRAP_ADMIN_EMAIL=admin@example.com")
            note("  BOOTSTRAP_ADMIN_PASSWORD=<strong password>")
            note("then restart the backend and rerun this script with those credentials.")
            raise SystemExit(2)

    async def scan_suspicious_link(self) -> str | None:
        step(2, "Scanning a suspicious link")
        target = f"{self.decoy}/redirect"
        note(f"target: {target} (synthetic decoy on loopback)")
        res = await self.http.post(f"{self.base}/api/v1/scans", headers=self.headers,
                                   json={"url": target, "context": "demo"})
        if res.status_code == 422:
            warn(f"scan refused by policy: {res.json().get('detail')}")
            warn("the demo needs ALLOW_PRIVATE_SCAN_TARGETS=true to scan the loopback decoy")
            return None
        if res.status_code != 201:
            warn(f"scan failed: {res.status_code} {res.text[:200]}")
            return None

        body = res.json()
        risk = body["risk"]
        colour = band_colour(risk["band"])
        score = "—" if risk["score"] is None else f"{risk['score']}/100"
        ok(f"verdict {colour}{risk['band']}{RESET} {score} "
           f"(confidence {risk['confidence']:.2f}, coverage {risk['evidence_coverage']:.2f})")
        for signal in body["top_signals"][:5]:
            note(f"+{signal['contribution']:5.1f}  {signal['code']}  "
                 f"observed={signal['observed_value']}")
        for category in body["categories"]:
            note(f"classified: possible {category['category']} "
                 f"(confidence {category['confidence']:.2f})")
        if body["unavailable"]:
            note(f"not verified: {', '.join(body['unavailable'][:4])}")
        note("the score above came from the deterministic engine, before any AI was consulted")
        if risk["band"] in ("MEDIUM", "LOW", "UNKNOWN"):
            note("the decoy is a raw loopback address, so WHOIS, DNS, reputation and TLS have")
            note("nothing to say about it. The band reflects that missing evidence honestly")
            note("rather than inflating a verdict the data does not support.")
        return body["scan_id"]

    async def gateway_decision(self, scan_id: str | None) -> None:
        step(3, "The gateway interstitial")
        target = f"{self.decoy}/redirect"
        res = await self.http.get(f"{self.base}/api/v1/gateway",
                                  params={"u": target})
        if res.status_code != 200:
            warn(f"gateway unavailable: {res.status_code} {res.text[:160]}")
            return
        gate = res.json()
        colour = band_colour(gate["risk"]["band"])
        ok(f"{colour}{gate['policy']['headline']}{RESET}")
        note(f"primary action: {gate['policy']['primary']}, "
             f"confirmation: {gate['policy']['confirm']}")

        decision = await self.http.post(f"{self.base}/api/v1/gateway/decision", json={
            "scan_id": gate["scan_id"], "action": "BACK", "token": gate["token"],
        })
        if decision.status_code == 200:
            ok("operator chose BACK — decision recorded in the audit log")
            note(f"destination withheld: {decision.json()['destination']}")

    async def replay_network_capture(self) -> None:
        step(4, "Replaying the authorized-network capture")
        if not FIXTURE.exists():
            warn(f"fixture missing: {FIXTURE}")
            return
        data = json.loads(FIXTURE.read_text())
        batches = data["batches"]
        note(data["description"])

        last = datetime.fromisoformat(batches[-1]["collected_at"].replace("Z", "+00:00"))
        offset = datetime.now(timezone.utc) - last

        def shift(value: str) -> str:
            return (datetime.fromisoformat(value.replace("Z", "+00:00")) + offset).isoformat()

        headers = {"X-Service-Token": self.service_token}
        sent = 0
        for batch in batches:
            payload = json.loads(json.dumps(batch))
            payload["batch_id"] = str(uuid.uuid4())
            payload["collected_at"] = shift(payload["collected_at"])
            for event in payload.get("events", []):
                event["occurred_at"] = shift(event["occurred_at"])
            for bucket in payload.get("traffic", []):
                bucket["bucket_start"] = shift(bucket["bucket_start"])

            res = await self.http.post(f"{self.base}/api/v1/internal/observations",
                                       json=payload, headers=headers)
            if res.status_code == 403:
                warn(f"batch refused: {res.json().get('detail')}")
                warn("set AUTHORIZED_CIDRS=192.168.50.0/24 on the backend for this demo")
                return
            if res.status_code != 202:
                warn(f"ingest failed: {res.status_code} {res.text[:160]}")
                return
            sent += 1
        ok(f"{sent} batches ingested (7 days of baseline, then the event of interest)")

        await asyncio.sleep(2)
        devices = (await self.http.get(f"{self.base}/api/v1/devices",
                                       headers=self.headers)).json()
        for device in devices:
            label = device["hostname"] or f"{device['vendor']}-{device['mac_hash'][:6]}"
            colour = band_colour(device["risk_band"])
            score = "—" if device["risk_band"] == "UNKNOWN" else device["risk_score"]
            flag = "" if device["is_authorized"] else "  [not recognised]"
            note(f"{label:<28} {colour}{device['risk_band']:<8}{RESET} {score}{flag}")

        newcomer = next((d for d in devices if d["hostname"] is None), None)
        if newcomer:
            ok("an unrecognised device appeared on the network")
            note("its band is UNKNOWN: with no traffic history, no honest assessment is possible")

    async def show_incident(self) -> dict | None:
        step(5, "Correlation and incidents")
        incidents = (await self.http.get(f"{self.base}/api/v1/incidents",
                                         headers=self.headers)).json()
        if not incidents:
            warn("no incident was raised")
            return None
        incident = incidents[0]
        colour = band_colour(incident["severity"])
        ok(f"{incident['reference']}  {colour}{incident['severity']}{RESET}  {incident['title']}")
        note(f"rule {incident['correlation_rule']}, "
             f"score {incident['risk_score']}, confidence {incident['confidence']:.2f}")

        chain = (await self.http.get(
            f"{self.base}/api/v1/incidents/{incident['id']}/events",
            headers=self.headers)).json()
        print(f"    {DIM}{chain['disclaimer']}{RESET}")
        for item in chain["items"]:
            note(f"#{item['sequence_no']} {item['occurred_at'][11:19]}  "
                 f"{item['source_type']:<20} basis={item['relation_basis']:<16} "
                 f"link={item['relation_score']:.2f}")
            note(f"     {item['summary']}")
        return incident

    async def show_alerts(self) -> None:
        step(6, "Alerts")
        alerts = (await self.http.get(f"{self.base}/api/v1/alerts?status=NEW",
                                      headers=self.headers)).json()
        if not alerts:
            warn("no alerts raised")
            return
        ok(f"{len(alerts)} alert(s) delivered to the dashboard in real time")
        for alert in alerts[:5]:
            colour = band_colour(alert["severity"])
            note(f"{colour}{alert['severity']:<9}{RESET} {alert['title']}")

    async def investigate(self, incident: dict) -> None:
        step(7, "AI investigation")
        try:
            res = await self.http.post(
                f"{self.base}/api/v1/ai/investigate", headers=self.headers,
                json={"subject_type": "incident", "subject_id": incident["id"]})
        except httpx.HTTPError as exc:
            warn(f"investigation did not return in time ({type(exc).__name__})")
            note("the incident above stands regardless; the narrative is an enrichment")
            return
        if res.status_code != 201:
            warn(f"investigation unavailable: {res.status_code} {res.text[:160]}")
            return
        analysis = res.json()

        if analysis["is_fallback"]:
            warn("AI layer unavailable — showing the deterministic summary instead")
            note("this is the designed degradation: the verdict never depends on the model")
        else:
            ok(f"narrative generated and grounded against stored evidence "
               f"({analysis['model_name']})")

        print(f"\n    {BOLD}Simple explanation{RESET}")
        for line in _wrap(analysis["simple_explanation"]):
            print(f"    {line}")
        print(f"\n    {BOLD}Technical details{RESET}")
        for line in analysis["technical_details"].splitlines():
            print(f"    {DIM}{line}{RESET}")
        note(f"\n    evidence cited: {len(analysis['evidence_refs'])} record(s); "
             f"uncertainty: {analysis['uncertainty_level']}; "
             f"grounding: {'passed' if analysis['grounding_passed'] else 'not passed'}")

    async def generate_report(self, incident: dict) -> None:
        step(8, "Incident report")
        res = await self.http.post(
            f"{self.base}/api/v1/incidents/{incident['id']}/report",
            headers=self.headers, params={"format": "md"})
        if res.status_code != 202:
            warn(f"report failed: {res.status_code} {res.text[:160]}")
            return
        report_id = res.json()["report_id"]
        detail = (await self.http.get(f"{self.base}/api/v1/reports/{report_id}",
                                      headers=self.headers)).json()
        ok(f"report {detail['status']}, {detail['file_bytes']} bytes, "
           f"{len(detail['evidence_refs'])} evidence record(s) cited")
        note(f"download: {self.base}/api/v1/reports/{report_id}/download?format=html")

    async def summary(self) -> None:
        print(f"\n{BOLD}Demo complete.{RESET}")
        print(f"{DIM}Every number shown came from the deterministic scoring and correlation")
        print("engines. The AI layer only interpreted evidence that already existed in the")
        print(f"database, and cited it. No real network was observed.{RESET}")


def _wrap(text: str, width: int = 88) -> list[str]:
    import textwrap

    return textwrap.wrap(text, width=width) or [""]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="http://localhost:8000")
    parser.add_argument("--email", default="admin@example.com")
    parser.add_argument("--password", default="Demo-Passw0rd!2026")
    parser.add_argument("--service-token", default="change-me-service-token")
    parser.add_argument("--decoy", default="http://127.0.0.1:8099")
    parser.add_argument("--timeout", type=float, default=300.0,
                        help="HTTP timeout in seconds; raise it for slow models")
    args = parser.parse_args()

    return asyncio.run(Demo(args.base, args.email, args.password,
                            args.service_token, args.decoy, args.timeout).run())


if __name__ == "__main__":
    raise SystemExit(main())
