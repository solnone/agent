#!/usr/bin/env python3
"""Cross-platform End-to-End Course Walkthrough Demo Script.

Exercises Role 1 (LINE Simulator & AI Clarification), Role 2 (Temporal Workflow
status when enabled), Role 3 (Eligibility, Idempotency & Hash-Chained Audit Log
verification), and Role 4 (RBAC Approvals & /ops).

Compatible with Windows, macOS, and Linux using Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import sys
import time
from typing import Any, Sequence
import urllib.error
import urllib.request
import uuid

DEFAULT_BASE_URL = "http://localhost:3000"
TEMPORAL_UI_URL = "http://localhost:8080"
DEFAULT_TIMEOUT_SECONDS = 30

WORKFLOW_POLL_ATTEMPTS = 15
WORKFLOW_POLL_INTERVAL_SECONDS = 0.2

DEMO_CUSTOMER_LINE_ID = "U-DEMO-CUSTOMER"
DEMO_INITIAL_MESSAGE = "不好意思，這筆訂單還能退款嗎？"
DEMO_FOLLOWUP_MESSAGE = "訂單編號 ORD-2026-001，已經出貨但想取消退款"
DEMO_ORDER_NUMBERS = ("ORD-2026-001", "ORD-2026-002", "ORD-2026-003")

ANSI_GREEN = "32"
ANSI_YELLOW = "33"
ANSI_CYAN = "36"


@dataclass(frozen=True)
class Credentials:
    email: str
    password: str


REVIEWER_CREDS = Credentials("reviewer@example.com", "Reviewer123!")
AUDITOR_CREDS = Credentials("auditor@example.com", "Auditor123!")
FINANCE_CREDS = Credentials("finance@example.com", "Finance123!")


@dataclass(frozen=True)
class DemoConfig:
    base_url: str
    approve_pending_task: bool


class ApiError(RuntimeError):
    """Raised when an HTTP API call fails."""


class ApiClient:
    """Minimal JSON HTTP client backed by urllib."""

    def __init__(self, base_url: str, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request_json(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        """Send an HTTP JSON request and return the decoded JSON response."""
        uri = f"{self.base_url}{path}"
        req_headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        }
        if headers:
            req_headers.update(headers)

        data = (
            json.dumps(body, ensure_ascii=False).encode("utf-8")
            if body is not None
            else None
        )
        request = urllib.request.Request(
            uri, data=data, headers=req_headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise ApiError(
                f"{method} {uri} failed with HTTP {exc.code}: {detail}"
            ) from exc

    def get(self, path: str, *, headers: dict[str, str] | None = None) -> Any:
        return self.request_json("GET", path, headers=headers)

    def post(
        self,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        return self.request_json("POST", path, body=body, headers=headers)

    def login(self, creds: Credentials) -> str:
        """Authenticate and return the JWT access token."""
        resp = self.post(
            "/api/v1/auth/login",
            body={"email": creds.email, "password": creds.password},
        )
        return str(resp["access_token"])


def bearer_headers(token: str, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", **extra}


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _color(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def print_section(title: str) -> None:
    print(_color(f"\n=== {title} ===", ANSI_CYAN))


def configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")


def parse_args(argv: Sequence[str] | None = None) -> DemoConfig:
    parser = argparse.ArgumentParser(
        description="End-to-End Demo Script for the AI Agent Refund System."
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"API server base URL (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--approve-pending-task",
        action="store_true",
        help="Automatically approve the first pending/escalated approval task",
    )
    args = parser.parse_args(argv)
    return DemoConfig(
        base_url=args.base_url.rstrip("/"),
        approve_pending_task=bool(args.approve_pending_task),
    )


def run_health_probes(client: ApiClient) -> None:
    print_section("[00-05] Health & Readiness Probes")
    health = client.get("/healthz")
    ready = client.get("/readyz")
    print(f"Health: {health['status']} ({health['service']}) | Ready: {ready['status']}")


def run_line_ingress_demo(client: ApiClient) -> str:
    print_section("[05-15] Role 1 Ingress: LINE Simulator + Event Deduplication")
    initial_payload = {
        "customer_line_id": DEMO_CUSTOMER_LINE_ID,
        "text": DEMO_INITIAL_MESSAGE,
        "event_id": f"demo-evt-{uuid.uuid4().hex[:8]}",
    }
    print(f"LINE Simulator Payload: {initial_payload}")
    first = client.post("/dev/line-simulator/send", body=initial_payload)
    duplicate = client.post("/dev/line-simulator/send", body=initial_payload)
    print(
        f"1st LINE Dispatch -> Workflow: {first['workflow_id']} "
        f"| Deduplicated: {first['deduplicated']}"
    )
    print(
        f"2nd Same EventId  -> Workflow: {duplicate['workflow_id']} "
        f"| Deduplicated: {duplicate['deduplicated']}"
    )

    followup_payload = {
        "customer_line_id": DEMO_CUSTOMER_LINE_ID,
        "text": DEMO_FOLLOWUP_MESSAGE,
    }
    print(f"LINE Simulator Payload: {followup_payload}")
    follow_up = client.post("/dev/line-simulator/send", body=followup_payload)
    print(
        f"Follow-up Dispatch -> Workflow: {follow_up['workflow_id']} "
        f"| EventId: {follow_up['event_id']}"
    )
    return str(follow_up["workflow_id"])


def run_eligibility_demo(client: ApiClient, reviewer_token: str) -> None:
    print_section("[27-37] Role 3: AuthN + Order Lookup + Deterministic Eligibility")
    headers = bearer_headers(reviewer_token)
    for order_no in DEMO_ORDER_NUMBERS:
        order = client.get(f"/api/v1/orders/{order_no}", headers=headers)
        remaining = order["remaining_refundable_minor"]
        requested_minor = remaining if remaining > 0 else order["amount_minor"]
        eligibility = client.post(
            f"/api/v1/orders/{order_no}/eligibility",
            headers=headers,
            body={"requested_minor": requested_minor, "currency": order["currency"]},
        )
        role_label = eligibility.get("required_role") or "-"
        print(
            f"Order {order['order_no']} | Status={order['status']} | "
            f"Amount={order['amount_minor']} {order['currency']} | "
            f"Decision={eligibility['decision']} | Risk={eligibility['risk_level']} | "
            f"Role={role_label}"
        )


def poll_workflow_status(
    client: ApiClient,
    workflow_id: str,
    headers: dict[str, str],
) -> dict[str, Any] | None:
    status: dict[str, Any] | None = None
    for _ in range(WORKFLOW_POLL_ATTEMPTS):
        try:
            status = client.get(
                f"/api/v1/workflows/{workflow_id}/status",
                headers=headers,
            )
        except (ApiError, OSError):
            return None
        if status and status.get("phase") != "ANALYZING":
            return status
        time.sleep(WORKFLOW_POLL_INTERVAL_SECONDS)
    return status


def approve_task_idempotently(
    client: ApiClient,
    task: dict[str, Any],
    reviewer_token: str,
) -> None:
    approver_token = (
        client.login(FINANCE_CREDS)
        if task.get("required_role") == "FINANCE_APPROVER"
        else reviewer_token
    )
    task_id = task["id"]
    headers = bearer_headers(
        approver_token,
        **{"Idempotency-Key": f"demo-approve-{task_id}"},
    )
    decision_body = {"decision": "APPROVE", "note": "Approved via demo_e2e.py"}
    decision_path = f"/api/v1/approvals/{task_id}/decision"

    decided = client.post(decision_path, headers=headers, body=decision_body)
    replayed = client.post(decision_path, headers=headers, body=decision_body)
    print(
        f"Approved Task {decided['id']} -> Status: {decided['status']} "
        f"(Idempotent Replay: {replayed['status']})"
    )


def run_workflow_and_approvals_demo(
    client: ApiClient,
    workflow_id: str,
    reviewer_token: str,
    approve_pending_task: bool,
) -> None:
    print_section("[15-27 & 37-45] Role 2 & Role 4: Workflow Status & Approval Queue")
    headers = bearer_headers(reviewer_token)
    wf_status = poll_workflow_status(client, workflow_id, headers)
    if wf_status is not None:
        print(
            f"Temporal Workflow Status -> Phase: {wf_status.get('phase')} | "
            f"Order: {wf_status.get('order_no')} | "
            f"TaskId: {wf_status.get('approval_task_id')}"
        )
    else:
        print(
            _color(
                "Temporal status unavailable "
                "(TEMPORAL_ENABLED=false or workflow not yet started).",
                ANSI_YELLOW,
            )
        )

    approvals = client.get("/api/v1/approvals", headers=headers) or []
    if not isinstance(approvals, list):
        approvals = [approvals]
    print(f"Pending / Escalated Approval Tasks: {len(approvals)}")

    if approve_pending_task and approvals:
        approve_task_idempotently(client, approvals[0], reviewer_token)


def run_audit_verification_demo(client: ApiClient, auditor_token: str) -> None:
    print_section("[45-55] Audit Hash-Chain Cryptographic Verification")
    verify = client.get(
        "/api/v1/audit-logs/verify",
        headers=bearer_headers(auditor_token),
    )
    print(
        f"Audit Chain Valid: {verify['valid']} | "
        f"Verified Entries: {verify['checked_entries']}"
    )


def print_helpful_consoles(base_url: str) -> None:
    print(_color("\n=== Helpful Demo Consoles ===", ANSI_GREEN))
    print(f"  - Human Approval & LINE Simulator UI : {base_url}/ops")
    print(f"  - OpenAPI / Swagger UI               : {base_url}/swagger-ui")
    print(f"  - Temporal Web UI (when running)     : {TEMPORAL_UI_URL}")


def main(argv: Sequence[str] | None = None) -> int:
    configure_stdout()
    config = parse_args(argv)
    client = ApiClient(config.base_url)

    run_health_probes(client)
    workflow_id = run_line_ingress_demo(client)

    reviewer_token = client.login(REVIEWER_CREDS)
    auditor_token = client.login(AUDITOR_CREDS)

    run_eligibility_demo(client, reviewer_token)
    run_workflow_and_approvals_demo(
        client,
        workflow_id,
        reviewer_token,
        config.approve_pending_task,
    )
    run_audit_verification_demo(client, auditor_token)
    print_helpful_consoles(client.base_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
