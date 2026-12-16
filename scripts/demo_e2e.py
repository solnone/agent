#!/usr/bin/env python3
"""Cross-platform End-to-End Course Walkthrough Demo Script.

Exercises Role 1 (LINE Simulator & AI Clarification), Role 2 (Temporal Workflow
status when enabled), Role 3 (Eligibility, Idempotency & Hash-Chained Audit Log
verification), and Role 4 (RBAC Approvals & /ops).

Compatible with Windows, macOS, and Linux using Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _color(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def print_section(title: str) -> None:
    print(_color(f"\n=== {title} ===", "36"))


def invoke_api_json(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    """Send an HTTP JSON request and return the decoded JSON response."""
    uri = f"{base_url.rstrip('/')}{path}"
    req_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)

    data: bytes | None = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")

    request = urllib.request.Request(uri, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {uri} failed with HTTP {exc.code}: {detail}") from exc


def get_bearer_token(base_url: str, email: str, password: str) -> str:
    """Authenticate and return the JWT access token."""
    resp = invoke_api_json(
        base_url,
        "POST",
        "/api/v1/auth/login",
        body={"email": email, "password": password},
    )
    return str(resp["access_token"])


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="End-to-End Demo Script for the AI Agent Refund System."
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:3000",
        help="API server base URL (default: http://localhost:3000)",
    )
    parser.add_argument(
        "--approve-pending-task",
        action="store_true",
        help="Automatically approve the first pending/escalated approval task",
    )
    args = parser.parse_args()
    base_url: str = args.base_url.rstrip("/")

    print_section("[00-05] Health & Readiness Probes")
    health = invoke_api_json(base_url, "GET", "/healthz")
    ready = invoke_api_json(base_url, "GET", "/readyz")
    print(f"Health: {health['status']} ({health['service']}) | Ready: {ready['status']}")

    print_section("[05-15] Role 1 Ingress: LINE Simulator + Event Deduplication")
    sim_event_id = f"demo-evt-{uuid.uuid4().hex[:8]}"
    sim_payload = {
        "customer_line_id": "U-DEMO-CUSTOMER",
        "text": "不好意思，這筆訂單還能退款嗎？",
        "event_id": sim_event_id,
    }
    sim1 = invoke_api_json(base_url, "POST", "/dev/line-simulator/send", body=sim_payload)
    sim2 = invoke_api_json(base_url, "POST", "/dev/line-simulator/send", body=sim_payload)
    print(f"1st LINE Dispatch -> Workflow: {sim1['workflow_id']} | Deduplicated: {sim1['deduplicated']}")
    print(f"2nd Same EventId  -> Workflow: {sim2['workflow_id']} | Deduplicated: {sim2['deduplicated']}")

    follow_up = invoke_api_json(
        base_url,
        "POST",
        "/dev/line-simulator/send",
        body={
            "customer_line_id": "U-DEMO-CUSTOMER",
            "text": "訂單編號 ORD-2026-001，已經出貨但想取消退款",
        },
    )
    print(f"Follow-up Dispatch -> Workflow: {follow_up['workflow_id']} | EventId: {follow_up['event_id']}")

    print_section("[27-37] Role 3: AuthN + Order Lookup + Deterministic Eligibility")
    reviewer_tok = get_bearer_token(base_url, "reviewer@example.com", "Reviewer123!")
    auditor_tok = get_bearer_token(base_url, "auditor@example.com", "Auditor123!")
    reviewer_headers = {"Authorization": f"Bearer {reviewer_tok}"}
    auditor_headers = {"Authorization": f"Bearer {auditor_tok}"}

    for order_no in ("ORD-2026-001", "ORD-2026-002", "ORD-2026-003"):
        order = invoke_api_json(base_url, "GET", f"/api/v1/orders/{order_no}", headers=reviewer_headers)
        req_minor = (
            order["remaining_refundable_minor"]
            if order["remaining_refundable_minor"] > 0
            else order["amount_minor"]
        )
        elig = invoke_api_json(
            base_url,
            "POST",
            f"/api/v1/orders/{order_no}/eligibility",
            headers=reviewer_headers,
            body={"requested_minor": req_minor, "currency": order["currency"]},
        )
        role_label = elig.get("required_role") or "-"
        print(
            f"Order {order['order_no']} | Status={order['status']} | "
            f"Amount={order['amount_minor']} {order['currency']} | "
            f"Decision={elig['decision']} | Risk={elig['risk_level']} | Role={role_label}"
        )

    print_section("[15-27 & 37-45] Role 2 & Role 4: Workflow Status & Approval Queue")
    wf_status: dict[str, Any] | None = None
    for _ in range(15):
        try:
            wf_status = invoke_api_json(
                base_url,
                "GET",
                f"/api/v1/workflows/{follow_up['workflow_id']}/status",
                headers=reviewer_headers,
            )
            if wf_status and wf_status.get("phase") != "ANALYZING":
                break
            time.sleep(0.2)
        except Exception:
            break

    if wf_status is not None:
        print(
            f"Temporal Workflow Status -> Phase: {wf_status.get('phase')} | "
            f"Order: {wf_status.get('order_no')} | TaskId: {wf_status.get('approval_task_id')}"
        )
    else:
        print(
            _color(
                "Temporal status unavailable (TEMPORAL_ENABLED=false or workflow not yet started).",
                "33",
            )
        )

    approvals = invoke_api_json(base_url, "GET", "/api/v1/approvals", headers=reviewer_headers) or []
    if not isinstance(approvals, list):
        approvals = [approvals]
    print(f"Pending / Escalated Approval Tasks: {len(approvals)}")

    if args.approve_pending_task and approvals:
        first_task = approvals[0]
        approver_tok = (
            get_bearer_token(base_url, "finance@example.com", "Finance123!")
            if first_task.get("required_role") == "FINANCE_APPROVER"
            else reviewer_tok
        )
        idem_headers = {
            "Authorization": f"Bearer {approver_tok}",
            "Idempotency-Key": f"demo-approve-{first_task['id']}",
        }
        decision_body = {"decision": "APPROVE", "note": "Approved via demo_e2e.py"}
        decided = invoke_api_json(
            base_url,
            "POST",
            f"/api/v1/approvals/{first_task['id']}/decision",
            headers=idem_headers,
            body=decision_body,
        )
        replayed = invoke_api_json(
            base_url,
            "POST",
            f"/api/v1/approvals/{first_task['id']}/decision",
            headers=idem_headers,
            body=decision_body,
        )
        print(
            f"Approved Task {decided['id']} -> Status: {decided['status']} "
            f"(Idempotent Replay: {replayed['status']})"
        )

    print_section("[45-55] Audit Hash-Chain Cryptographic Verification")
    verify = invoke_api_json(base_url, "GET", "/api/v1/audit-logs/verify", headers=auditor_headers)
    print(f"Audit Chain Valid: {verify['valid']} | Verified Entries: {verify['checked_entries']}")

    print(_color("\n=== Helpful Demo Consoles ===", "32"))
    print(f"  - Human Approval & LINE Simulator UI : {base_url}/ops")
    print(f"  - OpenAPI / Swagger UI               : {base_url}/swagger-ui")
    print("  - Temporal Web UI (when running)     : http://localhost:8080")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
