<#
.SYNOPSIS
    End-to-End Course Walkthrough Demo Script for the Production-Grade AI Agent Refund System.
.DESCRIPTION
    Exercises Role 1 (LINE Simulator & AI Clarification), Role 2 (Temporal Workflow status when enabled),
    Role 3 (Eligibility, Idempotency & Hash-Chained Audit Log verification), and Role 4 (RBAC Approvals & /ops).
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
#>
param(
    [string]$BaseUrl = "http://localhost:3000",
    [switch]$ApprovePendingTask
)

$ErrorActionPreference = "Stop"

function Invoke-ApiJson {
    param(
        [string]$Method,
        [string]$Path,
        [object]$Body = $null,
        [hashtable]$Headers = @{}
    )
    $uri = "$($BaseUrl.TrimEnd('/'))$Path"
    $params = @{
        Method      = $Method
        Uri         = $uri
        Headers     = $Headers
        ContentType = "application/json; charset=utf-8"
    }
    if ($null -ne $Body) {
        $json = $Body | ConvertTo-Json -Depth 10
        $params.Body = [System.Text.Encoding]::UTF8.GetBytes($json)
    }
    return Invoke-RestMethod @params
}

function Get-BearerToken {
    param(
        [string]$Email,
        [string]$Password
    )
    $resp = Invoke-ApiJson -Method "POST" -Path "/api/v1/auth/login" -Body @{
        email    = $Email
        password = $Password
    }
    return $resp.access_token
}

Write-Host "`n=== [00-05] Health & Readiness Probes ===" -ForegroundColor Cyan
$health = Invoke-ApiJson -Method "GET" -Path "/healthz"
$ready = Invoke-ApiJson -Method "GET" -Path "/readyz"
Write-Host ("Health: {0} ({1}) | Ready: {2}" -f $health.status, $health.service, $ready.status)

Write-Host "`n=== [05-15] Role 1 Ingress: LINE Simulator + Event Deduplication ===" -ForegroundColor Cyan
$simEventId = "demo-evt-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
$sim1 = Invoke-ApiJson -Method "POST" -Path "/dev/line-simulator/send" -Body @{
    customer_line_id = "U-DEMO-CUSTOMER"
    text             = "不好意思，這筆訂單還能退款嗎？"
    event_id         = $simEventId
}
$sim2 = Invoke-ApiJson -Method "POST" -Path "/dev/line-simulator/send" -Body @{
    customer_line_id = "U-DEMO-CUSTOMER"
    text             = "不好意思，這筆訂單還能退款嗎？"
    event_id         = $simEventId
}
Write-Host ("1st LINE Dispatch -> Workflow: {0} | Deduplicated: {1}" -f $sim1.workflow_id, $sim1.deduplicated)
Write-Host ("2nd Same EventId  -> Workflow: {0} | Deduplicated: {1}" -f $sim2.workflow_id, $sim2.deduplicated)

$followUp = Invoke-ApiJson -Method "POST" -Path "/dev/line-simulator/send" -Body @{
    customer_line_id = "U-DEMO-CUSTOMER"
    text             = "訂單編號 ORD-2026-001，已經出貨但想取消退款"
}
Write-Host ("Follow-up Dispatch -> Workflow: {0} | EventId: {1}" -f $followUp.workflow_id, $followUp.event_id)

Write-Host "`n=== [27-37] Role 3: AuthN + Order Lookup + Deterministic Eligibility ===" -ForegroundColor Cyan
$reviewerTok = Get-BearerToken -Email "reviewer@example.com" -Password "Reviewer123!"
$auditorTok = Get-BearerToken -Email "auditor@example.com" -Password "Auditor123!"
$reviewerHeaders = @{ Authorization = "Bearer $reviewerTok" }
$auditorHeaders = @{ Authorization = "Bearer $auditorTok" }

foreach ($orderNo in @("ORD-2026-001", "ORD-2026-002", "ORD-2026-003")) {
    $order = Invoke-ApiJson -Method "GET" -Path "/api/v1/orders/$orderNo" -Headers $reviewerHeaders
    $reqMinor = if ($order.remaining_refundable_minor -gt 0) { $order.remaining_refundable_minor } else { $order.amount_minor }
    $elig = Invoke-ApiJson -Method "POST" -Path "/api/v1/orders/$orderNo/eligibility" -Headers $reviewerHeaders -Body @{
        requested_minor = $reqMinor
        currency        = $order.currency
    }
    $roleLabel = if ($null -ne $elig.required_role) { $elig.required_role } else { "-" }
    Write-Host ("Order {0} | Status={1} | Amount={2} {3} | Decision={4} | Risk={5} | Role={6}" -f `
        $order.order_no, $order.status, $order.amount_minor, $order.currency, $elig.decision, $elig.risk_level, $roleLabel)
}

Write-Host "`n=== [15-27 & 37-45] Role 2 & Role 4: Workflow Status & Approval Queue ===" -ForegroundColor Cyan
$wfStatus = $null
for ($attempt = 0; $attempt -lt 15; $attempt++) {
    try {
        $wfStatus = Invoke-ApiJson -Method "GET" -Path ("/api/v1/workflows/{0}/status" -f $followUp.workflow_id) -Headers $reviewerHeaders
        if ($wfStatus.phase -ne "ANALYZING") {
            break
        }
        Start-Sleep -Milliseconds 200
    }
    catch {
        break
    }
}

if ($null -ne $wfStatus) {
    Write-Host ("Temporal Workflow Status -> Phase: {0} | Order: {1} | TaskId: {2}" -f `
        $wfStatus.phase, $wfStatus.order_no, $wfStatus.approval_task_id)
}
else {
    Write-Host "Temporal status unavailable (TEMPORAL_ENABLED=false or workflow not yet started)." -ForegroundColor Yellow
}

$approvals = Invoke-ApiJson -Method "GET" -Path "/api/v1/approvals" -Headers $reviewerHeaders
$approvalCount = @($approvals).Count
Write-Host ("Pending / Escalated Approval Tasks: {0}" -f $approvalCount)

if ($ApprovePendingTask -and $approvalCount -gt 0) {
    $firstTask = @($approvals)[0]
    $approverTok = if ($firstTask.required_role -eq "FINANCE_APPROVER") {
        Get-BearerToken -Email "finance@example.com" -Password "Finance123!"
    } else {
        $reviewerTok
    }
    $idemHeaders = @{
        Authorization     = "Bearer $approverTok"
        "Idempotency-Key" = "demo-approve-$($firstTask.id)"
    }
    $decisionBody = @{
        decision = "APPROVE"
        note     = "Approved via demo_e2e.ps1"
    }
    $decided = Invoke-ApiJson -Method "POST" -Path "/api/v1/approvals/$($firstTask.id)/decision" -Headers $idemHeaders -Body $decisionBody
    $replayed = Invoke-ApiJson -Method "POST" -Path "/api/v1/approvals/$($firstTask.id)/decision" -Headers $idemHeaders -Body $decisionBody
    Write-Host ("Approved Task {0} -> Status: {1} (Idempotent Replay: {2})" -f $decided.id, $decided.status, $replayed.status)
}

Write-Host "`n=== [45-55] Audit Hash-Chain Cryptographic Verification ===" -ForegroundColor Cyan
$verify = Invoke-ApiJson -Method "GET" -Path "/api/v1/audit-logs/verify" -Headers $auditorHeaders
Write-Host ("Audit Chain Valid: {0} | Verified Entries: {1}" -f $verify.valid, $verify.checked_entries)

Write-Host "`n=== Helpful Demo Consoles ===" -ForegroundColor Green
Write-Host ("  - Human Approval & LINE Simulator UI : $($BaseUrl.TrimEnd('/'))/ops")
Write-Host ("  - OpenAPI / Swagger UI               : $($BaseUrl.TrimEnd('/'))/swagger-ui")
Write-Host ("  - Temporal Web UI (when running)     : http://localhost:8080")
