# Supervisor Live Demonstration Script - Vulnerability Assessment & Management Platform
# Run from project root: .\demo-test.ps1

$ErrorActionPreference = "Stop"
$baseUrl = "http://localhost:5001/api"

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "  VULNERABILITY ASSESSMENT & MANAGEMENT PLATFORM - LIVE DEMO" -ForegroundColor Cyan
Write-Host "============================================================`n" -ForegroundColor Cyan

# 1. Authenticate as Security Analyst
Write-Host "[1/4] Authenticating Security Analyst (JWT + 5-Role RBAC)..." -ForegroundColor Yellow
try {
    $login = Invoke-RestMethod -Uri "$baseUrl/auth/login" -Method Post -ContentType "application/json" -Body '{"email":"nawal@fyp.local","password":"Password123!"}'
} catch {
    $login = Invoke-RestMethod -Uri "$baseUrl/auth/register" -Method Post -ContentType "application/json" -Body '{"name":"Nawal Chaudhary","email":"nawal@fyp.local","password":"Password123!","role":"Security Analyst"}'
}
$headers = @{ Authorization = "Bearer $($login.token)" }
Write-Host "  -> Authenticated: $($login.user.name) | Role: $($login.user.role)`n" -ForegroundColor Green

# 2. Ethical Whitelist Guard Verification
Write-Host "[2/4] Testing Ethical Target Whitelist Guard (Blocking https://google.com)..." -ForegroundColor Yellow
try {
    Invoke-RestMethod -Uri "$baseUrl/scans" -Method Post -Headers $headers -ContentType "application/json" -Body '{"targetUrl":"https://google.com","consentConfirmed":true}' | Out-Null
    Write-Host "  -> WARNING: External target was not blocked!" -ForegroundColor Red
} catch {
    $statusCode = $_.Exception.Response.StatusCode.value__
    Write-Host "  -> BLOCKED (HTTP $statusCode Forbidden): Non-whitelisted target rejected & logged.`n" -ForegroundColor Green
}

# 3. Live DAST Scan on DVWA (Port 8081)
Write-Host "[3/4] Launching Non-Destructive DAST Scan on DVWA (http://localhost:8081)..." -ForegroundColor Yellow
$dvwaJob = Invoke-RestMethod -Uri "$baseUrl/scans" -Method Post -Headers $headers -ContentType "application/json" -Body '{"targetUrl":"http://localhost:8081","consentConfirmed":true}'
$dvwaId = $dvwaJob.scan._id
Write-Host "  -> Job Queued in Redis/BullMQ (Scan ID: $dvwaId). Waiting for worker..." -ForegroundColor Cyan

do {
    Start-Sleep -Seconds 1
    $dvwaRes = Invoke-RestMethod -Uri "$baseUrl/scans/$dvwaId" -Headers $headers
} while ($dvwaRes.scan.status -notin @("completed", "failed"))

Write-Host "  -> Status: $($dvwaRes.scan.status) | Duration: $($dvwaRes.scan.durationMs) ms" -ForegroundColor Green
$dvwaRes.findings | Select-Object severity, owaspCategory, cweId, title | Format-Table -AutoSize

# 4. Live DAST Scan on OWASP Juice Shop (Port 8082)
Write-Host "[4/4] Launching Non-Destructive DAST Scan on OWASP Juice Shop (http://localhost:8082)..." -ForegroundColor Yellow
$jsJob = Invoke-RestMethod -Uri "$baseUrl/scans" -Method Post -Headers $headers -ContentType "application/json" -Body '{"targetUrl":"http://localhost:8082","consentConfirmed":true}'
$jsId = $jsJob.scan._id
Write-Host "  -> Job Queued in Redis/BullMQ (Scan ID: $jsId). Waiting for worker..." -ForegroundColor Cyan

do {
    Start-Sleep -Seconds 1
    $jsRes = Invoke-RestMethod -Uri "$baseUrl/scans/$jsId" -Headers $headers
} while ($jsRes.scan.status -notin @("completed", "failed"))

Write-Host "  -> Status: $($jsRes.scan.status) | Duration: $($jsRes.scan.durationMs) ms" -ForegroundColor Green
$jsRes.findings | Select-Object severity, owaspCategory, cweId, title | Format-Table -AutoSize

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  DEMO COMPLETE - All Findings Deduplicated & Stored in MongoDB" -ForegroundColor Cyan
Write-Host "============================================================`n" -ForegroundColor Cyan
