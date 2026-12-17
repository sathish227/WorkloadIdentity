#requires -Version 7.0
<# Read-only independent check for the isolated lab. No Graph or policy writes.
   Run only while the lab resource is blocked. Stops after at most 25 attempts.
   Companion implementation of the inline diagnostic exercised in the lab.
#>
[CmdletBinding()]
param([ValidateRange(1,25)][int]$Attempts = 25,
      [ValidateRange(15,60)][int]$IntervalSeconds = 30)
$ErrorActionPreference = 'Stop'
$policyPath = Join-Path $PSScriptRoot 'resilience_lab_containment.json'
$apiUri = 'http://127.0.0.1:8765/lab'
$secret = $null
$body = $null
$verified = $false
$resourceObserved = $false
try {
    $p = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
    $tenant = ([guid]$p.tenant_id).ToString()
    $client = ([guid]$p.client_id).ToString()
    $api = ([guid]$p.api_id).ToString()
    if ($tenant -eq [guid]::Empty.ToString() -or $client -eq [guid]::Empty.ToString() -or
        $api -eq [guid]::Empty.ToString() -or $client -eq $api -or $p.blocked -isnot [bool] -or -not $p.blocked) {
        throw 'Expected an isolated, blocked lab policy with distinct client and API identifiers.'
    }
    if ((Read-Host 'Confirm this is your isolated test tenant by typing TEST') -cne 'TEST') { throw 'Cancelled' }
    $secret = Read-Host 'Enter LAB CLIENT secret VALUE (hidden)' -AsSecureString
    $credential = [pscredential]::new('LabClient', $secret)
    $body = @{ client_id = $client; client_secret = $credential.GetNetworkCredential().Password;
        scope = "api://$api/.default"; grant_type = 'client_credentials' }
    for ($i = 1; $i -le $Attempts; $i++) {
        # Stop on concurrent changes; this tool does not modify the policy.
        $now = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
        if ($now.tenant_id -ne $tenant -or $now.client_id -ne $client -or $now.api_id -ne $api -or
            $now.blocked -isnot [bool] -or -not $now.blocked -or $now.min_iat -ne $p.min_iat) { throw 'Lab policy changed' }
        $response = Invoke-WebRequest -Method Post `
            -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" `
            -Body $body -ContentType 'application/x-www-form-urlencoded' `
            -SkipHttpErrorCheck -TimeoutSec 20 -MaximumRedirection 0
        $json = $response.Content | ConvertFrom-Json
        $codes = @($json.error_codes | Where-Object { $_ -is [int] -or $_ -is [long] })
        Write-Host "`nUTC: $([DateTime]::UtcNow.ToString('u'))"
        Write-Host "Token endpoint: HTTP $($response.StatusCode)"
        Write-Host "Error codes: $($codes -join ', ')"
        if ([int]$response.StatusCode -eq 400 -and $codes -contains 7000112) {
            Write-Host 'Identity containment VERIFIED' -ForegroundColor Green
            $verified = $true
            break
        }
        if ([int]$response.StatusCode -ne 200 -or -not $json.access_token -or $json.token_type -ne 'Bearer') {
            throw 'Unexpected token response'
        }
        $reply = Invoke-WebRequest -Uri $apiUri -Method Get `
            -Headers @{ Authorization = "Bearer $($json.access_token)" } `
            -SkipHttpErrorCheck -TimeoutSec 10 -MaximumRedirection 0
        $result = $reply.Content | ConvertFrom-Json
        Write-Host "Protected API: HTTP $($reply.StatusCode)"
        if ([int]$reply.StatusCode -ne 403 -or $result.result -ne 'client_contained') { throw 'Expected scoped resource block not verified' }
        $resourceObserved = $true
        $json = $null
        $response = $null
        if ($i -lt $Attempts) { Start-Sleep -Seconds $IntervalSeconds }
    }
}
catch {
    Write-Warning "Diagnostic stopped: $($_.Exception.GetType().Name). Inspect locally; no changes made."
}
finally {
    if ($body) { $body.Clear() }
    if ($secret) { $secret.Dispose() }
    $credential = $null
    $json = $null
    $response = $null
}
if (-not $verified) { Write-Warning 'Identity containment NOT VERIFIED. Keep the resource blocked and investigate.' }
if (-not $resourceObserved) { Write-Host 'No successful token response observed during this diagnostic; use the original-token API evidence to verify resource denial separately.' }
