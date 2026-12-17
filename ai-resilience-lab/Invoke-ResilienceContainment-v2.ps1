#requires -Version 7.0
<#
Isolated AI resilience lab only. No unattended execution.
Preview reads Graph and the local policy but does not change either.
Contain produces a SIMULATED lab alert and requires typed operator approval.
Restore is explicit and rejects tokens issued before the recovery cutoff.
Revision 2: validated recovery preflight, bounded wait, safe diagnostic stages.
#>
[CmdletBinding()]
param(
    [ValidateSet('Preview','Contain','Restore')]
    [string]$Mode = 'Preview',
    [string]$TenantId,
    [string]$ClientId,
    [string]$ApiId,
    [string]$ServicePrincipalObjectId,
    [string]$AlertClientId
)

$ErrorActionPreference = 'Stop'
$ExpectedName = 'AI-Resilience-Lab-Client'
$PolicyPath = Join-Path $PSScriptRoot 'resilience_lab_containment.json'
$EvidencePath = Join-Path $PSScriptRoot 'resilience_lab_evidence.jsonl'
$ApiUri = 'http://127.0.0.1:8765/lab'
$stage = 'initialization'
$connected = $false
$completed = $false

function Get-CanonicalGuid([string]$Value, [string]$Prompt) {
    if (-not $Value) { $Value = Read-Host $Prompt }
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse($Value.Trim(), [ref]$parsed) -or $parsed -eq [guid]::Empty) {
        throw 'Invalid identifier'
    }
    return $parsed.ToString()
}

function Write-Evidence([string]$Step, [string]$Result, [string]$Detail = '') {
    $record = [ordered]@{
        utc = [DateTimeOffset]::UtcNow.ToString('o')
        mode = $Mode
        step = $Step
        result = $Result
        detail = $Detail
    }
    $record | ConvertTo-Json -Compress | Add-Content -LiteralPath $EvidencePath -Encoding utf8
    Write-Host "$($record.utc) | $Step | $Result | $Detail"
}

function Get-LabPolicy {
    $policy = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json
    if ($policy.tenant_id -ne $TenantId -or $policy.client_id -ne $ClientId -or
        $policy.api_id -ne $ApiId -or $policy.blocked -isnot [bool] -or
        $null -eq $policy.min_iat -or $policy.min_iat -lt 0 -or
        ($policy.min_iat -isnot [int] -and $policy.min_iat -isnot [long])) {
        throw 'Policy missing, invalid or outside approved scope'
    }
    return $policy
}

function Set-LabPolicy([bool]$Blocked, [long]$MinIat) {
    # Never create or overwrite an unrelated file. Preserve scope and replace atomically.
    $null = Get-LabPolicy
    $state = [ordered]@{
        tenant_id = $TenantId
        api_id = $ApiId
        client_id = $ClientId
        blocked = $Blocked
        min_iat = $MinIat
    }
    $temp = Join-Path $PSScriptRoot ("policy." + [guid]::NewGuid().ToString() + ".tmp")
    try {
        $state | ConvertTo-Json -Compress | Set-Content -LiteralPath $temp -Encoding utf8
        [System.IO.File]::Replace($temp, $PolicyPath, [System.Management.Automation.Language.NullString]::Value)
    }
    finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }
    }
}

function Get-Target {
    $select = '?$select=id,appId,displayName,accountEnabled,servicePrincipalType,appOwnerOrganizationId'
    $target = Invoke-MgGraphRequest -Method GET -Uri ($script:GraphUri + $select) -OutputType PSObject
    if ($target.id -ne $ServicePrincipalObjectId -or $target.appId -ne $ClientId -or
        $target.displayName -cne $ExpectedName -or $target.servicePrincipalType -ne 'Application' -or
        $target.appOwnerOrganizationId -ne $TenantId -or $target.accountEnabled -isnot [bool]) {
        throw 'Graph target is outside approved lab scope'
    }
    return $target
}

function Set-IdentityState([bool]$Enabled) {
    $null = Get-Target
    $body = @{ accountEnabled = $Enabled } | ConvertTo-Json -Compress
    $null = Invoke-MgGraphRequest -Method PATCH -Uri $script:GraphUri -Body $body -ContentType 'application/json'
}

function Wait-IdentityState([bool]$Enabled) {
    for ($i=0; $i -lt 8; $i++) {
        $target = Get-Target
        if ($target.accountEnabled -eq $Enabled) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Get-LabToken([pscredential]$LabCredential) {
    $body = @{
        client_id = $ClientId
        client_secret = $LabCredential.GetNetworkCredential().Password
        scope = "api://$ApiId/.default"
        grant_type = 'client_credentials'
    }
    try {
        $reply = Invoke-WebRequest -Method Post `
            -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
            -Body $body -ContentType 'application/x-www-form-urlencoded' `
            -SkipHttpErrorCheck -TimeoutSec 20 -MaximumRedirection 0
        $json = $reply.Content | ConvertFrom-Json
        if ([int]$reply.StatusCode -eq 200 -and $json.access_token -and $json.token_type -eq 'Bearer') {
            return @{ success = $true; token = [string]$json.access_token; code = 0; codes = @(); status = [int]$reply.StatusCode }
        }
        $code = 0
        if ($json.error_codes -contains 7000112) { $code = 7000112 }
        $numericCodes = @($json.error_codes | Where-Object { $_ -is [int] -or $_ -is [long] })
        return @{ success = $false; token = $null; code = $code; codes = $numericCodes; status = [int]$reply.StatusCode }
    }
    finally {
        $body.Clear()
    }
}

function Test-Resource([string]$Token) {
    $response = Invoke-WebRequest -Uri $ApiUri -Method Get `
        -Headers @{ Authorization = "Bearer $Token" } `
        -SkipHttpErrorCheck -TimeoutSec 10 -MaximumRedirection 0
    $json = $response.Content | ConvertFrom-Json
    return @{ status = [int]$response.StatusCode; result = [string]$json.result }
}

# Called only after the same token passed the protected API's authentication
# and authorization checks and received the expected client_contained denial.
# This helper is a timing preflight, not a substitute for JWT verification.
function Get-ValidatedCandidateIat([string]$Token) {
    $parts = $Token.Split('.')
    if ($parts.Count -ne 3) { throw 'Unexpected JWT format' }
    $payload = $parts[1].Replace('-', '+').Replace('_', '/')
    switch ($payload.Length % 4) {
        2 { $payload += '==' }
        3 { $payload += '=' }
        1 { throw 'Invalid JWT payload length' }
    }
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
    if (($claims.iat -isnot [int] -and $claims.iat -isnot [long]) -or $claims.iat -lt 0) {
        throw 'Missing or invalid candidate issuance time'
    }
    return [long]$claims.iat
}

try {
    $TenantId = Get-CanonicalGuid $TenantId 'Enter test tenant ID'
    $ClientId = Get-CanonicalGuid $ClientId 'Enter lab client application ID'
    $ApiId = Get-CanonicalGuid $ApiId 'Enter lab API application ID'
    $ServicePrincipalObjectId = Get-CanonicalGuid $ServicePrincipalObjectId 'Enter client ENTERPRISE APPLICATION Object ID'
    if ($ClientId -eq $ApiId) { throw 'Client and API must be different' }
    $stage = 'scope validation'
    $policy = Get-LabPolicy
    if ($Mode -eq 'Contain' -or $Mode -eq 'Preview') {
        if (-not $AlertClientId) { $AlertClientId = Read-Host 'SIMULATED alert target client application ID' }
        $AlertClientId = Get-CanonicalGuid $AlertClientId 'SIMULATED alert target'
        if ($AlertClientId -ne $ClientId) {
            Write-Evidence 'simulated alert' 'REJECTED' 'Alert target outside approved scope'
            throw 'Alert target rejected'
        }
        Write-Evidence 'simulated alert' 'MATCHED' 'Synthetic high confidence alert matches single approved client'
    }

    $stage = 'Graph connection'
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw 'Microsoft.Graph.Authentication module is missing'
    }
    Import-Module Microsoft.Graph.Authentication
    # Request read permission for preview and the documented delegated update
    # permission only for write modes. The operator must authorize the test tenant.
    if ($Mode -eq 'Preview') { $scope = 'Application.Read.All' }
    else { $scope = 'Application.ReadWrite.All' }
    Write-Host "Required delegated Graph scope: $scope"
    if ((Read-Host 'Confirm this is your isolated test tenant by typing TEST') -cne 'TEST') {
        throw 'Tenant confirmation cancelled'
    }
    Connect-MgGraph -TenantId $TenantId -Scopes $scope -ContextScope Process -NoWelcome | Out-Null
    $connected = $true
    $ctx = Get-MgContext
    if ($ctx.TenantId -ne $TenantId -or $ctx.AuthType -ne 'Delegated' -or $ctx.Scopes -notcontains $scope) {
        throw 'Unexpected Graph context or permission'
    }
    $script:GraphUri = "https://graph.microsoft.com/v1.0/servicePrincipals/$ServicePrincipalObjectId"
    $stage = 'target verification'
    $target = Get-Target
    Write-Evidence 'approved target' 'VERIFIED' "$ExpectedName | Identity enabled: $($target.accountEnabled) | Resource blocked: $($policy.blocked)"

    if ($Mode -eq 'Preview') {
        Write-Evidence 'preview' 'COMPLETE' 'No Graph write and no policy change'
        $completed = $true
        return
    }

    $approval = if ($Mode -eq 'Contain') { 'CONTAIN' } else { 'RESTORE' }
    if ((Read-Host "Type $approval to authorize this single test application change") -cne $approval) {
        throw 'Change approval cancelled'
    }
    $stage = 'client credential'
    $secret = Read-Host 'Enter LAB CLIENT secret VALUE (hidden)' -AsSecureString
    $labCredential = [pscredential]::new('LabClient', $secret)

    if ($Mode -eq 'Contain') {
        $stage = 'fresh baseline'
        if (-not $target.accountEnabled -or $policy.blocked) {
            throw 'Lab must be restored before containment test'
        }
        $baseline = Get-LabToken $labCredential
        if (-not $baseline.success) { throw 'Fresh baseline token request failed' }
        $original = $baseline.token
        $pre = Test-Resource $original
        if ($pre.status -ne 200 -or $pre.result -ne 'access_granted') {
            throw 'Baseline resource access not confirmed'
        }
        Write-Evidence 'baseline' 'PASS' 'Fresh token issued; protected API HTTP 200'

        # Block the resource first, then disable issuance. On failure, leave the
        # resource blocked for investigation; never automatically restore access.
        $stage = 'resource containment'
        Set-LabPolicy $true ([long]$policy.min_iat)
        Write-Evidence 'resource policy' 'APPLIED' 'Scoped resource denial active'
        $stage = 'identity containment'
        Set-IdentityState $false
        if (-not (Wait-IdentityState $false)) { throw 'Graph state not confirmed' }
        Write-Evidence 'identity readback' 'DEACTIVATED' 'accountEnabled false confirmed'

        $stage = 'verification'
        $newBlocked = $false
        for ($i=0; $i -lt 8; $i++) {
            $fresh = Get-LabToken $labCredential
            if (-not $fresh.success -and $fresh.code -eq 7000112) {
                $newBlocked = $true
                break
            }
            $fresh = $null
            Start-Sleep -Seconds 3
        }
        if ($newBlocked) {
            Write-Evidence 'new token issuance' 'DENIED' 'AADSTS7000112'
        } else {
            Write-Evidence 'new token issuance' 'UNVERIFIED' 'Expected disabled application error not observed'
        }
        $post = Test-Resource $original
        $resourceBlocked = $post.status -eq 403 -and $post.result -eq 'client_contained'
        if ($resourceBlocked) {
            Write-Evidence 'original token access' 'DENIED' 'HTTP 403 client_contained'
        } else {
            Write-Evidence 'original token access' 'UNVERIFIED' "HTTP $($post.status)"
        }
        if ($newBlocked -and $resourceBlocked) {
            Write-Evidence 'containment' 'VERIFIED' 'Both enforcement layers independently confirmed'
            $completed = $true
        } else {
            Write-Evidence 'containment' 'INCOMPLETE' 'Retain block and investigate'
        }
    }
    else {
        # Establish and persist a new cutoff while the resource is still blocked.
        # Never lower a previously recorded cutoff or make an exception for an old token.
        $stage = 'recovery policy'
        $cutoff = [Math]::Max([long]$policy.min_iat, ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 1))
        Set-LabPolicy $true $cutoff
        $check = Get-LabPolicy
        if (-not $check.blocked -or $check.min_iat -ne $cutoff) {
            throw 'Blocked recovery policy not confirmed'
        }
        Write-Evidence 'recovery policy' 'VERIFIED' 'Resource blocked; recovery cutoff recorded'

        $stage = 'identity restoration'
        if (-not $target.accountEnabled) { Set-IdentityState $true }
        if (-not (Wait-IdentityState $true)) { throw 'Restored identity state not confirmed' }
        Write-Evidence 'identity readback' 'ENABLED' 'accountEnabled true confirmed'

        # A newly returned token may have an iat earlier than the cutoff.
        # Allow a bounded wait, while keeping the API blocked throughout.
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $ready = $false
        do {
            $stage = 'recovery token issuance'
            $fresh = Get-LabToken $labCredential
            if (-not $fresh.success) {
                Write-Evidence 'recovery token issuance' 'DENIED' ("HTTP " + $fresh.status + "; numeric codes: " + ($fresh.codes -join ', '))
                if ($fresh.code -ne 7000112) { throw 'Fresh token request failed' }
            } else {
                $stage = 'blocked API preflight'
                $preflight = Test-Resource $fresh.token
                if ($preflight.status -ne 403 -or $preflight.result -ne 'client_contained') {
                    Write-Evidence 'blocked API preflight' 'UNVERIFIED' "HTTP $($preflight.status); expected 403 client_contained"
                    throw 'Blocked API preflight failed'
                }
                $stage = 'recovery token freshness'
                $issuedAt = Get-ValidatedCandidateIat $fresh.token
                if ($issuedAt -ge $cutoff) {
                    Write-Evidence 'recovery token issuance' 'VERIFIED' 'Fresh token acquired and authenticated by blocked API; issuance cutoff satisfied'
                    $ready = $true
                    break
                }
                $delta = $cutoff - $issuedAt
                Write-Evidence 'recovery token freshness' 'WAIT' "Token issuance precedes cutoff by $delta seconds; resource remains blocked"
            }
            $fresh = $null
            if ($clock.Elapsed.TotalSeconds -ge 420) { break }
            Start-Sleep -Seconds 15
        } while ($clock.Elapsed.TotalSeconds -lt 420)
        if (-not $ready) { throw 'Recovery token not verified within bounded wait' }

        # Only a successfully authenticated candidate meeting the cutoff permits
        # resource opening. The API independently enforces the cutoff on every request.
        $stage = 'recovery API verification'
        try {
            Set-LabPolicy $false $cutoff
            $resource = Test-Resource $fresh.token
            if ($resource.status -ne 200 -or $resource.result -ne 'access_granted') {
                Write-Evidence 'recovery API verification' 'UNVERIFIED' "HTTP $($resource.status)"
                throw 'Restored API access not verified'
            }
            $finalPolicy = Get-LabPolicy
            if ($finalPolicy.blocked -or $finalPolicy.min_iat -ne $cutoff) {
                throw 'Final resource policy readback not confirmed'
            }
        }
        catch {
            Set-LabPolicy $true $cutoff
            Write-Evidence 'recovery policy' 'REBLOCKED' 'Restoration verification failed; resource block reapplied'
            throw
        }
        Write-Evidence 'restoration' 'VERIFIED' 'Fresh token and protected API HTTP 200; prior token cutoff retained'
        $completed = $true
    }
}
catch {
    # Raw exceptions can contain IDs or credentials. Capture only the step.
    # Log only fixed stage names, exception type and source line. Do not print raw errors.
    $safeType = $_.Exception.GetType().Name
    $safeLine = $_.InvocationInfo.ScriptLineNumber
    Write-Evidence $stage 'STOPPED' "Error type: $safeType; script line: $safeLine; inspect current state locally"
    Write-Warning 'Lab stopped. Verify current state before retrying.'
}
finally {
    if ($connected) { Disconnect-MgGraph | Out-Null }
    if ($secret) { $secret.Dispose() }
    $original = $null
    $baseline = $null
    $fresh = $null
    $labCredential = $null
    if (-not $completed) { Write-Host 'Result: NOT VERIFIED' }
}
