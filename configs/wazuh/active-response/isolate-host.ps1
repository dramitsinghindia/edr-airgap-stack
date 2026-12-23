<#
  Wazuh active response (Windows): isolate this endpoint keeping only relay/SMS reachable (spec 7.10).
  Called by isolate-host.cmd with the Wazuh AR JSON message on stdin.
    command "add"                         -> isolate
    command "delete" or extra_args release -> release
  Manual use: isolate-host.ps1 -Action add|delete
  Isolation = Windows Firewall default Block in/out on all profiles plus allow rules to upstreams.
  Previous default actions are saved and restored on release.
#>
[CmdletBinding()]
param([ValidateSet('add', 'delete', '')][string]$Action = '')

$ErrorActionPreference = 'Stop'
$Ossec = "${env:ProgramFiles(x86)}\ossec-agent"
$Log = Join-Path $Ossec 'active-response\active-responses.log'
$State = Join-Path $Ossec 'edr-isolation.json'
$RulePrefix = 'EDR-Isolation'

function Write-ArLog([string]$Message) {
    Add-Content -Path $Log -Value ("{0} edr-response: {1}" -f (Get-Date -Format 'yyyy/MM/dd HH:mm:ss'), $Message)
}

function Get-Upstreams {
    $hosts = @()
    $conf = Join-Path $Ossec 'ossec.conf'
    if (Test-Path $conf) {
        $hosts += [regex]::Matches((Get-Content $conf -Raw), '<address>([^<]+)</address>') | ForEach-Object { $_.Groups[1].Value }
    }
    $velo = 'C:\Program Files\Velociraptor\client.config.yaml'
    if (Test-Path $velo) {
        $hosts += [regex]::Matches((Get-Content $velo -Raw), 'https://([^:/]+)') | ForEach-Object { $_.Groups[1].Value }
    }
    $ips = foreach ($h in ($hosts | Sort-Object -Unique)) {
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($h, [ref]$parsed)) { $h }
        else { try { [System.Net.Dns]::GetHostAddresses($h) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object IPAddressToString } catch { } }
    }
    @($ips | Sort-Object -Unique)
}

function Invoke-Isolate {
    $ips = Get-Upstreams
    if ($ips.Count -eq 0) { Write-ArLog 'action=isolate status=failed reason=no-upstream-address'; exit 1 }
    if (-not (Test-Path $State)) {
        $saved = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
        $saved | ConvertTo-Json | Set-Content -Path $State
    }
    Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName "$RulePrefix-Out" -Direction Outbound -Action Allow -RemoteAddress $ips -Profile Any | Out-Null
    New-NetFirewallRule -DisplayName "$RulePrefix-In" -Direction Inbound -Action Allow -RemoteAddress $ips -Profile Any | Out-Null
    Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
    Write-ArLog ("action=isolate status=ok allowed={0}" -f ($ips -join ','))
}

function Invoke-Release {
    Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path $State) {
        foreach ($p in (Get-Content $State -Raw | ConvertFrom-Json)) {
            Set-NetFirewallProfile -Name $p.Name -Enabled ([bool]$p.Enabled) `
                -DefaultInboundAction ([string]$p.DefaultInboundAction) -DefaultOutboundAction ([string]$p.DefaultOutboundAction)
        }
        Remove-Item $State -Force
    } else {
        Set-NetFirewallProfile -All -DefaultOutboundAction Allow
    }
    Write-ArLog 'action=release status=ok'
}

try {
    if (-not $Action) {
        $line = [Console]::In.ReadLine()
        $msg = $line | ConvertFrom-Json
        $Action = $msg.command
        if ($msg.parameters.extra_args -contains 'release') { $Action = 'delete' }
        if ($Action -eq 'add') {
            [Console]::Out.WriteLine('{"version":1,"origin":{"name":"isolate-host","module":"active-response"},"command":"check_keys","parameters":{"keys":["edr-isolation"]}}')
            [Console]::Out.Flush()
            $pending = [Console]::In.ReadLineAsync()
            $reply = if ($pending.Wait(10000)) { $pending.Result } else { '' }
            if ($reply -match '"abort"') { Write-ArLog 'action=isolate status=skipped reason=already-isolated'; exit 0 }
        }
    }
    switch ($Action) {
        'add' { Invoke-Isolate }
        'delete' { Invoke-Release }
        default { Write-ArLog "action=unknown status=failed command=$Action"; exit 1 }
    }
} catch {
    Write-ArLog ("action={0} status=failed error={1}" -f $Action, $_.Exception.Message)
    exit 1
}
