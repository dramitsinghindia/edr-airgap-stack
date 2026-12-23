<#
  Wazuh active response (Windows): kill a process or quarantine a file (spec 5.10, 5.11, 7.10).
  Called by edr-response.cmd with the Wazuh AR JSON on stdin. extra_args: kill | quarantine.
  Manual: edr-response.ps1 -Action quarantine -Target C:\path\file.exe
          edr-response.ps1 -Action restore -Target <id>
  Quarantine: AES-256 encrypted; the key is protected with DPAPI (LocalMachine scope).
#>
[CmdletBinding()]
param([ValidateSet('kill', 'quarantine', 'restore', 'list', '')][string]$Action = '', [string]$Target = '')

$ErrorActionPreference = 'Stop'
$Ossec = "${env:ProgramFiles(x86)}\ossec-agent"
$Log = Join-Path $Ossec 'active-response\active-responses.log'
$QDir = Join-Path $Ossec 'quarantine'
$KeyFile = Join-Path $QDir 'key.dpapi'
Add-Type -AssemblyName System.Security

function Write-ArLog([string]$Message) {
    Add-Content -Path $Log -Value ("{0} edr-response: {1}" -f (Get-Date -Format 'yyyy/MM/dd HH:mm:ss'), $Message)
}

function Get-QKey {
    if (-not (Test-Path $QDir)) {
        New-Item -ItemType Directory -Path $QDir | Out-Null
        icacls $QDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
    }
    if (-not (Test-Path $KeyFile)) {
        $k = New-Object byte[] 32
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($k)
        $p = [System.Security.Cryptography.ProtectedData]::Protect($k, $null, 'LocalMachine')
        [IO.File]::WriteAllBytes($KeyFile, $p)
    }
    [System.Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($KeyFile), $null, 'LocalMachine')
}

function Invoke-Quarantine([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Write-ArLog "action=quarantine status=failed reason=not-a-file path=$Path"; exit 1 }
    $key = Get-QKey
    $id = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = $key; $aes.GenerateIV()
    $plain = [IO.File]::ReadAllBytes($Path)
    $cipher = $aes.CreateEncryptor().TransformFinalBlock($plain, 0, $plain.Length)
    [IO.File]::WriteAllBytes((Join-Path $QDir "$id.q"), $aes.IV + $cipher)
    @{ id = $id; path = $Path; ts = (Get-Date).ToUniversalTime().ToString('o'); size = $plain.Length } |
        ConvertTo-Json | Set-Content (Join-Path $QDir "$id.json")
    Remove-Item -LiteralPath $Path -Force
    Write-ArLog "action=quarantine status=ok id=$id path=$Path"
}

function Invoke-Restore([string]$Id) {
    $meta = Get-Content (Join-Path $QDir "$Id.json") -Raw | ConvertFrom-Json
    $blob = [IO.File]::ReadAllBytes((Join-Path $QDir "$Id.q"))
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = Get-QKey; $aes.IV = $blob[0..15]
    $plain = $aes.CreateDecryptor().TransformFinalBlock($blob, 16, $blob.Length - 16)
    [IO.File]::WriteAllBytes($meta.path, $plain)
    Remove-Item (Join-Path $QDir "$Id.q"), (Join-Path $QDir "$Id.json")
    Write-ArLog "action=restore status=ok id=$Id path=$($meta.path)"
}

function Invoke-Kill([string]$T) {
    $procs = if ($T -match '^\d+$') { Get-Process -Id ([int]$T) -ErrorAction SilentlyContinue }
             else { Get-Process | Where-Object { $_.Path -eq $T } }
    if (-not $procs) { Write-ArLog "action=kill status=failed reason=no-process target=$T"; exit 1 }
    $procs | Stop-Process -Force
    Write-ArLog ("action=kill status=ok target={0} pids={1}" -f $T, (($procs | ForEach-Object Id) -join ','))
}

try {
    if (-not $Action) {
        $msg = [Console]::In.ReadLine() | ConvertFrom-Json
        $Action = @($msg.parameters.extra_args)[0]
        $alert = $msg.parameters.alert
        if ($Action -eq 'quarantine') {
            $Target = $alert.syscheck.path
            if (-not $Target) { $Target = $alert.data.win.eventdata.path }
        } elseif ($Action -eq 'kill') {
            $Target = $alert.data.win.eventdata.processId
            if (-not $Target) { $Target = $alert.data.win.eventdata.image }
        }
    }
    switch ($Action) {
        'quarantine' { Invoke-Quarantine $Target }
        'restore' { Invoke-Restore $Target }
        'kill' { Invoke-Kill $Target }
        'list' { Get-ChildItem $QDir -Filter *.json | ForEach-Object { Get-Content $_.FullName -Raw } }
        default { Write-ArLog "action=unknown status=failed"; exit 1 }
    }
} catch {
    Write-ArLog ("action={0} status=failed error={1}" -f $Action, $_.Exception.Message)
    exit 1
}
