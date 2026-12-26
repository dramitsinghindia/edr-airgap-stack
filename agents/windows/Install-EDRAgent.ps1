<#
.SYNOPSIS
  Installs the EDR agent stack on Windows 10/11 and Windows Server 2016-2025 from the location relay.
.DESCRIPTION
  Components: Wazuh agent (telemetry, FIM, inventory, active response), Sysmon (process/network/
  registry telemetry), Velociraptor client (hunting, forensics), Microsoft Defender Antivirus
  hardened for an air-gapped network (NGAV, exploit/ASR, controlled folder access, PUA), offline
  Defender signature updates from the relay, USB storage write-blocking and PnP auditing.
  Every file comes from http://<relay>:8080/ and must match the signed bundle manifest; Microsoft,
  Wazuh and Velociraptor binaries must also carry a valid Authenticode signature. No reboot needed.
  Deploy with GPO startup script, SCCM/MECM or by hand. Supports -WhatIf.
  Product and service names shown to users come from the bundle (edr-config/branding.json, set in
  deployment/deployment.yml); internal component names (WazuhSvc, Sysmon64) are kept for updates.
  Normally run by the single-file setup (<Product>-Setup.exe), which carries every component and
  calls this script with -SourcePath; it can also run on its own against the relay.
.EXAMPLE
  .\Install-EDRAgent.ps1 -Relay 10.101.1.5 -EnrollmentPasswordFile \\dc\edr$\authd.pass
.EXAMPLE
  .\Install-EDRAgent.ps1 -Relay 10.101.1.5 -StandbyRelay 10.101.1.6 -Group loc001 -EnrollmentPassword (Get-Content \\dc\edr$\authd.pass)
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)][string]$Relay,
    [string]$StandbyRelay = '',
    [string]$Sms = '',
    [string]$Group = '',                   # location group; read from the relay (region/location.json) when empty
    [string]$EnrollmentPassword = '',
    [string]$EnrollmentPasswordFile = '',  # preferred: keeps the password off the command line
    [string]$LogFile = '',
    [string]$AgentName = $env:COMPUTERNAME,
    [string]$SourcePath = '',              # optional local/UNC copy of the published bundle (initial install from media, spec 2.5)
    [string]$WazuhVersion = '4.14.12',
    [string]$VelociraptorVersion = '0.77.4',
    [switch]$BlockUsbStorageWrite,
    [switch]$ControlledFolderAccessAuditOnly,
    [switch]$NoDecoys                      # do not place ransomware decoy files
)

$ErrorActionPreference = 'Stop'
if ($LogFile -and -not $WhatIfPreference) {
    New-Item -ItemType Directory -Force -Path (Split-Path $LogFile) | Out-Null
    Start-Transcript -Path $LogFile -Append | Out-Null
}
if ($EnrollmentPasswordFile) { $EnrollmentPassword = (Get-Content $EnrollmentPasswordFile -Raw).Trim() }
if (-not $EnrollmentPassword) { throw 'enrollment password required (-EnrollmentPasswordFile or -EnrollmentPassword)' }
$Base = "http://${Relay}:8080"
$Work = Join-Path $env:ProgramData 'EDR'
$Ossec = "${env:ProgramFiles(x86)}\ossec-agent"
$Stage = Join-Path $Work 'staging'

# Product branding: defaults until read from the signed bundle below
$Brand = [ordered]@{ product_name = 'EDR'; short_name = 'edr'; agent_display_name = 'EDR agent'
                     responder_service = 'edr-responder'; responder_description = 'EDR response agent' }
function Write-Step([string]$m) { Write-Host "[$($Brand.product_name) install] $m" }

function Get-BundleFile([string]$Rel, [string]$Dest, [switch]$Region) {
    if (-not $PSCmdlet.ShouldProcess($Rel, 'download and verify')) { return }
    # region files (per-location configuration) always come from the relay; everything else from the
    # setup package (or bundle copy) when -SourcePath is given
    $manifest = $script:Manifest
    if ($SourcePath -and -not $Region -and -not (Test-Path (Join-Path $SourcePath $Rel)) -and $Rel -eq 'edr-config/root-ca.pem') {
        # a package built without the deployment's root CA (public reference build): take it from the relay,
        # checked against the relay's bundle manifest - the same check as without a package
        Write-Step 'root CA not in the package: taking it from the relay'
        Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Rel" -OutFile $Dest
        $manifest = Invoke-RestMethod -UseBasicParsing -Uri "$Base/manifest.json"
    }
    elseif ($SourcePath -and -not $Region) { Copy-Item (Join-Path $SourcePath $Rel) $Dest -Force }
    else { Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Rel" -OutFile $Dest }
    if ($Region) { return }
    $want = $manifest.files."payload/$Rel".sha256
    if (-not $want) { throw "$Rel is not part of the signed bundle" }
    $got = (Get-FileHash -Algorithm SHA256 $Dest).Hash.ToLower()
    if ($got -ne $want) { throw "checksum mismatch for $Rel" }
}

function Assert-Signed([string]$Path, [string]$PublisherPattern) {
    if (-not $PSCmdlet.ShouldProcess($Path, 'check Authenticode signature')) { return }
    $sig = Get-AuthenticodeSignature $Path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $PublisherPattern) {
        throw "Authenticode check failed for $Path ($($sig.Status), $($sig.SignerCertificate.Subject))"
    }
}

if ($PSCmdlet.ShouldProcess($Work, 'create working directories')) {
    New-Item -ItemType Directory -Force -Path $Work, $Stage | Out-Null
}

# ---------------------------------------------------------------- manifest
Write-Step "relay $Relay"
$script:Manifest = $null
if ($PSCmdlet.ShouldProcess($(if ($SourcePath) { 'setup package manifest' } else { "$Base/manifest.json" }), 'read manifest')) {
    if ($SourcePath) { $script:Manifest = Get-Content (Join-Path $SourcePath '..\manifest.json') -Raw | ConvertFrom-Json }
    else { $script:Manifest = Invoke-RestMethod -UseBasicParsing -Uri "$Base/manifest.json" }
    # The manifest signature is verified by edrctl on every tier (Global, SMS, relay) before it is
    # published; endpoints rely on the per-file hashes plus vendor Authenticode signatures.
}
if ($script:Manifest -and $script:Manifest.files.'payload/edr-config/branding.json') {
    $brandFile = Join-Path $Stage 'branding.json'
    Get-BundleFile 'edr-config/branding.json' $brandFile
    $json = Get-Content $brandFile -Raw | ConvertFrom-Json
    foreach ($k in @($Brand.Keys)) { if ($json.$k) { $Brand[$k] = [string]$json.$k } }
    if ($Brand.short_name -notmatch '^[a-z][a-z0-9]{1,15}$') { throw "invalid short_name in branding.json" }
    Write-Step "product: $($Brand.product_name)"
}

# Location group and standby relay published by the relay itself (roles/relay -> region/location.json)
if (-not $Group -or -not $StandbyRelay) {
    if ($PSCmdlet.ShouldProcess("$Base/region/location.json", 'read location')) {
        $loc = Invoke-RestMethod -UseBasicParsing -Uri "$Base/region/location.json"
        if (-not $Group) { $Group = [string]$loc.group }
        if (-not $StandbyRelay -and $loc.standby_relay) { $StandbyRelay = [string]$loc.standby_relay }
    }
    if (-not $Group -and -not $WhatIfPreference) { throw "no -Group given and the relay publishes no location" }
}
Write-Step "location group: $(if ($Group) { $Group } else { '(from relay)' })"

# ---------------------------------------------------------------- Wazuh agent
Write-Step "Wazuh agent $WazuhVersion"
$msi = Join-Path $Stage 'wazuh-agent.msi'
Get-BundleFile "wazuh-packages/wazuh-agent-$WazuhVersion-1.msi" $msi
Assert-Signed $msi 'Wazuh'
if ($PSCmdlet.ShouldProcess('wazuh-agent', 'install MSI')) {
    $msiArgs = @('/i', "`"$msi`"", '/qn', "WAZUH_MANAGER=$Relay", "WAZUH_REGISTRATION_SERVER=$Relay",
              "WAZUH_AGENT_GROUP=$Group", "WAZUH_AGENT_NAME=$AgentName", "WAZUH_REGISTRATION_PASSWORD=$EnrollmentPassword")
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "wazuh-agent MSI failed: $($p.ExitCode)" }
}

$servers = @($Relay) + @($StandbyRelay, $Sms | Where-Object { $_ })
$serverXml = ($servers | ForEach-Object {
    "    <server><address>$_</address><port>1514</port><protocol>tcp</protocol><max_retries>5</max_retries><retry_interval>10</retry_interval></server>"
}) -join "`r`n"
$conf = @"
<ossec_config>
  <client>
$serverXml
    <notify_time>60</notify_time><time-reconnect>300</time-reconnect><auto_restart>yes</auto_restart><crypto_method>aes</crypto_method>
    <enrollment><enabled>yes</enabled><manager_address>$Relay</manager_address><port>1515</port>
      <agent_name>$AgentName</agent_name><groups>$Group</groups>
      <authorization_pass_path>authd.pass</authorization_pass_path><server_ca_path>root-ca.pem</server_ca_path>
    </enrollment>
  </client>
  <client_buffer><disabled>no</disabled><queue_size>20000</queue_size><events_per_second>100</events_per_second></client_buffer>
  <active-response><disabled>no</disabled><ca_store>wpk_root.pem</ca_store><ca_verification>yes</ca_verification></active-response>
  <localfile><location>$Work\edr-selftest.log</location><log_format>syslog</log_format></localfile>
  <localfile><location>active-response\active-responses.log</location><log_format>syslog</log_format></localfile>
</ossec_config>
"@
if ($PSCmdlet.ShouldProcess("$Ossec\ossec.conf", 'write agent configuration')) {
    Set-Content -Path "$Ossec\ossec.conf" -Value $conf -Encoding ASCII
    Set-Content -Path "$Ossec\authd.pass" -Value $EnrollmentPassword -Encoding ASCII -NoNewline
    icacls "$Ossec\authd.pass" /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
    New-Item -ItemType File -Force -Path "$Work\edr-selftest.log" | Out-Null
}
if ($PSCmdlet.ShouldProcess('WazuhSvc', "show as '$($Brand.agent_display_name)'")) {
    # display name and description only: the service name stays WazuhSvc so agent upgrades keep working
    sc.exe config WazuhSvc DisplayName= "$($Brand.agent_display_name)" | Out-Null
    sc.exe description WazuhSvc "$($Brand.product_name): telemetry, detection and response" | Out-Null
}
Get-BundleFile 'edr-config/root-ca.pem' "$Ossec\root-ca.pem"
foreach ($f in 'isolate-host.cmd', 'isolate-host.ps1', 'edr-response.cmd', 'edr-response.ps1') {
    Get-BundleFile "edr-config/active-response/$f" "$Ossec\active-response\bin\$f"
}

# ---------------------------------------------------------------- Sysmon
Write-Step "Sysmon"
$sysmon = Join-Path $Stage 'Sysmon64.exe'
Get-BundleFile 'sysmon/Sysmon64.exe' $sysmon
Assert-Signed $sysmon 'Microsoft'
Get-BundleFile 'edr-config/sysmon/sysmonconfig-edr.xml' (Join-Path $Work 'sysmonconfig-edr.xml')
if ($PSCmdlet.ShouldProcess('Sysmon', 'install or reconfigure')) {
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & $sysmon -c (Join-Path $Work 'sysmonconfig-edr.xml') }
    else { & $sysmon -accepteula -i (Join-Path $Work 'sysmonconfig-edr.xml') }
}

# ---------------------------------------------------------------- response agent (Velociraptor client)
Write-Step "response agent (Velociraptor $VelociraptorVersion)"
$velo = Join-Path $Stage 'velociraptor.exe'
Get-BundleFile "velociraptor/velociraptor-v$VelociraptorVersion-windows-amd64.exe" $velo
Assert-Signed $velo 'Rapid7|Velocidex'
$veloCfg = Join-Path $Stage 'client.config.yaml'
Get-BundleFile 'region/velociraptor/client.config.yaml' $veloCfg -Region
# The service name and install path come from the client configuration issued by the regional
# server (Client.windows_installer, set from the branding by roles/velociraptor_server).
$script:ResponderService = $Brand.responder_service
if ($PSCmdlet.ShouldProcess('response agent', 'install service')) {
    $cfgText = (Get-Content $veloCfg -Raw).Replace('RELAY_ADDRESS', $Relay)
    Set-Content $veloCfg -Value $cfgText -Encoding ASCII
    if ($cfgText -match 'windows_installer:\s*\r?\n\s+service_name:\s*(\S+)') { $script:ResponderService = $Matches[1] }
    # remove the unbranded service of earlier installs (the client identity is kept in its writeback file)
    if ($script:ResponderService -ne 'Velociraptor' -and (Get-Service Velociraptor -ErrorAction SilentlyContinue)) {
        Stop-Service Velociraptor -Force -ErrorAction SilentlyContinue
        sc.exe delete Velociraptor | Out-Null
    }
    & $velo --config $veloCfg service install
}

# ---------------------------------------------------------------- Defender (air-gapped hardening)
Write-Step "Microsoft Defender Antivirus"
if ($PSCmdlet.ShouldProcess('Defender', 'apply air-gapped hardening')) {
    Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false `
        -DisableScriptScanning $false -DisableRemovableDriveScanning $false -DisableArchiveScanning $false `
        -PUAProtection Enabled -MAPSReporting Disabled -SubmitSamplesConsent NeverSend `
        -ScanAvgCPULoadFactor 30 -SignatureFallbackOrder 'FileShares' -CheckForSignaturesBeforeRunningScan $false
    $cfa = if ($ControlledFolderAccessAuditOnly) { 'AuditMode' } else { 'Enabled' }
    Set-MpPreference -EnableControlledFolderAccess $cfa -EnableNetworkProtection Enabled
    # Attack surface reduction rules that work without cloud protection (1 = block, 2 = audit)
    $asr = [ordered]@{
        'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550' = 1  # executable content from email/webmail
        'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' = 1  # Office creating child processes
        '3B576869-A4EC-4529-8536-B80A7769E899' = 1  # Office creating executable content
        '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84' = 1  # Office injecting into other processes
        'D3E037E1-3EB8-44C8-A917-57927947596D' = 1  # JS/VBS launching downloaded executables
        '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC' = 1  # obfuscated scripts
        '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B' = 1  # Win32 API calls from Office macros
        '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2' = 1  # credential stealing from LSASS
        'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4' = 1  # untrusted/unsigned processes from USB
        'E6DB77E5-3DF2-4CF1-B95A-636979351E5B' = 1  # persistence through WMI event subscription
        '56A863A9-875E-4185-98A7-B882C64B5CE5' = 1  # vulnerable signed drivers
        'D1E49AAC-8F56-4280-B9BA-993A6D77406C' = 2  # PsExec/WMI process creation (audit: breaks some management tools)
    }
    Set-MpPreference -AttackSurfaceReductionRules_Ids @($asr.Keys) -AttackSurfaceReductionRules_Actions @($asr.Values)
}

# Offline signature updates from the relay every 4 hours (spec 2.3, 3.3)
$updater = Join-Path $Work 'Update-DefenderFromRelay.ps1'
$updaterBody = @"
`$ErrorActionPreference = 'Stop'
`$base = 'http://${Relay}:8080'
`$m = Invoke-RestMethod -UseBasicParsing "`$base/manifest.json"
`$arch = if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }
`$rel = "defender/`$arch/mpam-fe.exe"
`$dst = Join-Path '$Work' "mpam-fe-`$arch.exe"
Invoke-WebRequest -UseBasicParsing "`$base/`$rel" -OutFile `$dst
if ((Get-FileHash -Algorithm SHA256 `$dst).Hash.ToLower() -ne `$m.files."payload/`$rel".sha256) { throw 'hash mismatch' }
`$s = Get-AuthenticodeSignature `$dst
if (`$s.Status -ne 'Valid' -or `$s.SignerCertificate.Subject -notmatch 'Microsoft') { throw 'signature invalid' }
`$before = (Get-MpComputerStatus).AntivirusSignatureVersion
Start-Process -FilePath `$dst -ArgumentList '-q' -Wait
Add-Content '$Work\defender-update.log' ("{0} {1} -> {2}" -f (Get-Date -Format s), `$before, (Get-MpComputerStatus).AntivirusSignatureVersion)
"@
$taskPath = "\$($Brand.product_name)\"
if ($PSCmdlet.ShouldProcess("${taskPath}Defender update", 'register scheduled task')) {
    Set-Content -Path $updater -Value $updaterBody -Encoding ASCII
    # the task of earlier installs had another name
    Get-ScheduledTask -TaskName 'EDR-DefenderUpdate' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$updater`""
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 4)
    Register-ScheduledTask -TaskPath $taskPath -TaskName 'Defender update' -Description "$($Brand.product_name): offline Defender signature updates from the location relay" `
        -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
}

# ---------------------------------------------------------------- device control and auditing
if ($PSCmdlet.ShouldProcess('Audit policy', 'enable Plug and Play auditing (event 6416)')) {
    auditpol /set /subcategory:"Plug and Play Events" /success:enable | Out-Null
}
if ($BlockUsbStorageWrite -and $PSCmdlet.ShouldProcess('Removable storage', 'deny write')) {
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'
    New-Item -Force -Path $k | Out-Null
    Set-ItemProperty -Path $k -Name Deny_Write -Value 1 -Type DWord
}

# ---------------------------------------------------------------- ransomware decoys
# Hidden files the agent watches in real time (policy key decoys.enabled); changing, deleting or
# renaming one isolates the endpoint (rules 100310/100311). The Default profile gets them too, so new
# user profiles start with them. Created once and never rewritten: rewriting would trigger them.
# Names are kept in step with edrctl policy.py (DECOY_NAMES).
$DecoyNames = '!0000-edr-decoy.docx', '!0000-edr-decoy.pdf', 'zzzz-edr-decoy.xlsx'
if (-not $NoDecoys) {
    $profiles = Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin 'Public', 'All Users', 'Default User' } | ForEach-Object { Join-Path $_.FullName 'Documents' }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    foreach ($dir in @(Join-Path $env:PUBLIC 'Documents') + @($profiles)) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
        foreach ($name in $DecoyNames) {
            $file = Join-Path $dir $name
            if ((Test-Path -LiteralPath $file) -or -not $PSCmdlet.ShouldProcess($file, 'place ransomware decoy')) { continue }
            $head = if ($name -like '*.pdf') { [Text.Encoding]::ASCII.GetBytes("%PDF-1.7`n") } else { [byte[]](0x50, 0x4B, 3, 4, 20, 0, 6, 0) }
            $body = [byte[]]::new(24576)
            $rng.GetBytes($body)
            [IO.File]::WriteAllBytes($file, [byte[]]($head + $body))
            (Get-Item -LiteralPath $file -Force).Attributes = 'Hidden, Archive'
        }
    }
}

# ---------------------------------------------------------------- start
if ($PSCmdlet.ShouldProcess('services', "start $($Brand.agent_display_name) and $script:ResponderService")) {
    Set-Service WazuhSvc -StartupType Automatic
    Restart-Service WazuhSvc
    Start-Service $script:ResponderService -ErrorAction SilentlyContinue
}
Write-Step 'done'
