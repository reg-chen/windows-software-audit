#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName='Installer')]
param(
    [Parameter(Mandatory,ParameterSetName='Fixture')][switch]$Fixture,
    [Parameter(Mandatory,ParameterSetName='Installer')][string]$InstallerPath,
    [Parameter(Mandatory,ParameterSetName='Installer')][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory,ParameterSetName='Installer')][string]$Publisher,
    [Parameter(Mandatory,ParameterSetName='Installer')][switch]$DisposableVM,
    [string[]]$InstallArguments = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART'),
    [string]$SysmonPath,
    [switch]$AllowHostedIntegrationTest,
    [switch]$AutoUninstallNewEntry,
    [string]$UninstallDisplayName,
    [string[]]$UninstallArguments = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART'),
    [ValidateRange(5,900)][int]$IdleSeconds = 120,
    [switch]$InteractiveInput,
    [string]$OutputDirectory = (Join-Path $env:TEMP ('software-audit-' + [guid]::NewGuid()))
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
function Save-Json($Name,$Data) {
    ConvertTo-Json -InputObject $Data -Depth 12 | Set-Content -LiteralPath (Join-Path $OutputDirectory ($Name+'.json')) -Encoding UTF8
}
function Registry-Inventory($Roots) {
    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $keys = @((Get-Item -LiteralPath $root)) + @(Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue)
        foreach ($key in $keys) {
            foreach ($name in $key.GetValueNames()) {
                [pscustomobject]@{ Key=$key.Name; Name=$name; Value=($key.GetValue($name) | ConvertTo-Json -Compress -Depth 4) }
            }
            if (-not $key.ValueCount) { [pscustomobject]@{Key=$key.Name; Name=''; Value=''} }
        }
    }
}
$roots = @(
    'HKCU:\Software\Microsoft\CTF\TIP','HKLM:\Software\Microsoft\CTF\TIP',
    'HKLM:\Software\WOW6432Node\Microsoft\CTF\TIP','HKCU:\Keyboard Layout',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
$uninstallRoots = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
function Get-UninstallEntries {
    @(Get-ItemProperty -Path $uninstallRoots -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object PSPath,DisplayName,DisplayVersion,Publisher,InstallLocation,UninstallString,QuietUninstallString)
}
function Snapshot {
    [ordered]@{
        Registry=@(Registry-Inventory $roots)
        Tasks=@(Get-ScheduledTask | ForEach-Object { [pscustomobject]@{Path=$_.TaskPath;Name=$_.TaskName;Actions=@($_.Actions | Select-Object Execute,Arguments,WorkingDirectory);Triggers=@($_.Triggers | Select-Object Enabled,StartBoundary,EndBoundary)} })
        Services=@(Get-CimInstance Win32_Service | Select-Object Name,PathName,StartMode,StartName)
        Processes=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath)
        Uninstall=@(Get-UninstallEntries)
        Tcp=@(Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object OwningProcess,State,RemoteAddress,RemotePort)
        Udp=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object OwningProcess,LocalAddress,LocalPort)
    }
}
function Compare-Snapshot($Before,$After) {
    $result=[ordered]@{}
    foreach ($name in $Before.Keys) {
        $a=@($Before[$name] | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 8 -Compress })
        $b=@($After[$name] | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 8 -Compress })
        $result[$name]=@(
            Compare-Object -ReferenceObject (@('BASELINE')+$a) -DifferenceObject (@('BASELINE')+$b) |
                ForEach-Object { [pscustomobject]@{Change=$_.SideIndicator;Item=($_.InputObject | ConvertFrom-Json)} }
        )
    }
    $result
}
function Signature($Path) {
    $s=Get-AuthenticodeSignature -LiteralPath $Path
    [pscustomobject]@{Path=$Path; SHA256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash; Status=[string]$s.Status; Subject=$s.SignerCertificate.Subject; Thumbprint=$s.SignerCertificate.Thumbprint}
}
function Run-Exe($Path,$Arguments) {
    $p=Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru
    if (-not $p.WaitForExit(180000)) { throw "Process timed out; discard VM: $Path" }
    $p.ExitCode
}
$stage='initialization'
$started=Get-Date
$sysmonLog='Microsoft-Windows-Sysmon/Operational'
$sysmonStart=$null
$metadata=[ordered]@{Mode=$PSCmdlet.ParameterSetName;StartedUtc=$started.ToUniversalTime().ToString('o');InputTest='Not performed';Sysmon='Not enabled';Status='Incomplete'}
try {
    if (-not $Fixture) {
        if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -ne 'self-hosted' -and -not $AllowHostedIntegrationTest) { throw 'Hosted integration test requires explicit opt-in.' }
        $principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as administrator inside a disposable Windows VM.' }
        if (-not $SysmonPath) { throw 'Provide a Microsoft-signed Sysmon64.exe for dynamic monitoring.' }
        $InstallerPath=(Resolve-Path -LiteralPath $InstallerPath).Path
        $sig=Signature $InstallerPath
        Save-Json 'installer-signature' $sig
        if ($sig.Status -ne 'Valid' -or $sig.SHA256 -ne $ExpectedSha256 -or $sig.Subject -notmatch [regex]::Escape($Publisher)) { throw 'Installer identity validation failed.' }
        $SysmonPath=(Resolve-Path -LiteralPath $SysmonPath).Path
        $sysSig=Signature $SysmonPath
        if ($sysSig.Status -ne 'Valid' -or $sysSig.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)' -or $sysSig.Subject -notmatch '(?i)(?:^|,\s*)CN=(?:Microsoft Windows Publisher|Microsoft Corporation)(?:,|$)') { throw 'Sysmon signature validation failed.' }
        if (Get-Service -Name Sysmon,Sysmon64 -ErrorAction SilentlyContinue) { throw 'Existing Sysmon service detected; use a fresh disposable VM.' }
        $config=Join-Path $OutputDirectory 'sysmon.xml'
        @'
<Sysmon schemaversion="4.50">
  <HashAlgorithms>SHA256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <ProcessTerminate onmatch="exclude" />
    <NetworkConnect onmatch="exclude" />
    <DnsQuery onmatch="exclude" />
    <FileCreate onmatch="exclude" />
    <RegistryEvent onmatch="exclude" />
    <ImageLoad onmatch="exclude" />
  </EventFiltering>
</Sysmon>
'@ | Set-Content -LiteralPath $config -Encoding UTF8
        $exit=Run-Exe $SysmonPath @('-accepteula','-i',('"' + $config + '"'))
        if ($exit -ne 0) { throw "Sysmon setup failed: $exit" }
        if (-not (Get-WinEvent -ListLog $sysmonLog -ErrorAction Stop).IsEnabled) { throw 'Sysmon event channel is disabled.' }
        $sysmonStart=Get-Date
        & wevtutil.exe sl $sysmonLog /ms:268435456
        if ($LASTEXITCODE -ne 0) { throw 'Cannot expand Sysmon log.' }
        $metadata.Sysmon='Enabled'
    } else {
        $roots += 'HKCU:\Software\WindowsSoftwareAuditFixture'
    }
    $stage='baseline'
    $before=Snapshot
    Save-Json 'baseline' $before
    $stage='install'
    if ($Fixture) {
        New-Item -Path 'HKCU:\Software\WindowsSoftwareAuditFixture' -Force | Out-Null
        New-ItemProperty -Path 'HKCU:\Software\WindowsSoftwareAuditFixture' -Name 'Marker' -Value 'fixture-only' -Force | Out-Null
        $exit=Run-Exe "$env:SystemRoot\System32\cmd.exe" @('/d','/c','exit','0')
    } else {
        $exit=Run-Exe $InstallerPath $InstallArguments
    }
    $metadata.InstallExitCode=$exit
    if ($exit -ne 0) { throw "Installer exited with $exit" }
    $stage='idle'
    $metadata.IdleStartUtc=(Get-Date).ToUniversalTime().ToString('o')
    Start-Sleep -Seconds $IdleSeconds
    $installed=Snapshot
    Save-Json 'installed' $installed
    Save-Json 'install-delta' (Compare-Snapshot $before $installed)
    if ($Fixture) {
        $delta=Compare-Snapshot $before $installed
        if (-not @($delta.Registry | Where-Object { $_.Change -eq '=>' -and $_.Item.Name -eq 'Marker' -and $_.Item.Value -match 'fixture-only' }).Count) { throw 'Fixture registry addition was not detected.' }
    }
    if (-not $Fixture) {
        $newEntries=@($installed.Uninstall | Where-Object { $_.PSPath -notin @($before.Uninstall.PSPath) })
        Save-Json 'new-applications' $newEntries
        $binaries=@(foreach ($entry in $newEntries) {
            $location=$entry.InstallLocation
            if (-not $location -or -not (Test-Path -LiteralPath $location -PathType Container)) { continue }
            $resolved=(Resolve-Path -LiteralPath $location).Path.TrimEnd('\')
            $allowed=@($env:ProgramFiles,[Environment]::GetEnvironmentVariable('ProgramFiles(x86)'),(Join-Path $env:LOCALAPPDATA 'Programs')) | Where-Object { $_ }
            if (-not @($allowed | Where-Object { $resolved.StartsWith($_.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
            Get-ChildItem -LiteralPath $resolved -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe','.dll','.sys' } | Select-Object -First 200 | ForEach-Object { Signature $_.FullName }
        })
        Save-Json 'installed-binaries' $binaries
        if ($AutoUninstallNewEntry -and -not $UninstallDisplayName) {
            if ($newEntries.Count -eq 1) { $UninstallDisplayName=$newEntries[0].DisplayName }
            else { $metadata.Uninstall='Skipped: no unique new uninstall entry' }
        }
    }
    if ($InteractiveInput -and -not $Fixture) {
        $stage='input'
        $metadata.InputStartUtc=(Get-Date).ToUniversalTime().ToString('o')
        Write-Host 'In this VM, open Notepad, select the installed IME, and type synthetic text only. Do not sign in or enable AI.'
        $confirmation=Read-Host 'After confirming actual composition and committing text, enter TESTED; otherwise enter SKIP'
        $metadata.InputTest=if ($confirmation -ceq 'TESTED') {'Operator confirmed synthetic IME input'} else {'Not confirmed'}
        $metadata.InputEndUtc=(Get-Date).ToUniversalTime().ToString('o')
        Save-Json 'after-input' (Snapshot)
    }
    $stage='uninstall'
    if ($Fixture) {
        Remove-Item -LiteralPath 'HKCU:\Software\WindowsSoftwareAuditFixture' -Recurse -Force
        $metadata.UninstallExitCode=0
    } elseif ($UninstallDisplayName) {
        $entries=@(Get-UninstallEntries | Where-Object { $_.DisplayName -ceq $UninstallDisplayName })
        if ($entries.Count -ne 1) { throw 'Uninstall display name must match exactly one registered application.' }
        $command=$entries[0].QuietUninstallString
        if (-not $command) { $command=$entries[0].UninstallString }
        if ($command -match '^\s*"([^"]+\.exe)"(?:\s|$)') { $exe=$Matches[1] }
        elseif ($command -match '^\s*([A-Za-z]:\\[^"]+?\.exe)(?:\s|$)') { $exe=$Matches[1] }
        else { throw 'Unsupported uninstall command; use interactive uninstall.' }
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Uninstaller path not found.' }
        Save-Json 'uninstaller-signature' (Signature $exe)
        $metadata.UninstallExitCode=Run-Exe $exe $UninstallArguments
        if ($metadata.UninstallExitCode -ne 0) { throw 'Uninstaller failed.' }
    } elseif ($InteractiveInput) {
        Read-Host 'Uninstall the application through Settings, then press Enter' | Out-Null
        $metadata.Uninstall='Operator prompted; not independently confirmed'
    } elseif (-not $metadata.Uninstall) { $metadata.Uninstall='Not performed' }
    $after=Snapshot
    Save-Json 'after-uninstall' $after
    Save-Json 'remaining-delta' (Compare-Snapshot $before $after)
    if ($Fixture -and (Test-Path -LiteralPath 'HKCU:\Software\WindowsSoftwareAuditFixture')) { throw 'Fixture cleanup failed.' }
    $metadata.Status='Completed observation (not a safety verdict)'
} catch {
    $metadata.ErrorStage=$stage
    $metadata.Error=$_.Exception.Message
    throw
} finally {
    if ($Fixture -and (Test-Path -LiteralPath 'HKCU:\Software\WindowsSoftwareAuditFixture')) { Remove-Item -LiteralPath 'HKCU:\Software\WindowsSoftwareAuditFixture' -Recurse -Force }
    if ($sysmonStart) {
        try {
            $events=@(Get-WinEvent -FilterHashtable @{LogName=$sysmonLog;StartTime=$sysmonStart} -ErrorAction Stop | ForEach-Object {
                $xml=[xml]$_.ToXml()
                $fields=[ordered]@{}
                foreach ($field in $xml.Event.EventData.Data) { $fields[[string]$field.Name]=[string]$field.'#text' }
                [pscustomobject]@{Id=$_.Id;RecordId=$_.RecordId;TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o');Data=$fields}
            })
            Save-Json 'sysmon-events' $events
            $metadata.EventCounts=@($events | Group-Object Id | Select-Object Name,Count)
            $metadata.SysmonOldestRecord=(Get-WinEvent -LogName $sysmonLog -Oldest -MaxEvents 1).TimeCreated.ToUniversalTime().ToString('o')
        } catch { $metadata.SysmonExportError=$_.Exception.Message }
    }
    $metadata.FinishedUtc=(Get-Date).ToUniversalTime().ToString('o')
    Save-Json 'summary' $metadata
    Write-Host "Local reports: $OutputDirectory"
}
