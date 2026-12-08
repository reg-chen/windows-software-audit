#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Commit)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if ($Commit -notmatch '^[0-9a-f]{40}$') { throw 'Expected immutable commit SHA' }
$root=Join-Path $env:RUNNER_TEMP 'smartbopomofo-integration'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$installer=Join-Path $root 'SmartBopomofo_v1.0.0-Installer.exe'
$collector=Join-Path $root 'Invoke-Audit.ps1'
$reports=Join-Path $root 'reports'
New-Item -ItemType Directory -Path $reports -Force | Out-Null
$expected='aa1868cef42967568700d434f76780653bc32d2ba7ed415f8c598123c6f40320'
function Print-Report($name,$data) {
    Write-Host ($name+': '+(ConvertTo-Json -InputObject $data -Compress -Depth 7))
}
function Read-Report($name) {
    $p=Join-Path $reports ($name+'.json')
    if (Test-Path -LiteralPath $p) {
        $decoded=Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        foreach ($item in $decoded) { if ($null -ne $item) { Write-Output $item } }
    }
}
function Invoke-Tool($exe,$arguments,$seconds=120) {
    $p=Start-Process -FilePath $exe -ArgumentList $arguments -PassThru
    if (-not $p.WaitForExit($seconds*1000)) { throw "Tool timed out: $([IO.Path]::GetFileName($exe))" }
    if ($p.ExitCode -ne 0) { throw "Tool exited with $($p.ExitCode): $([IO.Path]::GetFileName($exe))" }
}
function Assert-MicrosoftSignature($exe) {
    $sig=Get-AuthenticodeSignature -LiteralPath $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { throw 'Microsoft tool signature validation failed.' }
}
# Exercise the actual JSON reader before any installer execution.
'[{"Id":1,"Data":{"ProcessGuid":"fixture-a"}},{"Id":3,"Data":{"ProcessGuid":"fixture-a"}}]' | Set-Content -LiteralPath (Join-Path $reports 'parser-fixture.json')
$fixture=@(Read-Report 'parser-fixture' | Where-Object Id -eq 1)
if ($fixture.Count -ne 1 -or $fixture[0].Data.ProcessGuid -ne 'fixture-a') { throw 'JSON parser fixture failed.' }
Remove-Item -LiteralPath (Join-Path $reports 'parser-fixture.json')
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/reg-chen/windows-software-audit/$Commit/Invoke-Audit.ps1" -OutFile $collector
$tokens=$null
$errors=$null
[System.Management.Automation.Language.Parser]::ParseFile($collector,[ref]$tokens,[ref]$errors) | Out-Null
if ($errors.Count) { throw ($errors | Out-String) }
Invoke-WebRequest -UseBasicParsing -Uri 'https://dl.smartbopomofo.com/SmartBopomofo_v1.0.0-Installer.exe' -OutFile $installer
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $expected) { throw 'Installer hash mismatch.' }
$sig=Get-AuthenticodeSignature -LiteralPath $installer
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)CN=TuoYu Technology LTD\.(?:,|$)') { throw 'Installer publisher/signature mismatch.' }
Write-Host 'Official installer SHA256 and Authenticode validated.'
foreach ($name in 'Sysmon','ProcessMonitor') {
    $zip=Join-Path $root ($name+'.zip')
    Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/$name.zip" -OutFile $zip
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $root $name)
}
$sysmon=Join-Path $root 'Sysmon\Sysmon64.exe'
$procmon=Join-Path $root 'ProcessMonitor\Procmon64.exe'
Assert-MicrosoftSignature $sysmon
Assert-MicrosoftSignature $procmon
$pml=Join-Path $root 'capture.pml'
$csv=Join-Path $root 'capture.csv'
$started=$false
$auditError=$null
$procmonError=$null
try {
    $pm=Start-Process -FilePath $procmon -ArgumentList @('/AcceptEula','/Quiet','/Minimized','/NoFilter','/BackingFile',('"'+$pml+'"'),'/Runtime','300') -PassThru
    $started=$true
    Invoke-Tool $procmon @('/WaitForIdle') 45
    if (-not (Test-Path -LiteralPath $pml)) { throw 'Procmon backing file not created.' }
    Write-Host 'Procmon capture started before installation.'
    # No sign-in, AI, model downloads, or uninstall action.
    & $collector -InstallerPath $installer -ExpectedSha256 $expected -Publisher 'TuoYu Technology LTD.' -DisposableVM -AllowHostedIntegrationTest -SysmonPath $sysmon -IdleSeconds 180 -OutputDirectory $reports
} catch {
    $auditError=$_
    Write-Host ('Audit exception: '+$_.Exception.Message)
} finally {
    if ($started) {
        try {
            if (Get-Process -Name Procmon,Procmon64 -ErrorAction SilentlyContinue) { Invoke-Tool $procmon @('/Terminate') 60 }
            if (-not (Test-Path -LiteralPath $pml)) { throw 'Procmon trace absent.' }
            Print-Report 'Procmon trace bytes' (Get-Item -LiteralPath $pml).Length
            if ((Get-Item -LiteralPath $pml).Length -gt 2GB) { throw 'Procmon trace exceeds 2 GiB export limit.' }
            Invoke-Tool $procmon @('/AcceptEula','/Quiet','/OpenLog',('"'+$pml+'"'),'/SaveAs',('"'+$csv+'"')) 240
            if (-not (Test-Path -LiteralPath $csv)) { throw 'Procmon CSV absent.' }
        } catch {
            $procmonError=$_
            Write-Host ('Procmon export exception: '+$_.Exception.Message)
        }
    }
}
$summary=Read-Report 'summary'
if ($summary) { Print-Report 'Observation' $summary }
$apps=@(Read-Report 'new-applications')
$bins=@(Read-Report 'installed-binaries')
$events=@(Read-Report 'sysmon-events')
$creation=@($events | Where-Object Id -eq 1)
Print-Report 'Parsed counts' ([pscustomobject]@{Applications=$apps.Count;Binaries=$bins.Count;Events=$events.Count;ProcessCreation=$creation.Count})
Print-Report 'Installed applications' @($apps | Select-Object DisplayName,DisplayVersion,Publisher)
Print-Report 'Signature counts' @($bins | Group-Object Status,Subject | Select-Object Name,Count)
Print-Report 'Installed binary names and signature status' @($bins | ForEach-Object { [pscustomobject]@{Name=[IO.Path]::GetFileName($_.Path);Status=$_.Status} })
$d=Read-Report 'install-delta'
if ($d) {
    Print-Report 'Install delta counts' @($d.PSObject.Properties | ForEach-Object { [pscustomobject]@{Category=$_.Name;Added=@($_.Value | Where-Object Change -eq '=>').Count;Removed=@($_.Value | Where-Object Change -eq '<=').Count} })
    Print-Report 'Changed service names' @($d.Services | Where-Object Change -eq '=>' | ForEach-Object {$_.Item.Name})
    Print-Report 'Changed scheduled task names' @($d.Tasks | Where-Object Change -eq '=>' | ForEach-Object {$_.Item.Path+$_.Item.Name})
    Print-Report 'TSF registry roots' @($d.Registry | Where-Object { $_.Item.Key -match '(?i)\\CTF\\TIP\\\{[0-9a-f-]+\}' } | ForEach-Object { if ($_.Item.Key -match '(?i)^(.+?\\CTF\\TIP\\\{[0-9a-f-]+\})') { $Matches[1] } } | Sort-Object -Unique)
}
$known=@($bins | ForEach-Object {$_.Path})
$ids=New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($e in $creation) {
    if (($e.Data.Image -ieq $installer -or $e.Data.Image -iin $known) -and $e.Data.ProcessGuid) { [void]$ids.Add($e.Data.ProcessGuid) }
}
do {
    $count=$ids.Count
    foreach ($e in $creation) {
        if ($e.Data.ParentProcessGuid -and $ids.Contains($e.Data.ParentProcessGuid) -and $e.Data.ProcessGuid) { [void]$ids.Add($e.Data.ProcessGuid) }
    }
} while ($ids.Count -gt $count)
$related=@($events | Where-Object { $_.Data.ProcessGuid -and $ids.Contains($_.Data.ProcessGuid) })
$hosts=New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($e in $events) {
    if ($e.Id -eq 7 -and $e.Data.ImageLoaded -iin $known -and $e.Data.ProcessGuid -and -not $ids.Contains($e.Data.ProcessGuid)) { [void]$hosts.Add($e.Data.ProcessGuid) }
}
$hostEvents=@($events | Where-Object { $_.Data.ProcessGuid -and $hosts.Contains($_.Data.ProcessGuid) })
function Print-Network($label,$set) {
    Print-Report "$label event counts" @($set | Group-Object Id | Select-Object Name,Count)
    Print-Report "$label endpoints" @($set | Where-Object { $_.Id -eq 3 -and $_.Data.DestinationIp -match '^[0-9a-fA-F:.]+$' } | ForEach-Object { [pscustomobject]@{Image=[IO.Path]::GetFileName($_.Data.Image);Protocol=$_.Data.Protocol;IP=$_.Data.DestinationIp;Port=$_.Data.DestinationPort} } | Sort-Object Image,Protocol,IP,Port -Unique | Select-Object -First 100)
    Print-Report "$label DNS" @($set | Where-Object { $_.Id -eq 22 -and $_.Data.QueryName -match '^[a-zA-Z0-9.-]{1,100}$' } | ForEach-Object {$_.Data.QueryName} | Sort-Object -Unique | Select-Object -First 50)
}
Print-Report 'Attributed process names' @($related | Where-Object Id -eq 1 | ForEach-Object {[IO.Path]::GetFileName($_.Data.Image)} | Sort-Object -Unique)
Print-Network 'Attributed' $related
Print-Report 'Other hosts loading installed modules' @($hostEvents | Where-Object { $_.Id -eq 7 -and $_.Data.ImageLoaded -iin $known } | ForEach-Object { [pscustomobject]@{Host=[IO.Path]::GetFileName($_.Data.Image);Module=[IO.Path]::GetFileName($_.Data.ImageLoaded)} } | Sort-Object Host,Module -Unique | Select-Object -First 100)
Print-Network 'Host process (not causal attribution)' $hostEvents
if (Test-Path -LiteralPath $csv) {
    # PID + process basename matching is best effort (PID reuse is possible).
    $processKeys=@{}
    $hostKeys=@{}
    foreach ($e in $related) {
        if ($e.Data.ProcessId -and $e.Data.Image) { $processKeys[([string]$e.Data.ProcessId+'|'+[IO.Path]::GetFileName($e.Data.Image))]=$true }
    }
    foreach ($e in $hostEvents) {
        if ($e.Data.ProcessId -and $e.Data.Image) { $hostKeys[([string]$e.Data.ProcessId+'|'+[IO.Path]::GetFileName($e.Data.Image))]=$true }
    }
    $counts=@{}
    $total=0
    $matched=0
    $hostMatched=0
    Import-Csv -LiteralPath $csv | ForEach-Object {
        $total++
        $key=[string]$_.PID+'|'+$_.'Process Name'
        if ($processKeys.ContainsKey($key)) { $group='Attributed';$matched++ }
        elseif ($hostKeys.ContainsKey($key)) { $group='Host';$hostMatched++ }
        else { return }
        $path=$_.Path
        $category=if ($path -match '(?i)\\(Login Data|Cookies|Local State|logins\.json|key4\.db)(?:$|[-.])|\\(Microsoft\\Credentials|Microsoft\\Protect|\.ssh)\\') {'Credential-store path'}
            elseif ($path -match '(?i)\\(Documents|Desktop|Downloads)\\') {'User files'}
            elseif ($path -match '(?i)\\AppData\\') {'AppData'}
            elseif ($path -match '(?i)^HK') {'Registry'}
            else {'Other'}
        $bucket=$group+'|'+$category+'|'+$_.Operation+'|'+$_.Result
        if (-not $counts.ContainsKey($bucket)) { $counts[$bucket]=0 }
        $counts[$bucket]++
    }
    Print-Report 'Procmon event totals' ([pscustomobject]@{All=$total;Attributed=$matched;Host=$hostMatched})
    Print-Report 'Procmon credential-store and user-file operations (path categories only)' @($counts.GetEnumerator() | Where-Object Key -match '\|(Credential-store path|User files)\|' | Sort-Object Value -Descending | Select-Object -First 60 | ForEach-Object {[pscustomobject]@{CategoryOperationResult=$_.Key;Count=$_.Value}})
    Print-Report 'Procmon top attributed/host operations' @($counts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 60 | ForEach-Object {[pscustomobject]@{CategoryOperationResult=$_.Key;Count=$_.Value}})
    if (-not $total -or -not $matched) { throw 'Procmon has no attributed events; observation incomplete.' }
}
Write-Host 'Scope: install and idle; no uninstall, sign-in, AI, or verified interactive input. No raw traces uploaded.'
if ($auditError) { throw $auditError }
if ($procmonError) { throw $procmonError }
if (-not $summary -or $summary.SysmonExportError -or $summary.Sysmon -ne 'Enabled' -or -not $ids.Count -or $events.Count -ne [int](($summary.EventCounts | Measure-Object -Property Count -Sum).Sum)) { throw 'Insufficient Sysmon evidence.' }
if (-not (Test-Path -LiteralPath $csv)) { throw 'Procmon evidence missing.' }
