#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'This integration fixture requires an ephemeral GitHub-hosted runner.' }
$root=Join-Path $env:RUNNER_TEMP 'smartbopomofo-acl'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$installer=Join-Path $root 'SmartBopomofo_v1.0.0-Installer.exe'
$installDir=Join-Path $env:ProgramFiles 'AI_IME'
$tip='{DDB7D74D-86E1-47F9-936C-94ADA7E026D4}'
$regRoots=@(
    "HKLM:\SOFTWARE\Microsoft\CTF\TIP\$tip",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\CTF\TIP\$tip",
    "HKCU:\SOFTWARE\Microsoft\CTF\TIP\$tip",
    "HKLM:\SOFTWARE\Classes\CLSID\$tip",
    "HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID\$tip",
    "HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID\$tip",
    "HKCU:\SOFTWARE\Classes\CLSID\$tip",
    'HKCU:\Software\92C48D8E-D9F3-4780-BC30-0E0476D4D133'
)
function Report($label,$value) {
    Write-Host ($label+': '+(ConvertTo-Json -InputObject $value -Compress -Depth 6))
}
function Get-DaclRecord([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return [pscustomobject]@{Path=$path;Exists=$false} }
    try {
        # Read registry security directly using the 64-bit registry view. The
        # PowerShell provider in this runner reported existing keys as missing.
        $regPath=$path -replace '^Microsoft\.PowerShell\.Core\\Registry::','' -replace '^Registry::',''
        if ($regPath -match '^(HKLM:|HKEY_LOCAL_MACHINE|HKCU:|HKEY_CURRENT_USER)\\(.+)$') {
            $hive=if ($Matches[1] -in 'HKLM:','HKEY_LOCAL_MACHINE') {[Microsoft.Win32.RegistryHive]::LocalMachine} else {[Microsoft.Win32.RegistryHive]::CurrentUser}
            $subPath=$Matches[2]
            $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,[Microsoft.Win32.RegistryView]::Registry64)
            $key=$null
            try {
                $key=$base.OpenSubKey($subPath,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,[Security.AccessControl.RegistryRights]::ReadKey)
                if ($null -eq $key) { throw "Registry key could not be opened: $subPath" }
                $sections=[Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
                $acl=$key.GetAccessControl($sections)
            } finally {
                if ($null -ne $key) { $key.Dispose() }
                $base.Dispose()
            }
        } else {
            $acl=Get-Acl -LiteralPath $path -ErrorAction Stop
        }
        $rules=@(foreach ($ace in $acl.Access) {
            $sid=try { $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { [string]$ace.IdentityReference }
            $rights=if ($ace.PSObject.Properties['FileSystemRights']) {[string]$ace.FileSystemRights} elseif ($ace.PSObject.Properties['RegistryRights']) {[string]$ace.RegistryRights} else {'Unknown'}
            [pscustomobject]@{SID=$sid;Type=[string]$ace.AccessControlType;Rights=$rights;Inherited=$ace.IsInherited;Inheritance=[string]$ace.InheritanceFlags;Propagation=[string]$ace.PropagationFlags}
        })
        [pscustomobject]@{Path=$path;Exists=$true;Owner=$acl.Owner;Protected=$acl.AreAccessRulesProtected;SDDL=$acl.Sddl;Rules=$rules}
    } catch { [pscustomobject]@{Path=$path;Exists=$true;Error=$_.Exception.Message} }
}
# Fail before running the installer if the registry security reader is broken.
foreach ($probe in 'HKLM:\SOFTWARE','HKCU:\Software') {
    $test=Get-DaclRecord $probe
    if (-not $test.Exists -or $test.Error -or -not $test.SDDL) {
        Report 'ACL preflight failed' $test
        throw 'Registry DACL reader preflight failed.'
    }
}
# Parent directories and registry parent keys are recorded before and after.
$baseline=@($env:ProgramFiles,$installDir,(Join-Path $installDir 'Data'))
$baseline+=@($regRoots | ForEach-Object { Split-Path -Parent $_ })
$baseline+=@($regRoots)
$baseline=@($baseline | Sort-Object -Unique)
if (Test-Path -LiteralPath $installDir) { throw 'Fixture requires a clean installation directory.' }
$before=@($baseline | ForEach-Object { Get-DaclRecord $_ })
foreach ($record in $before) { Report 'Before ACL' $record }
if (@($before | Where-Object {$_.Error}).Count) { throw 'Baseline ACL read failed before installation.' }
Invoke-WebRequest -UseBasicParsing -Uri 'https://dl.smartbopomofo.com/SmartBopomofo_v1.0.0-Installer.exe' -OutFile $installer
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne 'aa1868cef42967568700d434f76780653bc32d2ba7ed415f8c598123c6f40320') { throw 'Installer hash mismatch.' }
$sig=Get-AuthenticodeSignature -LiteralPath $installer
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)CN=TuoYu Technology LTD\.(?:,|$)') { throw 'Installer signature mismatch.' }
Write-Host 'Pinned installer SHA256 and Authenticode validated.'
$p=Start-Process -FilePath $installer -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru
if (-not $p.WaitForExit(120000)) { throw 'Installer exceeded 120-second limit.' }
Report 'Installer exit code' $p.ExitCode
if ($p.ExitCode -ne 0) { throw 'Installation failed.' }
if (-not (Test-Path -LiteralPath $installDir)) { throw 'Expected installation directory missing.' }
$targets=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($path in $baseline) { [void]$targets.Add($path) }
# Enumerate ordinary files and directories, but do not traverse reparse points.
$pending=New-Object 'System.Collections.Generic.Queue[string]'
$pending.Enqueue($installDir)
$fileCount=0
$reparse=@()
$dataFiles=New-Object 'System.Collections.Generic.List[object]'
$dataDir=Join-Path $installDir 'Data'
while ($pending.Count) {
    $dir=$pending.Dequeue()
    foreach ($item in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
        $fileCount++
        if ($fileCount -gt 2000) { throw 'Installation tree exceeds 2000-entry audit bound.' }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            $reparse+=@($item.FullName)
            continue
        }
        [void]$targets.Add($item.FullName)
        if ($item.PSIsContainer) { $pending.Enqueue($item.FullName) }
        elseif ($item.FullName.StartsWith($dataDir+'\',[StringComparison]::OrdinalIgnoreCase)) {
            $isPE=$false
            if ($item.Length -ge 2) {
                $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                try { $isPE=($stream.ReadByte() -eq 77 -and $stream.ReadByte() -eq 90) } finally { $stream.Dispose() }
            }
            $dataFiles.Add([pscustomobject]@{Path=$item.FullName;Bytes=$item.Length;MZHeader=$isPE;ExecutableExtension=($item.Extension -match '^\.(exe|dll|sys|ocx|cpl|scr|com|msi|ps1|bat|cmd|vbs|js|jse|hta|py|psm1|lnk|wsf)$')})
        }
    }
}
foreach ($key in $regRoots) {
    if (Test-Path -LiteralPath $key) {
        foreach ($sub in @(Get-ChildItem -LiteralPath $key -Recurse -ErrorAction Stop)) {
            [void]$targets.Add($sub.PSPath)
            if ($targets.Count -gt 2500) { throw 'ACL target count exceeds audit bound.' }
        }
    }
}
# Group identical descriptors to keep public logs small; preserve every target path.
$after=@(foreach ($path in @($targets | Sort-Object)) { Get-DaclRecord $path })
foreach ($record in @($after | Where-Object {$_.Error -or -not $_.Exists})) { Report 'Unavailable ACL' $record }
foreach ($g in @($after | Where-Object {$_.Exists -and -not $_.Error} | Group-Object SDDL)) {
    $first=$g.Group[0]
    Report 'ACL group' ([pscustomobject]@{Owner=$first.Owner;Protected=$first.Protected;SDDL=$first.SDDL;Rules=$first.Rules;Paths=@($g.Group | ForEach-Object {$_.Path})})
}
foreach ($record in $before) {
    $new=@($after | Where-Object Path -eq $record.Path | Select-Object -First 1)
    if ($new.Count) { Report 'Baseline comparison' ([pscustomobject]@{Path=$record.Path;BeforeExists=$record.Exists;AfterExists=$new[0].Exists;SDDLChanged=($record.SDDL -ne $new[0].SDDL);Comparable=($record.Exists -and $new[0].Exists -and -not $record.Error -and -not $new[0].Error)}) }
}
Report 'Data file inventory' @($dataFiles.ToArray())
Report 'Reparse points not followed' @($reparse)
Report 'ACL coverage' ([pscustomobject]@{Targets=$targets.Count;Read=@($after | Where-Object {$_.Exists -and -not $_.Error}).Count;Missing=@($after | Where-Object {-not $_.Exists}).Count;Errors=@($after | Where-Object {$_.Error}).Count;DataFiles=$dataFiles.Count;EffectiveAccessTest='Not performed';NoInputOrAI=$true})
if (@($after | Where-Object {$_.Error}).Count -or $reparse.Count) { throw 'ACL coverage incomplete; inspect report.' }
foreach ($required in @($installDir,(Join-Path $installDir 'Data'),(Join-Path $installDir 'AI_IME_x64.dll'),(Join-Path $installDir 'AI_IME_x86.dll'))) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Required audit target missing: $required" }
}
Write-Host 'ACL observation complete. This is not an effective-access or runtime code-loading test.'
