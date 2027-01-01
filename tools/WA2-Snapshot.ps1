#requires -Version 7.0
<#
Capture game files and saves, or check a captured set. No operation restores
anything in place. The only copy targets are freshly created directories.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Capture','Verify','CompareLive','RehearseSaves','SelfTest')]
    [string]$Action,
    [string]$Snapshot,
    [string]$GameDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$backupBase = Join-Path $env:USERPROFILE 'WA2-Backups'
$docDir = [Environment]::GetFolderPath('MyDocuments')
$testBase = Join-Path $env:LOCALAPPDATA 'WA2-Rollback'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'

function Assert-WA2Closed {
    if (Get-Process -Name 'WA2*' -ErrorAction SilentlyContinue) {
        throw 'WA2 is running. No live comparison or backup can be certified.'
    }
}

function Assert-WA2PlainPath([string]$Path) {
    $candidate = [IO.Path]::GetFullPath($Path)
    while ($candidate) {
        if (Test-Path -LiteralPath $candidate) {
            $attrs = [IO.File]::GetAttributes($candidate)
            if ($attrs -band [IO.FileAttributes]::ReparsePoint) { throw "Link or reparse point: $candidate" }
        }
        $candidate = [IO.Path]::GetDirectoryName($candidate)
    }
}

function New-WA2Folder([string]$Base,[string]$Name) {
    $target = Join-Path $Base $Name
    Assert-WA2PlainPath $target
    [void][IO.Directory]::CreateDirectory($Base)
    if (Test-Path -LiteralPath $target) { throw "Destination already exists: $target" }
    return (New-Item -ItemType Directory -Path $target).FullName
}

function Get-WA2Tree([string]$Root, [switch]$Hashes) {
    Assert-WA2PlainPath $Root
    if (-not [IO.Directory]::Exists($Root)) { throw "Missing directory: $Root" }
    foreach ($item in (Get-ChildItem -LiteralPath $Root -Force -Recurse | Sort-Object FullName)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link in source tree: $($item.FullName)" }
        $rel = [IO.Path]::GetRelativePath($Root,$item.FullName)
        if ($item.PSIsContainer) {
            [ordered]@{ path=$rel; kind='directory' }
            continue
        }
        foreach ($s in (Get-Item -LiteralPath $item.FullName -Stream '*' | Sort-Object Stream)) {
            $default = $s.Stream -eq ':$DATA'
            $key = if ($default) { $rel } else { $rel + ':' + $s.Stream }
            $row = [ordered]@{
                path = $key
                kind = if ($default) { 'file' } else { 'stream' }
                size = [long]$s.Length
                modified = $item.LastWriteTimeUtc.Ticks.ToString()
            }
            if ($Hashes) {
                $fs = [IO.File]::OpenRead((Join-Path $Root $key))
                try { $row.sha256 = (Get-FileHash -InputStream $fs -Algorithm SHA256).Hash }
                finally { $fs.Dispose() }
            }
            $row
        }
    }
}

function Assert-WA2Equal($Expected, $Actual, [string]$Title) {
    $a = ConvertTo-Json -InputObject @($Expected) -Depth 6 -Compress
    $b = ConvertTo-Json -InputObject @($Actual) -Depth 6 -Compress
    if ($a -cne $b) { throw "Mismatch: $Title. No original file will be overwritten." }
}

function Copy-WA2Tree([string]$From,[string]$To) {
    Assert-WA2PlainPath $To
    if (Test-Path -LiteralPath $To) { throw "Copy target exists: $To" }
    if ([IO.Path]::GetFullPath($To).StartsWith([IO.Path]::GetFullPath($From).TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Destination would be inside the source tree.'
    }
    & "$env:SystemRoot\System32\robocopy.exe" $From $To /E /COPY:DAT /DCOPY:DAT /XJ /R:1 /W:1 /NP /NJH /NJS /NFL /NDL /IOMAXSIZE:1M /IORATE:100M
    if ($LASTEXITCODE -notin @(0,1)) { throw "Robocopy status $LASTEXITCODE for $From" }
}

function Get-WA2Sources {
    if (!$GameDir) {
        . (Join-Path $PSScriptRoot '..\isolation\LocalConfig.ps1')
        $GameDir=(Get-WA2LocalConfig).Game
    }
    $dir = (Get-Item -LiteralPath $GameDir -Force).FullName
    if (-not [IO.File]::Exists((Join-Path $dir 'WA2_chs.exe'))) { throw 'Missing WA2_chs.exe' }
    $leaf = Join-Path $docDir 'Leaf'
    if (-not [IO.File]::Exists((Join-Path $leaf 'WHITE ALBUM2\Sys.sav'))) { throw 'Missing current system save' }
    $map = [ordered]@{}
    foreach ($d in (Get-ChildItem -LiteralPath $leaf -Force -Directory -Filter 'WHITE ALBUM2*' | Sort-Object Name)) {
        $map[('Leaf\'+$d.Name)] = $d.FullName
    }
    $map['Game'] = $dir
    return $map
}

function Test-WA2Copy {
    $p = New-WA2Folder $testBase "selftest-$stamp"
    $src = New-WA2Folder $p '模拟目录'
    $dst = Join-Path $p 'copy'
    [void](New-WA2Folder $src '空目录')
    $file = Join-Path $src 'test.sav'
    [IO.File]::WriteAllText($file,'fixture')
    [IO.File]::WriteAllText($file+':FixtureData','fixture stream')
    $baseline = @(Get-WA2Tree $src -Hashes)
    if ($baseline.Count -ne 3) { throw 'File, stream, or empty directory missing' }
    Copy-WA2Tree $src $dst
    $throughJson = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $baseline -Depth 6) -AsHashtable
    Assert-WA2Equal $throughJson @(Get-WA2Tree $dst -Hashes) 'synthetic copy'
    $rejected = $false
    try { Copy-WA2Tree $src $dst } catch { if ($_.Exception.Message -like 'Copy target exists:*') { $rejected=$true } else { throw } }
    if (-not $rejected) { throw 'Overwrite protection failed' }
    $target = Join-Path $dst 'test.sav'
    [IO.File]::WriteAllText($target,'fixturE')
    [IO.File]::SetLastWriteTimeUtc($target,[IO.File]::GetLastWriteTimeUtc($file))
    $detected = $false
    try { Assert-WA2Equal $baseline @(Get-WA2Tree $dst -Hashes) 'tamper' }
    catch { if ($_.Exception.Message -like 'Mismatch:*') { $detected=$true } else { throw } }
    if (-not $detected) { throw 'Content verification failed' }
    Assert-WA2Equal $baseline @(Get-WA2Tree $src -Hashes) 'untouched source'
    Write-Output 'PASS: empty folder, alternate stream, no overwrite, same-size corruption, unchanged source.'
}

if ($Action -eq 'SelfTest') { Test-WA2Copy; return }
if ($Action -eq 'Capture') {
    Assert-WA2Closed
    $sources = Get-WA2Sources
    $state = [ordered]@{}
    $total = 0L
    foreach ($name in $sources.Keys) {
        $state[$name] = @(Get-WA2Tree $sources[$name])
        foreach ($item in $state[$name]) { if ($item.kind -ne 'directory') { $total += $item.size } }
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($backupBase))
    if ($drive.AvailableFreeSpace -lt ($total + 5GB)) { throw 'Too little free space for backup' }
    $folder = New-WA2Folder $backupBase ("baseline-" + $stamp)
    Write-Output "Backup target: $folder"
    $table = [ordered]@{}
    foreach ($name in $sources.Keys) {
        Assert-WA2Closed
        $src = $sources[$name]
        $dst = Join-Path $folder $name
        Write-Output "Copying $name"
        Copy-WA2Tree $src $dst
        $table[$name] = @(Get-WA2Tree $src -Hashes)
        Assert-WA2Equal $table[$name] @(Get-WA2Tree $dst -Hashes) "SHA-256 and inventory for $name"
        Write-Output "PASS: $name"
    }
    Assert-WA2Closed
    $after = Get-WA2Sources
    Assert-WA2Equal @($sources.Keys) @($after.Keys) 'source folders'
    foreach ($name in $sources.Keys) {
        Assert-WA2Equal $state[$name] @(Get-WA2Tree $sources[$name]) "source stability for $name"
    }
    $report = [ordered]@{schema=1; captured=(Get-Date -Format o); bytes=$total; trees=$table}
    $json = Join-Path $folder 'manifest.json'
    ConvertTo-Json -InputObject $report -Depth 7 | Set-Content -LiteralPath $json -Encoding utf8NoBOM -NoNewline
    $digest = (Get-FileHash -LiteralPath $json -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $folder 'VERIFIED.sha256') -Value $digest -Encoding ascii
    Write-Output "PASS: $total bytes, manifest SHA-256 $digest"
    return
}
if (-not $Snapshot) { throw 'Specify -Snapshot with the verified backup folder.' }
$folder = (Get-Item -LiteralPath $Snapshot).FullName
Assert-WA2PlainPath $folder
if ([IO.Path]::GetDirectoryName($folder) -ne $backupBase) { throw 'Not a WA2 backup folder' }
$json = Join-Path $folder 'manifest.json'
$digest = Get-Content -LiteralPath (Join-Path $folder 'VERIFIED.sha256') -Raw
if ((Get-FileHash -LiteralPath $json -Algorithm SHA256).Hash -cne $digest.Trim()) { throw 'Manifest digest mismatch' }
$table = (Get-Content -LiteralPath $json -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable).trees
if ($Action -eq 'CompareLive') {
    Assert-WA2Closed
    $sources = Get-WA2Sources
    Assert-WA2Equal @($table.Keys) @($sources.Keys) 'live directories'
}
if ($Action -eq 'RehearseSaves') {
    $trial = New-WA2Folder $testBase ("restore-test-" + $stamp)
    Write-Output "Rehearsal target: $trial"
}
foreach ($name in $table.Keys) {
    if ($name -notmatch '^(Game|Leaf\\WHITE ALBUM2[^\\/:*?"<>|]*)$') { throw 'Unexpected tree name' }
    $src = Join-Path $folder $name
    if ($Action -eq 'CompareLive') { $src = $sources[$name] }
    if ($Action -eq 'RehearseSaves') {
        if ($name -eq 'Game') { continue }
        $target = Join-Path $trial $name
        [void](Get-WA2Tree $src)
        Copy-WA2Tree $src $target
        $src = $target
    }
    Assert-WA2Equal $table[$name] @(Get-WA2Tree $src -Hashes) "$Action $name"
    Write-Output "PASS: $Action $name"
}
if ($Action -eq 'CompareLive') { Assert-WA2Closed }
