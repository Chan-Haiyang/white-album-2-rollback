#requires -Version 7.0
# Local helpers. Never use the installation or backup as a working directory.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$profileDir=[Environment]::GetFolderPath('UserProfile')
$labDocs=[Environment]::GetFolderPath('MyDocuments')
. (Join-Path $PSScriptRoot 'LocalConfig.ps1')
$labSettings=Get-WA2LocalConfig
$labGame=$labSettings.Game
$labBackup=$labSettings.Backup
$pin=$labSettings.ManifestSha256.ToUpperInvariant()

function Assert-LabPlain([string]$Path) {
    $p=[IO.Path]::GetFullPath($Path)
    while ($p) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point detected.' }
        $p=[IO.Path]::GetDirectoryName($p)
    }
}

function Assert-LabReady {
    if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Use a non-elevated session.'}
    if (Get-Process -Name 'WA2*' -ErrorAction SilentlyContinue) {throw 'WA2 is running. Do not interfere.'}
    if ($profileDir -cne $env:USERPROFILE -or $labDocs -cne (Join-Path $profileDir 'Documents') -or
        $profileDir -notmatch '^[A-Za-z]:\\[A-Za-z0-9_\\ -]{1,60}$' -or
        $env:LOCALAPPDATA -ine [Environment]::GetFolderPath('LocalApplicationData')) { throw 'Unexpected host profile.' }
    foreach ($p in @($profileDir,$labDocs,$labBackup,$labGame,(Join-Path $env:LOCALAPPDATA 'Packages'),
                      (Join-Path $labDocs 'Leaf\WHITE ALBUM2'),(Join-Path $labDocs 'Leaf\WHITE ALBUM2 -closing chapter-'))) {
        Assert-LabPlain $p
    }
    $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders',$false)
    try {
        if ($key.GetValueKind('Personal') -ne [Microsoft.Win32.RegistryValueKind]::ExpandString -or
            $key.GetValue('Personal',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -ine '%USERPROFILE%\Documents') {
            throw 'Documents is redirected.'
        }
    } finally { $key.Dispose() }
    if ((Test-Path -LiteralPath 'C:\Leaf') -or (Test-Path -LiteralPath 'D:\Leaf')) {throw 'Unanticipated Leaf at drive root.'}
}

function Get-LabFiles {
    $file=Join-Path $labBackup 'manifest.json'
    Assert-LabPlain $file
    if ((Get-FileHash -LiteralPath $file).Hash -cne $pin -or
        (Get-Content -Raw -LiteralPath (Join-Path $labBackup 'VERIFIED.sha256')).Trim() -cne $pin) {throw 'Unverified source manifest.'}
    $manifest=Get-Content -LiteralPath $file -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    $assets=@($manifest.trees.Game | Where-Object {
        $_.kind -eq 'file' -and $_.path -match '^(WA2_chs\.exe|((IC|grp)\\)?[A-Za-z0-9_]+\.(pak|ass|tga))$'
    })
    if ($assets.Count -ne 85 -or 'WA2_chs.exe' -cnotin $assets.path) {throw 'Unexpected asset set.'}
    return $assets
}

function Get-LabRoot([string]$Tag) {
    if ($Tag -cnotmatch '^WA2Lab-[a-f0-9]{32}$') {throw 'Invalid test ID.'}
    return Join-Path $profileDir $Tag
}

function Test-LabCopy([string]$Root,[switch]$MetadataOnly) {
    $game=Join-Path $Root 'Game'
    Assert-LabPlain $game
    $files=@(Get-LabFiles)
    $all=@(Get-ChildItem -LiteralPath $game -Recurse -Force)
    if ($all.Count -ne $files.Count+2 -or
        ($all | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) { throw 'Unexpected test game layout.' }
    $state=foreach ($entry in $files) {
        $p=Join-Path $game $entry.path
        $item=Get-Item -LiteralPath $p -Force
        $streams=@(Get-Item -LiteralPath $p -Stream '*')
        if (!$item.IsReadOnly -or $item.Length -ne $entry.size -or $streams.Count -ne 1 -or
            $streams[0].Stream -cne ':$DATA') {throw 'Unexpected copy attributes or streams.'}
        if (!$MetadataOnly -and (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -cne $entry.sha256) {throw 'Unexpected game data in copy.'}
        "$($entry.path)|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)|$($item.Attributes)"
    }
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($state -join '|'))))
}

function Get-LabBaseline {
    $lines=@(& (Join-Path $PSScriptRoot 'Get-WA2Baseline.ps1') -Game $labGame -Backup $labBackup)
    if ($lines.Count -ne 6 -or ($lines -match 'exists=True|broad_app_or_everyone=[1-9]')) {throw 'Unsafe baseline.'}
    return $lines
}
