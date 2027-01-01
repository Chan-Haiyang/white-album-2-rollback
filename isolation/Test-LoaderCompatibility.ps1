#requires -Version 7.0
# Synthetic x86 fixtures only. Never reads a game path, save, or machine-specific config.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
if (!$IsWindows -or ![Environment]::Is64BitOperatingSystem) { throw 'Requires Windows x64.' }
if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Use a non-elevated session.'}
if (Get-Process -Name 'WA2*' -ErrorAction SilentlyContinue) {throw 'Game is open.'}
. (Join-Path $PSScriptRoot 'AppContainerApi.ps1')
. (Join-Path $PSScriptRoot 'Build-X86.ps1')
$user=[Environment]::GetFolderPath('UserProfile')
$local=[Environment]::GetFolderPath('LocalApplicationData')
if ($user -cne $env:USERPROFILE -or $local -cne $env:LOCALAPPDATA -or
    $user -notmatch '^[A-Za-z]:\\[A-Za-z0-9_\\ -]{1,60}$') {throw 'Requires a short local ASCII profile.'}
foreach ($base in @($user,(Join-Path $local 'Packages'))) {
    $p=$base
    while ($p) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) {throw 'Unexpected profile link.'}
        $p=[IO.Path]::GetDirectoryName($p)
    }
}
$name='LoaderTest-'+[guid]::NewGuid().ToString('N')
$root=Join-Path $user $name
$package=Join-Path $local 'Packages' $name
$files=@('LoaderTest32.exe','LoaderTest32.obj','Game\Empty32.obj','Game\Dynamic.exe','Game\Reloc.exe','Game\Fixed.exe')
$folders=@('Game','Profile','Profile\Documents')
$game=Join-Path $root 'Game'
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $package)) {throw 'Name collision.'}
[void](New-Item -ItemType Directory -Path $root)
try {
    foreach ($rel in $folders) { [void](New-Item -ItemType Directory -Path (Join-Path $root $rel)) }
    Build-WA2Executable -Name LoaderTest32 -Directory $root
    Build-WA2LoaderFixtures -Directory $game
    $expected=@(($files+$folders) | ForEach-Object {Join-Path $root $_})
    $items=@(Get-ChildItem -LiteralPath $root -Force -Recurse)
    if (($items | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}) -or
        (Compare-Object $expected $items.FullName -CaseSensitive)) {throw 'Unexpected build contents.'}
    $hashes=@($files | ForEach-Object {(Get-FileHash -LiteralPath (Join-Path $root $_)).Hash})
    $ptr=[IntPtr]::Zero
    $hr=[WA2LabProfile]::CreateAppContainerProfile($name,'Local loader check','Disposable x86 controls',[IntPtr]::Zero,0,[ref]$ptr)
    Write-Output ('CreateAppContainerProfile HRESULT=0x{0:X8}' -f $hr)
    if ($hr -ne 0) {throw 'Profile creation failed.'}
    $sid=$null
    try {
        $identity=[Security.Principal.SecurityIdentifier]::new($ptr)
        $sid=$identity.Value
        $acl=Get-Acl -LiteralPath $root
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
        Set-Acl -LiteralPath $root -AclObject $acl
        & (Join-Path $root 'LoaderTest32.exe') $sid
        if ($LASTEXITCODE -ne 0) {throw "Incomplete loader experiment: $LASTEXITCODE"}
        $items=@(Get-ChildItem -LiteralPath $root -Force -Recurse)
        if (($items | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}) -or
            (Compare-Object $expected $items.FullName -CaseSensitive)) { throw 'Unexpected output in fixture.' }
        for ($i=0;$i -lt $files.Count;$i++) {
            if ((Get-FileHash -LiteralPath (Join-Path $root $files[$i])).Hash -cne $hashes[$i]) {
                throw 'Unexpected change in fixture.'
            }
        }
        Write-Output 'Fixture contents unchanged.'
    } finally {
        if ($ptr -ne [IntPtr]::Zero) { [void][WA2LabProfile]::FreeSid($ptr) }
        for ($attempt=0;$attempt -lt 5;$attempt++) {
            $hr=[WA2LabProfile]::DeleteAppContainerProfile($name)
            if (!$hr) {break}
            Start-Sleep -Milliseconds 400
        }
        Write-Output ('DeleteAppContainerProfile HRESULT=0x{0:X8}' -f $hr)
        $mapping='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
        if ($hr -or !$sid -or (Test-Path -LiteralPath $package) -or (Test-Path -LiteralPath (Join-Path $mapping $sid))) {
            throw 'Review temporary profile cleanup.'
        }
    }
} finally {
    if ((Resolve-Path -LiteralPath $root).Path -cne (Join-Path $user $name) -or $name -cnotmatch '^LoaderTest-[0-9a-f]{32}$') {
        throw 'Cleanup path mismatch.'
    }
    foreach ($dir in (@($root)+@($folders | ForEach-Object {Join-Path $root $_}))) {
        if ((Test-Path -LiteralPath $dir) -and ([IO.File]::GetAttributes($dir) -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected link. Stop cleanup.'
        }
    }
    foreach ($file in $files) { [IO.File]::Delete((Join-Path $root $file)) }
    [array]::Reverse($folders)
    foreach ($dir in $folders) {
        $path=Join-Path $root $dir
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path,$false) }
    }
    [IO.Directory]::Delete($root,$false)
}
Write-Output 'Temporary directory, profile and mapping removed.'
