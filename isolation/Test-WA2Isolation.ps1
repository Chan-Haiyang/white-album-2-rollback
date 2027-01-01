#requires -Version 7.0
# No game is started. Use a normal account. CompileOnly never creates a profile.
[CmdletBinding()]
param(
    [switch]$CompileOnly,
    [switch]$Pairs,
    [ValidateSet('sta','no-init')][string]$Mode='sta',
    [string]$Game,
    [string]$Backup,
    [switch]$ProfileQuery,
    [switch]$NativePair
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
if (-not [Environment]::Is64BitOperatingSystem) { throw 'This build uses the x64-hosted x86 compiler.' }
if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run without elevation.' }
$docs=[Environment]::GetFolderPath('MyDocuments')
$profileRoot=[Environment]::GetFolderPath('UserProfile')
if (($ProfileQuery -or $NativePair) -and ($Pairs -or ($ProfileQuery -and $NativePair) -or
    $docs -ine (Join-Path $profileRoot 'Documents') -or
    $profileRoot -ine $env:USERPROFILE -or $env:LOCALAPPDATA -ine [Environment]::GetFolderPath('LocalApplicationData'))) {
    throw 'Choose one experiment and use the default local profile layout.'
}
if (!$CompileOnly) {
    . (Join-Path $PSScriptRoot 'LocalConfig.ps1')
    if (!$Game) { $Game=(Get-WA2LocalConfig).Game }
    if (!$Backup) { $Backup=(Get-WA2LocalConfig).Backup }
    $Game=[IO.Path]::GetFullPath($Game)
    $Backup=[IO.Path]::GetFullPath($Backup)
    foreach ($dir in @($profileRoot,$Game,$Backup,$docs,(Join-Path $docs 'Leaf\WHITE ALBUM2'),
        (Join-Path $docs 'Leaf\WHITE ALBUM2 -closing chapter-'),(Join-Path $Backup 'Leaf\WHITE ALBUM2'),
        (Join-Path $Backup 'Game'))) {
        $item=Get-Item -LiteralPath $dir -Force
        if (-not $item.PSIsContainer -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Expected a local directory without redirection.'
        }
    }
    if ((Get-Process -Name 'WA2*' -ErrorAction SilentlyContinue)) {
        throw 'The game is open. Wait before collecting comparable results.'
    }
}
. (Join-Path $PSScriptRoot 'Build-X86.ps1')
$tag='WA2Proof-'+[guid]::NewGuid().ToString('N')
$root=Join-Path $profileRoot $tag
$package=Join-Path $env:LOCALAPPDATA ('Packages\'+$tag)
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $package)) { throw 'Unexpected name collision.' }
$exe=Join-Path $root 'Probe32.exe'
$obj=Join-Path $root 'Probe32.obj'
$mock='Documents\Leaf\WHITE ALBUM2'
$alt='Documents\Leaf\WHITE ALBUM2 -introductory chapter-'
$order='OrderTest\Leaf\WHITE ALBUM2'
$orderDirs=@()
$extra=@()
$rootCheck=@('C:\Leaf','D:\Leaf') | ForEach-Object {(!$CompileOnly -and (Test-Path -LiteralPath $_))}
if ($Pairs) {
    $orderDirs=@('OrderTest','OrderTest\Leaf',$order,$alt)
    $extra=@('--pairs')
}
if ($ProfileQuery) { $extra=@('--profile-query') }
if ($NativePair) {
    if ($rootCheck[0] -or $rootCheck[1]) {throw 'Unexpected Leaf at drive root.'}
    $order='OrderTest\Documents\Leaf\WHITE ALBUM2'
    $orderDirs=@('OrderTest','OrderTest\Documents','OrderTest\Documents\Leaf',$order,$alt)
    $extra=@('--native-pair')
}
$log=Join-Path $root 'Documents\diagnostic.txt'
$controls=@('Listed','Unlisted','Listed\Docs','Unlisted\Docs')
if ($root -match '[^\x20-\x7e]' -or $root.Length -gt 150) {throw 'This control requires a short ASCII-only test path.'}
$files=@('save_00.sav','save_Q.sav','Sys.sav','SYSTEM.ini')
$records=@(foreach ($name in $files) {
    if (($Pairs -or $NativePair) -and $name -eq 'SYSTEM.ini') { Join-Path $root $alt $name }
    else { Join-Path $root $mock $name }
})
[void](New-Item -ItemType Directory -Path $root)
try {
    [void](New-Item -ItemType Directory -Path (Join-Path $root 'Blocked'))
    [void](New-Item -ItemType Directory -Path (Join-Path $root 'Documents'))
    if ($Pairs) { [void](New-Item -ItemType Directory -Path (Join-Path $root 'OrderTest')) }
    if ($NativePair) { [void](New-Item -ItemType Directory -Path (Join-Path $root 'OrderTest\Documents')) }
    foreach($dir in $controls) { [void](New-Item -ItemType Directory -Path (Join-Path $root $dir)) }
    Write-Output "Fixture $tag"
    Build-WA2Executable -Name Probe32 -Directory $root
    Write-Output 'Built x86 fixture using local MSVC.'
    if ($CompileOnly) {return}
    if (Get-Process -Name 'WA2*' -ErrorAction SilentlyContinue) {throw 'Game opened during compilation.'}
    & $exe $docs $Game $Backup "--$Mode" @extra
    $status=$LASTEXITCODE
    if (Test-Path -LiteralPath $log) {
        Get-Content -LiteralPath $log -Encoding ascii
    }
    if (Test-Path -LiteralPath (Join-Path $root 'Blocked\dummy.tmp')) {throw 'Blocked fixture was writable.'}
    if ($status -ne 0) {throw "Isolation not verified (exit $status). No game will be run."}
    if ($ProfileQuery -or $NativePair) {
        $expected=@($obj,$exe)+@((@('Blocked','Documents')+$controls) | ForEach-Object {Join-Path $root $_})
        if ($NativePair) {
            $expected+=@((@($mock,'Documents\Leaf')+$orderDirs) | ForEach-Object {Join-Path $root $_})
            $expected+=$records
        }
        $items=@(Get-ChildItem -LiteralPath $root -Recurse -Force)
        if (($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) -or
            (Compare-Object -CaseSensitive -ReferenceObject $expected -DifferenceObject @($items.FullName))) {
            throw 'Unexpected content in profile fixture.'
        }
        if ($ProfileQuery) {
            Write-Output "Measured $Mode in two fresh workers. No files or directories added to the fixture."
            return
        }
        foreach ($path in $records) {
            $streams=@(Get-Item -LiteralPath $path -Stream '*')
            if ($streams.Count -ne 1 -or $streams[0].Stream -cne ':$DATA' -or
                $streams[0].Length -ne ('WA2 synthetic isolation test'.Length+1)) {throw 'Unexpected record stream.'}
        }
        Write-Output "PASS: $Mode host confirmed native-pair layout, two empty control directories and record sizes."
    }
    foreach ($path in $records) {
        if ([IO.File]::ReadAllText($path) -cne ("WA2 synthetic isolation test"+[char]0)) {
            throw 'Synthetic record mismatch.'
        }
    }
    if ($Pairs) {
        $expected=@($mock,$alt,'Documents\Leaf','OrderTest\Leaf',$order) | ForEach-Object {Join-Path $root $_}
        $items=@(Get-ChildItem -LiteralPath (Join-Path $root 'Documents'),(Join-Path $root 'OrderTest') -Recurse -Force)
        if (Compare-Object -CaseSensitive -ReferenceObject @($expected+$records) -DifferenceObject @($items.FullName)) {
            throw 'Unexpected file or folder in synthetic trees.'
        }
        Write-Output "PASS: $Mode host confirmed exact two-request output and control with two empty directories."
    }
    Write-Output 'PASS: host observed all four synthetic records, no file in denied fixture.'
} finally {
    # Delete just this run's known files. Do not recurse over user data.
    if ((Resolve-Path -LiteralPath $root).Path -cne (Join-Path $profileRoot $tag) -or
         $tag -notmatch '^WA2Proof-[a-f0-9]{32}$') {throw 'Cleanup root mismatch.'}
    $dirs=@('Blocked','Documents','Documents\Leaf',$mock)+$controls+$orderDirs
    foreach ($dir in (@($root)+@($dirs | ForEach-Object {Join-Path $root $_}))) {
        if ((Test-Path -LiteralPath $dir) -and
            ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected link. Stopping cleanup.'
        }
    }
    $targets=@($obj,$exe,$log,(Join-Path $root 'Blocked\dummy.tmp'))+$records
    foreach ($p in $targets) {
        if ([IO.File]::Exists($p)) { [IO.File]::Delete($p) }
    }
    [array]::Reverse($orderDirs)
    foreach ($rel in ($orderDirs+@($mock,'Documents\Leaf','Documents','Blocked','Listed\Docs','Unlisted\Docs','Listed','Unlisted'))) {
        $p=Join-Path $root $rel
        if ([IO.Directory]::Exists($p)) { [IO.Directory]::Delete($p,$false) }
    }
    [IO.Directory]::Delete($root,$false)
    if (Test-Path -LiteralPath $package) {throw "Profile storage still present for $tag"}
    $rootNow=@('C:\Leaf','D:\Leaf') | ForEach-Object {(!$CompileOnly -and (Test-Path -LiteralPath $_))}
    if ($rootNow[0] -ne $rootCheck[0] -or $rootNow[1] -ne $rootCheck[1]) {throw 'Unexpected drive-root path change.'}
    Write-Output 'Fixture removed. No package directory left for this test.'
}
