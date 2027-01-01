#requires -Version 7.0
# Local comparison only. No game launch, game copy, or changes to existing ACLs.
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'LabFiles.ps1')
. (Join-Path $PSScriptRoot 'Build-X86.ps1')
$PSNativeCommandUseErrorActionPreference=$false
Assert-LabReady
$cache=Join-Path $profileDir 'AppData\LocalLow'
Assert-LabPlain $cache
$tag='LowProbe-'+[guid]::NewGuid().ToString('N')
$root=Join-Path $profileDir $tag
if (Test-Path -LiteralPath $root) {throw 'Unexpected name collision.'}
$trees=@($labGame,(Join-Path $labDocs 'Leaf\WHITE ALBUM2'),
         (Join-Path $labDocs 'Leaf\WHITE ALBUM2 -closing chapter-'),$labBackup)
$files=@('LowProbe32.obj','LowProbe32.exe','Empty32.obj','Fixed.exe','Reloc.exe','Dynamic.exe','protected.txt')
$profiles=@('Plain','Sta')
$dirs=@()
$newDirs=@()
$markers=@()
foreach ($mode in $profiles) {
    $docs="$mode\Documents"
    $dirs+=@($mode,$docs)
    $a="$docs\Leaf\WHITE ALBUM2"
    $b="$docs\Leaf\WHITE ALBUM2 -introductory chapter-"
    $newDirs+=@("$docs\Leaf",$a,$b)
    $markers+=@("$a\save_00.sav","$a\save_Q.sav","$a\Sys.sav","$b\SYSTEM.ini")
}
function Get-CacheSample {
    # Top-level names only. Keep the comparison local, omit names from output.
    $list=@(Get-ChildItem -LiteralPath $cache -Force | Where-Object {
        $_.Name -match 'WA2|WHITE ALBUM|Leaf'
    } | Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.LastWriteTimeUtc.Ticks)" })
    return ($list -join '|')
}
function Assert-Fixture([string[]]$Expected) {
    $actual=@(Get-ChildItem -LiteralPath $root -Force -Recurse | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unexpected link in test area.'}
        [IO.Path]::GetRelativePath($root,$_.FullName)
    })
    if (Compare-Object $Expected $actual -CaseSensitive) {throw 'Unexpected fixture contents.'}
}
function New-ProtectedList {
    $rows=[Collections.Generic.List[string]]::new()
    $parents=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($tree in $trees) {
        foreach ($item in (@(Get-Item -LiteralPath $tree -Force)+@(Get-ChildItem -LiteralPath $tree -Force -Recurse))) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unexpected link in protected area.'}
            $kind=if ($item.PSIsContainer) {'D'} else {'F'}
            $rows.Add($kind+$item.FullName)
        }
        $p=[IO.Path]::GetDirectoryName($tree)
        while ($p) {
            [void]$parents.Add($p)
            $p=[IO.Path]::GetDirectoryName($p)
        }
    }
    $protectedCount=$rows.Count
    foreach ($p in @('C:\','D:\')) {[void]$parents.Add($p)}
    foreach ($p in $parents) { $rows.Add("D$p") }
    foreach ($p in @($root,(Join-Path $root 'Sta'),(Join-Path $root 'Plain'))) { $rows.Add("D$p") }
    foreach ($p in $files) { $rows.Add('F'+(Join-Path $root $p)) }
    $bytes=[Text.Encoding]::Unicode.GetBytes(($rows -join [char]10)+[char]10)
    $s=[IO.File]::Open((Join-Path $root 'protected.txt'),[IO.FileMode]::CreateNew)
    try { $s.Write($bytes) } finally { $s.Dispose() }
    Write-Output "Inventory: trees=$protectedCount ancestorsAndRoots=$($parents.Count) total=$($rows.Count)"
}
function Remove-ProbeFixture {
    if ($tag -cnotmatch '^LowProbe-[0-9a-f]{32}$' -or
        (Resolve-Path -LiteralPath $root).Path -cne (Join-Path $profileDir $tag)) {throw 'Cleanup path mismatch.'}
    Assert-LabPlain $root
    $cleanupDirs=$dirs+$newDirs
    foreach ($rel in ($cleanupDirs+$files+$markers)) {
        $path=Join-Path $root $rel
        if (Test-Path -LiteralPath $path) { Assert-LabPlain $path }
    }
    foreach ($rel in $markers) {
        $path=Join-Path $root $rel
        if ([IO.File]::Exists($path)) {
            $streams=@(Get-Item -LiteralPath $path -Stream '*')
            if ($streams.Count -ne 1 -or $streams[0].Stream -cne ':$DATA' -or
                $streams[0].Length -ne ('WA2 synthetic isolation test'.Length+1) -or [IO.File]::ReadAllText($path) -cne ("WA2 synthetic isolation test"+[char]0)) {
                throw 'Unrecognized test data. Stop cleanup.'
            }
        }
    }
    foreach ($rel in ($files+$markers)) {
        $path=Join-Path $root $rel
        if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    }
    [array]::Reverse($cleanupDirs)
    foreach ($rel in $cleanupDirs) {
        $path=Join-Path $root $rel
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path,$false) }
    }
    [IO.Directory]::Delete($root,$false)
    if (Test-Path -LiteralPath $root) {throw 'Review cleanup.'}
    Write-Output 'Temporary labels, inventory, builds and fixture removed.'
}

[void](New-Item -ItemType Directory -Path $root)
$before=$null
try {
    Build-WA2Executable -Name LowProbe32 -Directory $root
    Build-WA2LoaderFixtures -Directory $root
    Assert-LabReady
    Write-Output 'Collecting fresh protected tree digests.'
    $sample=Get-CacheSample
    $before=@(Get-LabBaseline)
    foreach ($rel in $dirs) {
        $path=Join-Path $root $rel
        [void](New-Item -ItemType Directory -Path $path)
        if ($rel.EndsWith('\Documents')) {
            Assert-LabPlain $path
            & (Join-Path $env:SystemRoot 'System32\icacls.exe') $path /setintegritylevel '(OI)(CI)L' /L /Q | Out-Null
            if ($LASTEXITCODE) { throw 'Cannot label the new empty test Documents folder.' }
        }
    }
    New-ProtectedList
    Assert-Fixture ($files+$dirs)
    $hashes=@($files | ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $root $_)).Hash })
    Assert-LabReady
    & (Join-Path $root 'LowProbe32.exe')
    if ($LASTEXITCODE -ne 0) {throw "Low integrity check stopped at status $LASTEXITCODE."}
    Assert-Fixture ($files+$dirs+$newDirs+$markers)
    for ($i=0;$i -lt $files.Count;$i++) {
        if ((Get-FileHash -LiteralPath (Join-Path $root $files[$i])).Hash -cne $hashes[$i]) {throw 'Fixture modified.'}
    }
    foreach ($rel in $markers) {
        if (![IO.File]::Exists((Join-Path $root $rel))) {throw 'Missing test data.'}
    }
} finally {
    try { Remove-ProbeFixture } finally {
        if ($null -ne $before) {
            $after=@(Get-LabBaseline)
            if (Compare-Object $before $after -CaseSensitive) { throw 'Protected tree or root changed. Preserve evidence.' }
            Write-Output 'All four protected trees and both drive-root checks match.'
            if ($sample -cne (Get-CacheSample)) {throw 'Review LocalLow sample.'}
            Write-Output 'No change in the limited LocalLow top-level name and timestamp sample.'
        }
    }
}
Write-Output 'Synthetic Low IL checks passed. No game launch. Other low-integrity locations may remain writable.'
