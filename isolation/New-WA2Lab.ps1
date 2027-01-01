#requires -Version 7.0
# Prepare runtime assets only. No game execution and no formal saves in the copy.
. (Join-Path $PSScriptRoot 'LabFiles.ps1')
Assert-LabReady
$assets=@(Get-LabFiles)
$tag='WA2Lab-'+[guid]::NewGuid().ToString('N')
$root=Get-LabRoot $tag
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($root)).AvailableFreeSpace -lt 14GB) {throw 'Insufficient free space.'}
$before=@(Get-LabBaseline)
Assert-LabReady
[void](New-Item -ItemType Directory -Path $root)
Write-Output "Preparing $tag"
try {
    foreach ($rel in @('Game','Game\IC','Game\grp','Profile','Profile\Documents')) {
        [void](New-Item -ItemType Directory -Path (Join-Path $root $rel))
    }
    foreach ($entry in $assets) {
        $src=Join-Path $labBackup 'Game' $entry.path
        $dest=Join-Path $root 'Game' $entry.path
        Assert-LabPlain $src
        [IO.File]::Copy($src,$dest,$false)
        [IO.File]::SetAttributes($dest,[IO.File]::GetAttributes($dest) -bor [IO.FileAttributes]::ReadOnly)
    }
    $fingerprint=Test-LabCopy $root
    Write-Output "Verified $($assets.Count) independent read-only files, metadata=$fingerprint"
} finally {
    $after=@(Get-LabBaseline)
    if (Compare-Object $before $after -CaseSensitive) {throw 'Baseline changed during copy.'}
    Write-Output 'Protected areas match after preparation.'
}
Write-Output "Ready $tag"
