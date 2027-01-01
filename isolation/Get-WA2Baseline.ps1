#requires -Version 7.0
# Report digests only. No data or file names from a save are emitted.
[CmdletBinding()]
param(
    [string]$Game,
    [string]$Backup
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'LocalConfig.ps1')
if (!$Game) { $Game=(Get-WA2LocalConfig).Game }
if (!$Backup) { $Backup=(Get-WA2LocalConfig).Backup }
function Assert-IdleGame {
    if (Get-Process -Name 'WA2*' -ErrorAction SilentlyContinue) {
        throw 'The game is open. No stable baseline can be certified.'
    }
}
Assert-IdleGame
$doc=[Environment]::GetFolderPath('MyDocuments')
$areas=[ordered]@{
    game=$Game
    saves=(Join-Path $doc 'Leaf\WHITE ALBUM2')
    other=(Join-Path $doc 'Leaf\WHITE ALBUM2 -closing chapter-')
    backup=$Backup
}
foreach ($area in $areas.Keys) {
    $base=$areas[$area]
    $rows=[Collections.Generic.List[string]]::new()
    $regular=0; $named=0; $folders=0; $rights=0
    $tree=@(Get-Item -LiteralPath $base -Force)+@(Get-ChildItem -LiteralPath $base -Force -Recurse | Sort-Object FullName)
    foreach ($item in $tree) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point' }
        $rel=[IO.Path]::GetRelativePath($base,$item.FullName)
        $dacl=Get-Acl -LiteralPath $item.FullName
        $rows.Add("$rel | $($item.Attributes) | $($item.LastWriteTimeUtc.Ticks) | $($dacl.Sddl)")
        $rights+=@($dacl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -match '^S-1-15-|^S-1-1-0$'
        }).Count
        if ($item.PSIsContainer) { $folders++; continue }
        foreach ($s in (Get-Item -LiteralPath $item.FullName -Stream '*' | Sort-Object Stream)) {
            $p=$item.FullName
            if ($s.Stream -ne ':$DATA') {$p+=':'+$s.Stream; $named++} else {$regular++}
            $handle=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try { $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($handle)) }
            finally { $handle.Dispose() }
            $rows.Add("$rel | $($s.Stream) | $($s.Length) | $sha")
        }
    }
    $sig=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($rows -join [Environment]::NewLine))))
    Write-Output "$area SHA256=$sig files=$regular streams=$named dirs=$folders broad_app_or_everyone=$rights"
}
foreach ($p in @('C:\Leaf','D:\Leaf')) {
    Write-Output ("{0} exists={1}" -f $p,(Test-Path -LiteralPath $p))
}
Assert-IdleGame
