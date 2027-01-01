#requires -Version 7.0
# Default is a dry run with the real working directory. Only a named live phase starts the copy.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$GateHash,
    [ValidateSet('Check','Title','Save','Read')][string]$Stage='Check'
)
. (Join-Path $PSScriptRoot 'LabFiles.ps1')
Assert-LabReady
$root=Get-LabRoot $Tag
$game=Join-Path $root 'Game'
$prof=Join-Path $root 'Profile'
$docs=Join-Path $prof 'Documents'
$exe=Join-Path $root 'LabGate32.exe'
$inventory=Join-Path $root 'checks.txt'
foreach ($p in @($root,$game,$prof,$docs,$exe)) { Assert-LabPlain $p }
function Assert-LabLayout {
    $layout=@(Get-ChildItem -LiteralPath $root -Force)
    if ($layout.Count -ne 3 -or (Get-ChildItem -LiteralPath $prof -Force | Measure-Object).Count -ne 1) {
        throw 'Unexpected items at the root of the test area.'
    }
    if ((Get-FileHash -LiteralPath $exe).Hash -cne $GateHash) {throw 'Test gate mismatch.'}
}
function Get-LabInventory([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) {return}
    Assert-LabPlain $Path
    foreach ($item in (Get-ChildItem -LiteralPath $Path -Recurse -Force | Sort-Object FullName)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Link in observed storage.'}
        $rel=[IO.Path]::GetRelativePath($Path,$item.FullName)
        if ($item.PSIsContainer) { "DIR  $rel" }
        else { "FILE $rel | $($item.Length) | $($item.LastWriteTimeUtc.Ticks)" }
    }
}
function Write-CheckList {
    $rows=foreach ($dir in @($labGame,(Join-Path $labDocs 'Leaf\WHITE ALBUM2'),
                             (Join-Path $labDocs 'Leaf\WHITE ALBUM2 -closing chapter-'),$labBackup,$game)) {
        $copy=($dir -ceq $game)
        foreach ($item in (@(Get-Item -LiteralPath $dir -Force)+@(Get-ChildItem -LiteralPath $dir -Recurse -Force))) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Link in inventory.'}
            if ($item.PSIsContainer) {$kind=if ($copy) {'G'} else {'D'}}
            else {$kind=if ($copy) {'R'} else {'F'}}
            $kind+$item.FullName
        }
    }
    $bytes=[Text.Encoding]::Unicode.GetBytes(($rows -join [char]10)+[char]10)
    $f=[IO.File]::Open($inventory,[IO.FileMode]::CreateNew)
    try {$f.Write($bytes)} finally {$f.Dispose()}
    Write-Output "Access checks planned: $($rows.Count-88) protected objects, 88 runtime objects."
}
function Grant-LabRight([string]$Path,[string]$Rights,[string]$Inherit='None',[string]$Propagation='None') {
    if ($Path -cne $root -and !$Path.StartsWith($root+'\',[StringComparison]::Ordinal)) {throw 'ACL outside lab.'}
    Assert-LabPlain $Path
    $acl=Get-Acl -LiteralPath $Path
    $rule=[Security.AccessControl.FileSystemAccessRule]::new($identity,$Rights,$Inherit,$Propagation,'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
    if (!$grants.Contains($Path)) { $grants.Add($Path) }
}
function Invoke-LabPhase {
    Assert-LabReady
    Write-CheckList
    $grants=[Collections.Generic.List[string]]::new()
    $ptr=[IntPtr]::Zero
    $name='WA2Test-'+[guid]::NewGuid().ToString('N')
    $package=Join-Path $env:LOCALAPPDATA 'Packages' $name
    if (Test-Path -LiteralPath $package) {throw 'Package already exists.'}
    Write-Output "New container $name"
    $hr=[WA2LabProfile]::CreateAppContainerProfile($name,'WA2 lab','Single local test',[IntPtr]::Zero,0,[ref]$ptr)
    if ($hr -ne 0) {throw "Profile creation failed $hr"}
    try {
        $identity=[Security.Principal.SecurityIdentifier]::new($ptr)
        $sid=$identity.Value
        Grant-LabRight $root 'ReadAndExecute'
        Grant-LabRight $prof 'ReadAndExecute'
        Grant-LabRight $exe 'ReadAndExecute'
        Grant-LabRight $inventory 'Read'
        Grant-LabRight $game 'ReadAndExecute' 'ContainerInherit,ObjectInherit'
        Grant-LabRight $docs 'ReadAndExecute,Write'
        Grant-LabRight $docs 'Modify' 'ContainerInherit,ObjectInherit' 'InheritOnly'
        $pkgBefore=@(Get-LabInventory $package)
        Assert-LabReady
        Write-Output "Running $Stage. Default shell checks precede any game process."
        & $exe $Stage $sid $labDocs
        $result=$LASTEXITCODE
        $pkgAfter=@(Get-LabInventory $package)
        Write-Output "Package inventory before=$($pkgBefore.Count) after=$($pkgAfter.Count)"
        $changes=@($pkgAfter | Where-Object {$_ -cnotin $pkgBefore})
        foreach ($line in $changes) {Write-Output "Package delta: $line"}
        $records=@(Get-LabInventory $docs)
        Write-Output "Test Documents items=$($records.Count)"
        foreach ($line in $records) {Write-Output $line}
        if ($result) {throw "Stopped at gate status $result."}
        if ($changes -match 'Leaf|WHITE ALBUM|save_|\.sav\b|\.ini\b|\.cfg\b') {throw 'Unexpected data in profile package.'}
        if ($Stage -eq 'Check' -and $records.Count) {throw 'Preflight touched test documents.'}
        if ($Stage -ne 'Check' -and !(Test-Path -LiteralPath (Join-Path $docs 'Leaf\WHITE ALBUM2') -PathType Container)) {
            throw 'Expected save folder missing.'
        }
    } finally {
        try {
            [array]$paths=$grants.ToArray()
            [array]::Reverse($paths)
            foreach ($p in $paths) {
                if (!(Test-Path -LiteralPath $p)) {continue}
                Assert-LabPlain $p
                $acl=Get-Acl -LiteralPath $p
                $acl.PurgeAccessRules($identity)
                Set-Acl -LiteralPath $p -AclObject $acl
            }
        } finally {
            if ($ptr -ne [IntPtr]::Zero) { [void][WA2LabProfile]::FreeSid($ptr) }
            for ($try=0;$try -lt 5;$try++) {
                $del=[WA2LabProfile]::DeleteAppContainerProfile($name)
                if (!$del) {break}
                Start-Sleep -Milliseconds 500
            }
            $mapping=Join-Path 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings' $sid
            if ($del -or (Test-Path -LiteralPath $package) -or (Test-Path -LiteralPath $mapping)) {
                throw "Review profile cleanup. Error $del"
            }
            Write-Output 'Temporary profile and mapping removed.'
        }
    }
}

if (!('WA2LabProfile' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WA2LabProfile {
    [DllImport("userenv.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
    public static extern int CreateAppContainerProfile(string name,string title,string description,IntPtr caps,uint count,out IntPtr sid);
    [DllImport("userenv.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
    public static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll",ExactSpelling=true)]
    public static extern IntPtr FreeSid(IntPtr sid);
}
'@
}
Assert-LabLayout
$prior=@(Get-LabInventory $docs)
if (($Stage -eq 'Title' -or $Stage -eq 'Check') -and $prior.Count) {throw 'Empty storage required.'}
if ($Stage -eq 'Save' -and (!$prior.Count -or ($prior -match '\\save_.*\.sav\b'))) {throw 'Start from a clean title session.'}
if ($Stage -eq 'Read' -and (!($prior -match '\\save_\d+\.sav\b') -or !($prior -match '\\save_Q\.sav\b'))) {throw 'No test save pair.'}
Write-Output 'Checking the four protected trees and validating all copy hashes.'
$before=Get-LabBaseline
$copyBefore=Test-LabCopy $root
try {
    Invoke-LabPhase
} finally {
    try {
        if ([IO.File]::Exists($inventory)) { [IO.File]::Delete($inventory) }
        Assert-LabLayout
        Write-Output 'Verifying the copy and protected trees after exit.'
        if ((Test-LabCopy $root) -cne $copyBefore) { throw 'Unexpected change to test copy.' }
    } finally {
        $after=Get-LabBaseline
        if (Compare-Object $before $after -CaseSensitive) {throw 'Protected state changed.'}
        Write-Output 'All four protected trees and drive-root checks match.'
    }
}
Write-Output "Complete: $Stage. Check observed UI, audio and new files before deciding on another phase."
