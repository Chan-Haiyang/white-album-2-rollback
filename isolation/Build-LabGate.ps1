#requires -Version 7.0
param([Parameter(Mandatory)][string]$Tag)
. (Join-Path $PSScriptRoot 'LabFiles.ps1')
Assert-LabReady
$root=Get-LabRoot $Tag
Assert-LabPlain $root
. (Join-Path $PSScriptRoot 'Build-X86.ps1')
$exe=Join-Path $root 'LabGate32.exe'
$obj=Join-Path $root 'LabGate32.obj'
if ((Test-Path -LiteralPath $exe) -or (Test-Path -LiteralPath $obj)) {throw 'Build outputs already exist.'}
try {
    Build-WA2Executable -Name LabGate32 -Directory $root
    Write-Output "x86 lab gate SHA256=$((Get-FileHash -LiteralPath $exe).Hash)"
} finally {
    if ([IO.File]::Exists($obj)) { [IO.File]::Delete($obj) }
}
