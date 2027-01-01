#requires -Version 7.0
# No game, backup, private settings, network, or AppContainer is used.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent $PSScriptRoot
foreach ($folder in @('isolation','tools','tests')) {
    foreach ($src in (Get-ChildItem -LiteralPath (Join-Path $repo $folder) -Filter '*.ps1' -File)) {
        $tokens=$null
        $errors=$null
        [void][Management.Automation.Language.Parser]::ParseFile($src.FullName,[ref]$tokens,[ref]$errors)
        if ($errors.Count) { throw "Parse failure in $($src.Name): $($errors[0].Message)" }
    }
}
Write-Output 'PowerShell syntax OK.'
if (!$IsWindows -or ![Environment]::Is64BitOperatingSystem) {throw 'Windows x64 is required.'}
. (Join-Path $repo 'isolation\Build-X86.ps1')
$temp=Join-Path ([IO.Path]::GetTempPath()) ('SourceCheck-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $temp)
try {
    foreach ($name in @('Probe32','LabGate32','LoaderTest32','LowProbe32')) {
        Build-WA2Executable -Name $name -Directory $temp
        Write-Output "$name compiled as x86."
    }
    Build-WA2LoaderFixtures -Directory $temp
} finally {
    foreach ($file in @('Probe32.obj','Probe32.exe','LabGate32.obj','LabGate32.exe',
                        'LoaderTest32.obj','LoaderTest32.exe','LowProbe32.obj','LowProbe32.exe',
                        'Empty32.obj','Dynamic.exe','Reloc.exe','Fixed.exe')) {
        [IO.File]::Delete((Join-Path $temp $file))
    }
    [IO.Directory]::Delete($temp,$false)
}
Write-Output 'Build checks passed. No test executable was run.'
