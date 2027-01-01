#requires -Version 7.0
# Use the same toolchain and flags for clean builds and the local experiments.
function Build-WA2Executable {
    param(
        [Parameter(Mandatory)][ValidateSet('Probe32','LabGate32')][string]$Name,
        [Parameter(Mandatory)][string]$Directory
    )
    $ErrorActionPreference='Stop'
    $PSNativeCommandUseErrorActionPreference=$false
    $source=Join-Path $PSScriptRoot "$Name.cpp"
    $exe=Join-Path $Directory "$Name.exe"
    $obj=Join-Path $Directory "$Name.obj"
    if ((Test-Path -LiteralPath $exe) -or (Test-Path -LiteralPath $obj)) {throw 'Build outputs already exist.'}
    $vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $compiler=& $vswhere -latest -products '*' -find 'VC\Tools\MSVC\*\bin\Hostx64\x86\cl.exe' |
        Sort-Object -Descending | Select-Object -First 1
    if (-not $compiler) { throw 'The MSVC x86 compiler was not found.' }
    $vc=[IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $compiler) '..\..\..'))
    $sdk=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots').KitsRoot10
    $ver=Get-ChildItem -LiteralPath (Join-Path $sdk 'Include') -Directory |
        Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'um\userenv.h')} |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1 -ExpandProperty Name
    $inc=@("/I$vc\include","/I$sdk\Include\$ver\ucrt","/I$sdk\Include\$ver\um",
           "/I$sdk\Include\$ver\shared","/I$sdk\Include\$ver\winrt")
    $lib=@("/LIBPATH:$vc\lib\x86","/LIBPATH:$sdk\Lib\$ver\um\x86","/LIBPATH:$sdk\Lib\$ver\ucrt\x86")
    & $compiler /nologo /std:c++17 /W4 /EHsc /MT /O1 /utf-8 @inc "/Fo$obj" "/Fe$exe" $source /link @lib /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT userenv.lib advapi32.lib kernel32.lib user32.lib ole32.lib shell32.lib uuid.lib
    if ($LASTEXITCODE -ne 0) { throw "Compiler status $LASTEXITCODE" }
    $bin=[IO.File]::ReadAllBytes($exe)
    if ([BitConverter]::ToUInt16($bin,([BitConverter]::ToInt32($bin,60)+4)) -ne 0x014c) {throw 'Incorrect architecture.'}
}
