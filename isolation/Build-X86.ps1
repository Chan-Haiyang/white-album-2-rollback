#requires -Version 7.0
# Use the same toolchain and flags for clean builds and the local experiments.
function Get-WA2Toolchain {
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
    [pscustomobject]@{Compiler=$compiler;Include=$inc;Libraries=$lib}
}

function Build-WA2Executable {
    param(
        [Parameter(Mandatory)][ValidateSet('Probe32','LabGate32','LoaderTest32','LowProbe32')][string]$Name,
        [Parameter(Mandatory)][string]$Directory
    )
    $ErrorActionPreference='Stop'
    $PSNativeCommandUseErrorActionPreference=$false
    $source=Join-Path $PSScriptRoot "$Name.cpp"
    $exe=Join-Path $Directory "$Name.exe"
    $obj=Join-Path $Directory "$Name.obj"
    if ((Test-Path -LiteralPath $exe) -or (Test-Path -LiteralPath $obj)) {throw 'Build outputs already exist.'}
    $toolchain=Get-WA2Toolchain
    $compiler=$toolchain.Compiler
    $inc=$toolchain.Include
    $lib=$toolchain.Libraries
    & $compiler /nologo /std:c++17 /W4 /EHsc /MT /O1 /utf-8 @inc "/Fo$obj" "/Fe$exe" $source /link @lib /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT userenv.lib advapi32.lib kernel32.lib user32.lib ole32.lib shell32.lib uuid.lib
    if ($LASTEXITCODE -ne 0) { throw "Compiler status $LASTEXITCODE" }
    $bin=[IO.File]::ReadAllBytes($exe)
    if ([BitConverter]::ToUInt16($bin,([BitConverter]::ToInt32($bin,60)+4)) -ne 0x014c) {throw 'Incorrect architecture.'}
}

function Build-WA2LoaderFixtures {
    param([Parameter(Mandatory)][string]$Directory)
    $ErrorActionPreference='Stop'
    $toolchain=Get-WA2Toolchain
    $compiler=$toolchain.Compiler
    $linker=Join-Path (Split-Path -Parent $compiler) 'link.exe'
    $lib=$toolchain.Libraries
    $obj=Join-Path $Directory 'Empty32.obj'
    if (Test-Path -LiteralPath $obj) {throw 'Unexpected object in fixture.'}
    & $compiler /nologo /c /W4 /MT /O1 /utf-8 "/Fo$obj" (Join-Path $PSScriptRoot 'Empty32.cpp')
    if ($LASTEXITCODE) {throw 'Control compile failed.'}
    $profiles=[ordered]@{
        Dynamic=@('/DYNAMICBASE','/FIXED:NO')
        Reloc=@('/DYNAMICBASE:NO','/FIXED:NO')
        Fixed=@('/DYNAMICBASE:NO','/FIXED')
    }
    foreach ($name in $profiles.Keys) {
        $flags=$profiles[$name]
        $exe=Join-Path $Directory "$name.exe"
        if (Test-Path -LiteralPath $exe) {throw 'Unexpected executable in fixture.'}
        & $linker /NOLOGO /MACHINE:X86 /INCREMENTAL:NO /SUBSYSTEM:CONSOLE /NXCOMPAT /BASE:0x400000 @flags @lib "/OUT:$exe" $obj kernel32.lib
        if ($LASTEXITCODE) {throw "Link failed: $name"}
        # Check the generated PE32 metadata before execution. Read only.
        $data=[IO.File]::ReadAllBytes($exe)
        $pe=[BitConverter]::ToInt32($data,60)
        $opt=$pe+24
        $machine=[BitConverter]::ToUInt16($data,$pe+4)
        $magic=[BitConverter]::ToUInt16($data,$opt)
        $chars=[BitConverter]::ToUInt16($data,$pe+22)
        $baseAddress=[BitConverter]::ToUInt32($data,$opt+28)
        $dll=[BitConverter]::ToUInt16($data,$opt+70)
        $rva=[BitConverter]::ToUInt32($data,$opt+136)
        $size=[BitConverter]::ToUInt32($data,$opt+140)
        $stripped=[bool]($chars -band 1)
        $dynamic=[bool]($dll -band 0x40)
        if ($machine -ne 0x14c -or $magic -ne 0x10b -or $baseAddress -ne 0x400000 -or
            !($dll -band 0x100) -or $dynamic -ne ($name -eq 'Dynamic') -or
            $stripped -ne ($name -eq 'Fixed') -or ($rva -eq 0) -ne $stripped -or
            ($size -eq 0) -ne $stripped) {throw "Uncontrolled fixture flags: $name"}
        Write-Output "PE32 $name dynamic=$dynamic stripped=$stripped relocationBytes=$size"
    }
}
