$ErrorActionPreference = 'Stop'
$kit = 'C:\Program Files (x86)\Windows Kits\10'
$ver = '10.0.26100.0'
$vs  = 'C:\Program Files\Microsoft Visual Studio\2022'
$msvc = Get-ChildItem "$vs\*\VC\Tools\MSVC\*" -Directory | Sort-Object Name -Descending | Select-Object -First 1
if (-not $msvc) { throw 'MSVC not found' }
$bin = Join-Path $msvc.FullName 'bin\Hostx64\x64'
$env:INCLUDE = "$($msvc.FullName)\include;$kit\Include\$ver\km;$kit\Include\$ver\shared;$kit\Include\$ver\ucrt"
$env:LIB = "$($msvc.FullName)\lib\x64;$kit\Lib\$ver\km\x64;$kit\Lib\$ver\ucrt\x64"
$src = 'C:\Users\semae\OneDrive\Belgeler\GitHub\HydraDragonAntivirus\LiberNTSpoof'
Push-Location $src
& "$bin\cl.exe" /nologo /kernel /c /GS- /GR- /EHs-c- /Oy- /O2 /D_WIN64 /DAMD64 /D_AMD64_ /D_NT_KERNEL_ /DPOOL_NX_OPTIN=1 LiberNTSpoof.c
if ($LASTEXITCODE -ne 0) { Pop-Location; exit 1 }
& "$bin\link.exe" /nologo /DRIVER /SUBSYSTEM:NATIVE,10.0 /ENTRY:DriverEntry /MACHINE:X64 /OUT:LiberNTSpoof.sys LiberNTSpoof.obj ntoskrnl.lib hal.lib ntstrsafe.lib wdmsec.lib BufferOverflowK.lib
$rc = $LASTEXITCODE
Pop-Location
exit $rc
