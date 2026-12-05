# LiberNTSpoof

Kernel driver that fakes the values the crackme checks.

## What it does

| Check | Mechanism |
|---|---|
| Code 81 (parent/elevation) | not here; token elevation handled in user mode |
| Debugger (0xDEADC0DE) | `NtQueryInformationProcess` classes 7/30/31 zeroed, PEB `BeingDebugged`/`NtGlobalFlag` cleared |
| Code 51 (memory integrity) | `NtQuerySystemInformation` 103 sets `CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED`, plus DeviceGuard registry values |
| Code 70 (disk size) | `NtDeviceIoControlFile` patches `IOCTL_DISK_GET_LENGTH_INFO`, `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, `IOCTL_STORAGE_READ_CAPACITY` to 512 GB |
| Secure Boot | `NtQuerySystemEnvironmentValueEx("SecureBoot")` returns 1 |

## Not implemented yet

- MAC prefix rewrite (`OID_802_3_PERMANENT_ADDRESS` / `GetAdaptersAddresses`)
- Wine markers (`\Registry\Machine\Software\Wine`, `wine_get_version`, `\\.\pipe\wine_*`)
- process list hiding (`msedgewebview2`, IDA, x64dbg windows)

## Build (WDK 10/11, x64)

Create an "Empty WDM Driver" project, add `LiberNTSpoof.c`, or from a WDK prompt:

    stampinf -f LiberNTSpoof.inf
    msbuild LiberNTSpoof.vcxproj /p:Configuration=Release /p:Platform=x64

## Load

    sc create LibNTSpoof type= kernel binPath= C:\path\LiberNTSpoof.sys
    sc start LibNTSpoof

Unload requires reboot: the SSDT entries are restored only by reboot (no unload hook installed on purpose).

## Warning

SSDT hooking violates PatchGuard on Windows 10/11. This driver is meant for LiberNT
(no PatchGuard, own kernel). Running it on Windows 11 will bugcheck within minutes.
