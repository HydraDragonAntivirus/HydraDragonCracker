#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>

#define IOCTL_LNT_DUMP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_LNT_PROTECT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct { ULONG Pid; ULONG Flags; ULONGLONG Base; ULONGLONG Size; WCHAR Path[260]; } DUMPREQ;
typedef struct { ULONG Pid; ULONG Enable; } PROTREQ;

static void ToNtPath(const wchar_t* in, wchar_t* out, size_t cch) {
    if (in[0] == L'\\' && in[1] == L'\\') {
        wcsncpy_s(out, cch, in, _TRUNCATE);
        return;
    }
    _snwprintf_s(out, cch, _TRUNCATE, L"\\??\\%s", in);
}

static int FindModule(DWORD pid, const wchar_t* name, ULONGLONG* base, ULONGLONG* size) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    MODULEENTRY32W me;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    me.dwSize = sizeof(me);
    int found = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (!_wcsicmp(me.szModule, name) || !_wcsicmp(me.szExePath, name)) {
                *base = (ULONGLONG)(ULONG_PTR)me.modBaseAddr;
                *size = me.modBaseSize;
                found = 1;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static int SendDump(HANDLE dev, DWORD pid, ULONGLONG base, ULONGLONG size, const wchar_t* path) {
    DUMPREQ r;
    DWORD br = 0;
    ZeroMemory(&r, sizeof(r));
    r.Pid = pid;
    r.Base = base;
    r.Size = size;
    ToNtPath(path, r.Path, 260);
    if (!DeviceIoControl(dev, IOCTL_LNT_DUMP, &r, sizeof(r), NULL, 0, &br, NULL)) {
        wprintf(L"dump failed, error %lu\n", GetLastError());
        return 1;
    }
    wprintf(L"dump ok: pid=%lu base=%llx size=%llx -> %s\n", pid, base, size, path);
    return 0;
}

static int SetProtect(HANDLE dev, DWORD pid, BOOL enable) {
    PROTREQ p;
    DWORD br = 0;
    p.Pid = pid;
    p.Enable = enable ? 1 : 0;
    if (!DeviceIoControl(dev, IOCTL_LNT_PROTECT, &p, sizeof(p), NULL, 0, &br, NULL)) {
        wprintf(L"protect failed, error %lu\n", GetLastError());
        return 1;
    }
    wprintf(L"protect ok: target pid=%lu (%s)\n", pid, enable ? L"on" : L"off");
    return 0;
}

static int RunTarget(const wchar_t* path, int argc, wchar_t** argv, int argStart) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE dev;
    DWORD br = 0;
    wchar_t cmd[2048] = L"";
    PROTREQ p;
    int i;

    for (i = argStart; i < argc; i++) {
        wcsncat_s(cmd, 2048, argv[i], _TRUNCATE);
        if (i + 1 < argc) wcsncat_s(cmd, 2048, L" ", _TRUNCATE);
    }
    if (!cmd[0]) wcsncpy_s(cmd, 2048, path, _TRUNCATE);

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(path, cmd, NULL, NULL, FALSE,
                        CREATE_SUSPENDED | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) {
        wprintf(L"CreateProcess failed, error %lu\n", GetLastError());
        return 1;
    }

    dev = CreateFileW(L"\\\\.\\LiberNTSpoof", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (dev == INVALID_HANDLE_VALUE) {
        wprintf(L"warning: device unavailable (%lu), running unspoofed\n", GetLastError());
    } else {
        p.Pid = pi.dwProcessId;
        p.Enable = 1;
        if (!DeviceIoControl(dev, IOCTL_LNT_PROTECT, &p, sizeof(p), NULL, 0, &br, NULL))
            wprintf(L"warning: protect failed, error %lu\n", GetLastError());
        else
            wprintf(L"target pid=%lu spoofed before first instruction\n", pi.dwProcessId);
        CloseHandle(dev);
    }

    ResumeThread(pi.hThread);
    wprintf(L"running pid=%lu\n", pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}


int wmain(int argc, wchar_t** argv) {
    HANDLE dev;
    if (argc < 2) {
        wprintf(L"usage:\n  lntctl run <exe> [args...]\n  lntctl protect <pid|0>\n  lntctl dumpmod <pid> <module> <out>\n  lntctl dump <pid> <base> <size> <out>\n");
        return 2;
    }
    if (!_wcsicmp(argv[1], L"run") && argc >= 3)
        return RunTarget(argv[2], argc, argv, 3);

    dev = CreateFileW(L"\\\\.\\LiberNTSpoof", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (dev == INVALID_HANDLE_VALUE) {
        wprintf(L"cannot open device, error %lu\n", GetLastError());
        return 1;
    }

    if (!_wcsicmp(argv[1], L"protect") && argc >= 3) {
        DWORD pid = (DWORD)_wtoi(argv[2]);
        int rc = SetProtect(dev, pid, pid ? TRUE : FALSE);
        CloseHandle(dev);
        return rc;
    }

    if (!_wcsicmp(argv[1], L"dumpmod") && argc >= 5) {
        ULONGLONG base = 0, size = 0;
        DWORD pid = (DWORD)_wtoi(argv[2]);
        if (!FindModule(pid, argv[3], &base, &size)) {
            wprintf(L"module %s not found in pid %lu\n", argv[3], pid);
            CloseHandle(dev);
            return 1;
        }
        int rc = SendDump(dev, pid, base, size, argv[4]);
        CloseHandle(dev);
        return rc;
    }

    if (!_wcsicmp(argv[1], L"dump") && argc >= 6) {
        int rc = SendDump(dev, (DWORD)_wtoi(argv[2]), _wcstoui64(argv[3], NULL, 0), _wcstoui64(argv[4], NULL, 0), argv[5]);
        CloseHandle(dev);
        return rc;
    }

    wprintf(L"unknown command\n");
    CloseHandle(dev);
    return 2;
}
