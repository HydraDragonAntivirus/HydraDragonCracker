#include <ntddk.h>
#include <ntstrsafe.h>
#include <ntimage.h>

NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress,
                                   PEPROCESS TargetProcess, PVOID TargetAddress,
                                   SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode,
                                   PSIZE_T ReturnSize);

#define SECUREBOOT_OVERRIDE 1
#define FAKE_DISK_BYTES (512ULL * 1024 * 1024 * 1024)

#define LNT_DEVICE_NAME L"\\Device\\LiberNTSpoof"
#define LNT_DOS_NAME L"\\??\\LiberNTSpoof"
#define IOCTL_LNT_DUMP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_LNT_PROTECT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LNT_DUMP_CHUNK 0x100000

typedef struct _LNT_DUMP_REQUEST {
    ULONG Pid;
    ULONG Flags;
    ULONG64 Base;
    ULONG64 Size;
    WCHAR Path[260];
} LNT_DUMP_REQUEST, *PLNT_DUMP_REQUEST;

typedef struct _LNT_PROTECT_REQUEST {
    ULONG Pid;
    ULONG Enable;
} LNT_PROTECT_REQUEST, *PLNT_PROTECT_REQUEST;

typedef struct _PEBX {
    UCHAR pad0[2];
    UCHAR BeingDebugged;
    UCHAR pad1[0x20 - 3];
    PVOID ProcessParameters;
} PEBX;

typedef struct _SERVICE_DESCRIPTOR_TABLE {
    PVOID ServiceTableBase;
    PVOID ServiceCounterTableBase;
    ULONG NumberOfServices;
    PVOID ParamTableBase;
} SERVICE_DESCRIPTOR_TABLE, *PSERVICE_DESCRIPTOR_TABLE;

#define LNT_FAKE_CPUS 4

typedef struct _LNT_SYS_BASIC_INFO {
    ULONG Reserved;
    ULONG TimerResolution;
    ULONG PageSize;
    ULONG NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber;
    ULONG AllocationGranularity;
    ULONG_PTR MinimumUserAddress;
    ULONG_PTR MaximumUserAddress;
    ULONG_PTR pKernelUserSharedData;
    ULONG NumberOfProcessors;
    UCHAR ProcessorType;
    UCHAR ProductType;
    USHORT ProcessorRevision;
} LNT_SYS_BASIC_INFO, *PLNT_SYS_BASIC_INFO;

static BOOLEAN SpoofActive(VOID);

static void KLog(const char* msg, ULONG_PTR v) {
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    RtlInitUnicodeString(&path, L"\\??\\C:\\LiberNTSpoof.log");
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&h, FILE_APPEND_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                                 FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 FILE_OPEN_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0)))
        return;
    char buf[192];
    int n = 0;
    while (msg[n] && n < 120) { buf[n] = msg[n]; n++; }
    buf[n++] = ' ';
    buf[n++] = '0'; buf[n++] = 'x';
    for (int i = 15; i >= 0; i--) {
        int d = (int)((v >> (i * 4)) & 0xf);
        buf[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    buf[n++] = '\r'; buf[n++] = '\n';
    ZwWriteFile(h, NULL, NULL, NULL, &iosb, buf, (ULONG)n, NULL, NULL);
    ZwClose(h);
}

typedef struct _FS_SIZE_INFO {
    LARGE_INTEGER TotalAllocationUnits;
    LARGE_INTEGER AvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit;
    ULONG BytesPerSector;
} FS_SIZE_INFO;

typedef struct _FS_FULL_SIZE_INFO {
    LARGE_INTEGER TotalAllocationUnits;
    LARGE_INTEGER CallerAvailableAllocationUnits;
    LARGE_INTEGER ActualAvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit;
    ULONG BytesPerSector;
} FS_FULL_SIZE_INFO;

typedef NTSTATUS (*PFN_QVIF)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);

static PFN_QVIF g_Qvif;
static ULONG g_idxQvif;

static NTSTATUS NTAPI HookQvif(HANDLE fh, PIO_STATUS_BLOCK iosb, PVOID buf, ULONG len, ULONG cls) {
    if (!g_Qvif) return STATUS_UNSUCCESSFUL;
    NTSTATUS st = g_Qvif(fh, iosb, buf, len, cls);
    if (!NT_SUCCESS(st) || !buf || !SpoofActive()) return st;
    if (cls == 3 && len >= sizeof(FS_SIZE_INFO)) {
        FS_SIZE_INFO* i = (FS_SIZE_INFO*)buf;
        ULONG bps = i->BytesPerSector ? i->BytesPerSector : 512;
        ULONG spa = i->SectorsPerAllocationUnit ? i->SectorsPerAllocationUnit : 8;
        i->TotalAllocationUnits.QuadPart = (LONGLONG)(FAKE_DISK_BYTES / ((ULONGLONG)bps * spa));
        i->AvailableAllocationUnits.QuadPart = i->TotalAllocationUnits.QuadPart / 2;
        KLog("fs size patched", (ULONG_PTR)i->TotalAllocationUnits.QuadPart);
    } else if (cls == 7 && len >= sizeof(FS_FULL_SIZE_INFO)) {
        FS_FULL_SIZE_INFO* i = (FS_FULL_SIZE_INFO*)buf;
        ULONG bps = i->BytesPerSector ? i->BytesPerSector : 512;
        ULONG spa = i->SectorsPerAllocationUnit ? i->SectorsPerAllocationUnit : 8;
        i->TotalAllocationUnits.QuadPart = (LONGLONG)(FAKE_DISK_BYTES / ((ULONGLONG)bps * spa));
        i->CallerAvailableAllocationUnits.QuadPart = i->TotalAllocationUnits.QuadPart / 2;
        i->ActualAvailableAllocationUnits.QuadPart = i->TotalAllocationUnits.QuadPart / 2;
        KLog("fs full size patched", (ULONG_PTR)i->TotalAllocationUnits.QuadPart);
    }
    return st;
}

static int AsciiCmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static PVOID KernelExport(PVOID modBase, const char* name) {
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)modBase;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)((PUCHAR)modBase + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY* dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress) return NULL;
    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)((PUCHAR)modBase + dir->VirtualAddress);
    PULONG names = (PULONG)((PUCHAR)modBase + exp->AddressOfNames);
    PUSHORT ords = (PUSHORT)((PUCHAR)modBase + exp->AddressOfNameOrdinals);
    PULONG funcs = (PULONG)((PUCHAR)modBase + exp->AddressOfFunctions);
    for (ULONG i = 0; i < exp->NumberOfNames; i++) {
        const char* nm = (const char*)((PUCHAR)modBase + names[i]);
        if (AsciiCmp(nm, name) == 0) return (PVOID)((PUCHAR)modBase + funcs[ords[i]]);
    }
    return NULL;
}

static BOOLEAN InKernel(PVOID modBase, ULONG imgSize, ULONG_PTR addr) {
    return addr >= (ULONG_PTR)modBase && addr < (ULONG_PTR)modBase + imgSize;
}

static PVOID FindSsdtByScan(PVOID modBase, ULONG imgSize, ULONG* outCount) {
    PULONG p = (PULONG)modBase;
    ULONG words = imgSize / 4;
    PVOID best = NULL;
    ULONG bestRun = 0;
    for (ULONG i = 0; i < words; i++) {
        ULONG run = 0;
        while (i + run < words) {
            ULONG e = p[i + run];
            ULONG_PTR rel = (ULONG_PTR)(p + i + run) + (LONG)e;
            ULONG_PTR abs = (ULONG_PTR)e;
            if (InKernel(modBase, imgSize, rel) || InKernel(modBase, imgSize, abs)) run++;
            else break;
        }
        if (run > bestRun && run >= 0x100) { bestRun = run; best = (PVOID)(p + i); }
        if (run > 8) i += run - 1;
    }
    if (outCount) *outCount = bestRun;
    return best;
}

typedef struct _CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} CODEINTEGRITY_INFORMATION, *PCODEINTEGRITY_INFORMATION;

#define CODEINTEGRITY_OPTION_ENABLED            0x01
#define CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED  0x40

typedef NTSTATUS (*PFN_QIP)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
typedef NTSTATUS (*PFN_QSI)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*PFN_QSEV)(PUNICODE_STRING, LPGUID, PVOID, PULONG, PULONG);
typedef NTSTATUS (*PFN_DIO)(HANDLE, HANDLE, PVOID, PVOID, PVOID, ULONG, PVOID, ULONG, PVOID, ULONG);

static PFN_QIP g_Qip;
static PFN_QSI g_Qsi;
static PFN_QSEV g_Qsev;
static PFN_DIO g_Dio;

static ULONG g_idxQip, g_idxQsi, g_idxQsev, g_idxDio;

#define SYSIDX(zw) (*(PULONG)((PUCHAR)(zw) + 4))

static PVOID GetStub(PCWSTR name) {
    UNICODE_STRING s;
    RtlInitUnicodeString(&s, name);
    return MmGetSystemRoutineAddress(&s);
}

static VOID WpOff(VOID) {
    ULONG64 cr0 = __readcr0();
    __writecr0(cr0 & ~0x10000ULL);
}
static VOID WpOn(VOID) {
    ULONG64 cr0 = __readcr0();
    __writecr0(cr0 | 0x10000ULL);
}

static PVOID FollowThunk(PVOID p) {
    for (int i = 0; i < 8; i++) {
        PUCHAR b = (PUCHAR)p;
        if (b[0] == 0xE9) { p = (PVOID)(b + 5 + *(INT32*)(b + 1)); continue; }
        if (b[0] == 0xEB) { p = (PVOID)(b + 2 + *(INT8*)(b + 1)); continue; }
        if (b[0] == 0x48 && b[1] == 0xFF && b[2] == 0x25) { p = *(PVOID**)(b + 7 + *(INT32*)(b + 3)); continue; }
        if (b[0] == 0xFF && b[1] == 0x25) { p = *(PVOID**)(b + 6 + *(INT32*)(b + 2)); continue; }
        if ((b[0] == 0x48 || b[0] == 0x4C) && b[1] == 0x8D && b[2] == 0x05 && b[7] == 0xFF && b[8] == 0xE0) {
            p = (PVOID)(b + 7 + *(INT32*)(b + 3));
            continue;
        }
        if (b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x05 && b[7] == 0xFF && b[8] == 0xE0) {
            PVOID q = (PVOID)(b + 7 + *(INT32*)(b + 3));
            if (MmIsAddressValid(q)) { p = *(PVOID*)q; continue; }
        }
        break;
    }
    return p;
}

static ULONG IndexFromStub(PVOID p) {
    PUCHAR b = (PUCHAR)FollowThunk(p);
    if (b[0] == 0x4C && b[1] == 0x8B && b[2] == 0xD1 && b[3] == 0xB8) {
        ULONG idx = *(ULONG*)(b + 4);
        if (idx < 0x2000) return idx;
    }
    for (int i = 0; i < 12; i++) {
        if (b[i] == 0xB8) {
            ULONG idx = *(ULONG*)(b + i + 1);
            if (idx < 0x2000) return idx;
        }
    }
    return 0xFFFFFFFF;
}

static PULONG_PTR g_tbl64;
static ULONG g_count;
static UCHAR g_clsSeen[256];

static PVOID SsdtDecode(ULONG idx) {
    if (!g_tbl64 || idx >= g_count) return NULL;
    PVOID p = (PVOID)g_tbl64[idx];
    if ((ULONG_PTR)p > 0xFFFF000000000000ULL && MmIsAddressValid(p)) return p;
    return NULL;
}

static VOID SsdtEncode(ULONG idx, PVOID target) {
    if (!g_tbl64 || idx >= g_count) return;
    g_tbl64[idx] = (ULONG_PTR)target;
}

static VOID HookOne(ULONG idx, PVOID hook, PVOID* orig) {
    if (idx >= g_count) return;
    *orig = SsdtDecode(idx);
    if (!*orig) return;
    WpOff();
    SsdtEncode(idx, hook);
    WpOn();
}

static VOID UnhookOne(ULONG idx, PVOID orig) {
    WpOff();
    SsdtEncode(idx, orig);
    WpOn();
}

static NTSTATUS NTAPI HookQip(HANDLE h, PROCESSINFOCLASS cls, PVOID buf, ULONG len, PULONG ret) {
    if (!g_Qip) return STATUS_UNSUCCESSFUL;
    NTSTATUS st = g_Qip(h, cls, buf, len, ret);
    if (!NT_SUCCESS(st) || !buf || !SpoofActive()) return st;

    if (cls == ProcessDebugPort && len >= sizeof(ULONG_PTR)) {
        *(ULONG_PTR*)buf = 0;
    } else if (cls == (PROCESSINFOCLASS)30 && len >= sizeof(ULONG_PTR)) {
        *(ULONG_PTR*)buf = 0;
    } else if (cls == (PROCESSINFOCLASS)31 && len >= sizeof(ULONG)) {
        *(ULONG*)buf = 1;
    } else if (cls == ProcessBasicInformation && len >= sizeof(PROCESS_BASIC_INFORMATION)) {
        PVOID pebRaw = ((PPROCESS_BASIC_INFORMATION)buf)->PebBaseAddress;
        if (pebRaw && MmIsAddressValid(pebRaw)) {
            PEBX* peb = (PEBX*)pebRaw;
            peb->BeingDebugged = 0;
            if (peb->ProcessParameters && MmIsAddressValid(peb->ProcessParameters)) {
                ULONG* flags = (ULONG*)((PUCHAR)peb->ProcessParameters + 0x44);
                *flags &= ~0x40000000u;
            }
        }
    }
    return st;
}

static NTSTATUS NTAPI HookQsi(ULONG cls, PVOID buf, ULONG len, PULONG ret) {
    if (!g_Qsi) return STATUS_UNSUCCESSFUL;
    NTSTATUS st = g_Qsi(cls, buf, len, ret);
    if (!NT_SUCCESS(st) || !buf || !SpoofActive()) return st;

    {
        UCHAR c = (UCHAR)cls;
        if (g_clsSeen[c] < 3) {
            g_clsSeen[c]++;
            KLog("qsi cls", cls);
        }
    }

    if ((ULONG)cls == 0 && len >= sizeof(LNT_SYS_BASIC_INFO)) {
        ((LNT_SYS_BASIC_INFO*)buf)->NumberOfProcessors = LNT_FAKE_CPUS;
        KLog("cpu patched", LNT_FAKE_CPUS);
    } else if ((ULONG)cls == 103 && len >= sizeof(CODEINTEGRITY_INFORMATION)) {
        PCODEINTEGRITY_INFORMATION ci = (PCODEINTEGRITY_INFORMATION)buf;
        ci->CodeIntegrityOptions |= (CODEINTEGRITY_OPTION_ENABLED | CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED);
        KLog("ci patched", ci->CodeIntegrityOptions);
    }
    return st;
}

static NTSTATUS NTAPI HookQsev(PUNICODE_STRING name, LPGUID vendor, PVOID value, PULONG len, PULONG attrs) {
    if (SpoofActive() && name && name->Buffer && name->Length >= 20) {
        UNICODE_STRING sb;
        RtlInitUnicodeString(&sb, L"SecureBoot");
        if (RtlEqualUnicodeString(name, &sb, TRUE)) {
            if (value && len && *len >= 1) {
                *(UCHAR*)value = SECUREBOOT_OVERRIDE;
                *len = 1;
                if (attrs) *attrs = 7;
                return STATUS_SUCCESS;
            }
            return STATUS_BUFFER_TOO_SMALL;
        }
    }
    if (!g_Qsev) return STATUS_UNSUCCESSFUL;
    return g_Qsev(name, vendor, value, len, attrs);
}

typedef struct _GET_LENGTH_INFORMATION_X { LARGE_INTEGER Length; } GET_LENGTH_INFORMATION_X;
typedef struct _DISK_GEOMETRY_X {
    LARGE_INTEGER Cylinders;
    ULONG MediaType;
    ULONG TracksPerCylinder;
    ULONG SectorsPerTrack;
    ULONG BytesPerSector;
} DISK_GEOMETRY_X;
typedef struct _DISK_GEOMETRY_EX_X {
    DISK_GEOMETRY_X Geometry;
    LARGE_INTEGER DiskSize;
} DISK_GEOMETRY_EX_X;
typedef struct _STORAGE_READ_CAPACITY_X {
    ULONG Version;
    ULONG Size;
    UCHAR BlockLength[4];
    LARGE_INTEGER NumberOfBlocks;
} STORAGE_READ_CAPACITY_X;

static NTSTATUS NTAPI HookDio(HANDLE fh, HANDLE eh, PVOID apc, PVOID apcctx, PVOID iosb,
                              ULONG code, PVOID in, ULONG inlen, PVOID out, ULONG outlen) {
    if (!g_Dio) return STATUS_UNSUCCESSFUL;
    NTSTATUS st = g_Dio(fh, eh, apc, apcctx, iosb, code, in, inlen, out, outlen);
    if (!NT_SUCCESS(st) || !out) return st;

    switch (code) {
    case 0x0007405C:
        if (outlen >= sizeof(GET_LENGTH_INFORMATION_X))
            ((GET_LENGTH_INFORMATION_X*)out)->Length.QuadPart = (LONGLONG)FAKE_DISK_BYTES;
        break;
    case 0x000700A0:
        if (outlen >= sizeof(DISK_GEOMETRY_EX_X)) {
            DISK_GEOMETRY_EX_X* dg = (DISK_GEOMETRY_EX_X*)out;
            dg->DiskSize.QuadPart = (LONGLONG)FAKE_DISK_BYTES;
            dg->Geometry.Cylinders.QuadPart = (LONGLONG)(FAKE_DISK_BYTES / (255ULL * 63ULL * 512ULL));
            dg->Geometry.TracksPerCylinder = 255;
            dg->Geometry.SectorsPerTrack = 63;
            dg->Geometry.BytesPerSector = 512;
            dg->Geometry.MediaType = 12;
        }
        break;
    case 0x002D5140:
        if (outlen >= sizeof(STORAGE_READ_CAPACITY_X)) {
            STORAGE_READ_CAPACITY_X* c = (STORAGE_READ_CAPACITY_X*)out;
            c->Version = sizeof(STORAGE_READ_CAPACITY_X);
            c->Size = sizeof(STORAGE_READ_CAPACITY_X);
            c->BlockLength[0] = 0x00; c->BlockLength[1] = 0x02; c->BlockLength[2] = 0; c->BlockLength[3] = 0;
            c->NumberOfBlocks.QuadPart = (LONGLONG)(FAKE_DISK_BYTES / 512);
        }
        break;
    default:
        break;
    }
    return st;
}

static VOID SetRegDword(PCWSTR path, PCWSTR name, ULONG value) {
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    RtlInitUnicodeString(&us, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE, &oa))) {
        UCHAR data[4];
        *(ULONG*)data = value;
        UNICODE_STRING vn;
        RtlInitUnicodeString(&vn, name);
        ZwSetValueKey(key, &vn, 0, REG_DWORD, data, sizeof(data));
        ZwClose(key);
    }
}

static VOID SetRegBinary(PCWSTR path, PCWSTR name, const UCHAR* data, ULONG len) {
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    RtlInitUnicodeString(&us, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE, &oa))) {
        UNICODE_STRING vn;
        RtlInitUnicodeString(&vn, name);
        ZwSetValueKey(key, &vn, 0, REG_BINARY, (PVOID)data, len);
        ZwClose(key);
    }
}

static VOID ApplyStaticSpoof(VOID) {
    UCHAR running[] = { 1, 0, 0, 0, 2, 0, 0, 0 };
    UCHAR configured[] = { 1, 0, 0, 0, 2, 0, 0, 0 };
    UCHAR available[] = { 1, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0 };

    SetRegDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled", 1);
    SetRegDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"EnableVirtualizationBasedSecurity", 1);
    SetRegDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"RequirePlatformSecurityFeatures", 1);
    SetRegDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", L"HvciEnabled", 1);
    SetRegDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", L"HvciStrictMode", 1);
    SetRegBinary(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"SecurityServicesRunning", running, sizeof(running));
    SetRegBinary(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"SecurityServicesConfigured", configured, sizeof(configured));
    SetRegBinary(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"AvailableSecurityProperties", available, sizeof(available));
}

static PVOID StubTarget(PVOID p) {
    PUCHAR b = (PUCHAR)p;
    if (b[0] == 0x48 && b[1] == 0x8D && b[2] == 0x05) return (PVOID)(b + 7 + *(INT32*)(b + 3));
    if (b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x05) {
        PVOID q = (PVOID)(b + 7 + *(INT32*)(b + 3));
        if (MmIsAddressValid(q)) return *(PVOID*)q;
    }
    if (b[0] == 0x4C && b[1] == 0x8D && b[2] == 0x05) return (PVOID)(b + 7 + *(INT32*)(b + 3));
    return NULL;
}

static ULONG MatchIdx(ULONG count, PVOID a, PVOID b, PVOID c, PVOID d) {
    for (ULONG i = 0; i < count; i++) {
        PVOID t = SsdtDecode(i);
        if (!t) continue;
        if (t == a || (b && t == b) || (c && t == c) || (d && t == d)) return i;
    }
    return 0xFFFFFFFF;
}

static ULONG g_targetPid;

static BOOLEAN SpoofActive(VOID) {
    if (!g_targetPid) return TRUE;
    return (ULONG)(ULONG_PTR)PsGetCurrentProcessId() == g_targetPid;
}

static NTSTATUS NTAPI LntCreateClose(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static SIZE_T LntCopyRange(PEPROCESS proc, ULONG64 addr, PUCHAR dst, SIZE_T len) {
    SIZE_T done = 0;
    while (done < len) {
        SIZE_T copied = 0;
        SIZE_T want = len - done;
        if (want > 0x1000) want = 0x1000;
        if (NT_SUCCESS(MmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(addr + done),
                                           PsGetCurrentProcess(), dst + done,
                                           want, KernelMode, &copied)) && copied == want) {
            done += want;
        } else {
            RtlZeroMemory(dst + done, want);
            done += want;
        }
    }
    return done;
}

static NTSTATUS LntDumpProcess(PLNT_DUMP_REQUEST req) {
    NTSTATUS status;
    PEPROCESS process = NULL;
    HANDLE file = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING path;
    IO_STATUS_BLOCK iosb;
    PUCHAR buf;
    ULONG64 off;
    USHORT len = 0;

    if (!req || !req->Pid || !req->Size || !req->Base) return STATUS_INVALID_PARAMETER;

    while (req->Path[len] && len < 259) len++;
    if (!len) return STATUS_INVALID_PARAMETER;

    path.Buffer = req->Path;
    path.Length = (USHORT)(len * sizeof(WCHAR));
    path.MaximumLength = (USHORT)(path.Length + sizeof(WCHAR));

    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwCreateFile(&file, FILE_WRITE_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                          FILE_ATTRIBUTE_NORMAL, 0,
                          FILE_OVERWRITE_IF,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(status)) return status;

    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->Pid, &process);
    if (!NT_SUCCESS(status)) {
        ZwClose(file);
        return status;
    }

    buf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, LNT_DUMP_CHUNK, 'pDuL');
    if (!buf) {
        ObDereferenceObject(process);
        ZwClose(file);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (off = 0; off < req->Size; off += LNT_DUMP_CHUNK) {
        SIZE_T chunk = LNT_DUMP_CHUNK;
        if (req->Size - off < chunk) chunk = (SIZE_T)(req->Size - off);
        LntCopyRange(process, req->Base + off, buf, chunk);
        status = ZwWriteFile(file, NULL, NULL, NULL, &iosb, buf, (ULONG)chunk, NULL, NULL);
        if (!NT_SUCCESS(status)) break;
    }

    KLog("dump pid", req->Pid);
    KLog("dump base", (ULONG_PTR)req->Base);
    KLog("dump size", (ULONG_PTR)req->Size);
    KLog("dump status", status);

    ExFreePool(buf);
    ObDereferenceObject(process);
    ZwClose(file);
    return status;
}

static NTSTATUS NTAPI LntControl(PDEVICE_OBJECT dev, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    PVOID input = irp->AssociatedIrp.SystemBuffer;
    ULONG inlen = sp->Parameters.DeviceIoControl.InputBufferLength;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    UNREFERENCED_PARAMETER(dev);

    if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_LNT_DUMP) {
        if (input && inlen >= sizeof(LNT_DUMP_REQUEST))
            status = LntDumpProcess((PLNT_DUMP_REQUEST)input);
        else
            status = STATUS_BUFFER_TOO_SMALL;
    } else if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_LNT_PROTECT) {
        if (input && inlen >= sizeof(LNT_PROTECT_REQUEST)) {
            PLNT_PROTECT_REQUEST pr = (PLNT_PROTECT_REQUEST)input;
            g_targetPid = pr->Enable ? pr->Pid : 0;
            KLog("target pid", g_targetPid);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS LntCreateDevice(PDRIVER_OBJECT drv) {
    UNICODE_STRING name, link;
    PDEVICE_OBJECT dev = NULL;
    NTSTATUS status;

    RtlInitUnicodeString(&name, LNT_DEVICE_NAME);
    status = IoCreateDevice(drv, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &dev);
    if (!NT_SUCCESS(status)) return status;

    RtlInitUnicodeString(&link, LNT_DOS_NAME);
    IoDeleteSymbolicLink(&link);
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(dev);
        return status;
    }

    drv->MajorFunction[IRP_MJ_CREATE] = LntCreateClose;
    drv->MajorFunction[IRP_MJ_CLOSE] = LntCreateClose;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = LntControl;
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
    UNREFERENCED_PARAMETER(reg);
    g_tbl64 = NULL;
    g_targetPid = 0;
    LntCreateDevice(drv);
    PVOID pQip = GetStub(L"ZwQueryInformationProcess");
    PVOID pQsi = GetStub(L"ZwQuerySystemInformation");
    PVOID pQsev = GetStub(L"ZwQuerySystemEnvironmentValueEx");
    PVOID pDio = GetStub(L"ZwDeviceIoControlFile");
    PVOID pQvif = GetStub(L"ZwQueryVolumeInformationFile");
    if (!pQip || !pQsi) return STATUS_UNSUCCESSFUL;

    g_idxQip = IndexFromStub(pQip);
    g_idxQsi = IndexFromStub(pQsi);
    g_idxQsev = pQsev ? IndexFromStub(pQsev) : 0;
    g_idxDio = pDio ? IndexFromStub(pDio) : 0;
    g_idxQvif = pQvif ? IndexFromStub(pQvif) : 0;

    PVOID modBase = NULL;
    KLog("qip", g_idxQip);
    KLog("qsi", g_idxQsi);
    if (!RtlPcToFileHeader(pQip, &modBase) || !modBase) { KLog("no modBase", 0); return STATUS_SUCCESS; }
    IMAGE_DOS_HEADER* kdos = (IMAGE_DOS_HEADER*)modBase;
    IMAGE_NT_HEADERS64* knt = (IMAGE_NT_HEADERS64*)((PUCHAR)modBase + kdos->e_lfanew);
    ULONG imgSize = knt->OptionalHeader.SizeOfImage;
    KLog("modBase", (ULONG_PTR)modBase);
    KLog("imgSize", imgSize);

    ULONG count = 0;
    PSERVICE_DESCRIPTOR_TABLE sdt = (PSERVICE_DESCRIPTOR_TABLE)KernelExport(modBase, "KeServiceDescriptorTable");
    KLog("sdt export", (ULONG_PTR)sdt);
    if (sdt && MmIsAddressValid(sdt)) {
        PVOID base = sdt->ServiceTableBase;
        count = sdt->NumberOfServices;
        KLog("sdt raw base", (ULONG_PTR)base);
        KLog("sdt raw count", count);
        if (base && count > 0x100 && count < 0x2000 && MmIsAddressValid(base)) {
            g_tbl64 = (PULONG_PTR)base;
        }
    }
    if (!g_tbl64) {
        ULONG run = 0;
        PVOID t = FindSsdtByScan(modBase, imgSize, &run);
        KLog("scan table", (ULONG_PTR)t);
        KLog("scan run", run);
        if (t) { g_tbl64 = (PULONG_PTR)t; count = run < 0x2000 ? run : 0x2000; }
    }
    if (!g_tbl64) return STATUS_SUCCESS;
    if (!count) count = 0x800;
    g_count = count;

    KLog("tbl0", g_tbl64[0]);

    if (g_idxQip == 0xFFFFFFFF || g_idxQsi == 0xFFFFFFFF) {
        PVOID nQip = GetStub(L"NtQueryInformationProcess");
        PVOID nQsi = GetStub(L"NtQuerySystemInformation");
        KLog("nt qip", (ULONG_PTR)nQip);
        KLog("nt qsi", (ULONG_PTR)nQsi);
        KLog("stub qip", *(PULONG64)pQip);
        KLog("stub qsi", *(PULONG64)pQsi);
        PVOID tQip = FollowThunk(pQip);
        PVOID tQsi = FollowThunk(pQsi);
        PVOID sQip = StubTarget(pQip);
        PVOID sQsi = StubTarget(pQsi);
        KLog("target qip", (ULONG_PTR)tQip);
        KLog("target qsi", (ULONG_PTR)tQsi);
        KLog("stubtgt qip", (ULONG_PTR)sQip);
        KLog("stubtgt qsi", (ULONG_PTR)sQsi);
        KLog("stubb8 qip", *((PULONG64)pQip + 1));
        KLog("stubb8 qsi", *((PULONG64)pQsi + 1));
        if (sQip && MmIsAddressValid(sQip)) {
            KLog("leadata qip", *(PULONG64)sQip);
            KLog("leadata2 qip", *((PULONG64)sQip + 1));
        }
        if (sQsi && MmIsAddressValid(sQsi)) {
            KLog("leadata qsi", *(PULONG64)sQsi);
            KLog("leadata2 qsi", *((PULONG64)sQsi + 1));
        }
        for (ULONG i = 0; i < 6; i++) {
            KLog("ent64", g_tbl64[i]);
            KLog("dec64", (ULONG_PTR)SsdtDecode(i));
        }
        if (g_idxQip == 0xFFFFFFFF) g_idxQip = MatchIdx(count, tQip, sQip, nQip, pQip);
        if (g_idxQsi == 0xFFFFFFFF) g_idxQsi = MatchIdx(count, tQsi, sQsi, nQsi, pQsi);
        KLog("matched qip", g_idxQip);
        KLog("matched qsi", g_idxQsi);
    }
    if (g_idxQip == 0xFFFFFFFF || g_idxQsi == 0xFFFFFFFF) return STATUS_SUCCESS;

    if (g_idxQsev == 0xFFFFFFFF && pQsev)
        g_idxQsev = MatchIdx(count, FollowThunk(pQsev), StubTarget(pQsev), GetStub(L"NtQuerySystemEnvironmentValueEx"), NULL);
    if (g_idxDio == 0xFFFFFFFF && pDio)
        g_idxDio = MatchIdx(count, FollowThunk(pDio), StubTarget(pDio), GetStub(L"NtDeviceIoControlFile"), NULL);
    if (g_idxQvif == 0xFFFFFFFF && pQvif)
        g_idxQvif = MatchIdx(count, FollowThunk(pQvif), StubTarget(pQvif), GetStub(L"NtQueryVolumeInformationFile"), NULL);

    KLog("final qip", g_idxQip);
    KLog("final qsi", g_idxQsi);
    KLog("final qsev", g_idxQsev);
    KLog("final dio", g_idxDio);
    KLog("final qvif", g_idxQvif);

    HookOne(g_idxQip, (PVOID)HookQip, (PVOID*)&g_Qip);
    HookOne(g_idxQsi, (PVOID)HookQsi, (PVOID*)&g_Qsi);
    if (g_idxQsev != 0xFFFFFFFF) HookOne(g_idxQsev, (PVOID)HookQsev, (PVOID*)&g_Qsev);
    if (g_idxDio != 0xFFFFFFFF) HookOne(g_idxDio, (PVOID)HookDio, (PVOID*)&g_Dio);
    if (g_idxQvif != 0xFFFFFFFF) HookOne(g_idxQvif, (PVOID)HookQvif, (PVOID*)&g_Qvif);
    KLog("hooked qvif", (ULONG_PTR)g_Qvif);
    KLog("hooked qip", (ULONG_PTR)g_Qip);
    KLog("hooked qsi", (ULONG_PTR)g_Qsi);
    KLog("hooked qsev", (ULONG_PTR)g_Qsev);
    KLog("hooked dio", (ULONG_PTR)g_Dio);
    KLog("verify qip", (ULONG_PTR)SsdtDecode(g_idxQip));
    KLog("verify qsi", (ULONG_PTR)SsdtDecode(g_idxQsi));

    ApplyStaticSpoof();
    drv->DriverUnload = NULL;
    return STATUS_SUCCESS;
}
