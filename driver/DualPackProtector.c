/*
 * DualPackProtector.sys — Optional Windows x64 WDM Protection Driver
 *
 * Documented Microsoft Windows Kernel APIs only:
 *   - IoCreateDeviceSecure (Admin + SYSTEM SDDL)
 *   - ObRegisterCallbacks (PsProcessType & PsThreadType handle-access filtering)
 *   - PsSetCreateProcessNotifyRoutineEx (zero-race child protection & PID exit cleanup)
 *   - PsSetLoadImageNotifyRoutine (module load audit telemetry)
 *
 * Built with /KERNEL /GS /guard:cf /INTEGRITYCHECK (HVCI-compatible, NonPagedPoolNx).
 */

#include <ntddk.h>
#include <wdmsec.h>
#include "DualPackProtectorShared.h"

#define DP_POOL_TAG 'rPdD'

/* Standard Win32 process/thread access masks to strip from unauthorized callers */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE                 (0x0001)
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD             (0x0002)
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION              (0x0008)
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ                   (0x0010)
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE                  (0x0020)
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE                (0x0040)
#endif
#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION           (0x0200)
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME            (0x0800)
#endif

#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE                  (0x0001)
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME             (0x0002)
#endif
#ifndef THREAD_GET_CONTEXT
#define THREAD_GET_CONTEXT                (0x0008)
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT                (0x0010)
#endif
#ifndef THREAD_SET_INFORMATION
#define THREAD_SET_INFORMATION            (0x0020)
#endif
#ifndef THREAD_IMPERSONATE
#define THREAD_IMPERSONATE                (0x0100)
#endif

#define DP_STRIPPED_PROCESS_MASK ( \
    PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | \
    PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | \
    PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME)

#define DP_STRIPPED_THREAD_MASK ( \
    THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | \
    THREAD_SET_CONTEXT | THREAD_SET_INFORMATION | THREAD_IMPERSONATE)

/* Fixed-GUID for IoCreateDeviceSecure */
static const GUID DP_DEVICE_CLASS_GUID = {
    0x7c93e412, 0x5b4a, 0x4d92, { 0x91, 0x2c, 0x6a, 0x48, 0xf1, 0x3b, 0x80, 0x19 }
};

typedef struct _DP_PROTECTED_ENTRY {
    BOOLEAN active;
    ULONG pid;
    ULONG role;
    ULONGLONG creationTime;
} DP_PROTECTED_ENTRY;

typedef struct _DP_DRIVER_STATE {
    KSPIN_LOCK lock;
    PDEVICE_OBJECT deviceObject;
    PVOID obCallbackHandle;
    BOOLEAN processNotifyRegistered;
    BOOLEAN imageNotifyRegistered;
    BOOLEAN symlinkCreated;

    ULONG mode;
    ULONG policyFlags;

    DP_PROTECTED_ENTRY pids[DP_MAX_PROTECTED_PIDS];
    ULONG pidCount;

    DP_KERNEL_EVENT eventRing[DP_MAX_EVENT_RING];
    ULONG eventHead;
    ULONG eventCount;

    ULONGLONG blockedHandleCount;
    ULONGLONG auditedHandleCount;
    ULONGLONG autoProtectedChildCount;
    ULONGLONG imageLoadAuditCount;
    ULONGLONG droppedEventCount;
} DP_DRIVER_STATE;

static DP_DRIVER_STATE g_state;

/* Forward declarations */
DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD DpDriverUnload;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH DpDispatchCreateClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH DpDispatchDeviceControl;

static BOOLEAN DpIsPidProtectedLocked(ULONG pid) {
    ULONG i;
    if (pid == 0) return FALSE;
    for (i = 0; i < DP_MAX_PROTECTED_PIDS; ++i) {
        if (g_state.pids[i].active && g_state.pids[i].pid == pid) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN DpAddPidLocked(ULONG pid, ULONG role, ULONGLONG creationTime) {
    ULONG i;
    ULONG freeSlot = DP_MAX_PROTECTED_PIDS;
    if (pid == 0) return FALSE;

    for (i = 0; i < DP_MAX_PROTECTED_PIDS; ++i) {
        if (g_state.pids[i].active) {
            if (g_state.pids[i].pid == pid) {
                g_state.pids[i].role = role;
                if (creationTime != 0) {
                    g_state.pids[i].creationTime = creationTime;
                }
                return TRUE;
            }
        } else if (freeSlot == DP_MAX_PROTECTED_PIDS) {
            freeSlot = i;
        }
    }

    if (freeSlot == DP_MAX_PROTECTED_PIDS) {
        return FALSE;
    }

    g_state.pids[freeSlot].active = TRUE;
    g_state.pids[freeSlot].pid = pid;
    g_state.pids[freeSlot].role = role;
    g_state.pids[freeSlot].creationTime = creationTime;
    g_state.pidCount++;
    return TRUE;
}

static BOOLEAN DpRemovePidLocked(ULONG pid) {
    ULONG i;
    for (i = 0; i < DP_MAX_PROTECTED_PIDS; ++i) {
        if (g_state.pids[i].active && g_state.pids[i].pid == pid) {
            g_state.pids[i].active = FALSE;
            g_state.pids[i].pid = 0;
            g_state.pids[i].role = 0;
            g_state.pids[i].creationTime = 0;
            if (g_state.pidCount > 0) {
                g_state.pidCount--;
            }
            return TRUE;
        }
    }
    return FALSE;
}

static VOID DpCopyUnicodeBasenameToAscii(
    _In_opt_ PCUNICODE_STRING fullName,
    _Out_writes_(DP_IMAGE_NAME_LEN) CHAR* dst
) {
    ULONG i;
    ULONG start = 0;
    ULONG len = 0;
    ULONG out = 0;

    RtlZeroMemory(dst, DP_IMAGE_NAME_LEN);
    if (fullName == NULL || fullName->Buffer == NULL || fullName->Length == 0) {
        return;
    }

    len = fullName->Length / sizeof(WCHAR);
    for (i = 0; i < len; ++i) {
        WCHAR ch = fullName->Buffer[i];
        if (ch == L'\\' || ch == L'/') {
            start = i + 1;
        }
    }

    for (i = start; i < len && out < (DP_IMAGE_NAME_LEN - 1); ++i) {
        WCHAR ch = fullName->Buffer[i];
        dst[out++] = (ch >= 0x20 && ch <= 0x7E) ? (CHAR)ch : '?';
    }
    dst[out] = '\0';
}

static VOID DpPushEventLocked(
    ULONG eventType,
    ULONG sourcePid,
    ULONG targetPid,
    ULONG desiredAccess,
    ULONG grantedAccess,
    ULONG detailFlags,
    _In_opt_ const CHAR* imageName
) {
    ULONG idx;
    LARGE_INTEGER now;
    DP_KERNEL_EVENT* ev;

    KeQuerySystemTimePrecise(&now);

    if (g_state.eventCount == DP_MAX_EVENT_RING) {
        g_state.eventHead = (g_state.eventHead + 1) % DP_MAX_EVENT_RING;
        g_state.eventCount--;
        g_state.droppedEventCount++;
    }

    idx = (g_state.eventHead + g_state.eventCount) % DP_MAX_EVENT_RING;
    ev = &g_state.eventRing[idx];
    RtlZeroMemory(ev, sizeof(*ev));
    ev->eventType = eventType;
    ev->sourcePid = sourcePid;
    ev->targetPid = targetPid;
    ev->desiredAccess = desiredAccess;
    ev->grantedAccess = grantedAccess;
    ev->detailFlags = detailFlags;
    ev->timestamp = (ULONGLONG)now.QuadPart;

    if (imageName != NULL) {
        ULONG i;
        for (i = 0; i < (DP_IMAGE_NAME_LEN - 1) && imageName[i] != '\0'; ++i) {
            ev->imageName[i] = imageName[i];
        }
        ev->imageName[i] = '\0';
    }

    g_state.eventCount++;
}

static OB_PREOP_CALLBACK_STATUS DpOnPreHandleOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation
) {
    ULONG sourcePid;
    ULONG targetPid = 0;
    BOOLEAN isThread = FALSE;
    ACCESS_MASK* accessPtr = NULL;
    ACCESS_MASK desired;
    ACCESS_MASK stripMask;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation == NULL || OperationInformation->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->ObjectType == *PsProcessType) {
        targetPid = HandleToULong(PsGetProcessId((PEPROCESS)OperationInformation->Object));
        isThread = FALSE;
    } else if (OperationInformation->ObjectType == *PsThreadType) {
        targetPid = HandleToULong(PsGetThreadProcessId((PETHREAD)OperationInformation->Object));
        isThread = TRUE;
    } else {
        return OB_PREOP_SUCCESS;
    }

    if (targetPid == 0 || targetPid == 4) {
        return OB_PREOP_SUCCESS;
    }

    sourcePid = HandleToULong(PsGetCurrentProcessId());
    if (sourcePid == targetPid || sourcePid == 4) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        accessPtr = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        accessPtr = &OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
    } else {
        return OB_PREOP_SUCCESS;
    }

    stripMask = isThread ? DP_STRIPPED_THREAD_MASK : DP_STRIPPED_PROCESS_MASK;
    desired = *accessPtr;
    if ((desired & stripMask) == 0) {
        return OB_PREOP_SUCCESS;
    }

    KeAcquireSpinLock(&g_state.lock, &oldIrql);

    if (g_state.mode == DP_KMODE_DISABLED) {
        KeReleaseSpinLock(&g_state.lock, oldIrql);
        return OB_PREOP_SUCCESS;
    }

    if (isThread && ((g_state.policyFlags & DP_KFLAG_STRIP_THREAD_HANDLES) == 0)) {
        KeReleaseSpinLock(&g_state.lock, oldIrql);
        return OB_PREOP_SUCCESS;
    }
    if (!isThread && ((g_state.policyFlags & DP_KFLAG_STRIP_PROCESS_HANDLES) == 0)) {
        KeReleaseSpinLock(&g_state.lock, oldIrql);
        return OB_PREOP_SUCCESS;
    }

    if (!DpIsPidProtectedLocked(targetPid)) {
        KeReleaseSpinLock(&g_state.lock, oldIrql);
        return OB_PREOP_SUCCESS;
    }

    /* Allow parent <-> child peer handles when configured */
    if ((g_state.policyFlags & DP_KFLAG_ALLOW_SYSTEM_PEERS) != 0 && DpIsPidProtectedLocked(sourcePid)) {
        KeReleaseSpinLock(&g_state.lock, oldIrql);
        return OB_PREOP_SUCCESS;
    }

    if (g_state.mode == DP_KMODE_ENFORCE) {
        ACCESS_MASK granted = desired & (~stripMask);
        *accessPtr = granted;
        g_state.blockedHandleCount++;
        DpPushEventLocked(
            isThread ? DP_KEVT_THREAD_BLOCKED : DP_KEVT_HANDLE_BLOCKED,
            sourcePid,
            targetPid,
            desired,
            granted,
            OperationInformation->Operation,
            NULL
        );
    } else {
        g_state.auditedHandleCount++;
        DpPushEventLocked(
            isThread ? DP_KEVT_THREAD_AUDITED : DP_KEVT_HANDLE_AUDITED,
            sourcePid,
            targetPid,
            desired,
            desired,
            OperationInformation->Operation,
            NULL
        );
    }

    KeReleaseSpinLock(&g_state.lock, oldIrql);
    return OB_PREOP_SUCCESS;
}

static VOID DpOnCreateProcessNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    ULONG pid = HandleToULong(ProcessId);
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(Process);

    if (CreateInfo != NULL) {
        ULONG parentPid = HandleToULong(CreateInfo->ParentProcessId);
        CHAR imgName[DP_IMAGE_NAME_LEN];
        DpCopyUnicodeBasenameToAscii(CreateInfo->ImageFileName, imgName);

        KeAcquireSpinLock(&g_state.lock, &oldIrql);
        if (g_state.mode != DP_KMODE_DISABLED &&
            (g_state.policyFlags & DP_KFLAG_PROTECT_CHILD_PROCS) != 0 &&
            DpIsPidProtectedLocked(parentPid)) {
            if (DpAddPidLocked(pid, DP_KROLE_CHILD, 0)) {
                g_state.autoProtectedChildCount++;
                DpPushEventLocked(
                    DP_KEVT_CHILD_PROTECTED,
                    parentPid,
                    pid,
                    0,
                    0,
                    DP_KROLE_CHILD,
                    imgName
                );
            }
        }
        KeReleaseSpinLock(&g_state.lock, oldIrql);
    } else {
        /* Process exited: remove immediately to eliminate PID reuse risk */
        KeAcquireSpinLock(&g_state.lock, &oldIrql);
        if (DpRemovePidLocked(pid)) {
            DpPushEventLocked(DP_KEVT_PROCESS_EXITED, pid, pid, 0, 0, 0, NULL);
        }
        KeReleaseSpinLock(&g_state.lock, oldIrql);
    }
}

static VOID DpOnLoadImageNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo
) {
    ULONG pid = HandleToULong(ProcessId);
    CHAR imgName[DP_IMAGE_NAME_LEN];
    KIRQL oldIrql;

    if (pid == 0 || ImageInfo == NULL || ImageInfo->SystemModeImage) {
        return;
    }

    DpCopyUnicodeBasenameToAscii(FullImageName, imgName);

    KeAcquireSpinLock(&g_state.lock, &oldIrql);
    if (g_state.mode != DP_KMODE_DISABLED &&
        (g_state.policyFlags & DP_KFLAG_AUDIT_IMAGE_LOADS) != 0 &&
        DpIsPidProtectedLocked(pid)) {
        g_state.imageLoadAuditCount++;
        DpPushEventLocked(
            DP_KEVT_IMAGE_LOADED,
            pid,
            pid,
            0,
            0,
            ImageInfo->Properties,
            imgName
        );
    }
    KeReleaseSpinLock(&g_state.lock, oldIrql);
}

NTSTATUS DpDispatchCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DpDispatchDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
) {
    PIO_STACK_LOCATION stack;
    ULONG ioctl;
    ULONG inLen;
    ULONG outLen;
    PVOID buf;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR info = 0;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    stack = IoGetCurrentIrpStackLocation(Irp);
    ioctl = stack->Parameters.DeviceIoControl.IoControlCode;
    inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    buf = Irp->AssociatedIrp.SystemBuffer;

    switch (ioctl) {
        case IOCTL_DP_GET_STATUS: {
            DP_KERNEL_STATUS resp;
            if (buf == NULL || outLen < sizeof(DP_KERNEL_STATUS)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            RtlZeroMemory(&resp, sizeof(resp));
            resp.abiVersion = DP_DRIVER_ABI_VERSION;
            KeAcquireSpinLock(&g_state.lock, &oldIrql);
            if (g_state.obCallbackHandle != NULL) resp.activeCallbacks |= DP_KCB_OB_CALLBACKS;
            if (g_state.processNotifyRegistered)  resp.activeCallbacks |= DP_KCB_PROCESS_NOTIFY;
            if (g_state.imageNotifyRegistered)    resp.activeCallbacks |= DP_KCB_IMAGE_NOTIFY;
            resp.mode = g_state.mode;
            resp.policyFlags = g_state.policyFlags;
            resp.protectedPidCount = g_state.pidCount;
            resp.queuedEventCount = g_state.eventCount;
            resp.blockedHandleCount = g_state.blockedHandleCount;
            resp.auditedHandleCount = g_state.auditedHandleCount;
            resp.autoProtectedChildCount = g_state.autoProtectedChildCount;
            resp.imageLoadAuditCount = g_state.imageLoadAuditCount;
            resp.droppedEventCount = g_state.droppedEventCount;
            KeReleaseSpinLock(&g_state.lock, oldIrql);

            RtlCopyMemory(buf, &resp, sizeof(resp));
            info = sizeof(resp);
            break;
        }

        case IOCTL_DP_SET_POLICY: {
            DP_KERNEL_POLICY req;
            if (buf == NULL || inLen < sizeof(DP_KERNEL_POLICY)) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            RtlCopyMemory(&req, buf, sizeof(req));
            if (req.abiVersion != DP_DRIVER_ABI_VERSION || req.mode > DP_KMODE_ENFORCE) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            KeAcquireSpinLock(&g_state.lock, &oldIrql);
            g_state.mode = req.mode;
            g_state.policyFlags = req.flags;
            KeReleaseSpinLock(&g_state.lock, oldIrql);
            break;
        }

        case IOCTL_DP_REGISTER_PID: {
            DP_KERNEL_PID_REQUEST req;
            BOOLEAN added;
            if (buf == NULL || inLen < sizeof(DP_KERNEL_PID_REQUEST)) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            RtlCopyMemory(&req, buf, sizeof(req));
            if (req.abiVersion != DP_DRIVER_ABI_VERSION || req.pid == 0 || req.pid == 4) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            KeAcquireSpinLock(&g_state.lock, &oldIrql);
            added = DpAddPidLocked(req.pid, req.role, req.creationTime);
            KeReleaseSpinLock(&g_state.lock, oldIrql);
            if (!added) {
                status = STATUS_INSUFFICIENT_RESOURCES;
            }
            break;
        }

        case IOCTL_DP_UNREGISTER_PID: {
            DP_KERNEL_PID_REQUEST req;
            if (buf == NULL || inLen < sizeof(DP_KERNEL_PID_REQUEST)) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            RtlCopyMemory(&req, buf, sizeof(req));
            if (req.abiVersion != DP_DRIVER_ABI_VERSION || req.pid == 0) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            KeAcquireSpinLock(&g_state.lock, &oldIrql);
            DpRemovePidLocked(req.pid);
            KeReleaseSpinLock(&g_state.lock, oldIrql);
            break;
        }

        case IOCTL_DP_POLL_EVENTS: {
            DP_KERNEL_POLL_RESPONSE* resp;
            ULONG toCopy;
            ULONG i;
            if (buf == NULL || outLen < sizeof(DP_KERNEL_POLL_RESPONSE)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            resp = (DP_KERNEL_POLL_RESPONSE*)buf;
            RtlZeroMemory(resp, sizeof(*resp));
            resp->abiVersion = DP_DRIVER_ABI_VERSION;

            KeAcquireSpinLock(&g_state.lock, &oldIrql);
            toCopy = g_state.eventCount;
            if (toCopy > DP_MAX_POLL_EVENTS) {
                toCopy = DP_MAX_POLL_EVENTS;
            }
            for (i = 0; i < toCopy; ++i) {
                resp->events[i] = g_state.eventRing[g_state.eventHead];
                g_state.eventHead = (g_state.eventHead + 1) % DP_MAX_EVENT_RING;
                g_state.eventCount--;
            }
            resp->eventCount = toCopy;
            resp->remainingCount = g_state.eventCount;
            KeReleaseSpinLock(&g_state.lock, oldIrql);

            info = sizeof(DP_KERNEL_POLL_RESPONSE);
            break;
        }

        case IOCTL_DP_CLEAR_PIDS: {
            KeAcquireSpinLock(&g_state.lock, &oldIrql);
            RtlZeroMemory(g_state.pids, sizeof(g_state.pids));
            g_state.pidCount = 0;
            KeReleaseSpinLock(&g_state.lock, oldIrql);
            break;
        }

        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

VOID DpDriverUnload(_In_ PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING symlinkName;
    UNREFERENCED_PARAMETER(DriverObject);

    if (g_state.obCallbackHandle != NULL) {
        ObUnRegisterCallbacks(g_state.obCallbackHandle);
        g_state.obCallbackHandle = NULL;
    }
    if (g_state.imageNotifyRegistered) {
        PsRemoveLoadImageNotifyRoutine(DpOnLoadImageNotify);
        g_state.imageNotifyRegistered = FALSE;
    }
    if (g_state.processNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(DpOnCreateProcessNotifyEx, TRUE);
        g_state.processNotifyRegistered = FALSE;
    }
    if (g_state.symlinkCreated) {
        RtlInitUnicodeString(&symlinkName, DP_DRIVER_SYMLINK_NAME_W);
        IoDeleteSymbolicLink(&symlinkName);
        g_state.symlinkCreated = FALSE;
    }
    if (g_state.deviceObject != NULL) {
        IoDeleteDevice(g_state.deviceObject);
        g_state.deviceObject = NULL;
    }
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
) {
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING symlinkName;
    OB_OPERATION_REGISTRATION opRegs[2];
    OB_CALLBACK_REGISTRATION cbReg;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g_state, sizeof(g_state));
    KeInitializeSpinLock(&g_state.lock);

    /* Safe default until user-mode explicitly configures policy */
    g_state.mode = DP_KMODE_AUDIT;
    g_state.policyFlags =
        DP_KFLAG_STRIP_PROCESS_HANDLES |
        DP_KFLAG_STRIP_THREAD_HANDLES |
        DP_KFLAG_PROTECT_CHILD_PROCS |
        DP_KFLAG_AUDIT_IMAGE_LOADS |
        DP_KFLAG_ALLOW_SYSTEM_PEERS;

    RtlInitUnicodeString(&deviceName, DP_DRIVER_DEVICE_NAME_W);
    RtlInitUnicodeString(&symlinkName, DP_DRIVER_SYMLINK_NAME_W);

    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
        &DP_DEVICE_CLASS_GUID,
        &g_state.deviceObject
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_state.deviceObject->Flags |= DO_BUFFERED_IO;

    status = IoCreateSymbolicLink(&symlinkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        DpDriverUnload(DriverObject);
        return status;
    }
    g_state.symlinkCreated = TRUE;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DpDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DpDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DpDispatchDeviceControl;
    DriverObject->DriverUnload = DpDriverUnload;

    /* Register ObRegisterCallbacks for Process + Thread handle protection */
    RtlZeroMemory(opRegs, sizeof(opRegs));
    opRegs[0].ObjectType = PsProcessType;
    opRegs[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[0].PreOperation = DpOnPreHandleOperation;
    opRegs[0].PostOperation = NULL;

    opRegs[1].ObjectType = PsThreadType;
    opRegs[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[1].PreOperation = DpOnPreHandleOperation;
    opRegs[1].PostOperation = NULL;

    RtlZeroMemory(&cbReg, sizeof(cbReg));
    cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 2;
    RtlInitUnicodeString(&cbReg.Altitude, DP_DRIVER_ALTITUDE_W);
    cbReg.RegistrationContext = NULL;
    cbReg.OperationRegistration = opRegs;

    status = ObRegisterCallbacks(&cbReg, &g_state.obCallbackHandle);
    if (!NT_SUCCESS(status)) {
        /* Fail cleanly if /INTEGRITYCHECK or altitude conflict prevents registration */
        DpDriverUnload(DriverObject);
        return status;
    }

    status = PsSetCreateProcessNotifyRoutineEx(DpOnCreateProcessNotifyEx, FALSE);
    if (NT_SUCCESS(status)) {
        g_state.processNotifyRegistered = TRUE;
    }

    status = PsSetLoadImageNotifyRoutine(DpOnLoadImageNotify);
    if (NT_SUCCESS(status)) {
        g_state.imageNotifyRegistered = TRUE;
    }

    g_state.deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
