#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#endif

#define DP_DRIVER_ABI_VERSION 1u
#define DP_DRIVER_SERVICE_NAME_W L"DualPackProtector"
#define DP_DRIVER_DEVICE_NAME_W  L"\\Device\\DualPackProtector"
#define DP_DRIVER_SYMLINK_NAME_W L"\\??\\DualPackProtector"
#define DP_DRIVER_USER_PATH_W    L"\\\\.\\DualPackProtector"
#define DP_DRIVER_ALTITUDE_W     L"327610"

#define DP_MAX_PROTECTED_PIDS 64u
#define DP_MAX_EVENT_RING     64u
#define DP_MAX_POLL_EVENTS    32u
#define DP_IMAGE_NAME_LEN     128u

/* Policy modes */
#define DP_KMODE_DISABLED 0u
#define DP_KMODE_AUDIT    1u
#define DP_KMODE_ENFORCE  2u

/* Policy bitflags */
#define DP_KFLAG_STRIP_PROCESS_HANDLES  0x00000001u
#define DP_KFLAG_STRIP_THREAD_HANDLES   0x00000002u
#define DP_KFLAG_PROTECT_CHILD_PROCS    0x00000004u
#define DP_KFLAG_AUDIT_IMAGE_LOADS      0x00000008u
#define DP_KFLAG_ALLOW_SYSTEM_PEERS     0x00000010u

/* Active callback status flags */
#define DP_KCB_OB_CALLBACKS             0x00000001u
#define DP_KCB_PROCESS_NOTIFY           0x00000002u
#define DP_KCB_IMAGE_NOTIFY             0x00000004u

/* Protected PID roles */
#define DP_KROLE_PARENT 0u
#define DP_KROLE_CHILD  1u

/* Kernel telemetry event types */
#define DP_KEVT_HANDLE_BLOCKED      1u
#define DP_KEVT_HANDLE_AUDITED      2u
#define DP_KEVT_THREAD_BLOCKED      3u
#define DP_KEVT_THREAD_AUDITED      4u
#define DP_KEVT_CHILD_PROTECTED     5u
#define DP_KEVT_PROCESS_EXITED      6u
#define DP_KEVT_IMAGE_LOADED        7u

/* IOCTL codes (Admin / SYSTEM only via IoCreateDeviceSecure SDDL) */
#define DP_IOCTL_BASE 0x800u
#define IOCTL_DP_GET_STATUS     CTL_CODE(FILE_DEVICE_UNKNOWN, DP_IOCTL_BASE + 0, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DP_SET_POLICY     CTL_CODE(FILE_DEVICE_UNKNOWN, DP_IOCTL_BASE + 1, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DP_REGISTER_PID   CTL_CODE(FILE_DEVICE_UNKNOWN, DP_IOCTL_BASE + 2, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DP_UNREGISTER_PID CTL_CODE(FILE_DEVICE_UNKNOWN, DP_IOCTL_BASE + 3, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DP_POLL_EVENTS    CTL_CODE(FILE_DEVICE_UNKNOWN, DP_IOCTL_BASE + 4, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DP_CLEAR_PIDS     CTL_CODE(FILE_DEVICE_UNKNOWN, DP_IOCTL_BASE + 5, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 8)

typedef struct _DP_KERNEL_POLICY {
    unsigned int abiVersion;
    unsigned int mode;       /* DP_KMODE_* */
    unsigned int flags;      /* DP_KFLAG_* */
    unsigned int reserved;
} DP_KERNEL_POLICY;

typedef struct _DP_KERNEL_PID_REQUEST {
    unsigned int abiVersion;
    unsigned int pid;
    unsigned int role;       /* DP_KROLE_* */
    unsigned int reserved;
    unsigned long long creationTime;
} DP_KERNEL_PID_REQUEST;

typedef struct _DP_KERNEL_STATUS {
    unsigned int abiVersion;
    unsigned int activeCallbacks;   /* DP_KCB_* */
    unsigned int mode;              /* DP_KMODE_* */
    unsigned int policyFlags;       /* DP_KFLAG_* */
    unsigned int protectedPidCount;
    unsigned int queuedEventCount;
    unsigned long long blockedHandleCount;
    unsigned long long auditedHandleCount;
    unsigned long long autoProtectedChildCount;
    unsigned long long imageLoadAuditCount;
    unsigned long long droppedEventCount;
} DP_KERNEL_STATUS;

typedef struct _DP_KERNEL_EVENT {
    unsigned int eventType;         /* DP_KEVT_* */
    unsigned int sourcePid;
    unsigned int targetPid;
    unsigned int desiredAccess;
    unsigned int grantedAccess;
    unsigned int detailFlags;
    unsigned long long timestamp;   /* Windows FILETIME (KeQuerySystemTimePrecise) */
    char imageName[DP_IMAGE_NAME_LEN];
} DP_KERNEL_EVENT;

typedef struct _DP_KERNEL_POLL_RESPONSE {
    unsigned int abiVersion;
    unsigned int eventCount;
    unsigned int remainingCount;
    unsigned int reserved;
    DP_KERNEL_EVENT events[DP_MAX_POLL_EVENTS];
} DP_KERNEL_POLL_RESPONSE;

#pragma pack(pop)
