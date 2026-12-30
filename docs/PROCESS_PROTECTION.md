# DualPack — User-Mode Process & Child Process Protection

## 1. Architecture (Strictly User-Mode, Zero Kernel Drivers)
DualPack's Process Protection Engine (`src/protection/ProcessSecurityPolicy.*`, `ProcessAccessAudit.*`, `ProcessProtection.*`, `ProcessIntegrityMonitor.*`) operates exclusively in Windows **user mode** using documented Win32/CNG/WinTrust/AclAPI interfaces. No kernel driver, kernel callback (`ObRegisterCallbacks`), global hook, or cross-process memory injection is used.

## 2. Process Identity & PID Reuse Defense
Windows aggressively reuses PIDs once a process exits and all handles to it close. `ProcessProtection::captureIdentity` binds every process identity to `(pid, creationTime100ns, executablePath, imageSha256, userSid, sessionId, parentPid)`. `verifyIdentityMatch` requires PID, `FILETIME` creation timestamp, and executable path to match, preventing PID-reuse confusion.

## 3. Race-Free Child Process Security
`ProcessManager::startProcess` accepts `ChildSecurityAttributes` (`SECURITY_ATTRIBUTES*` with a user-mode DACL) passed directly to `CreateProcessW` with `CREATE_SUSPENDED`, assigns the process to the tracking Job Object, registers its `(PID, creationTime, image)` in `ChildProcessProtectionManager`, and only then calls `ResumeThread`. This eliminates post-creation DACL/Job Object race conditions while preserving parent-child IPC.

## 4. Windows User-Mode Security Boundaries & Limitations
`ProcessAccessAudit` inspects and classifies the following process access rights:
- `PROCESS_ALL_ACCESS`
- `PROCESS_VM_READ`
- `PROCESS_VM_WRITE`
- `PROCESS_VM_OPERATION`
- `PROCESS_CREATE_THREAD`
- `PROCESS_DUP_HANDLE`
- `PROCESS_SUSPEND_RESUME`

### What User-Mode DACL Hardening *Does* Control
- Removes broad non-owner access ACEs (e.g., `Everyone` / other standard local users) from the process DACL while preserving full access for the owning User SID, `NT AUTHORITY\SYSTEM`, and `BUILTIN\Administrators` so Windows components, antivirus/EDR, and DualPack's own runtime/IPC remain compatible.

### What User-Mode DACL Hardening *Cannot* Block
- **Administrators with `SeDebugPrivilege`:** An elevated Administrator can bypass DACL checks on any non-PPL user-mode process.
- **Same-User Processes:** Another process running under the exact same User SID can still open the process unless isolated via AppContainer/Low Integrity or a separate user account.
- **Kernel-Mode Callers:** Kernel drivers operate above user-mode DACLs.
- **Protected Process Light (PPL):** PPL requires Microsoft-signed ELAM/PPL certificates and cannot be self-granted by ordinary third-party user-mode applications; DualPack does not claim or emulate PPL.
- **Handle Creation History:** Windows user-mode APIs expose current handle counts, standard handle inheritance flags, and process DACL ACEs, not historical handle-creation logs. DualPack never fabricates unavailable handle history.
