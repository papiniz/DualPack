# DualPack — Security Model

## 1. Protected Assets
- Bundled payloads and companion assets stored in `.dpvm` (`DPKG` v2 container).
- Package manifest metadata (filenames, launch order, section digests, and `ProtectionConfig`).
- Custom VM launch-policy bytecode (`DPVM` v1).
- Executable integrity (`.text` code section, `.rsrc` resources, PE header structure, and optional Authenticode signature).

## 2. Cryptographic & Integrity Controls
- **Per-Build Keys:** Windows CNG `BCryptGenRandom` generates a unique 256-bit DEK and 32-byte salt per build. Independent 256-bit subkeys are derived via HKDF-SHA256 for each payload, the manifest, and VM bytecode.
- **Key Wrapping:** Supports `StandardEnvelope` (4 masked ephemeral shares + PBKDF2-HMAC-SHA256 60,000 iterations + AES-256-GCM), `DpapiUser`, `DpapiMachine`, and `Passphrase` (PBKDF2-HMAC-SHA256 150,000 iterations).
- **Authenticated Encryption & AAD Binding:**
  - Every payload chunk uses a unique 96-bit GCM nonce and AAD bound to `buildId`, payload index, and chunk index.
  - Encrypted manifest AAD binds `formatVersion`, `packageVersion`, and `protectionFlags`.
  - Fixed header `protectionFlags` and `packageVersion` are cross-checked against the authenticated manifest, blocking plaintext header flag-stripping attacks.
- **CRC vs Cryptographic Integrity:** `IntegrityEngine` provides CRC32 and CRC64 for fast accidental-corruption/in-memory checks, paired with CNG SHA-256 for security-relevant configuration and file verification. CRC is never used alone as a cryptographic trust boundary.

## 3. Runtime Payload Exposure
- **Disk Extraction:** `RuntimeEngine` decrypts and writes each payload to a temporary directory as a normal file before calling `CreateProcess` / `LoadLibrary`. Windows requires an on-disk file to start a process, so there is no way to avoid this step. The decrypted payloads are fully readable by any process with access to the temp directory for the entire duration of execution.
- **Cleanup:** After child processes exit, `secureOverwriteAndDelete` overwrites payload files with zeros before deleting. This reduces forensic exposure but does not eliminate it — the files exist in cleartext for the full runtime window, and OS-level caching or crash scenarios can leave residual data.
- **Protection Level:** All runtime checks (anti-debug, anti-sandbox, integrity verification, blacklist evaluation) are **basic, user-mode deterrents**. They raise the effort needed for casual tampering but are trivially bypassable by a skilled analyst using a debugger, API hooks, or a kernel driver. DualPack is not a substitute for commercial protection tools (VMProtect, Themida, etc.).

## 4. Policy & False-Positive Philosophy
- **No Single-Signal Blocking:** `EnvironmentAssessment` requires both an aggregate confidence score `>= minConfidenceToBlock` and at least 2 independent signals (or score >= 85). Windows 11 hosts with Hyper-V/VBS (`Microsoft Hv` in CPUID) are explicitly excluded from false-positive sandbox scoring.
- **No Hostile Evasion:** DualPack does not hide processes, tamper with debuggers, disable Windows Defender/ETW/AMSI, or modify OS security settings (`PlatformSecurity` is strictly read-only).
- **TPM 2.0 vs fTPM:** `tpm20` checks for any active TPM 2.0 device via `tbs.dll` (`Tbsi_GetDeviceInfo`), whereas `ftpm` specifically checks for a CRB/firmware TPM interface rather than a discrete FIFO dTPM.
