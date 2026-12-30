# VMHardenedLoader — Verified Detection Database

## 1. Provenance & Verification Methodology
All built-in signatures in `BinarySignatureDatabase::loadBuiltinVerified()` (`src/protection/BinarySignatureDatabase.cpp`) were extracted by direct inspection of `C:\Users\bilgi\Desktop\c++protector\VMHardenedLoader` on 2026-12-13.

> **Honest Scope Note:** A compiled `VmLoader.sys` binary was **not** present in `C:\Users\bilgi\Desktop\c++protector\VMHardenedLoader` at inspection time; available artifacts were `VmLoader.pdb` (479,232 bytes), `dyndata.bin` (427,371 bytes), `dyndata.sig` (512 bytes), `install.ps1`, and the C++/INF source files under `VmwareHardenedLoader-main/VmLoader/`.

## 2. Built-in Verified Entries
| Signature ID | Binary Type | Marker Type | Pattern / Indicator | Provenance | Confidence | False-Positive Notes |
|---|---|---|---|---|---|---|
| `VMLOADER-DRV-001` | `kernel_driver` | `ascii` | `VmLoader: firmware hook installation failed` | `VmLoader/driver.cpp:37` (v1.0.0) | 60 | Requires debug print strings to remain in binary; pair with secondary marker. |
| `VMLOADER-DRV-002` | `kernel_driver` | `ascii` | `VmLoader: pnp hook installation failed` | `VmLoader/driver.cpp:44` (v1.0.0) | 60 | Specific to VmLoader PnP hook path. |
| `VMLOADER-DRV-003` | `kernel_driver` | `ascii` | `VmLoader: symbol configuration rejected` | `VmLoader/driver.cpp:29` (v1.0.0) | 55 | Specific to `VmLoaderLoadKernelSymbols`. |
| `VMLOADER-DRV-004` | `kernel_driver` | `hex` | `56794464` (`'dDyV'` pool tag) | `VmLoader/kernel_symbols.cpp:29` (v1.0.0) | 30 | 4-byte constant alone can collide; **never** sufficient alone. |
| `VMLOADER-PDB-001` | `pdb` | `ascii` | `VmLoaderInstallFirmwareHooks` | `VMHardenedLoader/VmLoader.pdb` (verified binary) | 70 | Highly specific symbol name. |
| `VMLOADER-PDB-002` | `pdb` | `ascii` | `VmLoaderLoadKernelSymbols` | `VMHardenedLoader/VmLoader.pdb` (verified binary) | 70 | Highly specific symbol name. |
| `VMLOADER-DYN-001` | `dyndata` | `hex` | `1400000052534131001000000300000000020000` | `VMHardenedLoader/dyndata.bin` bytes `0..19` | 45 | Format shared with System Informer `kphdyndata`; must be paired with `DynDataDirectory` or driver markers. |
| `VMLOADER-INF-001` | `inf` | `ascii` | `{bf798677-a0a7-4dcb-9d9a-76d706e009d6}` | `VmLoader/VmLoader.inf:8-9` (`Provider=hzqst`) | 55 | Specific INF ClassGuid. |
| `VMLOADER-REG-001` | `registry_service` | `registry_value` | `DynDataDirectory` | `VMHardenedLoader/install.ps1:74-76` | 50 | Service-name-independent parameter under `Services\<svc>\Parameters`. |

## 3. Multi-Evidence Policy
- Detection is independent of driver filename and SHA-256 hash.
- A single marker match yields `partial_evidence` and does **not** confirm `VMHardenedLoader` under the default `minIndependentEvidence = 2` policy.
- Binaries with zero matching markers are classified as `unknown` (never automatically marked trusted or malicious).
