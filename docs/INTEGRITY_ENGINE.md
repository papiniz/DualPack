# DualPack — Integrity & Memory Integrity Engine

## Algorithms & Security Separation
- **Fast Integrity / Drift Detection:** IEEE 802.3 `CRC32` (KAT `"123456789"` = `0xCBF43926`) and ECMA-182 `CRC64`.
- **Cryptographic Integrity:** Windows CNG `SHA-256`, `SHA-384`, and `SHA-512`. CRC is never treated as a cryptographic trust boundary; security-critical configuration, manifest, and file checks rely on cryptographic digests and AES-256-GCM authentication.

## Result States
Every check returns one of 7 explicit states: `Valid`, `Modified`, `Missing`, `Unexpected`, `Unavailable`, `VerificationFailed`, `NotApplicable`.

## Incremental Verification & Runtime Monitoring
- `IntegrityEngine::verifyFile` streams files in bounded 1 MiB chunks, computing CRC32, CRC64, and SHA-256 in a single pass with constant RAM usage.
- `MemoryIntegrity::captureBaseline` captures post-relocation read-only executable section protections and loaded module paths, accounting for normal Windows ASLR, relocations, and IAT updates without false positives.
- `RuntimeIntegrityMonitor` executes periodic background checks (`verifyIntervalMs`: `1000..300000` ms) and publishes `RuntimeVerificationFailed` on `ProtectionEventBus` if drift occurs.
