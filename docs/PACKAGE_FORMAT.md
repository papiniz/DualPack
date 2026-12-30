# Package Container & `.dpvm` Section Format (`DPKG` v2)

## Placement in Output Executable

1. `DualPackRuntime.exe` is copied to a staging path.
2. `MetadataEditor` and `IconEditor` update `.rsrc` (`RT_VERSION`, `RT_ICON`, `RT_GROUP_ICON`).
3. `PeSectionBuilder::writeCustomSection` appends a read-only initialized data section named `.dpvm` (`IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ`), aligns `VirtualAddress` to `SectionAlignment` and `PointerToRawData` to `FileAlignment`, updates `NumberOfSections` and `SizeOfImage`, and recomputes the PE `OptionalHeader.CheckSum`.

## Binary Layout Inside `.dpvm` (`DPKG` v2)

All multi-byte integers are little-endian.

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| 0 | 4 | `magic` | `"DPKG"` (`0x474B5044`) |
| 4 | 4 | `formatVersion` | `2` |
| 8 | 4 | `packageVersion` | User-specified package version |
| 12 | 4 | `protectionFlags` | Bitmask of active `ProtectionFlagBits` |
| 16 | 4 | `headerFlags` | Bit 0: encrypted manifest; Bit 1: KeyEnvelope present; Bit 2: VmContainer present |
| 20 | 32 | `manifestSha256` | SHA-256 digest of plaintext manifest JSON |
| 52 | 12 | `manifestNonce` | AES-256-GCM nonce for manifest (if encrypted) |
| 64 | 16 | `manifestTag` | AES-256-GCM authentication tag for manifest |
| 80 | 4 | `keyEnvelopeSize` | Byte length of serialized `KeyEnvelope` (`KENV`) |
| 84 | 4 | `vmContainerSize` | Byte length of serialized `VmContainer` (`DPVM`) |
| 88 | 4 | `manifestBlobSize` | Byte length of manifest JSON (plaintext or ciphertext) |
| 92 | 8 | `payloadDataSize` | Total byte length of concatenated chunk frames |

Followed sequentially by:
1. `KeyEnvelope` (`KENV` v1): `mode` (`StandardEnvelope`, `DpapiUser`, `DpapiMachine`, `Passphrase`), 32-byte `buildSalt`, 12-byte `wrapNonce`, 16-byte `wrapTag`, 4x32-byte masked ephemeral secret shares + 4x32-byte random masks, and `wrappedDek`.
2. `VmContainer` (`DPVM` v1): `formatVersion`, `isaVersion`, `flags`, `instructionCount`, `maxCycles`, `memoryLimitBytes`, `plaintextHash` (SHA-256), AES-GCM `nonce`/`tag`, and `bytecodeBlob`.
3. `ManifestBlob`: UTF-8 JSON containing `buildId`, `launchMode`, `protectionFlags`, and `payloads[]`. Each payload records its deduplicated `virtualName`, `originalSize`, `compressedSize`, `storedSize`, `compression`, `sha256Plaintext`, `sha256Ciphertext`, and `chunks[]` (4 MiB streaming chunk offsets relative to `payloadDataAreaStart`, with per-chunk 12-byte GCM `nonce` and 16-byte `tag`).
4. `PayloadDataArea`: Raw concatenated chunk frames.
