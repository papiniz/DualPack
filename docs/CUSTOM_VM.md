# Custom VM (`DPVM`) Architecture

## Design & Scope

`CustomVm` (`src/vm/CustomVm.hpp`, `src/vm/CustomVm.cpp`) is a deterministic, register-based bytecode interpreter shared by `BundlerEngine`, `DualPackRuntime.exe`, `IntegrityVerifier`, and `dualpack_tests.exe`.

**Compatibility boundary:** Native Windows PE binaries (`x86`, `x64`, `ARM64`) execute via the Windows OS loader (`CreateProcessW` / `LoadLibraryW`) and are **not** decompiled or translated into `DPVM` bytecode. `CustomVm` executes DualPack's build-specific launch-policy, manifest assertion, and attestation bytecode stored in the `.dpvm` section.

## Architecture Specifications

- **Registers:** 16 x 64-bit general-purpose registers (`R0`–`R15`), plus `ZF`/`SF` flags and `PC`.
- **Stacks:** Bounded data stack and call stack (256 frames maximum; overflow/underflow triggers a structured VM trap).
- **Memory:** Bounded linear sandbox (`SecureBuffer`, default 64 KiB, configurable up to 16 MiB), zeroed on release. Every `Load8`/`Load64`/`Store8`/`Store64` validates address + access width before touching memory.
- **Execution Limit:** Cycle counter enforced against `maxCycles` (default `100,000`), preventing infinite loops.
- **Instruction Set (`isaVersion = 1`):**
  - Control: `Nop` (`0x00`), `Halt` (`0x01`), `Jmp` (`0x0D`), `Jz` (`0x0E`), `Jnz` (`0x0F`), `Call` (`0x10`), `Ret` (`0x11`)
  - Data/ALU: `LoadImm64` (`0x02`), `Mov` (`0x03`), `Add` (`0x04`), `Sub` (`0x05`), `Mul` (`0x06`), `Xor` (`0x07`), `And` (`0x08`), `Or` (`0x09`), `Shl` (`0x0A`), `Shr` (`0x0B`), `Cmp` (`0x0C`)
  - Stack/Memory: `Push` (`0x12`), `Pop` (`0x13`), `Load64` (`0x14`), `Store64` (`0x15`), `Load8` (`0x16`), `Store8` (`0x17`)
  - Host Interface: `Syscall` (`0x18`) — `0x01` reads host context (`payloadCount`, `launchMode`, `protectionFlags`, `manifestTag64`); `0x02` computes deterministic 64-bit FNV-1a mix attestation.
- **Container Protection:** `CustomVm::buildContainer` hashes the plaintext bytecode with SHA-256 and encrypts it with AES-256-GCM using the HKDF-derived `DualPack-VM-Bytecode-v1` key.
