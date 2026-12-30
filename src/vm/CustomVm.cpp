#include "vm/CustomVm.hpp"

#include <algorithm>
#include <cstring>

namespace dp {

namespace {

void writeU16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void writeU32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

void writeU64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

uint16_t readU16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t readU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    return v;
}

uint64_t fnvMix64(uint64_t a, uint64_t b) {
    uint64_t h = 0xcbf29ce484222325ULL ^ a;
    for (int i = 0; i < 8; ++i) {
        h ^= ((b >> (i * 8)) & 0xFFULL);
        h *= 0x100000001b3ULL;
    }
    return h;
}

} // namespace

Result VmContainer::validateStructure(uint32_t expectedPayloadCount) const {
    if (formatVersion != kFormatVersion || isaVersion != kInstructionSetVersion) {
        return Result::Fail("Unsupported DPVM format or ISA version");
    }
    if (headerSize != kFixedHeaderSize) {
        return Result::Fail("Invalid DPVM fixed header size");
    }
    if (payloadCount == 0 || (expectedPayloadCount > 0 && payloadCount != expectedPayloadCount)) {
        return Result::Fail("DPVM payload count mismatch");
    }
    if (instructionCount == 0 || maxCycles == 0 || maxCycles > 10000000U || instructionCount > maxCycles) {
        return Result::Fail("DPVM instruction/cycle bounds invalid");
    }
    if (memoryLimitBytes < 256 || memoryLimitBytes > 16U * 1024U * 1024U) {
        return Result::Fail("DPVM memory limit out of bounds");
    }
    if (bytecodeBlob.empty() || bytecodeBlob.size() > 4U * 1024U * 1024U) {
        return Result::Fail("DPVM bytecode blob size invalid");
    }
    bool allZeroHash = true;
    for (uint8_t b : plaintextHash) {
        if (b != 0) { allZeroHash = false; break; }
    }
    if (allZeroHash) {
        return Result::Fail("DPVM missing cryptographic bytecode hash");
    }
    if (flags & 1U) {
        bool allZeroTag = true;
        for (uint8_t b : tag) {
            if (b != 0) { allZeroTag = false; break; }
        }
        if (allZeroTag) {
            return Result::Fail("Encrypted DPVM container missing AES-GCM tag");
        }
    }
    return Result::Ok();
}

std::vector<uint8_t> VmContainer::serialize() const {
    std::vector<uint8_t> out;
    out.reserve(kFixedHeaderSize + bytecodeBlob.size());
    writeU32(out, kMagic);
    writeU16(out, formatVersion);
    writeU16(out, isaVersion);
    writeU32(out, headerSize);
    writeU32(out, payloadCount);
    writeU32(out, flags);
    writeU32(out, instructionCount);
    writeU32(out, maxCycles);
    writeU32(out, memoryLimitBytes);
    out.insert(out.end(), plaintextHash.begin(), plaintextHash.end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), tag.begin(), tag.end());
    writeU32(out, static_cast<uint32_t>(bytecodeBlob.size()));
    out.insert(out.end(), bytecodeBlob.begin(), bytecodeBlob.end());
    return out;
}

Expected<VmContainer> VmContainer::deserialize(const uint8_t* data, size_t size) {
    if (!data || size < kFixedHeaderSize) {
        return Expected<VmContainer>::Fail("VmContainer header truncated");
    }
    if (readU32(data) != kMagic) {
        return Expected<VmContainer>::Fail("Invalid DPVM container magic");
    }
    VmContainer c;
    c.formatVersion = readU16(data + 4);
    c.isaVersion = readU16(data + 6);
    c.headerSize = readU32(data + 8);
    c.payloadCount = readU32(data + 12);
    c.flags = readU32(data + 16);
    c.instructionCount = readU32(data + 20);
    c.maxCycles = readU32(data + 24);
    c.memoryLimitBytes = readU32(data + 28);
    size_t pos = 32;
    std::memcpy(c.plaintextHash.data(), data + pos, 32); pos += 32;
    std::memcpy(c.nonce.data(), data + pos, 12); pos += 12;
    std::memcpy(c.tag.data(), data + pos, 16); pos += 16;
    uint32_t blobSize = readU32(data + pos); pos += 4;
    if (pos != kFixedHeaderSize) {
        return Expected<VmContainer>::Fail("Internal DPVM header layout mismatch");
    }
    if (blobSize == 0 || blobSize > 4U * 1024U * 1024U || blobSize > size - pos || pos + blobSize != size) {
        return Expected<VmContainer>::Fail("VmContainer bytecode blob bounds invalid or trailing bytes present");
    }
    c.bytecodeBlob.assign(data + pos, data + pos + blobSize);
    auto vRes = c.validateStructure();
    if (!vRes) return Expected<VmContainer>::Fail(vRes.message);
    return Expected<VmContainer>::Ok(std::move(c));
}

void VmAssembler::emitOp(VmOpcode op) {
    code_.push_back(static_cast<uint8_t>(op));
    ++count_;
}

void VmAssembler::emitLoadImm64(uint8_t reg, uint64_t imm) {
    code_.push_back(static_cast<uint8_t>(VmOpcode::LoadImm64));
    code_.push_back(reg);
    writeU64(code_, imm);
    ++count_;
}

void VmAssembler::emitRegReg(VmOpcode op, uint8_t dst, uint8_t src) {
    code_.push_back(static_cast<uint8_t>(op));
    code_.push_back(dst);
    code_.push_back(src);
    ++count_;
}

void VmAssembler::emitJump(VmOpcode op, uint32_t byteOffset) {
    code_.push_back(static_cast<uint8_t>(op));
    writeU32(code_, byteOffset);
    ++count_;
}

void VmAssembler::emitPushPop(VmOpcode op, uint8_t reg) {
    code_.push_back(static_cast<uint8_t>(op));
    code_.push_back(reg);
    ++count_;
}

void VmAssembler::emitSyscall(uint8_t syscallId) {
    code_.push_back(static_cast<uint8_t>(VmOpcode::Syscall));
    code_.push_back(syscallId);
    ++count_;
}

void VmAssembler::patchJump32(size_t operandOffset, uint32_t targetOffset) {
    if (operandOffset + 4 <= code_.size()) {
        for (int i = 0; i < 4; ++i) {
            code_[operandOffset + i] = static_cast<uint8_t>((targetOffset >> (i * 8)) & 0xFF);
        }
    }
}

CustomVm::CustomVm(size_t memorySize, uint64_t maxCycles)
    : memSize_(std::clamp<size_t>(memorySize, 256, 16 * 1024 * 1024)),
      maxCycles_(std::max<uint64_t>(maxCycles, 1)) {}

VmExecutionResult CustomVm::execute(const uint8_t* bytecode, size_t size, const VmHostContext& ctx) {
    VmExecutionResult res;
    if (!bytecode || size == 0) {
        res.exceptionMessage = "Empty VM bytecode";
        return res;
    }

    SecureBuffer memory(memSize_);
    std::vector<uint64_t> stack;
    stack.reserve(64);
    std::vector<uint64_t> callStack;
    callStack.reserve(32);

    size_t pc = 0;
    bool zeroFlag = false;
    bool signFlag = false;

    auto fail = [&](std::string msg) -> VmExecutionResult {
        res.ok = false;
        res.haltedCleanly = false;
        res.exceptionMessage = std::move(msg);
        return res;
    };

    auto needBytes = [&](size_t n) -> bool {
        return pc + n <= size;
    };

    auto validReg = [&](uint8_t r) -> bool {
        return r < kNumRegisters;
    };

    while (pc < size) {
        if (res.cyclesExecuted >= maxCycles_) {
            return fail("VM execution cycle limit exceeded");
        }
        ++res.cyclesExecuted;
        auto op = static_cast<VmOpcode>(bytecode[pc++]);

        switch (op) {
            case VmOpcode::Nop:
                break;
            case VmOpcode::Halt:
                res.ok = true;
                res.haltedCleanly = true;
                return res;
            case VmOpcode::LoadImm64: {
                if (!needBytes(9)) return fail("Truncated LoadImm64");
                uint8_t reg = bytecode[pc++];
                if (!validReg(reg)) return fail("Invalid register in LoadImm64");
                res.registers[reg] = readU64(bytecode + pc);
                pc += 8;
                break;
            }
            case VmOpcode::Mov:
            case VmOpcode::Add:
            case VmOpcode::Sub:
            case VmOpcode::Mul:
            case VmOpcode::Xor:
            case VmOpcode::And:
            case VmOpcode::Or:
            case VmOpcode::Shl:
            case VmOpcode::Shr:
            case VmOpcode::Cmp: {
                if (!needBytes(2)) return fail("Truncated reg-reg instruction");
                uint8_t a = bytecode[pc++];
                uint8_t b = bytecode[pc++];
                if (!validReg(a) || !validReg(b)) return fail("Invalid register index");
                if (op == VmOpcode::Mov) res.registers[a] = res.registers[b];
                else if (op == VmOpcode::Add) res.registers[a] += res.registers[b];
                else if (op == VmOpcode::Sub) res.registers[a] -= res.registers[b];
                else if (op == VmOpcode::Mul) res.registers[a] *= res.registers[b];
                else if (op == VmOpcode::Xor) res.registers[a] ^= res.registers[b];
                else if (op == VmOpcode::And) res.registers[a] &= res.registers[b];
                else if (op == VmOpcode::Or)  res.registers[a] |= res.registers[b];
                else if (op == VmOpcode::Shl) res.registers[a] <<= (res.registers[b] & 63U);
                else if (op == VmOpcode::Shr) res.registers[a] >>= (res.registers[b] & 63U);
                else if (op == VmOpcode::Cmp) {
                    zeroFlag = (res.registers[a] == res.registers[b]);
                    signFlag = (static_cast<int64_t>(res.registers[a]) < static_cast<int64_t>(res.registers[b]));
                }
                break;
            }
            case VmOpcode::Jmp:
            case VmOpcode::Jz:
            case VmOpcode::Jnz:
            case VmOpcode::Call: {
                if (!needBytes(4)) return fail("Truncated jump target");
                uint32_t target = readU32(bytecode + pc);
                pc += 4;
                if (target >= size) return fail("Jump target out of bytecode bounds");
                bool take = (op == VmOpcode::Jmp) || (op == VmOpcode::Call) ||
                            (op == VmOpcode::Jz && zeroFlag) || (op == VmOpcode::Jnz && !zeroFlag);
                if (take) {
                    if (op == VmOpcode::Call) {
                        if (callStack.size() >= kStackCapacity) return fail("VM call stack overflow");
                        callStack.push_back(pc);
                    }
                    pc = target;
                }
                break;
            }
            case VmOpcode::Ret: {
                if (callStack.empty()) return fail("VM call stack underflow on Ret");
                pc = static_cast<size_t>(callStack.back());
                callStack.pop_back();
                break;
            }
            case VmOpcode::Push: {
                if (!needBytes(1)) return fail("Truncated Push");
                uint8_t reg = bytecode[pc++];
                if (!validReg(reg)) return fail("Invalid register in Push");
                if (stack.size() >= kStackCapacity) return fail("VM data stack overflow");
                stack.push_back(res.registers[reg]);
                break;
            }
            case VmOpcode::Pop: {
                if (!needBytes(1)) return fail("Truncated Pop");
                uint8_t reg = bytecode[pc++];
                if (!validReg(reg)) return fail("Invalid register in Pop");
                if (stack.empty()) return fail("VM data stack underflow");
                res.registers[reg] = stack.back();
                stack.pop_back();
                break;
            }
            case VmOpcode::Load64:
            case VmOpcode::Store64:
            case VmOpcode::Load8:
            case VmOpcode::Store8: {
                if (!needBytes(2)) return fail("Truncated memory instruction");
                uint8_t r0 = bytecode[pc++];
                uint8_t r1 = bytecode[pc++];
                if (!validReg(r0) || !validReg(r1)) return fail("Invalid register in memory op");
                if (op == VmOpcode::Load64) {
                    uint64_t addr = res.registers[r1];
                    if (addr > memSize_ || 8 > memSize_ - addr) return fail("VM Load64 out of bounds");
                    res.registers[r0] = readU64(memory.data() + addr);
                } else if (op == VmOpcode::Store64) {
                    uint64_t addr = res.registers[r0];
                    if (addr > memSize_ || 8 > memSize_ - addr) return fail("VM Store64 out of bounds");
                    uint64_t v = res.registers[r1];
                    for (int i = 0; i < 8; ++i) memory.data()[addr + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
                } else if (op == VmOpcode::Load8) {
                    uint64_t addr = res.registers[r1];
                    if (addr >= memSize_) return fail("VM Load8 out of bounds");
                    res.registers[r0] = memory.data()[addr];
                } else {
                    uint64_t addr = res.registers[r0];
                    if (addr >= memSize_) return fail("VM Store8 out of bounds");
                    memory.data()[addr] = static_cast<uint8_t>(res.registers[r1] & 0xFF);
                }
                break;
            }
            case VmOpcode::Syscall: {
                if (!needBytes(1)) return fail("Truncated Syscall");
                uint8_t id = bytecode[pc++];
                if (id == 0x01) {
                    // Read host context field selected by R0
                    switch (res.registers[0]) {
                        case 0: res.registers[0] = ctx.payloadCount; break;
                        case 1: res.registers[0] = ctx.launchMode; break;
                        case 2: res.registers[0] = ctx.protectionFlags; break;
                        case 3: res.registers[0] = ctx.manifestTag64; break;
                        case 4: res.registers[0] = ctx.codeSectionHash64; break;
                        case 5: res.registers[0] = ctx.rsrcSectionHash64; break;
                        default: return fail("Invalid host context field in Syscall 0x01");
                    }
                } else if (id == 0x02) {
                    // Deterministic FNV mix of R1 and R2 -> R0
                    res.registers[0] = fnvMix64(res.registers[1], res.registers[2]);
                } else {
                    return fail("Unknown VM syscall ID");
                }
                (void)signFlag;
                break;
            }
            default:
                return fail("Invalid VM opcode encountered");
        }
    }

    return fail("VM reached end of bytecode without Halt");
}

Expected<VmContainer> CustomVm::buildContainer(
    const std::vector<uint8_t>& bytecode,
    uint32_t instructionCount,
    uint32_t payloadCount,
    const uint8_t* vmKey, size_t vmKeyLen) {
    if (bytecode.empty() || instructionCount == 0 || payloadCount == 0) {
        return Expected<VmContainer>::Fail("Cannot build VmContainer from empty bytecode or zero payloads");
    }
    auto hashExp = CryptoEngine::sha256(bytecode.data(), bytecode.size());
    if (!hashExp) return Expected<VmContainer>::Fail(hashExp.error);

    VmContainer c;
    c.headerSize = VmContainer::kFixedHeaderSize;
    c.payloadCount = payloadCount;
    c.instructionCount = instructionCount;
    c.plaintextHash = hashExp.value;

    if (vmKey && vmKeyLen == kAes256KeySize) {
        const uint8_t aad[] = "DualPack-DPVM-v1";
        auto enc = CryptoEngine::aes256GcmEncrypt(
            vmKey, vmKeyLen,
            bytecode.data(), bytecode.size(),
            aad, sizeof(aad) - 1);
        if (!enc) return Expected<VmContainer>::Fail(enc.error);
        c.flags |= 1U;
        c.nonce = enc.value.nonce;
        c.tag = enc.value.tag;
        c.bytecodeBlob = std::move(enc.value.ciphertext);
    } else {
        c.bytecodeBlob = bytecode;
    }
    return Expected<VmContainer>::Ok(std::move(c));
}

Expected<SecureBuffer> CustomVm::unsealContainer(
    const VmContainer& container,
    const uint8_t* vmKey, size_t vmKeyLen) {
    SecureBuffer plain;
    if (container.flags & 1U) {
        if (!vmKey || vmKeyLen != kAes256KeySize) {
            return Expected<SecureBuffer>::Fail("Encrypted VmContainer requires 32-byte VM key");
        }
        const uint8_t aad[] = "DualPack-DPVM-v1";
        auto dec = CryptoEngine::aes256GcmDecrypt(
            vmKey, vmKeyLen,
            container.bytecodeBlob.data(), container.bytecodeBlob.size(),
            container.nonce, container.tag,
            aad, sizeof(aad) - 1);
        if (!dec) return Expected<SecureBuffer>::Fail("VM bytecode AES-GCM auth failed: " + dec.error);
        plain = std::move(dec.value);
    } else {
        plain.assign(container.bytecodeBlob);
    }

    auto hashExp = CryptoEngine::sha256(plain.data(), plain.size());
    if (!hashExp) return Expected<SecureBuffer>::Fail(hashExp.error);
    if (!CryptoEngine::constantTimeEqual(hashExp.value.data(), container.plaintextHash.data(), kSha256Size)) {
        return Expected<SecureBuffer>::Fail("VM bytecode SHA-256 mismatch");
    }
    return Expected<SecureBuffer>::Ok(std::move(plain));
}

uint64_t CustomVm::expectedPolicyAttestation(const VmHostContext& expected) {
    uint64_t digestMix = expected.manifestTag64 ^ expected.codeSectionHash64 ^ expected.rsrcSectionHash64;
    uint64_t policyMix = expected.launchMode ^ (expected.protectionFlags << 32);
    return fnvMix64(digestMix, policyMix);
}

std::pair<std::vector<uint8_t>, uint32_t> CustomVm::compileLaunchPolicyProgram(const VmHostContext& expected) {
    VmAssembler a;

    // 1. Verify payloadCount matches expected.payloadCount
    a.emitLoadImm64(0, 0);
    a.emitSyscall(0x01); // R0 = host.payloadCount
    a.emitLoadImm64(4, expected.payloadCount);
    a.emitRegReg(VmOpcode::Cmp, 0, 4);
    size_t jnz1 = a.currentOffset() + 1;
    a.emitJump(VmOpcode::Jnz, 0);

    // 2. Verify manifestTag64 matches expected.manifestTag64
    a.emitLoadImm64(0, 3);
    a.emitSyscall(0x01); // R0 = host.manifestTag64
    a.emitLoadImm64(5, expected.manifestTag64);
    a.emitRegReg(VmOpcode::Cmp, 0, 5);
    size_t jnz2 = a.currentOffset() + 1;
    a.emitJump(VmOpcode::Jnz, 0);

    // 2b. Verify protectionFlags matches expected.protectionFlags
    a.emitLoadImm64(0, 2);
    a.emitSyscall(0x01); // R0 = host.protectionFlags
    a.emitLoadImm64(6, expected.protectionFlags);
    a.emitRegReg(VmOpcode::Cmp, 0, 6);
    size_t jnzFlags = a.currentOffset() + 1;
    a.emitJump(VmOpcode::Jnz, 0);

    // 2c. Verify .text section hash binding if provided
    size_t jnz3 = 0;
    if (expected.codeSectionHash64 != 0) {
        a.emitLoadImm64(0, 4);
        a.emitSyscall(0x01);
        a.emitLoadImm64(7, expected.codeSectionHash64);
        a.emitRegReg(VmOpcode::Cmp, 0, 7);
        jnz3 = a.currentOffset() + 1;
        a.emitJump(VmOpcode::Jnz, 0);
    }

    // 2d. Verify .rsrc section hash binding if provided
    size_t jnz4 = 0;
    if (expected.rsrcSectionHash64 != 0) {
        a.emitLoadImm64(0, 5);
        a.emitSyscall(0x01);
        a.emitLoadImm64(8, expected.rsrcSectionHash64);
        a.emitRegReg(VmOpcode::Cmp, 0, 8);
        jnz4 = a.currentOffset() + 1;
        a.emitJump(VmOpcode::Jnz, 0);
    }

    // 3. Dynamically mix live host integrity digests & policy fields into R3
    a.emitLoadImm64(0, 3);
    a.emitSyscall(0x01);
    a.emitRegReg(VmOpcode::Mov, 9, 0); // R9 = host.manifestTag64

    a.emitLoadImm64(0, 4);
    a.emitSyscall(0x01);
    a.emitRegReg(VmOpcode::Mov, 10, 0);
    a.emitRegReg(VmOpcode::Xor, 9, 10); // ^ host.codeSectionHash64

    a.emitLoadImm64(0, 5);
    a.emitSyscall(0x01);
    a.emitRegReg(VmOpcode::Mov, 10, 0);
    a.emitRegReg(VmOpcode::Xor, 9, 10); // ^ host.rsrcSectionHash64

    a.emitLoadImm64(0, 2);
    a.emitSyscall(0x01);
    a.emitRegReg(VmOpcode::Mov, 10, 0);
    a.emitLoadImm64(11, 32);
    a.emitRegReg(VmOpcode::Shl, 10, 11); // protectionFlags << 32

    a.emitLoadImm64(0, 1);
    a.emitSyscall(0x01);
    a.emitRegReg(VmOpcode::Mov, 11, 0);  // R11 = host.launchMode
    a.emitRegReg(VmOpcode::Xor, 10, 11); // R10 = launchMode ^ (protectionFlags << 32)

    a.emitRegReg(VmOpcode::Mov, 1, 9);
    a.emitRegReg(VmOpcode::Mov, 2, 10);
    a.emitSyscall(0x02);
    a.emitRegReg(VmOpcode::Mov, 3, 0);   // R3 = fnvMix64(digestMix, policyMix)

    // Output live host policy registers in R1 (launchMode), R2 (protectionFlags), R0 = 0 (Allow)
    a.emitRegReg(VmOpcode::Mov, 1, 11);
    a.emitLoadImm64(0, 2);
    a.emitSyscall(0x01);
    a.emitRegReg(VmOpcode::Mov, 2, 0);
    a.emitLoadImm64(0, 0);
    a.emitOp(VmOpcode::Halt);

    uint32_t failOffset = static_cast<uint32_t>(a.currentOffset());
    a.patchJump32(jnz1, failOffset);
    a.patchJump32(jnz2, failOffset);
    a.patchJump32(jnzFlags, failOffset);
    if (jnz3 != 0) a.patchJump32(jnz3, failOffset);
    if (jnz4 != 0) a.patchJump32(jnz4, failOffset);

    // Deny path: R0 = 0xDEAD0001
    a.emitLoadImm64(0, 0xDEAD0001ULL);
    a.emitOp(VmOpcode::Halt);

    return {a.bytes(), a.instructionCount()};
}

} // namespace dp
