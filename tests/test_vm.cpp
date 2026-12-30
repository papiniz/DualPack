#include "tests/TestHarness.hpp"
#include "vm/CustomVm.hpp"
#include "crypto/CryptoEngine.hpp"

DP_TEST(Vm_ArithmeticCallStackAndMemory) {
    dp::VmAssembler a;
    a.emitLoadImm64(0, 10);
    a.emitLoadImm64(1, 32);
    a.emitRegReg(dp::VmOpcode::Add, 0, 1); // R0 = 42
    a.emitPushPop(dp::VmOpcode::Push, 0);
    a.emitLoadImm64(2, 16);
    a.emitRegReg(dp::VmOpcode::Store64, 2, 0); // mem[16] = 42
    a.emitRegReg(dp::VmOpcode::Load64, 3, 2);  // R3 = 42
    a.emitPushPop(dp::VmOpcode::Pop, 4);     // R4 = 42
    a.emitOp(dp::VmOpcode::Halt);

    dp::CustomVm vm;
    auto r1 = vm.execute(a.bytes().data(), a.bytes().size(), {});
    auto r2 = vm.execute(a.bytes().data(), a.bytes().size(), {});
    DP_ASSERT(r1.ok && r1.haltedCleanly);
    DP_ASSERT(r1.registers[0] == 42 && r1.registers[3] == 42 && r1.registers[4] == 42);
    DP_ASSERT(r1.cyclesExecuted == r2.cyclesExecuted); // Deterministic
}

DP_TEST(Vm_RejectsOutOfBoundsInvalidOpcodeAndInfiniteLoop) {
    dp::CustomVm vm(1024, 50);

    // Invalid opcode
    const uint8_t badOp[] = {0xFE};
    DP_ASSERT(!vm.execute(badOp, sizeof(badOp), {}).ok);

    // Out of bounds memory write
    dp::VmAssembler oob;
    oob.emitLoadImm64(0, 2048);
    oob.emitLoadImm64(1, 99);
    oob.emitRegReg(dp::VmOpcode::Store64, 0, 1);
    oob.emitOp(dp::VmOpcode::Halt);
    DP_ASSERT(!vm.execute(oob.bytes().data(), oob.bytes().size(), {}).ok);

    // Cycle limit on infinite loop
    dp::VmAssembler loop;
    loop.emitJump(dp::VmOpcode::Jmp, 0);
    DP_ASSERT(!vm.execute(loop.bytes().data(), loop.bytes().size(), {}).ok);
}

DP_TEST(Vm_LaunchPolicyContainerEncryptAndTamper) {
    dp::VmHostContext expected{2, 2, 0xFF, 0x1122334455667788ULL, 0};
    auto [code, cnt] = dp::CustomVm::compileLaunchPolicyProgram(expected);

    std::array<uint8_t, 32> key{};
    DP_ASSERT(dp::CryptoEngine::randomBytes(key.data(), key.size()).ok);

    auto contExp = dp::CustomVm::buildContainer(code, cnt, 2, key.data(), key.size());
    DP_ASSERT(contExp.ok);
    auto ser = contExp.value.serialize();
    auto parsed = dp::VmContainer::deserialize(ser.data(), ser.size());
    DP_ASSERT(parsed.ok);
    DP_ASSERT(parsed.value.validateStructure(2).ok);
    DP_ASSERT(!parsed.value.validateStructure(3).ok); // Mismatched payload count rejected

    // Reject invalid DPVM header size, trailing bytes, and zero payloadCount
    auto badHdr = ser;
    badHdr[8] = 12; // corrupt headerSize
    DP_ASSERT(!dp::VmContainer::deserialize(badHdr.data(), badHdr.size()).ok);
    auto trailing = ser;
    trailing.push_back(0x00);
    DP_ASSERT(!dp::VmContainer::deserialize(trailing.data(), trailing.size()).ok);

    auto plain = dp::CustomVm::unsealContainer(parsed.value, key.data(), key.size());
    DP_ASSERT(plain.ok);

    dp::CustomVm vm;
    auto okRun = vm.execute(plain.value.data(), plain.value.size(), expected);
    DP_ASSERT(okRun.ok && okRun.haltedCleanly && okRun.registers[0] == 0);
    DP_ASSERT(okRun.registers[1] == expected.launchMode);
    DP_ASSERT(okRun.registers[2] == expected.protectionFlags);
    DP_ASSERT(okRun.registers[3] == dp::CustomVm::expectedPolicyAttestation(expected));

    // Mismatched host manifestTag64 must deny launch in R0
    dp::VmHostContext wrongCtx = expected;
    wrongCtx.manifestTag64 ^= 1ULL;
    auto denyRun = vm.execute(plain.value.data(), plain.value.size(), wrongCtx);
    DP_ASSERT(denyRun.ok && denyRun.registers[0] != 0);

    // Mismatched host protectionFlags must deny launch in R0
    dp::VmHostContext wrongFlagsCtx = expected;
    wrongFlagsCtx.protectionFlags ^= 0x10ULL;
    auto denyFlagsRun = vm.execute(plain.value.data(), plain.value.size(), wrongFlagsCtx);
    DP_ASSERT(denyFlagsRun.ok && denyFlagsRun.registers[0] != 0);

    // Tampered bytecode blob must fail unseal
    parsed.value.bytecodeBlob[0] ^= 0xFF;
    DP_ASSERT(!dp::CustomVm::unsealContainer(parsed.value, key.data(), key.size()).ok);
}
