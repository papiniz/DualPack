#include "packaging/PackageFormat.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <set>

namespace dp {

namespace {

void pushU32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

void pushU64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

uint32_t popU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t popU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    return v;
}

uint64_t first8BytesU64(const Sha256Digest& d) {
    return popU64(d.data());
}

std::string hexU64(uint64_t v) {
    uint8_t b[8]{};
    for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
    return CryptoEngine::toHex(b, sizeof(b));
}

uint64_t parseHexU64(const std::string& hex) {
    if (hex.size() != 16) return 0;
    auto bytes = CryptoEngine::fromHex(hex);
    if (!bytes || bytes.value.size() != 8) return 0;
    return popU64(bytes.value.data());
}

std::string buildManifestAad(uint32_t fmtVer, uint32_t pkgVer, uint32_t protFlags) {
    return "DualPack-Manifest-v2|" + std::to_string(fmtVer) + "|" +
           std::to_string(pkgVer) + "|" + std::to_string(protFlags);
}

std::string buildChunkAad(const std::string& buildId, uint32_t payloadIdx, size_t chunkIdx) {
    return "DualPack-Chunk-" + buildId + "-" + std::to_string(payloadIdx) + "-" + std::to_string(chunkIdx);
}

} // namespace

Json PayloadManifestEntry::toJson() const {
    Json j = Json::object();
    j["index"] = static_cast<int64_t>(index);
    j["virtualName"] = virtualName;
    j["originalFilename"] = originalFilename;
    j["extension"] = extension;
    j["payloadType"] = payloadType;
    j["arguments"] = arguments;
    j["fileVersion"] = fileVersion;
    j["fileDescription"] = fileDescription;
    j["dllEntryPoint"] = dllEntryPoint;
    j["waitForExit"] = waitForExit;
    j["extractOnly"] = extractOnly;
    j["originalSize"] = static_cast<int64_t>(originalSize);
    j["compressedSize"] = static_cast<int64_t>(compressedSize);
    j["storedSize"] = static_cast<int64_t>(storedSize);
    j["compression"] = compressionAlgoName(compression);
    j["encrypted"] = encrypted;
    j["sha256Plaintext"] = CryptoEngine::toHex(sha256Plaintext.data(), sha256Plaintext.size());
    j["sha256Ciphertext"] = CryptoEngine::toHex(sha256Ciphertext.data(), sha256Ciphertext.size());

    Json arr = Json::array();
    for (const auto& c : chunks) {
        Json cj = Json::object();
        cj["offset"] = static_cast<int64_t>(c.offsetInContainer);
        cj["origSize"] = static_cast<int64_t>(c.originalChunkSize);
        cj["compSize"] = static_cast<int64_t>(c.compressedChunkSize);
        cj["storedSize"] = static_cast<int64_t>(c.storedChunkSize);
        cj["nonce"] = CryptoEngine::toHex(c.nonce.data(), c.nonce.size());
        cj["tag"] = CryptoEngine::toHex(c.tag.data(), c.tag.size());
        arr.push_back(std::move(cj));
    }
    j["chunks"] = std::move(arr);
    return j;
}

Expected<PayloadManifestEntry> PayloadManifestEntry::fromJson(const Json& j) {
    if (!j.isObject()) return Expected<PayloadManifestEntry>::Fail("PayloadManifestEntry is not an object");
    PayloadManifestEntry e;
    e.index = static_cast<uint32_t>(j["index"].asInt());
    e.virtualName = j["virtualName"].asString();
    e.originalFilename = j["originalFilename"].asString();
    e.extension = j["extension"].asString();
    e.payloadType = j["payloadType"].asString();
    e.arguments = j["arguments"].asString();
    e.fileVersion = j["fileVersion"].asString();
    e.fileDescription = j["fileDescription"].asString();
    e.dllEntryPoint = j["dllEntryPoint"].asStringOr("DualPackPluginMain");
    e.waitForExit = j["waitForExit"].asBool(true);
    e.extractOnly = j["extractOnly"].asBool(false);
    e.originalSize = static_cast<uint64_t>(j["originalSize"].asInt());
    e.compressedSize = static_cast<uint64_t>(j["compressedSize"].asInt());
    e.storedSize = static_cast<uint64_t>(j["storedSize"].asInt());
    e.compression = compressionAlgoFromName(j["compression"].asString());
    e.encrypted = j["encrypted"].asBool(true);

    auto pHex = CryptoEngine::fromHex(j["sha256Plaintext"].asString());
    auto cHex = CryptoEngine::fromHex(j["sha256Ciphertext"].asString());
    if (!pHex || pHex.value.size() != kSha256Size || !cHex || cHex.value.size() != kSha256Size) {
        return Expected<PayloadManifestEntry>::Fail("Invalid payload SHA-256 hex in manifest");
    }
    std::memcpy(e.sha256Plaintext.data(), pHex.value.data(), kSha256Size);
    std::memcpy(e.sha256Ciphertext.data(), cHex.value.data(), kSha256Size);

    for (const auto& cj : j["chunks"].asArray()) {
        ChunkFrameInfo cf;
        cf.offsetInContainer = static_cast<uint64_t>(cj["offset"].asInt());
        cf.originalChunkSize = static_cast<uint32_t>(cj["origSize"].asInt());
        cf.compressedChunkSize = static_cast<uint32_t>(cj["compSize"].asInt());
        cf.storedChunkSize = static_cast<uint32_t>(cj["storedSize"].asInt());
        auto nHex = CryptoEngine::fromHex(cj["nonce"].asString());
        auto tHex = CryptoEngine::fromHex(cj["tag"].asString());
        if (!nHex || nHex.value.size() != kGcmNonceSize || !tHex || tHex.value.size() != kGcmTagSize) {
            return Expected<PayloadManifestEntry>::Fail("Invalid chunk nonce/tag in manifest");
        }
        std::memcpy(cf.nonce.data(), nHex.value.data(), kGcmNonceSize);
        std::memcpy(cf.tag.data(), tHex.value.data(), kGcmTagSize);
        e.chunks.push_back(cf);
    }
    return Expected<PayloadManifestEntry>::Ok(std::move(e));
}

Json PackageManifest::toJson() const {
    Json j = Json::object();
    j["formatVersion"] = static_cast<int64_t>(formatVersion);
    j["packageVersion"] = static_cast<int64_t>(packageVersion);
    j["buildId"] = buildId;
    j["buildTimestamp"] = buildTimestamp;
    j["launchMode"] = static_cast<int64_t>(launchMode);
    j["workingDirMode"] = static_cast<int64_t>(workingDirMode);
    j["singleInstance"] = singleInstance;
    j["randomizeStagingPaths"] = randomizeStagingPaths;
    j["mutexName"] = mutexName;
    Json envObj = Json::object();
    for (const auto& [k, v] : customEnvVars) envObj[k] = v;
    j["customEnvVars"] = std::move(envObj);
    j["protectionFlags"] = static_cast<int64_t>(protectionFlags);
    j["runtimeCheckMode"] = static_cast<int64_t>(runtimeCheckMode);
    j["codeSectionHash64"] = hexU64(codeSectionHash64);
    j["rsrcSectionHash64"] = hexU64(rsrcSectionHash64);
    j["protectionPolicy"] = protectionPolicy.toJson();
    j["protectionPolicySha256"] = CryptoEngine::toHex(protectionPolicySha256.data(), protectionPolicySha256.size());
    Json arr = Json::array();
    for (const auto& p : payloads) arr.push_back(p.toJson());
    j["payloads"] = std::move(arr);
    return j;
}

Expected<PackageManifest> PackageManifest::fromJson(const Json& j) {
    if (!j.isObject()) return Expected<PackageManifest>::Fail("PackageManifest is not an object");
    PackageManifest m;
    m.formatVersion = static_cast<uint32_t>(j["formatVersion"].asInt());
    m.packageVersion = static_cast<uint32_t>(j["packageVersion"].asInt());
    m.buildId = j["buildId"].asString();
    m.buildTimestamp = j["buildTimestamp"].asString();
    m.launchMode = static_cast<LaunchMode>(j["launchMode"].asInt());
    m.workingDirMode = static_cast<WorkingDirMode>(j["workingDirMode"].asInt(0));
    m.singleInstance = j["singleInstance"].asBool(false);
    m.randomizeStagingPaths = j["randomizeStagingPaths"].asBool(true);
    m.mutexName = j["mutexName"].asString();
    if (j["customEnvVars"].isObject()) {
        for (const auto& [k, v] : j["customEnvVars"].asObject()) {
            m.customEnvVars[k] = v.asString();
        }
    }
    m.protectionFlags = static_cast<uint32_t>(j["protectionFlags"].asInt());
    m.runtimeCheckMode = static_cast<uint32_t>(j["runtimeCheckMode"].asInt(1));
    m.codeSectionHash64 = parseHexU64(j["codeSectionHash64"].asString());
    m.rsrcSectionHash64 = parseHexU64(j["rsrcSectionHash64"].asString());
    if (j.contains("protectionPolicy") && j["protectionPolicy"].isObject()) {
        auto polExp = ProtectionConfig::fromJsonStrict(j["protectionPolicy"]);
        if (!polExp) return Expected<PackageManifest>::Fail("Invalid protectionPolicy in manifest: " + polExp.error);
        m.protectionPolicy = std::move(polExp.value);
    }
    if (j.contains("protectionPolicySha256") && !j["protectionPolicySha256"].asString().empty()) {
        auto pHex = CryptoEngine::fromHex(j["protectionPolicySha256"].asString());
        if (!pHex || pHex.value.size() != kSha256Size) {
            return Expected<PackageManifest>::Fail("Invalid protectionPolicySha256 in manifest");
        }
        std::memcpy(m.protectionPolicySha256.data(), pHex.value.data(), kSha256Size);
    }
    for (const auto& pj : j["payloads"].asArray()) {
        auto item = PayloadManifestEntry::fromJson(pj);
        if (!item) return Expected<PackageManifest>::Fail(item.error);
        m.payloads.push_back(std::move(item.value));
    }
    return Expected<PackageManifest>::Ok(std::move(m));
}

Expected<std::vector<uint8_t>> PackageFormat::buildContainer(
    const std::vector<PayloadInputSpec>& inputs,
    const PackageBuildOptions& opts,
    KeyManager& keyMgr,
    PackageManifest& outManifest,
    std::atomic<bool>* cancelFlag,
    ProgressCb progressCb) {
    if (inputs.empty()) {
        return Expected<std::vector<uint8_t>>::Fail("At least one payload is required");
    }

    const bool encryptPayloads = (opts.protectionFlags & ProtPayloadEncryption) != 0;
    const bool useCompression = (opts.protectionFlags & ProtCompression) != 0;
    const bool encryptManifest = encryptPayloads && ((opts.protectionFlags & ProtEncryptManifest) != 0);
    const bool useVm = (opts.protectionFlags & ProtCustomVm) != 0;
    CompressionAlgo actualComp = useCompression ? opts.compression : CompressionAlgo::None;

    if (encryptPayloads || useVm) {
        auto keyRes = keyMgr.generateAndSeal(opts.keyMode, opts.passphrase);
        if (!keyRes) return Expected<std::vector<uint8_t>>::Fail("Key generation failed: " + keyRes.message);
    }

    outManifest = PackageManifest{};
    outManifest.formatVersion = kFormatVersion;
    outManifest.packageVersion = opts.packageVersion;
    outManifest.buildId = opts.buildId;
    outManifest.buildTimestamp = opts.buildTimestamp;
    outManifest.launchMode = opts.launchMode;
    outManifest.workingDirMode = opts.workingDirMode;
    outManifest.singleInstance = opts.singleInstance;
    outManifest.randomizeStagingPaths = opts.randomizeStagingPaths;
    outManifest.mutexName = opts.mutexName;
    outManifest.customEnvVars = opts.customEnvVars;
    outManifest.protectionFlags = opts.protectionFlags;
    outManifest.runtimeCheckMode = opts.runtimeCheckMode;
    outManifest.codeSectionHash64 = opts.codeSectionHash64;
    outManifest.rsrcSectionHash64 = opts.rsrcSectionHash64;
    outManifest.protectionPolicy = opts.protectionPolicy;
    {
        std::string polStr = outManifest.protectionPolicy.toJson().dump();
        auto polHash = CryptoEngine::sha256(reinterpret_cast<const uint8_t*>(polStr.data()), polStr.size());
        if (!polHash) return Expected<std::vector<uint8_t>>::Fail("Failed hashing protectionPolicy");
        outManifest.protectionPolicySha256 = polHash.value;
    }

    // 1. Stream each input file in chunks, compress, encrypt with independent payload key & chunk nonces
    std::vector<uint8_t> payloadDataArea;
    std::vector<std::wstring> usedNames;

    for (uint32_t idx = 0; idx < static_cast<uint32_t>(inputs.size()); ++idx) {
        if (cancelFlag && cancelFlag->load()) {
            return Expected<std::vector<uint8_t>>::Fail("Build cancelled by user");
        }
        const auto& spec = inputs[idx];
        if (progressCb) {
            progressCb(15 + static_cast<int>(idx * 25), "Packaging payload " + std::to_string(idx + 1));
        }

        std::wstring preferred = spec.virtualName.empty()
            ? spec.sourcePath.filename().wstring()
            : utf8ToWide(spec.virtualName);
        auto cleanName = sanitizeFilename(preferred);
        if (!cleanName) return Expected<std::vector<uint8_t>>::Fail(cleanName.error);
        std::wstring finalVirtualName = deduplicateFilename(cleanName.value, usedNames);
        usedNames.push_back(finalVirtualName);

        HANDLE h = CreateFileW(spec.sourcePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return Expected<std::vector<uint8_t>>::Fail("Cannot open payload: " + wideToUtf8(spec.sourcePath.wstring()));
        }
        LARGE_INTEGER fileSz{};
        if (!GetFileSizeEx(h, &fileSz) || fileSz.QuadPart < 0 || static_cast<uint64_t>(fileSz.QuadPart) > kDefaultMaxPayloadBytes) {
            CloseHandle(h);
            return Expected<std::vector<uint8_t>>::Fail("Payload size invalid or exceeds 1 GiB limit");
        }

        PayloadManifestEntry entry;
        entry.index = idx;
        entry.virtualName = wideToUtf8(finalVirtualName);
        entry.originalFilename = wideToUtf8(spec.sourcePath.filename().wstring());
        entry.extension = spec.extension;
        entry.payloadType = spec.payloadType;
        entry.arguments = spec.arguments;
        entry.fileVersion = spec.fileVersion;
        entry.fileDescription = spec.fileDescription;
        entry.dllEntryPoint = spec.dllEntryPoint;
        entry.waitForExit = spec.waitForExit;
        entry.extractOnly = spec.extractOnly;
        entry.originalSize = static_cast<uint64_t>(fileSz.QuadPart);
        entry.compression = actualComp;
        entry.encrypted = encryptPayloads;

        SecureBuffer payloadKey;
        if (encryptPayloads) {
            auto pk = keyMgr.derivePayloadKey(idx);
            if (!pk) {
                CloseHandle(h);
                return Expected<std::vector<uint8_t>>::Fail(pk.error);
            }
            payloadKey = std::move(pk.value);
        }

        Sha256Stream plainSha, cipherSha;
        if (!plainSha.init() || !cipherSha.init()) {
            CloseHandle(h);
            return Expected<std::vector<uint8_t>>::Fail("Failed to initialize SHA-256 streams");
        }

        size_t chunkCap = std::max<size_t>(opts.chunkSizeBytes, 64 * 1024);
        SecureBuffer readBuf(chunkCap);
        uint64_t remaining = entry.originalSize;

        // Handle 0-byte payload cleanly as 1 empty chunk
        bool forceOneEmpty = (remaining == 0);
        while (remaining > 0 || forceOneEmpty) {
            forceOneEmpty = false;
            if (cancelFlag && cancelFlag->load()) {
                CloseHandle(h);
                return Expected<std::vector<uint8_t>>::Fail("Build cancelled by user");
            }
            DWORD toRead = static_cast<DWORD>(std::min<uint64_t>(remaining, chunkCap));
            DWORD got = 0;
            if (toRead > 0 && (!ReadFile(h, readBuf.data(), toRead, &got, nullptr) || got != toRead)) {
                CloseHandle(h);
                return Expected<std::vector<uint8_t>>::Fail("Failed reading payload chunk");
            }
            remaining -= got;
            plainSha.update(readBuf.data(), got);

            auto compExp = Compressor::compress(readBuf.data(), got, actualComp);
            if (!compExp) {
                CloseHandle(h);
                return Expected<std::vector<uint8_t>>::Fail("Compression failed: " + compExp.error);
            }
            std::vector<uint8_t> compBytes = std::move(compExp.value);
            entry.compressedSize += compBytes.size();

            ChunkFrameInfo cf;
            cf.offsetInContainer = payloadDataArea.size(); // Relative to payloadDataArea for now; rebased after header built
            cf.originalChunkSize = got;
            cf.compressedChunkSize = static_cast<uint32_t>(compBytes.size());

            if (encryptPayloads) {
                std::string aadStr = buildChunkAad(opts.buildId, idx, entry.chunks.size());
                auto enc = CryptoEngine::aes256GcmEncrypt(
                    payloadKey.data(), payloadKey.size(),
                    compBytes.data(), compBytes.size(),
                    reinterpret_cast<const uint8_t*>(aadStr.data()), aadStr.size());
                secureZeroVector(compBytes);
                if (!enc) {
                    CloseHandle(h);
                    return Expected<std::vector<uint8_t>>::Fail("Chunk encryption failed: " + enc.error);
                }
                cf.nonce = enc.value.nonce;
                cf.tag = enc.value.tag;
                cf.storedChunkSize = static_cast<uint32_t>(enc.value.ciphertext.size());
                cipherSha.update(enc.value.ciphertext.data(), enc.value.ciphertext.size());
                payloadDataArea.insert(payloadDataArea.end(), enc.value.ciphertext.begin(), enc.value.ciphertext.end());
            } else {
                cf.storedChunkSize = static_cast<uint32_t>(compBytes.size());
                cipherSha.update(compBytes.data(), compBytes.size());
                payloadDataArea.insert(payloadDataArea.end(), compBytes.begin(), compBytes.end());
                secureZeroVector(compBytes);
            }
            entry.storedSize += cf.storedChunkSize;
            entry.chunks.push_back(cf);
        }

        CloseHandle(h);
        payloadKey.clear();

        auto pHash = plainSha.finalize();
        auto cHash = cipherSha.finalize();
        if (!pHash || !cHash) return Expected<std::vector<uint8_t>>::Fail("SHA-256 finalize failed");
        entry.sha256Plaintext = pHash.value;
        entry.sha256Ciphertext = cHash.value;
        outManifest.payloads.push_back(std::move(entry));
    }

    // 2. Serialize KeyEnvelope
    std::vector<uint8_t> envBytes;
    if (keyMgr.hasMasterKey()) {
        envBytes = keyMgr.envelope().serialize();
    }

    // 3. Serialize & optionally encrypt Manifest (initial pass with relative offsets, then finalize offsets!)
    // To keep chunk offsets exact in the manifest, compute exact header size BEFORE payloadDataArea!
    // Wait: if manifest is encrypted with AES-GCM, ciphertext length == plaintext length!
    // However, rebasing offsets inside JSON changes JSON string length if decimal digits grow!
    // Solution: Payload chunk offsets inside ChunkFrameInfo stay RELATIVE TO payloadDataAreaStart (stored explicitly in fixed binary header)!
    // That makes manifest size 100% invariant and eliminates any circular offset dependency!
    std::string manifestJsonStr = outManifest.toJson().dump();
    auto manifestHashExp = CryptoEngine::sha256(
        reinterpret_cast<const uint8_t*>(manifestJsonStr.data()), manifestJsonStr.size());
    if (!manifestHashExp) return Expected<std::vector<uint8_t>>::Fail(manifestHashExp.error);

    std::vector<uint8_t> manifestBlob;
    std::array<uint8_t, kGcmNonceSize> manifestNonce{};
    std::array<uint8_t, kGcmTagSize> manifestTag{};
    if (encryptManifest) {
        auto mKey = keyMgr.deriveManifestKey();
        if (!mKey) return Expected<std::vector<uint8_t>>::Fail(mKey.error);
        std::string manAad = buildManifestAad(kFormatVersion, opts.packageVersion, opts.protectionFlags);
        auto encM = CryptoEngine::aes256GcmEncrypt(
            mKey.value.data(), mKey.value.size(),
            reinterpret_cast<const uint8_t*>(manifestJsonStr.data()), manifestJsonStr.size(),
            reinterpret_cast<const uint8_t*>(manAad.data()), manAad.size());
        mKey.value.clear();
        if (!encM) return Expected<std::vector<uint8_t>>::Fail(encM.error);
        manifestNonce = encM.value.nonce;
        manifestTag = encM.value.tag;
        manifestBlob = std::move(encM.value.ciphertext);
    } else {
        manifestBlob.assign(manifestJsonStr.begin(), manifestJsonStr.end());
    }
    SecureZeroMemory(manifestJsonStr.data(), manifestJsonStr.size());

    // 4. Compile & seal Custom VM launch-policy container
    std::vector<uint8_t> vmBytes;
    if (useVm) {
        VmHostContext vmCtx;
        vmCtx.payloadCount = outManifest.payloads.size();
        vmCtx.launchMode = static_cast<uint64_t>(outManifest.launchMode);
        vmCtx.protectionFlags = outManifest.protectionFlags;
        vmCtx.manifestTag64 = first8BytesU64(manifestHashExp.value);
        vmCtx.codeSectionHash64 = opts.codeSectionHash64;
        vmCtx.rsrcSectionHash64 = opts.rsrcSectionHash64;

        auto [bytecode, instrCount] = CustomVm::compileLaunchPolicyProgram(vmCtx);
        SecureBuffer vmKey;
        if (keyMgr.hasMasterKey()) {
            auto vk = keyMgr.deriveVmKey();
            if (!vk) return Expected<std::vector<uint8_t>>::Fail(vk.error);
            vmKey = std::move(vk.value);
        }
        auto vmContExp = CustomVm::buildContainer(
            bytecode, instrCount,
            static_cast<uint32_t>(outManifest.payloads.size()),
            vmKey.empty() ? nullptr : vmKey.data(), vmKey.size());
        vmKey.clear();
        if (!vmContExp) return Expected<std::vector<uint8_t>>::Fail(vmContExp.error);
        vmBytes = vmContExp.value.serialize();
    }

    // 5. Assemble binary DPKG header + blobs + payloadDataArea
    // Fixed Header Layout (92 bytes):
    // [0..4)   magic "DPKG"
    // [4..8)   formatVersion (2)
    // [8..12)  packageVersion
    // [12..16) protectionFlags
    // [16..20) headerFlags (bit0 = manifestEncrypted, bit1 = hasKeyEnvelope, bit2 = hasVmContainer)
    // [20..52) manifestSha256 (32 bytes)
    // [52..64) manifestNonce (12 bytes)
    // [64..80) manifestTag (16 bytes)
    // [80..84) keyEnvelopeSize
    // [84..88) vmContainerSize
    // [88..92) manifestBlobSize
    // [92..100) payloadDataSize (u64)
    uint32_t headerFlags = 0;
    if (encryptManifest) headerFlags |= 1u;
    if (!envBytes.empty()) headerFlags |= 2u;
    if (!vmBytes.empty()) headerFlags |= 4u;

    std::vector<uint8_t> container;
    container.reserve(100 + envBytes.size() + vmBytes.size() + manifestBlob.size() + payloadDataArea.size());
    pushU32(container, kMagic);
    pushU32(container, kFormatVersion);
    pushU32(container, opts.packageVersion);
    pushU32(container, opts.protectionFlags);
    pushU32(container, headerFlags);
    container.insert(container.end(), manifestHashExp.value.begin(), manifestHashExp.value.end());
    container.insert(container.end(), manifestNonce.begin(), manifestNonce.end());
    container.insert(container.end(), manifestTag.begin(), manifestTag.end());
    pushU32(container, static_cast<uint32_t>(envBytes.size()));
    pushU32(container, static_cast<uint32_t>(vmBytes.size()));
    pushU32(container, static_cast<uint32_t>(manifestBlob.size()));
    pushU64(container, static_cast<uint64_t>(payloadDataArea.size()));

    container.insert(container.end(), envBytes.begin(), envBytes.end());
    container.insert(container.end(), vmBytes.begin(), vmBytes.end());
    container.insert(container.end(), manifestBlob.begin(), manifestBlob.end());
    container.insert(container.end(), payloadDataArea.begin(), payloadDataArea.end());

    return Expected<std::vector<uint8_t>>::Ok(std::move(container));
}

Expected<ParsedPackageView> PackageFormat::parseAndVerifyContainer(
    std::vector<uint8_t> rawContainer,
    KeyManager& keyMgr,
    const std::string& passphrase) {
    constexpr size_t kFixedHeader = 100;
    if (rawContainer.size() < kFixedHeader) {
        return Expected<ParsedPackageView>::Fail("DPKG container truncated");
    }
    const uint8_t* p = rawContainer.data();
    if (popU32(p) != kMagic) {
        return Expected<ParsedPackageView>::Fail("Invalid DPKG magic");
    }
    ParsedPackageView view;
    view.formatVersion = popU32(p + 4);
    if (view.formatVersion != kFormatVersion) {
        return Expected<ParsedPackageView>::Fail("Unsupported DPKG format version");
    }
    view.packageVersion = popU32(p + 8);
    view.protectionFlags = popU32(p + 12);
    uint32_t headerFlags = popU32(p + 16);
    view.manifestEncrypted = (headerFlags & 1u) != 0;

    std::memcpy(view.manifestSha256.data(), p + 20, 32);
    std::array<uint8_t, kGcmNonceSize> manifestNonce{};
    std::array<uint8_t, kGcmTagSize> manifestTag{};
    std::memcpy(manifestNonce.data(), p + 52, 12);
    std::memcpy(manifestTag.data(), p + 64, 16);

    uint32_t envSize = popU32(p + 80);
    uint32_t vmSize = popU32(p + 84);
    uint32_t manifestSize = popU32(p + 88);
    uint64_t payloadDataSize = popU64(p + 92);

    uint64_t expectedTotal = static_cast<uint64_t>(kFixedHeader) + envSize + vmSize + manifestSize + payloadDataSize;
    if (expectedTotal != rawContainer.size()) {
        return Expected<ParsedPackageView>::Fail("DPKG container size mismatch (corrupted or truncated)");
    }

    size_t pos = kFixedHeader;
    if (headerFlags & 2u) {
        auto envExp = KeyEnvelope::deserialize(p + pos, envSize);
        if (!envExp) return Expected<ParsedPackageView>::Fail("KeyEnvelope invalid: " + envExp.error);
        view.keyEnvelope = std::move(envExp.value);
        auto unsealRes = keyMgr.unseal(view.keyEnvelope, passphrase);
        if (!unsealRes) return Expected<ParsedPackageView>::Fail("Key unseal failed: " + unsealRes.message);
    }
    pos += envSize;

    if (headerFlags & 4u) {
        auto vmExp = VmContainer::deserialize(p + pos, vmSize);
        if (!vmExp) return Expected<ParsedPackageView>::Fail("VmContainer invalid: " + vmExp.error);
        view.vmContainer = std::move(vmExp.value);
    }
    pos += vmSize;

    std::string manifestStr;
    if (view.manifestEncrypted) {
        auto mKey = keyMgr.deriveManifestKey();
        if (!mKey) return Expected<ParsedPackageView>::Fail(mKey.error);
        std::string manAad = buildManifestAad(view.formatVersion, view.packageVersion, view.protectionFlags);
        auto decM = CryptoEngine::aes256GcmDecrypt(
            mKey.value.data(), mKey.value.size(),
            p + pos, manifestSize,
            manifestNonce, manifestTag,
            reinterpret_cast<const uint8_t*>(manAad.data()), manAad.size());
        mKey.value.clear();
        if (!decM) return Expected<ParsedPackageView>::Fail("Manifest authentication failed: " + decM.error);
        manifestStr.assign(reinterpret_cast<const char*>(decM.value.data()), decM.value.size());
    } else {
        manifestStr.assign(reinterpret_cast<const char*>(p + pos), manifestSize);
    }
    pos += manifestSize;

    auto mHashExp = CryptoEngine::sha256(reinterpret_cast<const uint8_t*>(manifestStr.data()), manifestStr.size());
    if (!mHashExp || !CryptoEngine::constantTimeEqual(mHashExp.value.data(), view.manifestSha256.data(), kSha256Size)) {
        return Expected<ParsedPackageView>::Fail("Manifest SHA-256 integrity check failed");
    }

    auto jExp = Json::parse(manifestStr);
    SecureZeroMemory(manifestStr.data(), manifestStr.size());
    if (!jExp) return Expected<ParsedPackageView>::Fail("Manifest JSON parse failed: " + jExp.error);

    auto manExp = PackageManifest::fromJson(jExp.value);
    if (!manExp) return Expected<ParsedPackageView>::Fail(manExp.error);
    view.manifest = std::move(manExp.value);
    if (view.protectionFlags != view.manifest.protectionFlags || view.packageVersion != view.manifest.packageVersion) {
        return Expected<ParsedPackageView>::Fail("DPKG header protectionFlags or packageVersion tampered (mismatch with authenticated manifest)");
    }
    if (view.manifest.payloads.empty()) {
        return Expected<ParsedPackageView>::Fail("Package manifest contains zero payloads");
    }

    if (headerFlags & 4u) {
        auto vmValid = view.vmContainer.validateStructure(static_cast<uint32_t>(view.manifest.payloads.size()));
        if (!vmValid) return Expected<ParsedPackageView>::Fail("DPVM container validation failed: " + vmValid.message);
    }

    // Verify nonce uniqueness across KeyEnvelope, Manifest, VmContainer, and all encrypted chunks
    std::set<std::string> seenNonces;
    auto recordNonce = [&](const std::array<uint8_t, kGcmNonceSize>& n) -> bool {
        std::string hex = CryptoEngine::toHex(n.data(), n.size());
        return seenNonces.insert(hex).second;
    };
    if ((headerFlags & 2u) && view.keyEnvelope.mode == KeyProtectionMode::StandardEnvelope) {
        if (!recordNonce(view.keyEnvelope.wrapNonce)) view.noncesUnique = false;
    }
    if (view.manifestEncrypted) {
        if (!recordNonce(manifestNonce)) view.noncesUnique = false;
    }
    if ((headerFlags & 4u) && (view.vmContainer.flags & 1u)) {
        if (!recordNonce(view.vmContainer.nonce)) view.noncesUnique = false;
    }

    // Rebase chunk offsets to absolute positions within rawContainer and validate bounds
    const uint64_t dataAreaBase = pos;
    for (auto& pl : view.manifest.payloads) {
        for (auto& ch : pl.chunks) {
            if (pl.encrypted && !recordNonce(ch.nonce)) {
                view.noncesUnique = false;
            }
            if (ch.offsetInContainer > payloadDataSize || ch.storedChunkSize > payloadDataSize - ch.offsetInContainer) {
                return Expected<ParsedPackageView>::Fail("Chunk frame out of container bounds");
            }
            ch.offsetInContainer += dataAreaBase;
        }
    }
    if (!view.noncesUnique) {
        return Expected<ParsedPackageView>::Fail("Duplicate AES-GCM nonce detected inside package container");
    }

    view.rawContainer = std::move(rawContainer);
    return Expected<ParsedPackageView>::Ok(std::move(view));
}

Expected<SecureBuffer> PackageFormat::extractPayloadToMemory(
    const ParsedPackageView& pkg,
    uint32_t payloadIndex,
    const KeyManager& keyMgr) {
    if (payloadIndex >= pkg.manifest.payloads.size()) {
        return Expected<SecureBuffer>::Fail("Payload index out of range");
    }
    const auto& entry = pkg.manifest.payloads[payloadIndex];
    if (entry.originalSize > kDefaultMaxPayloadBytes) {
        return Expected<SecureBuffer>::Fail("Payload exceeds max allowed size");
    }

    SecureBuffer payloadKey;
    if (entry.encrypted) {
        auto pk = keyMgr.derivePayloadKey(payloadIndex);
        if (!pk) return Expected<SecureBuffer>::Fail(pk.error);
        payloadKey = std::move(pk.value);
    }

    Sha256Stream plainSha, cipherSha;
    if (!plainSha.init() || !cipherSha.init()) {
        return Expected<SecureBuffer>::Fail("Failed to init SHA-256 streams");
    }

    SecureBuffer output(static_cast<size_t>(entry.originalSize));
    size_t writePos = 0;

    for (size_t cIdx = 0; cIdx < entry.chunks.size(); ++cIdx) {
        const auto& cf = entry.chunks[cIdx];
        if (cf.offsetInContainer + cf.storedChunkSize > pkg.rawContainer.size()) {
            return Expected<SecureBuffer>::Fail("Chunk offset out of bounds");
        }
        const uint8_t* storedPtr = pkg.rawContainer.data() + cf.offsetInContainer;
        cipherSha.update(storedPtr, cf.storedChunkSize);

        SecureBuffer decompInput;
        if (entry.encrypted) {
            std::string aadStr = buildChunkAad(pkg.manifest.buildId, payloadIndex, cIdx);
            auto dec = CryptoEngine::aes256GcmDecrypt(
                payloadKey.data(), payloadKey.size(),
                storedPtr, cf.storedChunkSize,
                cf.nonce, cf.tag,
                reinterpret_cast<const uint8_t*>(aadStr.data()), aadStr.size());
            if (!dec) return Expected<SecureBuffer>::Fail("Payload chunk authentication failed: " + dec.error);
            decompInput = std::move(dec.value);
        } else {
            decompInput.assign(storedPtr, cf.storedChunkSize);
        }

        auto plainChunk = Compressor::decompress(decompInput.data(), decompInput.size(), cf.originalChunkSize, entry.compression);
        decompInput.clear();
        if (!plainChunk) return Expected<SecureBuffer>::Fail("Chunk decompression failed: " + plainChunk.error);

        if (writePos + plainChunk.value.size() > output.size()) {
            return Expected<SecureBuffer>::Fail("Decompressed payload size overflow");
        }
        if (plainChunk.value.size() > 0) {
            std::memcpy(output.data() + writePos, plainChunk.value.data(), plainChunk.value.size());
            plainSha.update(plainChunk.value.data(), plainChunk.value.size());
            writePos += plainChunk.value.size();
        }
        plainChunk.value.clear();
    }

    payloadKey.clear();
    if (writePos != output.size()) {
        return Expected<SecureBuffer>::Fail("Extracted payload size mismatch");
    }

    auto cHash = cipherSha.finalize();
    auto pHash = plainSha.finalize();
    if (!cHash || !pHash) return Expected<SecureBuffer>::Fail("SHA-256 finalize error");

    if (!CryptoEngine::constantTimeEqual(cHash.value.data(), entry.sha256Ciphertext.data(), kSha256Size)) {
        return Expected<SecureBuffer>::Fail("Ciphertext SHA-256 verification failed");
    }
    if (!CryptoEngine::constantTimeEqual(pHash.value.data(), entry.sha256Plaintext.data(), kSha256Size)) {
        return Expected<SecureBuffer>::Fail("Plaintext SHA-256 verification failed");
    }
    return Expected<SecureBuffer>::Ok(std::move(output));
}

Result PackageFormat::extractPayloadToFile(
    const ParsedPackageView& pkg,
    uint32_t payloadIndex,
    const KeyManager& keyMgr,
    const std::filesystem::path& outputPath) {
    if (payloadIndex >= pkg.manifest.payloads.size()) {
        return Result::Fail("Payload index out of range");
    }
    const auto& entry = pkg.manifest.payloads[payloadIndex];

    SecureBuffer payloadKey;
    if (entry.encrypted) {
        auto pk = keyMgr.derivePayloadKey(payloadIndex);
        if (!pk) return Result::Fail(pk.error);
        payloadKey = std::move(pk.value);
    }

    Sha256Stream plainSha, cipherSha;
    if (!plainSha.init() || !cipherSha.init()) {
        return Result::Fail("Failed to init SHA-256 streams");
    }

    std::error_code ec;
    if (outputPath.has_parent_path()) std::filesystem::create_directories(outputPath.parent_path(), ec);
    HANDLE h = CreateFileW(outputPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return Result::Fail("Cannot create output file: " + wideToUtf8(outputPath.wstring()), static_cast<int>(GetLastError()));
    }

    uint64_t totalWritten = 0;
    for (size_t cIdx = 0; cIdx < entry.chunks.size(); ++cIdx) {
        const auto& cf = entry.chunks[cIdx];
        if (cf.offsetInContainer + cf.storedChunkSize > pkg.rawContainer.size()) {
            CloseHandle(h);
            DeleteFileW(outputPath.c_str());
            return Result::Fail("Chunk offset out of bounds");
        }
        const uint8_t* storedPtr = pkg.rawContainer.data() + cf.offsetInContainer;
        cipherSha.update(storedPtr, cf.storedChunkSize);

        SecureBuffer decompInput;
        if (entry.encrypted) {
            std::string aadStr = buildChunkAad(pkg.manifest.buildId, payloadIndex, cIdx);
            auto dec = CryptoEngine::aes256GcmDecrypt(
                payloadKey.data(), payloadKey.size(),
                storedPtr, cf.storedChunkSize,
                cf.nonce, cf.tag,
                reinterpret_cast<const uint8_t*>(aadStr.data()), aadStr.size());
            if (!dec) {
                CloseHandle(h);
                DeleteFileW(outputPath.c_str());
                return Result::Fail("Chunk authentication failed: " + dec.error);
            }
            decompInput = std::move(dec.value);
        } else {
            decompInput.assign(storedPtr, cf.storedChunkSize);
        }

        auto plainChunk = Compressor::decompress(decompInput.data(), decompInput.size(), cf.originalChunkSize, entry.compression);
        decompInput.clear();
        if (!plainChunk) {
            CloseHandle(h);
            DeleteFileW(outputPath.c_str());
            return Result::Fail("Chunk decompression failed: " + plainChunk.error);
        }

        if (plainChunk.value.size() > 0) {
            DWORD written = 0;
            if (!WriteFile(h, plainChunk.value.data(), static_cast<DWORD>(plainChunk.value.size()), &written, nullptr) ||
                written != plainChunk.value.size()) {
                CloseHandle(h);
                DeleteFileW(outputPath.c_str());
                return Result::Fail("WriteFile failed during payload extraction");
            }
            plainSha.update(plainChunk.value.data(), plainChunk.value.size());
            totalWritten += written;
        }
        plainChunk.value.clear();
    }

    CloseHandle(h);
    payloadKey.clear();

    auto cHash = cipherSha.finalize();
    auto pHash = plainSha.finalize();
    if (!cHash || !pHash || totalWritten != entry.originalSize ||
        !CryptoEngine::constantTimeEqual(cHash.value.data(), entry.sha256Ciphertext.data(), kSha256Size) ||
        !CryptoEngine::constantTimeEqual(pHash.value.data(), entry.sha256Plaintext.data(), kSha256Size)) {
        DeleteFileW(outputPath.c_str());
        return Result::Fail("Payload integrity verification failed after extraction");
    }
    return Result::Ok();
}

std::string hexU64(uint64_t v) {
    uint8_t b[8]{};
    for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
    return CryptoEngine::toHex(b, sizeof(b));
}

uint64_t parseHexU64(const std::string& hex) {
    if (hex.size() != 16) return 0;
    auto bytes = CryptoEngine::fromHex(hex);
    if (!bytes || bytes.value.size() != 8) return 0;
    return popU64(bytes.value.data());
}

std::string buildManifestAad(uint32_t fmtVer, uint32_t pkgVer, uint32_t protFlags) {
    return "DualPack-Manifest-v2|" + std::to_string(fmtVer) + "|" +
           std::to_string(pkgVer) + "|" + std::to_string(protFlags);
}

std::string buildChunkAad(const std::string& buildId, uint32_t payloadIdx, size_t chunkIdx) {
    return "DualPack-Chunk-" + buildId + "-" + std::to_string(payloadIdx) + "-" + std::to_string(chunkIdx);
}

} // namespace dp
