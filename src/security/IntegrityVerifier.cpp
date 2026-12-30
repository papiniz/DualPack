#include "security/IntegrityVerifier.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"
#include "crypto/KeyManager.hpp"
#include "metadata/MetadataEditor.hpp"
#include "packaging/PackageFormat.hpp"
#include "pe/PeSectionBuilder.hpp"
#include "vm/CustomVm.hpp"

#include <Windows.h>
#include <Softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <algorithm>
#include <ctime>
#include <cstring>

namespace dp {

SignatureStatus IntegrityVerifier::verifyAuthenticode(const std::filesystem::path& filePath) {
    SignatureStatus st;
    WINTRUST_FILE_INFO fileData{};
    fileData.cbStruct = sizeof(fileData);
    std::wstring wPath = filePath.wstring();
    fileData.pcwszFilePath = wPath.c_str();

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtData{};
    wtData.cbStruct = sizeof(wtData);
    wtData.dwUIChoice = WTD_UI_NONE;
    wtData.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtData.dwUnionChoice = WTD_CHOICE_FILE;
    wtData.pFile = &fileData;
    wtData.dwStateAction = WTD_STATEACTION_VERIFY;
    wtData.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG lStatus = WinVerifyTrust(nullptr, &policyGuid, &wtData);
    DWORD lastErr = GetLastError();
    wtData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &wtData);

    if (lStatus == ERROR_SUCCESS) {
        st.isSigned = true;
        st.isValid = true;
        st.status = "valid";
        st.detail = "Authenticode signature verified";
    } else if (lStatus == TRUST_E_BAD_DIGEST || (lStatus == TRUST_E_NOSIGNATURE && lastErr == TRUST_E_BAD_DIGEST)) {
        st.isSigned = true;
        st.isValid = false;
        st.status = "invalid_hash";
        st.detail = "Binary modified after signing (digest mismatch)";
    } else if (lStatus == TRUST_E_NOSIGNATURE) {
        if (lastErr == TRUST_E_NOSIGNATURE || lastErr == TRUST_E_SUBJECT_FORM_UNKNOWN || lastErr == TRUST_E_PROVIDER_UNKNOWN) {
            // Confirm via CryptQueryObject whether an embedded PKCS#7 signature actually exists
            HCERTSTORE hTmpStore = nullptr;
            HCRYPTMSG hTmpMsg = nullptr;
            if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, wPath.c_str(),
                                 CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                 CERT_QUERY_FORMAT_FLAG_BINARY,
                                 0, nullptr, nullptr, nullptr, &hTmpStore, &hTmpMsg, nullptr)) {
                if (hTmpStore) CertCloseStore(hTmpStore, 0);
                if (hTmpMsg) CryptMsgClose(hTmpMsg);
                st.isSigned = true;
                st.isValid = false;
                st.status = "invalid_hash";
                st.detail = "Embedded Authenticode signature failed WinVerifyTrust verification (lastErr=0x" +
                            CryptoEngine::toHex(reinterpret_cast<const uint8_t*>(&lastErr), sizeof(lastErr)) + ")";
            } else {
                st.isSigned = false;
                st.isValid = false;
                st.status = "unsigned";
                st.detail = "No Authenticode digital signature present";
            }
        } else {
            st.isSigned = true;
            st.isValid = false;
            st.status = "error";
            st.detail = "Signature verification error (lastErr=0x" +
                        CryptoEngine::toHex(reinterpret_cast<const uint8_t*>(&lastErr), sizeof(lastErr)) + ")";
        }
    } else if (lStatus == TRUST_E_EXPLICIT_DISTRUST || lStatus == CERT_E_UNTRUSTEDROOT || lStatus == CERT_E_CHAINING) {
        st.isSigned = true;
        st.isValid = false;
        st.status = "untrusted_root";
        st.detail = "Signed, but certificate chain is not trusted by local store";
    } else {
        st.isSigned = true;
        st.isValid = false;
        st.status = "error";
        st.detail = "WinVerifyTrust returned 0x" + CryptoEngine::toHex(reinterpret_cast<const uint8_t*>(&lStatus), sizeof(lStatus));
    }

    if (st.isSigned) {
        HCERTSTORE hStore = nullptr;
        HCRYPTMSG hMsg = nullptr;
        if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, wPath.c_str(),
                             CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                             CERT_QUERY_FORMAT_FLAG_BINARY,
                             0, nullptr, nullptr, nullptr, &hStore, &hMsg, nullptr)) {
            DWORD signerInfoSize = 0;
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) && signerInfoSize > 0) {
                std::vector<uint8_t> siBuf(signerInfoSize);
                if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, siBuf.data(), &signerInfoSize)) {
                    auto* pSi = reinterpret_cast<CMSG_SIGNER_INFO*>(siBuf.data());
                    CERT_INFO ci{};
                    ci.Issuer = pSi->Issuer;
                    ci.SerialNumber = pSi->SerialNumber;
                    PCCERT_CONTEXT pCert = CertFindCertificateInStore(
                        hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                    if (pCert) {
                        wchar_t subj[256]{};
                        CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subj, 256);
                        st.signerSubject = wideToUtf8(subj);
                        CertFreeCertificateContext(pCert);
                    }
                }
            }
            if (hStore) CertCloseStore(hStore, 0);
            if (hMsg) CryptMsgClose(hMsg);
        }
    }
    return st;
}

std::vector<std::string> IntegrityVerifier::auditStaticExposure(
    const std::filesystem::path& exePath,
    const std::vector<std::string>& sensitiveTokens) {
    std::vector<std::string> findings;
    auto bytesExp = readFileBytes(exePath);
    if (!bytesExp) {
        findings.push_back("Could not read file for static exposure audit");
        return findings;
    }
    const auto& buf = bytesExp.value;
    for (const auto& tok : sensitiveTokens) {
        if (tok.size() < 4) continue;
        auto it = std::search(buf.begin(), buf.end(), tok.begin(), tok.end());
        if (it != buf.end()) {
            findings.push_back("Plaintext token exposed in binary: " + tok);
        }
    }
    return findings;
}

std::vector<AnomalyCheckResult> IntegrityVerifier::analyzeBuildAnomalies(
    const DiagnosticsReport& rep,
    const std::filesystem::path& exePath) {
    std::vector<AnomalyCheckResult> checks;
    const auto& pe = rep.peReport;

    checks.push_back({"PE Header Validity", pe.isValidPe ? "ok" : "fail",
        pe.isValidPe ? (pe.architecture + " PE32+ valid; SizeOfImage=" + std::to_string(pe.sizeOfImage)) : pe.error});

    checks.push_back({"Section Table Consistency", pe.sectionTableConsistent ? "ok" : "fail",
        pe.sectionTableConsistent ? "All sections aligned with no VA/raw overlaps or W+X flags" : "Section alignment or bounds inconsistency detected"});

    checks.push_back({"Resource Directory Consistency", pe.resourceDirectoryValid ? "ok" : "fail",
        pe.resourceDirectoryValid
            ? ("Valid .rsrc tree (" + std::to_string(pe.resourceLeafCount) + " leaf entries; RT_VERSION=" +
               (pe.hasVersionResource ? "yes" : "no") + ", RT_GROUP_ICON=" + (pe.hasIconResource ? "yes" : "no") +
               ", RT_MANIFEST=" + (pe.hasManifestResource ? "yes" : "no") + ")")
            : "Resource directory missing or malformed"});

    checks.push_back({"Authenticode Signature", rep.signature.isValid ? "ok" : "warning",
        rep.signature.isValid
            ? ("Signed by " + rep.signature.signerSubject)
            : "Unsigned PE with embedded .dpvm payload triggers heuristic anomaly notices in scanners until signed with a trusted Authenticode cert"});

    auto metaExp = MetadataEditor::readMetadata(exePath);
    bool verOk = metaExp.ok && !metaExp.value.productName.empty() && !metaExp.value.fileVersion.empty();
    checks.push_back({"Version Resource Validity", verOk ? "ok" : "fail",
        verOk ? ("Product='" + metaExp.value.productName + "', FileVer=" + metaExp.value.fileVersion) : "Missing or empty VERSIONINFO"});

    // Timestamp consistency check
    std::time_t nowSec = std::time(nullptr);
    bool tsZero = (pe.timeDateStamp == 0);
    bool tsFuture = (pe.timeDateStamp > static_cast<uint64_t>(nowSec) + 86400ULL);
    bool tsDebugMismatch = (pe.debugTimeDateStamp != 0 && pe.debugTimeDateStamp != pe.timeDateStamp);
    std::string tsStatus = (tsZero || tsFuture || tsDebugMismatch) ? "warning" : "ok";
    std::string tsDetail = tsZero ? "COFF TimeDateStamp is 0 (reproducible/stripped)" :
                           tsFuture ? "COFF TimeDateStamp is ahead of system clock" :
                           tsDebugMismatch ? "COFF TimeDateStamp differs from Debug directory timestamp" :
                           "COFF and Debug timestamps are consistent";
    checks.push_back({"Timestamp Consistency", tsStatus, tsDetail});

    checks.push_back({"Import Table Validity", pe.importTableValid ? "ok" : "fail",
        pe.importTableValid ? (std::to_string(pe.imports.size()) + " import descriptors resolved cleanly") : "Corrupt or unresolvable import descriptor"});

    bool dpvmOk = rep.customVmSectionPresent && rep.containerParsed && rep.vmBytecodeVerified;
    checks.push_back({"Custom .dpvm Compatibility", dpvmOk ? "ok" : "fail",
        dpvmOk ? "Read-only .dpvm section holds authenticated DPKG v2 + DPVM container" : "Missing or invalid .dpvm container"});

    checks.push_back({"Binary Corruption & Checksum", pe.checkSumMatches ? "ok" : "fail",
        pe.checkSumMatches ? "PE OptionalHeader.CheckSum matches computed image checksum" : "PE CheckSum mismatch"});

    bool pdbClean = pe.debugPdbPath.empty() || (pe.debugPdbPath.find(":\\") == std::string::npos);
    checks.push_back({"Build Reproducibility & PDB Path", pdbClean ? "ok" : "warning",
        pe.debugPdbPath.empty() ? "No CodeView PDB path exposed" : ("CodeView PDB reference: " + pe.debugPdbPath)});

    return checks;
}

DiagnosticsReport IntegrityVerifier::diagnoseBundle(const std::filesystem::path& exePath, const std::string& passphrase) {
    DiagnosticsReport rep;
    rep.filePath = wideToUtf8(exePath.wstring());

    auto hashExp = CryptoEngine::sha256File(exePath);
    if (hashExp) {
        rep.fileSha256 = CryptoEngine::toHex(hashExp.value.data(), hashExp.value.size());
    } else {
        rep.errors.push_back("Failed to compute file SHA-256: " + hashExp.error);
        return rep;
    }

    rep.peReport = PeAnalyzer::analyzeFile(exePath);
    if (!rep.peReport.isValidPe) {
        rep.errors.push_back("Invalid PE file: " + rep.peReport.error);
        return rep;
    }
    if (!rep.peReport.checkSumMatches) {
        rep.errors.push_back("PE OptionalHeader checksum mismatch (unexpected binary modification detected)");
    }
    if (!rep.peReport.sectionTableConsistent) {
        rep.errors.push_back("PE section table alignment or bounds inconsistency detected");
    }
    if (!rep.peReport.resourceDirectoryValid) {
        rep.errors.push_back("PE Resource Directory (.rsrc) validation failed");
    }

    rep.signature = verifyAuthenticode(exePath);
    rep.customVmSectionPresent = rep.peReport.hasCustomVmSection;
    if (!rep.customVmSectionPresent) {
        rep.errors.push_back("Missing .dpvm custom container section");
        rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
        return rep;
    }

    auto secExp = PeSectionBuilder::readCustomSection(exePath, ".dpvm");
    if (!secExp) {
        rep.errors.push_back("Failed reading .dpvm section: " + secExp.error);
        rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
        return rep;
    }

    KeyManager keyMgr;
    auto pkgExp = PackageFormat::parseAndVerifyContainer(std::move(secExp.value), keyMgr, passphrase);
    if (!pkgExp) {
        rep.errors.push_back("Package container verification failed: " + pkgExp.error);
        rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
        return rep;
    }

    const auto& pkg = pkgExp.value;
    rep.containerParsed = true;
    rep.keyUnsealed = keyMgr.hasMasterKey() || ((pkg.protectionFlags & ProtPayloadEncryption) == 0);
    rep.manifestIntegrityOk = true;
    rep.noncesUnique = pkg.noncesUnique;

    if (pkg.protectionFlags & ProtRuntimeIntegrity) {
        if ((pkg.manifest.codeSectionHash64 != 0 && rep.peReport.codeSectionHash64 != pkg.manifest.codeSectionHash64) ||
            (pkg.manifest.rsrcSectionHash64 != 0 && rep.peReport.rsrcSectionHash64 != pkg.manifest.rsrcSectionHash64)) {
            rep.errors.push_back("PE .text or .rsrc section digest mismatch against authenticated manifest");
        }
    }

    if (pkg.protectionFlags & ProtCustomVm) {
        SecureBuffer vmKey;
        if (keyMgr.hasMasterKey()) {
            auto vk = keyMgr.deriveVmKey();
            if (!vk) {
                rep.errors.push_back("Failed deriving VM key: " + vk.error);
                rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
                return rep;
            }
            vmKey = std::move(vk.value);
        }
        auto vmPlain = CustomVm::unsealContainer(
            pkg.vmContainer,
            vmKey.empty() ? nullptr : vmKey.data(),
            vmKey.size());
        vmKey.clear();
        if (!vmPlain) {
            rep.errors.push_back("VM bytecode verification failed: " + vmPlain.error);
            rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
            return rep;
        }
        rep.vmBytecodeVerified = true;

        VmHostContext ctx;
        ctx.payloadCount = pkg.manifest.payloads.size();
        ctx.launchMode = static_cast<uint64_t>(pkg.manifest.launchMode);
        ctx.protectionFlags = pkg.protectionFlags;
        uint64_t tag64 = 0;
        for (int i = 0; i < 8; ++i) tag64 |= (static_cast<uint64_t>(pkg.manifestSha256[i]) << (i * 8));
        ctx.manifestTag64 = tag64;
        ctx.codeSectionHash64 = rep.peReport.codeSectionHash64;
        ctx.rsrcSectionHash64 = rep.peReport.rsrcSectionHash64;

        CustomVm vm(pkg.vmContainer.memoryLimitBytes, pkg.vmContainer.maxCycles);
        auto vmRes = vm.execute(vmPlain.value.data(), vmPlain.value.size(), ctx);
        vmPlain.value.clear();
        rep.vmCycles = vmRes.cyclesExecuted;
        if (!vmRes.ok || !vmRes.haltedCleanly || vmRes.registers[0] != 0 ||
            vmRes.registers[1] != ctx.launchMode || vmRes.registers[2] != ctx.protectionFlags ||
            vmRes.registers[3] != CustomVm::expectedPolicyAttestation(ctx)) {
            rep.errors.push_back("VM policy execution failed: " +
                                 (vmRes.exceptionMessage.empty() ? std::string("Policy attestation mismatch") : vmRes.exceptionMessage));
            rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
            return rep;
        }
        rep.vmPolicyExecutedOk = true;
    } else {
        rep.vmBytecodeVerified = true;
        rep.vmPolicyExecutedOk = true;
    }

    bool allPayloadsOk = true;
    std::vector<std::string> exposureTokens;
    for (uint32_t i = 0; i < static_cast<uint32_t>(pkg.manifest.payloads.size()); ++i) {
        const auto& pl = pkg.manifest.payloads[i];
        if (pkg.manifestEncrypted) {
            exposureTokens.push_back(pl.originalFilename);
        }
        auto plainExp = PackageFormat::extractPayloadToMemory(pkg, i, keyMgr);
        if (!plainExp) {
            allPayloadsOk = false;
            rep.errors.push_back("Payload " + std::to_string(i + 1) + " verification failed: " + plainExp.error);
        } else {
            plainExp.value.clear();
        }
    }
    rep.allPayloadsAuthenticated = allPayloadsOk;

    if (!exposureTokens.empty()) {
        rep.exposedFindings = auditStaticExposure(exePath, exposureTokens);
        rep.staticExposureClean = rep.exposedFindings.empty();
        if (!rep.staticExposureClean) {
            rep.warnings.push_back("Static exposure audit flagged plaintext strings");
        }
    }

    rep.anomalyChecks = analyzeBuildAnomalies(rep, exePath);
    rep.overallPassed = rep.errors.empty() && rep.containerParsed && rep.manifestIntegrityOk &&
                        rep.noncesUnique && rep.vmPolicyExecutedOk && rep.allPayloadsAuthenticated;
    return rep;
}

Json DiagnosticsReport::toJson() const {
    Json j = Json::object();
    j["overallPassed"] = overallPassed;
    j["filePath"] = filePath;
    j["fileSha256"] = fileSha256;
    j["customVmSectionPresent"] = customVmSectionPresent;
    j["containerParsed"] = containerParsed;
    j["keyUnsealed"] = keyUnsealed;
    j["manifestIntegrityOk"] = manifestIntegrityOk;
    j["noncesUnique"] = noncesUnique;
    j["vmBytecodeVerified"] = vmBytecodeVerified;
    j["vmPolicyExecutedOk"] = vmPolicyExecutedOk;
    j["vmCycles"] = static_cast<int64_t>(vmCycles);
    j["allPayloadsAuthenticated"] = allPayloadsAuthenticated;
    j["staticExposureClean"] = staticExposureClean;

    Json sig = Json::object();
    sig["isSigned"] = signature.isSigned;
    sig["isValid"] = signature.isValid;
    sig["status"] = signature.status;
    sig["signerSubject"] = signature.signerSubject;
    sig["detail"] = signature.detail;
    j["signature"] = std::move(sig);

    Json pe = Json::object();
    pe["isValidPe"] = peReport.isValidPe;
    pe["isPe32Plus"] = peReport.isPe32Plus;
    pe["architecture"] = peReport.architecture;
    pe["subsystem"] = peReport.subsystem;
    pe["imageBase"] = static_cast<int64_t>(peReport.imageBase);
    pe["entryPointRva"] = static_cast<int64_t>(peReport.entryPointRva);
    pe["sectionAlignment"] = static_cast<int64_t>(peReport.sectionAlignment);
    pe["fileAlignment"] = static_cast<int64_t>(peReport.fileAlignment);
    pe["sizeOfImage"] = static_cast<int64_t>(peReport.sizeOfImage);
    pe["sizeOfInitializedData"] = static_cast<int64_t>(peReport.sizeOfInitializedData);
    pe["timeDateStamp"] = static_cast<int64_t>(peReport.timeDateStamp);
    pe["debugPdbPath"] = peReport.debugPdbPath;
    pe["diskFileSize"] = static_cast<int64_t>(peReport.diskFileSize);
    pe["headerCheckSum"] = static_cast<int64_t>(peReport.headerCheckSum);
    pe["computedCheckSum"] = static_cast<int64_t>(peReport.computedCheckSum);
    pe["checkSumMatches"] = peReport.checkSumMatches;
    pe["sectionTableConsistent"] = peReport.sectionTableConsistent;
    pe["importTableValid"] = peReport.importTableValid;
    pe["resourceDirectoryValid"] = peReport.resourceDirectoryValid;
    pe["hasVersionResource"] = peReport.hasVersionResource;
    pe["hasIconResource"] = peReport.hasIconResource;
    pe["hasManifestResource"] = peReport.hasManifestResource;
    pe["manifestExecutionLevel"] = peReport.manifestExecutionLevel;
    pe["overallEntropy"] = peReport.overallEntropy;
    pe["hasCustomVmSection"] = peReport.hasCustomVmSection;

    Json secs = Json::array();
    for (const auto& s : peReport.sections) {
        Json sj = Json::object();
        sj["name"] = s.name;
        sj["virtualSize"] = static_cast<int64_t>(s.virtualSize);
        sj["virtualAddress"] = static_cast<int64_t>(s.virtualAddress);
        sj["rawSize"] = static_cast<int64_t>(s.rawSize);
        sj["rawOffset"] = static_cast<int64_t>(s.rawOffset);
        sj["characteristics"] = PeAnalyzer::characteristicsToString(s.characteristics);
        sj["entropy"] = s.entropy;
        sj["classification"] = s.classification;
        sj["integrityStatus"] = s.integrityStatus;
        secs.push_back(std::move(sj));
    }
    pe["sections"] = std::move(secs);

    Json dirs = Json::array();
    for (const auto& d : peReport.directories) {
        Json dj = Json::object();
        dj["name"] = d.name;
        dj["virtualAddress"] = static_cast<int64_t>(d.virtualAddress);
        dj["size"] = static_cast<int64_t>(d.size);
        dj["present"] = d.present;
        dirs.push_back(std::move(dj));
    }
    pe["directories"] = std::move(dirs);

    Json imps = Json::array();
    for (const auto& imp : peReport.imports) {
        Json ij = Json::object();
        ij["dllName"] = imp.dllName;
        ij["functionCount"] = static_cast<int64_t>(imp.functions.size());
        imps.push_back(std::move(ij));
    }
    pe["imports"] = std::move(imps);
    j["peReport"] = std::move(pe);

    Json anomArr = Json::array();
    for (const auto& a : anomalyChecks) {
        Json aj = Json::object();
        aj["name"] = a.name;
        aj["status"] = a.status;
        aj["detail"] = a.detail;
        anomArr.push_back(std::move(aj));
    }
    j["anomalyChecks"] = std::move(anomArr);

    Json errArr = Json::array();
    for (const auto& e : errors) errArr.push_back(e);
    j["errors"] = std::move(errArr);

    Json warnArr = Json::array();
    for (const auto& w : warnings) warnArr.push_back(w);
    j["warnings"] = std::move(warnArr);

    Json expArr = Json::array();
    for (const auto& f : exposedFindings) expArr.push_back(f);
    j["exposedFindings"] = std::move(expArr);

    return j;
}

} // namespace dp
