#include "security/CodeSigner.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"

#include <Windows.h>
#include <wincrypt.h>
#include <cstring>
#include <vector>

namespace dp {

const char* signingModeName(SigningMode m) {
    switch (m) {
        case SigningMode::None: return "none";
        case SigningMode::PfxFile: return "pfx";
        case SigningMode::SelfSignedDev: return "self_signed";
    }
    return "none";
}

SigningMode signingModeFromName(const std::string& s) {
    if (s == "pfx") return SigningMode::PfxFile;
    if (s == "self_signed") return SigningMode::SelfSignedDev;
    return SigningMode::None;
}

namespace {

// mssign32.dll structures (documented in Windows Authenticode Signer API)
struct DP_SIGNER_FILE_INFO {
    DWORD cbSize;
    LPCWSTR pwszFileName;
    HANDLE hFile;
};

struct DP_SIGNER_SUBJECT_INFO {
    DWORD cbSize;
    DWORD* pdwIndex;
    DWORD dwSubjectChoice; // 1 = SIGNER_SUBJECT_FILE
    union {
        DP_SIGNER_FILE_INFO* pSignerFileInfo;
        void* pSignerBlobInfo;
    };
};

struct DP_SIGNER_CERT_STORE_INFO {
    DWORD cbSize;
    PCCERT_CONTEXT pSigningCert;
    DWORD dwCertPolicy; // 1 = SIGNER_CERT_POLICY_STORE, 2 = SIGNER_CERT_POLICY_CHAIN
    HCERTSTORE hCertStore;
};

struct DP_SIGNER_CERT {
    DWORD cbSize;
    DWORD dwCertChoice; // 2 = SIGNER_CERT_STORE
    union {
        LPCWSTR pwszSpcFile;
        DP_SIGNER_CERT_STORE_INFO* pCertStoreInfo;
        void* pSpcChainInfo;
    };
    HWND hwnd;
};

struct DP_SIGNER_ATTR_AUTHCODE {
    DWORD cbSize;
    BOOL fCommercial;
    BOOL fIndividual;
    LPCWSTR pwszName;
    LPCWSTR pwszInfo;
};

struct DP_SIGNER_SIGNATURE_INFO {
    DWORD cbSize;
    ALG_ID algidHash; // CALG_SHA_256 = 0x800C
    DWORD dwAttrChoice; // 0 = SIGNER_NO_ATTR, 1 = SIGNER_AUTHCODE_ATTR
    union {
        DP_SIGNER_ATTR_AUTHCODE* pAttrAuthcode;
    };
    PCRYPT_ATTRIBUTES psAuthenticated;
    PCRYPT_ATTRIBUTES psUnauthenticated;
};

struct DP_SIGNER_CONTEXT {
    DWORD cbSize;
    DWORD cbBlob;
    BYTE* pbBlob;
};

using FnSignerSignEx2 = HRESULT(WINAPI*)(
    DWORD dwFlags,
    DP_SIGNER_SUBJECT_INFO* pSubjectInfo,
    DP_SIGNER_CERT* pSignerCert,
    DP_SIGNER_SIGNATURE_INFO* pSignatureInfo,
    void* pProviderInfo,
    DWORD dwTimestampFlags,
    PCSTR pszTimestampAlgorithmOid,
    PCWSTR pwszHttpTimeStamp,
    PCRYPT_ATTRIBUTES psRequest,
    void* pSipData,
    DP_SIGNER_CONTEXT** ppSignerContext,
    void* pCryptoPolicy,
    void* pReserved);

using FnSignerFreeSignerContext = HRESULT(WINAPI*)(DP_SIGNER_CONTEXT* pSignerContext);

Result signWithCertContext(
    const std::filesystem::path& exePath,
    PCCERT_CONTEXT certCtx,
    HCERTSTORE hStore,
    const std::string& timestampUrl) {
    HMODULE hMssign = LoadLibraryW(L"mssign32.dll");
    if (!hMssign) {
        return Result::Fail("Cannot load mssign32.dll", static_cast<int>(GetLastError()));
    }
    auto pSignEx2 = reinterpret_cast<FnSignerSignEx2>(GetProcAddress(hMssign, "SignerSignEx2"));
    auto pFreeCtx = reinterpret_cast<FnSignerFreeSignerContext>(GetProcAddress(hMssign, "SignerFreeSignerContext"));
    if (!pSignEx2) {
        FreeLibrary(hMssign);
        return Result::Fail("SignerSignEx2 export not found in mssign32.dll");
    }

    std::wstring wExe = exePath.wstring();
    DWORD index = 0;
    DP_SIGNER_FILE_INFO fileInfo{};
    fileInfo.cbSize = sizeof(fileInfo);
    fileInfo.pwszFileName = wExe.c_str();

    DP_SIGNER_SUBJECT_INFO subjInfo{};
    subjInfo.cbSize = sizeof(subjInfo);
    subjInfo.pdwIndex = &index;
    subjInfo.dwSubjectChoice = 1; // SIGNER_SUBJECT_FILE
    subjInfo.pSignerFileInfo = &fileInfo;

    DP_SIGNER_CERT_STORE_INFO storeInfo{};
    storeInfo.cbSize = sizeof(storeInfo);
    storeInfo.pSigningCert = certCtx;
    storeInfo.dwCertPolicy = 1; // SIGNER_CERT_POLICY_STORE
    storeInfo.hCertStore = hStore;

    DP_SIGNER_CERT signerCert{};
    signerCert.cbSize = sizeof(signerCert);
    signerCert.dwCertChoice = 2; // SIGNER_CERT_STORE
    signerCert.pCertStoreInfo = &storeInfo;

    DP_SIGNER_SIGNATURE_INFO sigInfo{};
    sigInfo.cbSize = sizeof(sigInfo);
    sigInfo.algidHash = CALG_SHA_256;
    sigInfo.dwAttrChoice = 0; // SIGNER_NO_ATTR

    std::wstring wTsUrl = utf8ToWide(timestampUrl);
    DWORD tsFlags = wTsUrl.empty() ? 0 : 2 /* SIGNER_TIMESTAMP_RFC3161 */;
    PCSTR tsAlg = wTsUrl.empty() ? nullptr : szOID_NIST_sha256;
    PCWSTR tsUrlPtr = wTsUrl.empty() ? nullptr : wTsUrl.c_str();

    DP_SIGNER_CONTEXT* pCtx = nullptr;
    HRESULT hr = pSignEx2(
        0,
        &subjInfo,
        &signerCert,
        &sigInfo,
        nullptr,
        tsFlags,
        tsAlg,
        tsUrlPtr,
        nullptr,
        nullptr,
        &pCtx,
        nullptr,
        nullptr);

    if (pCtx && pFreeCtx) pFreeCtx(pCtx);
    FreeLibrary(hMssign);

    if (FAILED(hr)) {
        return Result::Fail("SignerSignEx2 failed with HRESULT 0x" +
                            CryptoEngine::toHex(reinterpret_cast<const uint8_t*>(&hr), sizeof(hr)),
                            static_cast<int>(hr));
    }
    return Result::Ok();
}

Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>> createEphemeralCodeSignCert(
    const std::string& subjectDn,
    std::wstring& outContainerName) {
    uint8_t rnd[8]{};
    CryptoEngine::randomBytes(rnd, sizeof(rnd));
    outContainerName = L"DualPackDevCert_" + utf8ToWide(CryptoEngine::toHex(rnd, sizeof(rnd)));

    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextW(&hProv, outContainerName.c_str(), MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) {
        return Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>>::Fail(
            "CryptAcquireContextW(CRYPT_NEWKEYSET) failed: " + std::to_string(GetLastError()));
    }

    HCRYPTKEY hKey = 0;
    if (!CryptGenKey(hProv, AT_SIGNATURE, (2048U << 16) | CRYPT_EXPORTABLE, &hKey)) {
        DWORD err = GetLastError();
        CryptReleaseContext(hProv, 0);
        CryptAcquireContextW(&hProv, outContainerName.c_str(), MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        return Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>>::Fail("CryptGenKey(RSA-2048) failed: " + std::to_string(err));
    }
    CryptDestroyKey(hKey);
    CryptReleaseContext(hProv, 0);

    std::wstring wSubj = utf8ToWide(subjectDn.empty() ? "CN=DualPack Local Dev" : subjectDn);
    DWORD cbName = 0;
    if (!CertStrToNameW(X509_ASN_ENCODING, wSubj.c_str(), CERT_X500_NAME_STR, nullptr, nullptr, &cbName, nullptr)) {
        return Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>>::Fail("Invalid certificate subject DN");
    }
    std::vector<BYTE> encodedName(cbName);
    CertStrToNameW(X509_ASN_ENCODING, wSubj.c_str(), CERT_X500_NAME_STR, nullptr, encodedName.data(), &cbName, nullptr);
    CERT_NAME_BLOB subjBlob{cbName, encodedName.data()};

    CRYPT_KEY_PROV_INFO kpi{};
    kpi.pwszContainerName = const_cast<LPWSTR>(outContainerName.c_str());
    kpi.pwszProvName = const_cast<LPWSTR>(MS_ENH_RSA_AES_PROV_W);
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;

    CRYPT_ALGORITHM_IDENTIFIER sigAlg{};
    sigAlg.pszObjId = const_cast<LPSTR>(szOID_RSA_SHA256RSA);

    // Add Code Signing EKU (1.3.6.1.5.5.7.3.3)
    LPSTR ekuOid = const_cast<LPSTR>(szOID_PKIX_KP_CODE_SIGNING);
    CERT_ENHKEY_USAGE ekuUsage{1, &ekuOid};
    DWORD cbEku = 0;
    CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &ekuUsage, 0, nullptr, nullptr, &cbEku);
    std::vector<BYTE> ekuBytes(cbEku);
    CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &ekuUsage, 0, nullptr, ekuBytes.data(), &cbEku);

    CERT_EXTENSION ext{};
    ext.pszObjId = const_cast<LPSTR>(szOID_ENHANCED_KEY_USAGE);
    ext.fCritical = FALSE;
    ext.Value.cbData = cbEku;
    ext.Value.pbData = ekuBytes.data();
    CERT_EXTENSIONS exts{1, &ext};

    SYSTEMTIME start{}, end{};
    GetSystemTime(&start);
    end = start;
    end.wYear += 2;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subjBlob, 0, &kpi, &sigAlg, &start, &end, &exts);
    if (!cert) {
        return Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>>::Fail(
            "CertCreateSelfSignCertificate failed: " + std::to_string(GetLastError()));
    }

    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    PCCERT_CONTEXT storeCert = nullptr;
    if (!hStore || !CertAddCertificateContextToStore(hStore, cert, CERT_STORE_ADD_ALWAYS, &storeCert)) {
        CertFreeCertificateContext(cert);
        if (hStore) CertCloseStore(hStore, 0);
        return Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>>::Fail("Failed adding cert to memory store");
    }
    CertFreeCertificateContext(cert);
    return Expected<std::pair<HCERTSTORE, PCCERT_CONTEXT>>::Ok({hStore, storeCert});
}

void deleteKeyContainer(const std::wstring& containerName) {
    if (containerName.empty()) return;
    HCRYPTPROV hProv = 0;
    CryptAcquireContextW(&hProv, containerName.c_str(), MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

} // namespace

Result CodeSigner::signExecutable(const std::filesystem::path& exePath, const CodeSignOptions& opts) {
    if (opts.mode == SigningMode::None) return Result::Ok();

    if (opts.mode == SigningMode::SelfSignedDev) {
        std::wstring containerName;
        auto certExp = createEphemeralCodeSignCert(opts.selfSignedSubject, containerName);
        if (!certExp) {
            deleteKeyContainer(containerName);
            return Result::Fail(certExp.error);
        }
        HCERTSTORE hStore = certExp.value.first;
        PCCERT_CONTEXT cert = certExp.value.second;
        Result res = signWithCertContext(exePath, cert, hStore, opts.timestampUrl);
        CertFreeCertificateContext(cert);
        CertCloseStore(hStore, 0);
        deleteKeyContainer(containerName);
        return res;
    }

    if (opts.mode == SigningMode::PfxFile) {
        auto pfxBytesExp = readFileBytes(opts.pfxPath, 8 * 1024 * 1024);
        if (!pfxBytesExp) return Result::Fail("Cannot read PFX file: " + pfxBytesExp.error);

        CRYPT_DATA_BLOB pfxBlob{static_cast<DWORD>(pfxBytesExp.value.size()), pfxBytesExp.value.data()};
        std::wstring wPass = utf8ToWide(opts.pfxPassword);

        auto findSigningCert = [](HCERTSTORE store) -> PCCERT_CONTEXT {
            PCCERT_CONTEXT iter = nullptr;
            while ((iter = CertEnumCertificatesInStore(store, iter)) != nullptr) {
                DWORD cbData = 0;
                if (CertGetCertificateContextProperty(iter, CERT_NCRYPT_KEY_HANDLE_PROP_ID, nullptr, &cbData) ||
                    CertGetCertificateContextProperty(iter, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cbData)) {
                    PCCERT_CONTEXT dup = CertDuplicateCertificateContext(iter);
                    CertFreeCertificateContext(iter);
                    return dup;
                }
                DWORD keySpec = 0;
                BOOL callerFree = FALSE;
                HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hKey = 0;
                if (CryptAcquireCertificatePrivateKey(iter, CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
                                                      nullptr, &hKey, &keySpec, &callerFree)) {
                    if (callerFree && hKey) {
                        if (keySpec == CERT_NCRYPT_KEY_SPEC) NCryptFreeObject(hKey);
                        else CryptReleaseContext(hKey, 0);
                    }
                    PCCERT_CONTEXT dup = CertDuplicateCertificateContext(iter);
                    CertFreeCertificateContext(iter);
                    return dup;
                }
            }
            return nullptr;
        };

        HCERTSTORE hStore = PFXImportCertStore(&pfxBlob, wPass.c_str(), CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY | PKCS12_PREFER_CNG_KSP);
        PCCERT_CONTEXT signingCert = hStore ? findSigningCert(hStore) : nullptr;
        bool cleanupProv = false;
        if (!signingCert) {
            if (hStore) CertCloseStore(hStore, 0);
            hStore = PFXImportCertStore(&pfxBlob, wPass.c_str(), CRYPT_EXPORTABLE);
            if (hStore) {
                signingCert = findSigningCert(hStore);
                cleanupProv = true;
            }
        }
        SecureZeroMemory(wPass.data(), wPass.size() * sizeof(wchar_t));
        if (!hStore) {
            return Result::Fail("PFXImportCertStore failed (wrong password or invalid PFX)", static_cast<int>(GetLastError()));
        }
        if (!signingCert) {
            CertCloseStore(hStore, 0);
            return Result::Fail("PFX file does not contain a certificate with a usable private key");
        }

        Result res = signWithCertContext(exePath, signingCert, hStore, opts.timestampUrl);
        if (cleanupProv) {
            DWORD cbKpi = 0;
            if (CertGetCertificateContextProperty(signingCert, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cbKpi) && cbKpi > 0) {
                std::vector<BYTE> kpiBuf(cbKpi);
                if (CertGetCertificateContextProperty(signingCert, CERT_KEY_PROV_INFO_PROP_ID, kpiBuf.data(), &cbKpi)) {
                    auto* kpi = reinterpret_cast<PCRYPT_KEY_PROV_INFO>(kpiBuf.data());
                    HCRYPTPROV hTmp = 0;
                    CryptAcquireContextW(&hTmp, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, CRYPT_DELETEKEYSET);
                }
            }
        }
        CertFreeCertificateContext(signingCert);
        CertCloseStore(hStore, 0);
        return res;
    }

    return Result::Fail("Unsupported signing mode");
}

Result CodeSigner::createSelfSignedPfx(
    const std::filesystem::path& outPfxPath,
    const std::string& subjectDn,
    const std::string& password) {
    std::wstring containerName;
    auto certExp = createEphemeralCodeSignCert(subjectDn, containerName);
    if (!certExp) {
        deleteKeyContainer(containerName);
        return Result::Fail(certExp.error);
    }
    HCERTSTORE hStore = certExp.value.first;
    PCCERT_CONTEXT cert = certExp.value.second;

    std::wstring wPass = utf8ToWide(password);
    CRYPT_DATA_BLOB pfxBlob{};
    BOOL ok = PFXExportCertStoreEx(hStore, &pfxBlob, wPass.c_str(), nullptr, EXPORT_PRIVATE_KEYS | REPORT_NO_PRIVATE_KEY);
    if (ok && pfxBlob.cbData > 0) {
        std::vector<uint8_t> buf(pfxBlob.cbData);
        pfxBlob.pbData = buf.data();
        ok = PFXExportCertStoreEx(hStore, &pfxBlob, wPass.c_str(), nullptr, EXPORT_PRIVATE_KEYS | REPORT_NO_PRIVATE_KEY);
        SecureZeroMemory(wPass.data(), wPass.size() * sizeof(wchar_t));
        CertFreeCertificateContext(cert);
        CertCloseStore(hStore, 0);
        deleteKeyContainer(containerName);
        if (!ok) return Result::Fail("PFXExportCertStoreEx failed", static_cast<int>(GetLastError()));
        return writeFileBytes(outPfxPath, buf.data(), buf.size());
    }

    SecureZeroMemory(wPass.data(), wPass.size() * sizeof(wchar_t));
    DWORD err = GetLastError();
    CertFreeCertificateContext(cert);
    CertCloseStore(hStore, 0);
    deleteKeyContainer(containerName);
    return Result::Fail("PFXExportCertStoreEx size query failed", static_cast<int>(err));
}

} // namespace dp
