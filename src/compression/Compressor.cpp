#include "compression/Compressor.hpp"

#include <Windows.h>
#include <compressapi.h>
#include <algorithm>
#include <cstring>

namespace dp {

const char* compressionAlgoName(CompressionAlgo algo) {
    switch (algo) {
        case CompressionAlgo::None: return "none";
        case CompressionAlgo::Fast: return "xpress_huff";
        case CompressionAlgo::Balanced: return "mszip";
        case CompressionAlgo::Maximum: return "lzms";
    }
    return "mszip";
}

CompressionAlgo compressionAlgoFromName(const std::string& name) {
    if (name == "none") return CompressionAlgo::None;
    if (name == "xpress_huff" || name == "fast") return CompressionAlgo::Fast;
    if (name == "lzms" || name == "maximum") return CompressionAlgo::Maximum;
    return CompressionAlgo::Balanced;
}

static DWORD toWinAlgo(CompressionAlgo algo) {
    switch (algo) {
        case CompressionAlgo::Fast: return COMPRESS_ALGORITHM_XPRESS_HUFF;
        case CompressionAlgo::Balanced: return COMPRESS_ALGORITHM_MSZIP;
        case CompressionAlgo::Maximum: return COMPRESS_ALGORITHM_LZMS;
        case CompressionAlgo::None: return 0;
    }
    return COMPRESS_ALGORITHM_MSZIP;
}

Expected<std::vector<uint8_t>> Compressor::compress(const uint8_t* data, size_t size, CompressionAlgo algo) {
    if (algo == CompressionAlgo::None || size == 0) {
        std::vector<uint8_t> raw(data, data + size);
        return Expected<std::vector<uint8_t>>::Ok(std::move(raw));
    }

    COMPRESSOR_HANDLE comp = nullptr;
    if (!CreateCompressor(toWinAlgo(algo), nullptr, &comp)) {
        return Expected<std::vector<uint8_t>>::Fail("CreateCompressor failed");
    }

    SIZE_T compressedSize = 0;
    Compress(comp, data, size, nullptr, 0, &compressedSize);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || compressedSize == 0) {
        CloseCompressor(comp);
        return Expected<std::vector<uint8_t>>::Fail("Compress size query failed");
    }

    std::vector<uint8_t> out(compressedSize);
    SIZE_T finalSize = 0;
    if (!Compress(comp, data, size, out.data(), out.size(), &finalSize)) {
        CloseCompressor(comp);
        return Expected<std::vector<uint8_t>>::Fail("Compress failed");
    }
    CloseCompressor(comp);
    out.resize(finalSize);
    return Expected<std::vector<uint8_t>>::Ok(std::move(out));
}

Expected<SecureBuffer> Compressor::decompress(const uint8_t* data, size_t size, size_t expectedOriginalSize, CompressionAlgo algo) {
    if (algo == CompressionAlgo::None || expectedOriginalSize == 0) {
        SecureBuffer buf(size);
        if (size > 0) std::memcpy(buf.data(), data, size);
        return Expected<SecureBuffer>::Ok(std::move(buf));
    }

    DECOMPRESSOR_HANDLE decomp = nullptr;
    if (!CreateDecompressor(toWinAlgo(algo), nullptr, &decomp)) {
        return Expected<SecureBuffer>::Fail("CreateDecompressor failed");
    }

    SecureBuffer out(expectedOriginalSize);
    SIZE_T actualSize = 0;
    if (!Decompress(decomp, data, size, out.data(), out.size(), &actualSize)) {
        CloseDecompressor(decomp);
        return Expected<SecureBuffer>::Fail("Decompress failed (corrupted compressed stream)");
    }
    CloseDecompressor(decomp);
    if (actualSize != expectedOriginalSize) {
        return Expected<SecureBuffer>::Fail("Decompressed size mismatch");
    }
    return Expected<SecureBuffer>::Ok(std::move(out));
}

} // namespace dp
