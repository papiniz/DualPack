#pragma once

#include "core/Result.hpp"
#include "core/SecureBuffer.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace dp {

enum class CompressionAlgo : uint8_t {
    None = 0,
    Fast = 1,     // COMPRESS_ALGORITHM_XPRESS_HUFF
    Balanced = 2, // COMPRESS_ALGORITHM_MSZIP
    Maximum = 3   // COMPRESS_ALGORITHM_LZMS
};

const char* compressionAlgoName(CompressionAlgo algo);
CompressionAlgo compressionAlgoFromName(const std::string& name);

class Compressor {
public:
    static Expected<std::vector<uint8_t>> compress(const uint8_t* data, size_t size, CompressionAlgo algo);
    static Expected<SecureBuffer> decompress(const uint8_t* data, size_t size, size_t expectedOriginalSize, CompressionAlgo algo);
};

} // namespace dp
