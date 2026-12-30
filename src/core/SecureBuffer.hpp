#pragma once

#include <Windows.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace dp {

// RAII buffer that zeroes memory securely before release.
class SecureBuffer {
public:
    SecureBuffer() = default;
    explicit SecureBuffer(size_t size) { resize(size); }
    SecureBuffer(const uint8_t* data, size_t size) { assign(data, size); }

    ~SecureBuffer() { clear(); }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept
        : data_(other.data_), size_(other.size_), locked_(other.locked_) {
        other.data_ = nullptr;
        other.size_ = 0;
        other.locked_ = false;
    }

    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            clear();
            data_ = other.data_;
            size_ = other.size_;
            locked_ = other.locked_;
            other.data_ = nullptr;
            other.size_ = 0;
            other.locked_ = false;
        }
        return *this;
    }

    void resize(size_t size) {
        clear();
        if (size == 0) return;
        data_ = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (data_) {
            size_ = size;
            // Best-effort memory lock; may fail under low working-set quota without failing allocation.
            locked_ = (VirtualLock(data_, size_) != FALSE);
        }
    }

    void assign(const uint8_t* src, size_t size) {
        resize(size);
        if (data_ && src && size > 0) {
            std::memcpy(data_, src, size);
        }
    }

    void assign(const std::vector<uint8_t>& vec) {
        assign(vec.data(), vec.size());
    }

    void clear() noexcept {
        if (data_) {
            SecureZeroMemory(data_, size_);
            if (locked_) {
                VirtualUnlock(data_, size_);
                locked_ = false;
            }
            VirtualFree(data_, 0, MEM_RELEASE);
            data_ = nullptr;
            size_ = 0;
        }
    }

    uint8_t* data() noexcept { return data_; }
    const uint8_t* data() const noexcept { return data_; }
    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0 || data_ == nullptr; }
    bool isLocked() const noexcept { return locked_; }

    std::vector<uint8_t> copyToVector() const {
        if (empty()) return {};
        return std::vector<uint8_t>(data_, data_ + size_);
    }

private:
    uint8_t* data_ = nullptr;
    size_t size_ = 0;
    bool locked_ = false;
};

inline void secureZeroVector(std::vector<uint8_t>& vec) noexcept {
    if (!vec.empty()) {
        SecureZeroMemory(vec.data(), vec.size());
        vec.clear();
        vec.shrink_to_fit();
    }
}

} // namespace dp
