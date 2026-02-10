#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <array>

namespace crypto {

// AES block and key sizes
constexpr size_t BLOCK_SIZE   = 16;   // 128-bit block
constexpr size_t KEY_SIZE_256 = 32;   // 256-bit key
constexpr size_t IV_SIZE      = 16;   // 128-bit IV

using Bytes    = std::vector<uint8_t>;
using Block    = std::array<uint8_t, BLOCK_SIZE>;
using Key256   = std::array<uint8_t, KEY_SIZE_256>;
using IV128    = std::array<uint8_t, IV_SIZE>;

// AES-256-CBC core
class AES256 {
public:
    explicit AES256(const Key256& key);

    void encryptBlock(Block& block) const;
    void decryptBlock(Block& block) const;

    Bytes encryptCBC(const Bytes& plaintext,  const IV128& iv) const;
    Bytes decryptCBC(const Bytes& ciphertext, const IV128& iv) const;

private:
    static constexpr int NR = 14;   // rounds for AES-256
    static constexpr int NK = 8;    // key words
    static constexpr int NB = 4;    // block words

    uint8_t roundKeys_[240];

    void keyExpansion(const Key256& key);
    void subBytes(uint8_t state[4][4]) const;
    void invSubBytes(uint8_t state[4][4]) const;
    void shiftRows(uint8_t state[4][4]) const;
    void invShiftRows(uint8_t state[4][4]) const;
    void mixColumns(uint8_t state[4][4]) const;
    void invMixColumns(uint8_t state[4][4]) const;
    void addRoundKey(uint8_t state[4][4], int round) const;

    static uint8_t gmul(uint8_t a, uint8_t b);
};

// PKCS7 padding
Bytes pkcs7Pad(const Bytes& data, size_t blockSize = BLOCK_SIZE);
Bytes pkcs7Unpad(const Bytes& data);

// Secure random bytes
Bytes randomBytes(size_t n);
Key256 deriveKey(const std::string& password, const Bytes& salt, int iterations = 100000);

} // namespace crypto
