#include "encryptor.h"
#include <fstream>
#include <stdexcept>
#include <chrono>
#include <cstring>

constexpr uint8_t FileEncryptor::MAGIC[4];

FileEncryptor::FileEncryptor(size_t numThreads)
    : pool_(numThreads ? numThreads : 1) {}

size_t FileEncryptor::threadCount() const {
    return pool_.threadCount();
}

EncryptResult FileEncryptor::encryptFile(
    const std::string& inputPath,
    const std::string& outputPath,
    const std::string& password)
{
    auto start = std::chrono::high_resolution_clock::now();
    EncryptResult result{inputPath, outputPath, false, "", 0.0, 0};

    try {
        // Read input file
        std::ifstream in(inputPath, std::ios::binary);
        if (!in) throw std::runtime_error("Cannot open input file: " + inputPath);
        crypto::Bytes plaintext((std::istreambuf_iterator<char>(in)),
                                 std::istreambuf_iterator<char>());
        in.close();

        // Generate salt and IV
        auto saltVec = crypto::randomBytes(16);
        auto ivVec   = crypto::randomBytes(16);

        crypto::IV128 iv;
        memcpy(iv.data(), ivVec.data(), 16);

        // Derive key from password + salt
        crypto::Key256 key = crypto::deriveKey(password, saltVec);
        crypto::AES256 aes(key);

        // Encrypt
        crypto::Bytes ciphertext = aes.encryptCBC(plaintext, iv);

        // Build header
        FileHeader hdr{};
        memcpy(hdr.magic, MAGIC, 4);
        hdr.version = VERSION;
        memcpy(hdr.salt, saltVec.data(), 16);
        memcpy(hdr.iv, ivVec.data(), 16);
        hdr.origSize = plaintext.size();

        // Write output
        std::ofstream out(outputPath, std::ios::binary);
        if (!out) throw std::runtime_error("Cannot write output file: " + outputPath);
        out.write(reinterpret_cast<char*>(&hdr), sizeof(hdr));
        out.write(reinterpret_cast<char*>(ciphertext.data()), ciphertext.size());
        out.close();

        result.success = true;
        result.bytesProcessed = plaintext.size();
    } catch (const std::exception& e) {
        result.error = e.what();
    }

    auto end = std::chrono::high_resolution_clock::now();
    result.elapsedMs = std::chrono::duration<double, std::milli>(end - start).count();
    return result;
}

EncryptResult FileEncryptor::decryptFile(
    const std::string& inputPath,
    const std::string& outputPath,
    const std::string& password)
{
    auto start = std::chrono::high_resolution_clock::now();
    EncryptResult result{inputPath, outputPath, false, "", 0.0, 0};

    try {
        std::ifstream in(inputPath, std::ios::binary);
        if (!in) throw std::runtime_error("Cannot open input file: " + inputPath);

        // Read and validate header
        FileHeader hdr{};
        in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
        if (memcmp(hdr.magic, MAGIC, 4) != 0)
            throw std::runtime_error("Invalid file format — not a .enc file");
        if (hdr.version != VERSION)
            throw std::runtime_error("Unsupported file version");

        // Read ciphertext
        crypto::Bytes ciphertext((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
        in.close();

        // Reconstruct salt, IV, key
        crypto::Bytes saltVec(hdr.salt, hdr.salt + 16);
        crypto::IV128 iv;
        memcpy(iv.data(), hdr.iv, 16);

        crypto::Key256 key = crypto::deriveKey(password, saltVec);
        crypto::AES256 aes(key);

        // Decrypt
        crypto::Bytes plaintext = aes.decryptCBC(ciphertext, iv);

        // Truncate to original size
        if (plaintext.size() > hdr.origSize)
            plaintext.resize(hdr.origSize);

        // Write output
        std::ofstream out(outputPath, std::ios::binary);
        if (!out) throw std::runtime_error("Cannot write output file: " + outputPath);
        out.write(reinterpret_cast<char*>(plaintext.data()), plaintext.size());
        out.close();

        result.success = true;
        result.bytesProcessed = plaintext.size();
    } catch (const std::exception& e) {
        result.error = e.what();
    }

    auto end = std::chrono::high_resolution_clock::now();
    result.elapsedMs = std::chrono::duration<double, std::milli>(end - start).count();
    return result;
}

std::vector<EncryptResult> FileEncryptor::encryptFiles(
    const std::vector<std::pair<std::string,std::string>>& filePairs,
    const std::string& password)
{
    std::vector<std::future<EncryptResult>> futures;
    futures.reserve(filePairs.size());

    for (auto& [in, out] : filePairs) {
        futures.push_back(pool_.submit(
            [this, in, out, password]() {
                return encryptFile(in, out, password);
            }
        ));
    }

    std::vector<EncryptResult> results;
    results.reserve(futures.size());
    for (auto& f : futures) results.push_back(f.get());
    return results;
}

std::vector<EncryptResult> FileEncryptor::decryptFiles(
    const std::vector<std::pair<std::string,std::string>>& filePairs,
    const std::string& password)
{
    std::vector<std::future<EncryptResult>> futures;
    futures.reserve(filePairs.size());

    for (auto& [in, out] : filePairs) {
        futures.push_back(pool_.submit(
            [this, in, out, password]() {
                return decryptFile(in, out, password);
            }
        ));
    }

    std::vector<EncryptResult> results;
    results.reserve(futures.size());
    for (auto& f : futures) results.push_back(f.get());
    return results;
}
