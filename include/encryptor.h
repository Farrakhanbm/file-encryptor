#pragma once
#include <string>
#include <vector>
#include <functional>
#include "crypto.h"
#include "threadpool.h"

struct EncryptResult {
    std::string inputFile;
    std::string outputFile;
    bool        success;
    std::string error;
    double      elapsedMs;
    size_t      bytesProcessed;
};

class FileEncryptor {
public:
    explicit FileEncryptor(size_t numThreads = std::thread::hardware_concurrency());

    // Encrypt a single file with password
    EncryptResult encryptFile(const std::string& inputPath,
                              const std::string& outputPath,
                              const std::string& password);

    // Decrypt a single file with password
    EncryptResult decryptFile(const std::string& inputPath,
                              const std::string& outputPath,
                              const std::string& password);

    // Encrypt multiple files concurrently
    std::vector<EncryptResult> encryptFiles(
        const std::vector<std::pair<std::string,std::string>>& filePairs,
        const std::string& password);

    // Decrypt multiple files concurrently
    std::vector<EncryptResult> decryptFiles(
        const std::vector<std::pair<std::string,std::string>>& filePairs,
        const std::string& password);

    size_t threadCount() const;

private:
    // Encrypted file header (stored at start of .enc file)
    struct FileHeader {
        uint8_t magic[4];    // "FENC"
        uint8_t version;     // format version
        uint8_t salt[16];    // PBKDF2 salt
        uint8_t iv[16];      // AES IV
        uint64_t origSize;   // original plaintext size
    };

    static constexpr uint8_t MAGIC[4] = {'F','E','N','C'};
    static constexpr uint8_t VERSION  = 1;

    ThreadPool pool_;
};
