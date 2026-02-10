#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <fstream>
#include <filesystem>
#include <chrono>
#include <thread>
#include "encryptor.h"

namespace fs = std::filesystem;

static void printUsage(const char* prog) {
    std::cout << "\nFile Encryptor — AES-256-CBC with PBKDF2 key derivation\n"
              << "Author: Farrakhan Muhammad\n\n"
              << "Usage:\n"
              << "  " << prog << " encrypt <input> <output.enc> <password>\n"
              << "  " << prog << " decrypt <input.enc> <output> <password>\n"
              << "  " << prog << " bench                              (run benchmark)\n\n"
              << "Examples:\n"
              << "  " << prog << " encrypt secret.pdf secret.pdf.enc mypassword\n"
              << "  " << prog << " decrypt secret.pdf.enc secret.pdf mypassword\n\n";
}

static void printResult(const EncryptResult& r, bool isEncrypt) {
    std::string op = isEncrypt ? "Encrypted" : "Decrypted";
    if (r.success) {
        double kb = r.bytesProcessed / 1024.0;
        double throughput = (kb / 1024.0) / (r.elapsedMs / 1000.0);
        std::cout << "✓ " << op << ": " << r.inputFile << " → " << r.outputFile << "\n"
                  << "  Size: " << std::fixed << std::setprecision(2) << kb << " KB"
                  << " | Time: " << r.elapsedMs << " ms"
                  << " | Throughput: " << throughput << " MB/s\n";
    } else {
        std::cout << "✗ Failed: " << r.inputFile << "\n"
                  << "  Error: " << r.error << "\n";
    }
}

static void runBenchmark() {
    std::cout << "\n=== Benchmark: AES-256-CBC Encryption ===\n\n";

    FileEncryptor enc(std::thread::hardware_concurrency());
    std::cout << "Thread pool size: " << enc.threadCount() << " threads\n\n";

    // Generate test files of various sizes
    std::vector<std::pair<size_t, std::string>> tests = {
        {1024,          "1 KB"},
        {64*1024,       "64 KB"},
        {1024*1024,     "1 MB"},
        {10*1024*1024,  "10 MB"},
    };

    const std::string password = "benchmark-password-2025";

    for (auto& [size, label] : tests) {
        // Create test file
        std::string inFile  = "/tmp/bench_in_"  + std::to_string(size) + ".bin";
        std::string encFile = "/tmp/bench_enc_" + std::to_string(size) + ".enc";
        std::string decFile = "/tmp/bench_dec_" + std::to_string(size) + ".bin";

        // Write random data
        {
            auto data = crypto::randomBytes(size);
            std::ofstream f(inFile, std::ios::binary);
            f.write(reinterpret_cast<char*>(data.data()), data.size());
        }

        auto er = enc.encryptFile(inFile, encFile, password);
        auto dr = enc.decryptFile(encFile, decFile, password);

        double encMB = (size / 1024.0 / 1024.0) / (er.elapsedMs / 1000.0);
        double decMB = (size / 1024.0 / 1024.0) / (dr.elapsedMs / 1000.0);

        std::cout << std::setw(8) << label
                  << "  | Encrypt: " << std::setw(8) << std::fixed << std::setprecision(2)
                  << er.elapsedMs << " ms (" << encMB << " MB/s)"
                  << "  | Decrypt: " << std::setw(8) << dr.elapsedMs
                  << " ms (" << decMB << " MB/s)\n";

        // Cleanup
        fs::remove(inFile); fs::remove(encFile); fs::remove(decFile);
    }

    // Concurrent benchmark — 8 files at once
    std::cout << "\n--- Concurrent: 8 x 1MB files ---\n";
    std::vector<std::pair<std::string,std::string>> pairs;
    for (int i = 0; i < 8; i++) {
        std::string inf = "/tmp/conc_in_"  + std::to_string(i) + ".bin";
        std::string outf= "/tmp/conc_enc_" + std::to_string(i) + ".enc";
        auto data = crypto::randomBytes(1024*1024);
        std::ofstream f(inf, std::ios::binary);
        f.write(reinterpret_cast<char*>(data.data()), data.size());
        pairs.push_back({inf, outf});
    }

    auto t0 = std::chrono::high_resolution_clock::now();
    auto results = enc.encryptFiles(pairs, password);
    auto t1 = std::chrono::high_resolution_clock::now();
    double totalMs = std::chrono::duration<double,std::milli>(t1-t0).count();
    double totalMB = 8.0;
    std::cout << "8 files (8 MB total) encrypted in " << totalMs << " ms"
              << " → " << (totalMB / (totalMs/1000.0)) << " MB/s aggregate\n";

    for (auto& r : results) {
        fs::remove(r.inputFile);
        fs::remove(r.outputFile);
    }
    std::cout << "\n";
}

int main(int argc, char* argv[]) {
    if (argc < 2) { printUsage(argv[0]); return 1; }

    std::string cmd = argv[1];

    if (cmd == "bench") {
        runBenchmark();
        return 0;
    }

    if (argc < 5) { printUsage(argv[0]); return 1; }

    std::string input    = argv[2];
    std::string output   = argv[3];
    std::string password = argv[4];

    FileEncryptor enc;

    if (cmd == "encrypt") {
        auto r = enc.encryptFile(input, output, password);
        printResult(r, true);
        return r.success ? 0 : 1;
    } else if (cmd == "decrypt") {
        auto r = enc.decryptFile(input, output, password);
        printResult(r, false);
        return r.success ? 0 : 1;
    } else {
        std::cerr << "Unknown command: " << cmd << "\n";
        printUsage(argv[0]);
        return 1;
    }
}
