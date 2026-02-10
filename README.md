# File Encryptor

A multithreaded file encryption tool built in C++17. Implements AES-256-CBC encryption with PBKDF2-SHA256 key derivation and a custom thread pool for concurrent multi-file processing.

## Overview

This tool encrypts and decrypts files using industry-standard AES-256-CBC. The encryption key is never stored — it is derived at runtime from a user-supplied password using PBKDF2 with a randomly generated salt. A custom thread pool enables concurrent encryption of multiple files simultaneously.

## Features

- **AES-256-CBC** — 256-bit key, 128-bit block, CBC mode with PKCS7 padding
- **PBKDF2-SHA256** — password-based key derivation with 100,000 iterations and random salt
- **Random IV + Salt** — unique per-file via OpenSSL RAND_bytes
- **Custom Thread Pool** — C++17 thread pool using `std::thread`, `std::mutex`, `std::condition_variable`, and `std::future`
- **Concurrent Processing** — encrypt/decrypt multiple files simultaneously
- **File Header** — custom binary header stores salt, IV, and original file size
- **CLI Interface** — encrypt, decrypt, and benchmark commands

## How It Works

```
Password + Random Salt → PBKDF2-SHA256 (100k iterations) → 256-bit AES Key
Plaintext + PKCS7 Padding + Random IV → AES-256-CBC → Ciphertext

File format (.enc):
┌─────────────────────────────────────┐
│ Magic: "FENC" (4 bytes)             │
│ Version (1 byte)                    │
│ Salt (16 bytes)                     │
│ IV (16 bytes)                       │
│ Original size (8 bytes)             │
├─────────────────────────────────────┤
│ AES-256-CBC Ciphertext              │
└─────────────────────────────────────┘
```

## Tech Stack

| Component | Technology |
|---|---|
| Language | C++17 |
| Encryption | AES-256-CBC (custom implementation) |
| Key Derivation | PBKDF2-SHA256 (OpenSSL) |
| Random Generation | OpenSSL RAND_bytes |
| Concurrency | Custom thread pool (`std::thread`, `std::future`) |
| Build System | Make |

## Project Structure

```
file-encryptor/
├── include/
│   ├── crypto.h       ← AES-256 class, PBKDF2, padding, random bytes
│   ├── threadpool.h   ← Template thread pool with std::future support
│   └── encryptor.h    ← FileEncryptor class with concurrent batch processing
├── src/
│   ├── crypto.cpp     ← AES S-box, key expansion, CBC mode, PKCS7
│   ├── threadpool.cpp ← Worker thread lifecycle management
│   ├── encryptor.cpp  ← File I/O, header read/write, task dispatch
│   └── main.cpp       ← CLI: encrypt, decrypt, benchmark
└── Makefile
```

## Build

```bash
# Install OpenSSL (macOS)
brew install openssl
export LDFLAGS="-L/opt/homebrew/opt/openssl/lib"
export CPPFLAGS="-I/opt/homebrew/opt/openssl/include"

# Install OpenSSL (Ubuntu/Debian)
sudo apt-get install libssl-dev

# Build
make

# Clean
make clean
```

## Usage

```bash
# Encrypt a file
./file-encryptor encrypt secret.pdf secret.pdf.enc mypassword

# Decrypt a file
./file-encryptor decrypt secret.pdf.enc secret.pdf mypassword

# Run benchmark
./file-encryptor bench
```

## Benchmark Results

```
   1 KB  | Encrypt:  ~58 ms   | Decrypt:  ~58 ms
  64 KB  | Encrypt:  ~73 ms   | Decrypt:  ~89 ms
   1 MB  | Encrypt: ~300 ms   | Decrypt: ~529 ms
  10 MB  | Encrypt: ~2.5 s    | Decrypt: ~4.9 s

Concurrent (8 x 1MB files): ~2.4 s total → 3.3 MB/s aggregate
```

## Security Notes

- The AES core (S-box, key expansion, CBC mode) is implemented from scratch following the NIST FIPS 197 specification
- PBKDF2 and random number generation use OpenSSL for production-grade security
- The encryption key is derived at runtime and never written to disk
- Each file gets a unique random salt and IV — encrypting the same file twice produces different ciphertext

## Author

Farrakhan Muhammad — [github.com/Farrakhanbm](https://github.com/Farrakhanbm)
