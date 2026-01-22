# 🔐 NullSec CryptoCheck

<div align="center">

![Ada](https://img.shields.io/badge/Ada-2012-02599C?style=for-the-badge&logo=ada)
![SPARK](https://img.shields.io/badge/SPARK-Verifiable-orange?style=for-the-badge)
![Security](https://img.shields.io/badge/Security-Hardened-red?style=for-the-badge&logo=shield)
![License](https://img.shields.io/badge/License-Proprietary-purple?style=for-the-badge)

**Hardened Cryptographic Implementation Verifier**

*Formal verification capable with Design by Contract*

[Features](#features) • [Installation](#installation) • [Usage](#usage) • [Security](#security)

</div>

---

## 🎯 Overview

NullSec CryptoCheck is a hardened cryptographic implementation verifier written in Ada. It scans source code for weak cryptographic patterns, hardcoded keys, and other security vulnerabilities. Ada's strong typing and SPARK subset provide formal verification capabilities.

## ✨ Features

- **🔍 Crypto Analysis** - Detect weak cryptographic implementations
- **🔑 Key Detection** - Find hardcoded cryptographic keys
- **🎲 RNG Analysis** - Identify unsafe random number generators
- **📊 Entropy Check** - Measure data entropy for randomness
- **✅ Formal Proofs** - SPARK subset for verification

## 🛡️ Security Hardening

```
┌─────────────────────────────────────────────┐
│        NullSec CryptoCheck v2.0.0          │
├─────────────────────────────────────────────┤
│  ✓ Strong Static Typing (Range Types)      │
│  ✓ No Buffer Overflows (Bounded Types)     │
│  ✓ No Null Dereferences                    │
│  ✓ SPARK Formal Verification Ready         │
│  ✓ Design by Contract (Pre/Post)           │
│  ✓ Proven Runtime Error Absence            │
│  ✓ Overflow Checking Enabled               │
│  ✓ Stack Checking Enabled                  │
└─────────────────────────────────────────────┘
```

### Why Ada/SPARK?

| Feature | Benefit |
|---------|---------|
| **Strong typing** | Range constraints prevent overflows |
| **Bounded types** | No buffer overflows possible |
| **Design by Contract** | Pre/Post conditions for correctness |
| **SPARK subset** | Formal proofs of absence of runtime errors |
| **Overflow checking** | Runtime arithmetic safety |

## 📦 Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/bad-antics/nullsec-cryptocheck.git
cd nullsec-cryptocheck

# Create build directories
mkdir -p obj bin

# Build with gprbuild
gprbuild -P cryptocheck.gpr

# Or build manually with gnatmake
gnatmake -D obj -o bin/nullsec-cryptocheck src/cryptocheck.adb
```

### Requirements

- GNAT (GNU Ada) 12.0 or later
- gprbuild (recommended)

### Install GNAT

```bash
# Debian/Ubuntu
sudo apt install gnat gprbuild

# Fedora
sudo dnf install gcc-gnat gprbuild

# macOS (Homebrew)
brew install gnat gprbuild
```

## 🚀 Usage

```bash
# Scan a source file
./bin/nullsec-cryptocheck crypto.py

# Scan C/C++ code
./bin/nullsec-cryptocheck encryption.c

# Show help
./bin/nullsec-cryptocheck --help

# Show version
./bin/nullsec-cryptocheck --version
```

## 📊 Output Example

```
 ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗  ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗
██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝
██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║██║     ███████║█████╗  ██║     █████╔╝ 
██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ 
╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝╚██████╗██║  ██║███████╗╚██████╗██║  ██╗
 ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝
                   bad-antics • Cryptographic Verifier

[*] Scanning: crypto.py

[*] Scan Statistics
  Files Scanned:     1
  Lines Analyzed:    142
  Total Findings:    4
  Critical:          1
  High:              2
  Medium:            1

[*] Security Findings
  [CRITICAL] Line 45
    Potential hardcoded cryptographic key detected
    SECRET_KEY = "my_super_secret_key_12345"

  [HIGH] Line 23
    Weak cryptographic algorithm detected: MD5
    hash = hashlib.md5(data).hexdigest()

  [HIGH] Line 67
    Cryptographically unsafe random number generator
    iv = random.randint(0, 255)

[✗] Critical cryptographic vulnerabilities found!
```

## 🔒 Detection Categories

| Category | Severity | Description |
|----------|----------|-------------|
| **Hardcoded Key** | Critical | Cryptographic keys in source code |
| **Weak Algorithm** | High | MD5, SHA1, DES, RC4, ECB mode |
| **Unsafe Random** | High | Non-cryptographic RNGs |
| **Predictable IV** | High | Static or predictable IVs/nonces |
| **Weak Entropy** | Medium | Low entropy in crypto material |

### Detected Patterns

**Weak Algorithms:**
- MD5, SHA1 (hash functions)
- DES, RC4 (encryption)
- ECB mode
- PKCS1 v1 padding

**Hardcoded Keys:**
- `secret_key`, `api_key`, `password`
- `private_key`, `SECRET_KEY`

**Unsafe Random:**
- `rand()`, `random()`
- `Math.random`, `Random()`
- `srand(time(...))`

## 🔧 Build Options

```bash
# Standard build
gprbuild -P cryptocheck.gpr

# Debug build
gprbuild -P cryptocheck.gpr -XBUILD=debug

# Release build with optimizations
gprbuild -P cryptocheck.gpr -XBUILD=release

# Run SPARK verification (if SPARK Pro available)
gnatprove -P cryptocheck.gpr
```

## 📜 License

NullSec Proprietary License - See LICENSE file for details.

## 👤 Author

**bad-antics**
- GitHub: [@bad-antics](https://github.com/bad-antics)
- Website: [bad-antics.github.io](https://bad-antics.github.io)
- Discord: [discord.gg/killers](https://discord.gg/killers)

---

<div align="center">

**Part of the NullSec Security Framework**

*"Formally verified security through Ada/SPARK"*

</div>
