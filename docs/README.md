# NullSec CryptoCheck Documentation

## Overview

NullSec CryptoCheck verifies cryptographic implementations for correctness and security. It tests TLS configurations, certificate chains, cipher suites, and identifies weak or deprecated cryptographic usage.

## Features

- **TLS Analysis** — Test server TLS configuration comprehensively
- **Certificate Validation** — Chain verification, expiry, key strength
- **Cipher Suite Audit** — Identify weak, deprecated, or insecure ciphers
- **Protocol Testing** — SSLv2/v3, TLS 1.0/1.1/1.2/1.3 support detection
- **Implementation Checks** — Test for known vulnerabilities (POODLE, BEAST, etc.)
- **Compliance** — Check against PCI-DSS, HIPAA, NIST crypto requirements

## Usage

```bash
# Full TLS scan
cryptocheck scan example.com

# Certificate chain analysis
cryptocheck cert example.com:443

# Cipher suite audit
cryptocheck ciphers example.com --format table

# Batch scan from file
cryptocheck scan --input domains.txt --output results.json
```

## Vulnerability Checks

| Vulnerability | Status |
|--------------|--------|
| Heartbleed (CVE-2014-0160) | ✅ Detected |
| POODLE (CVE-2014-3566) | ✅ Detected |
| BEAST (CVE-2011-3389) | ✅ Detected |
| FREAK (CVE-2015-0204) | ✅ Detected |
| Logjam (CVE-2015-4000) | ✅ Detected |
| ROBOT | ✅ Detected |
| Ticketbleed | ✅ Detected |
| CRIME/BREACH | ✅ Detected |
