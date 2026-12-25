

# pqc-ledger

<img width="1344" height="756" alt="image" src="https://github.com/user-attachments/assets/1b5c009a-aec4-4a58-a4ef-ba667af7a87d" />


Zero-dependency Python 3.10+ crypto-agile **Post-Quantum Readiness Scanner & Tamper-Evident Provenance Ledger**—built for 2026 threats and designed to stay verifiable through 2045.

## Why This Matters for 2045
- **Harvest Now, Decrypt Later:** Classical RSA and ECC keys encrypted today can likely be decrypted once cryptographically relevant quantum computers arrive.
- **AI Provenance Decay:** Over the next two decades, logs, binaries, model weights, and security reports will increasingly need tamper-evident, hash-chained proof of who (human, CI, or AI agent) created them and when.
- **Crypto-Agility:** Uses **SHA3-512** (strong Grover margin) and an optional **HMAC-SHA512** seal inside a versioned `pqc-ledger/v1` envelope with a reserved `pqc_signature_slot` for ML-DSA / SLH-DSA detached signatures.

## Quick Start
```bash
# 1. Scan a repo for quantum-vulnerable crypto
python3 pqc_ledger.py scan . --fail-on high

# 2. Seal a release artifact, model weight, or incident report into the ledger
export PQC_LEDGER_KEY="your-long-random-secret"
python3 pqc_ledger.py sign ./release.tar.gz --ledger provenance.jsonl --actor "ci-build-42" --note "signed release"

# 3. Verify the entire hash chain and re-hash artifacts on disk
python3 pqc_ledger.py verify --ledger provenance.jsonl --check-files
