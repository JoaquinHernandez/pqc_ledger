#!/usr/bin/env python3
"""
pqc-ledger: Zero-dependency Crypto-Agile PQC Readiness Scanner &
Tamper-Evident Provenance Ledger (built for 2026 -> 2045).

Subcommands:
  - scan:    Scan source files, configs, and scripts for quantum-vulnerable
             cryptographic references (RSA, DSA, ECDSA, ECDH, DH, MD5, SHA-1, 3DES, RC4).
  - sign:    Append a file's SHA3-512 hash + optional HMAC-SHA512 seal to a
             hash-chained JSONL provenance ledger (tamper-evident across decades).
  - verify:  Verify the integrity of the entire hash chain AND optionally
             re-hash all referenced artifacts still on disk.

Note on Post-Quantum Security:
  Uses SHA3-512 (256-bit post-quantum collision/preimage margin against Grover's
  algorithm) and HMAC-SHA512 with a versioned, crypto-agile envelope designed to
  accept future ML-DSA / SLH-DSA signatures without breaking legacy records.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TOOL_NAME = "pqc-ledger"
TOOL_VERSION = "1.0.0"
ENVELOPE_SCHEMA = "pqc-ledger/v1"
HASH_ALG = "sha3_512"

SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".cpp", ".h",
    ".sh", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".json", ".toml", ".env",
}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

# (rule_id, severity, regex, message, migration_guidance)
PQC_RULES: List[Tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "PQC001",
        "high",
        re.compile(r"\b(RSA[-_ ]?(?:1024|2048|3072|4096)?|id_rsa|rsa\.generate_private_key)\b", re.IGNORECASE),
        "RSA asymmetric cryptography is vulnerable to Shor's algorithm (Harvest Now, Decrypt Later).",
        "Plan migration to ML-KEM (FIPS 203) for key exchange and ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) for signatures.",
    ),
    (
        "PQC002",
        "high",
        re.compile(r"\b(ECDSA|ECDH|secp256r1|prime256v1|secp384r1|Ed25519|X25519|id_ecdsa|id_ed25519)\b", re.IGNORECASE),
        "Elliptic-curve cryptography (ECC) is vulnerable to Shor's algorithm in the quantum era.",
        "Use hybrid key exchange (e.g., X25519MLKEM768) today and prepare for pure PQC migrations.",
    ),
    (
        "PQC003",
        "high",
        re.compile(r"\b(md5|sha1|sha-1|hashlib\.md5|hashlib\.sha1)\b", re.IGNORECASE),
        "Legacy broken hash function (MD5/SHA-1) detected.",
        "Replace with SHA-256/SHA-512 or SHA3-512 for long-term collision and preimage resistance.",
    ),
    (
        "PQC004",
        "medium",
        re.compile(r"\b(3DES|DES-EDE3|RC4|Blowfish|AES[-_ ]?128)\b", re.IGNORECASE),
        "Weak or reduced-margin symmetric cipher detected (AES-128 offers ~64-bit margin against Grover).",
        "Standardize on AES-256-GCM or ChaCha20-Poly1305 for 2045-horizon confidentiality.",
    ),
    (
        "PQC005",
        "medium",
        re.compile(r"\b(TLSv1(?:\.0|\.1)?|SSLv2|SSLv3)\b", re.IGNORECASE),
        "Deprecated TLS/SSL protocol version detected.",
        "Enforce TLSv1.3 with hybrid PQC key agreement where supported.",
    ),
]


@dataclass
class ScanFinding:
    rule_id: str
    severity: str
    file: str
    line: int
    snippet: str
    message: str
    migration: str


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def hash_file_sha3_512(path: Path) -> str:
    h = hashlib.sha3_512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_record_bytes(record: Dict) -> bytes:
    """Deterministic canonical JSON bytes excluding `record_hash` and `hmac_sha512`."""
    filtered = {k: v for k, v in record.items() if k not in ("record_hash", "hmac_sha512")}
    return json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_record_hash(record: Dict) -> str:
    return hashlib.sha3_512(canonical_record_bytes(record)).hexdigest()


def compute_hmac(record: Dict, key: str) -> str:
    return hmac.new(key.encode("utf-8"), canonical_record_bytes(record), hashlib.sha512).hexdigest()


def read_last_record_hash(ledger_path: Path) -> str:
    if not ledger_path.exists() or ledger_path.stat().st_size == 0:
        return "0" * 128  # Genesis anchor for SHA3-512
    last_line = ""
    with ledger_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                last_line = line.strip()
    if not last_line:
        return "0" * 128
    return json.loads(last_line)["record_hash"]


def append_to_ledger(
    artifact_path: Path,
    ledger_path: Path,
    actor: str = "human",
    note: str = "",
    hmac_key: Optional[str] = None,
) -> Dict:
    if not artifact_path.is_file():
        raise FileNotFoundError(f"Artifact not found: {artifact_path}")

    prev_hash = read_last_record_hash(ledger_path)
    artifact_hash = hash_file_sha3_512(artifact_path)

    record: Dict = {
        "schema": ENVELOPE_SCHEMA,
        "timestamp": _utc_now(),
        "actor": actor,
        "note": note,
        "artifact": str(artifact_path),
        "size_bytes": artifact_path.stat().st_size,
        "hash_alg": HASH_ALG,
        "artifact_hash": artifact_hash,
        "prev_record_hash": prev_hash,
        "pqc_signature_slot": {
            "alg": None,
            "sig_b64": None,
            "note": "Reserved for ML-DSA / SLH-DSA detached signature",
        },
    }
    record["record_hash"] = compute_record_hash(record)
    if hmac_key:
        record["hmac_sha512"] = compute_hmac(record, hmac_key)

    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")

    return record


def verify_ledger(
    ledger_path: Path,
    check_files: bool = False,
    hmac_key: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    if not ledger_path.is_file():
        return False, [f"Ledger not found: {ledger_path}"]

    expected_prev = "0" * 128
    count = 0

    with ledger_path.open("r", encoding="utf-8") as fh:
        for idx, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            count += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {idx}: invalid JSON ({exc}).")
                continue

            if rec.get("prev_record_hash") != expected_prev:
                errors.append(f"Line {idx}: chain broken (prev_record_hash mismatch).")

            actual_hash = rec.get("record_hash", "")
            recomputed = compute_record_hash(rec)
            if actual_hash != recomputed:
                errors.append(f"Line {idx}: record_hash tampered (expected {recomputed[:16]}..., got {actual_hash[:16]}...).")

            if hmac_key and "hmac_sha512" in rec:
                expected_hmac = compute_hmac(rec, hmac_key)
                if not hmac.compare_digest(rec["hmac_sha512"], expected_hmac):
                    errors.append(f"Line {idx}: HMAC-SHA512 verification failed.")

            if check_files:
                art = Path(rec.get("artifact", ""))
                if not art.is_file():
                    errors.append(f"Line {idx}: artifact missing on disk ({art}).")
                else:
                    disk_hash = hash_file_sha3_512(art)
                    if disk_hash != rec.get("artifact_hash"):
                        errors.append(f"Line {idx}: artifact modified on disk ({art}).")

            expected_prev = actual_hash

    if count == 0:
        return False, ["Ledger is empty."]
    return len(errors) == 0, errors


def scan_path(target: Path) -> List[ScanFinding]:
    findings: List[ScanFinding] = []
    files: List[Path] = []
    if target.is_file():
        files = [target]
    else:
        for root, dirs, filenames in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fn in sorted(filenames):
                p = Path(root) / fn
                if p.suffix.lower() in SCAN_EXTENSIONS:
                    files.append(p)

    for fpath in files:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, raw in enumerate(text.splitlines(), start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            for rule_id, severity, pattern, msg, mig in PQC_RULES:
                if pattern.search(stripped):
                    findings.append(
                        ScanFinding(
                            rule_id=rule_id,
                            severity=severity,
                            file=str(fpath),
                            line=lineno,
                            snippet=stripped[:120],
                            message=msg,
                            migration=mig,
                        )
                    )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Crypto-Agile PQC Readiness Scanner & Tamper-Evident Ledger")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan files/repos for quantum-vulnerable crypto")
    p_scan.add_argument("path", nargs="?", default=".", help="File or directory to scan")
    p_scan.add_argument("--format", choices=["text", "json"], default="text")
    p_scan.add_argument("--fail-on-high", action="store_true")

    p_sign = sub.add_parser("sign", help="Record an artifact's SHA3-512 digest into the hash-chained ledger")
    p_sign.add_argument("artifact", help="File to seal")
    p_sign.add_argument("--ledger", default="provenance.jsonl", help="Ledger JSONL path")
    p_sign.add_argument("--actor", default="human", help="Signer identity (human, ci, or agent ID)")
    p_sign.add_argument("--note", default="", help="Optional context note")
    p_sign.add_argument("--hmac-key-env", default="PQC_LEDGER_KEY", help="Env var holding optional HMAC-SHA512 key")

    p_verify = sub.add_parser("verify", help="Verify hash-chain integrity and optionally artifact files")
    p_verify.add_argument("--ledger", default="provenance.jsonl", help="Ledger JSONL path")
    p_verify.add_argument("--check-files", action="store_true", help="Re-hash every artifact referenced on disk")
    p_verify.add_argument("--hmac-key-env", default="PQC_LEDGER_KEY", help="Env var holding optional HMAC-SHA512 key")

    args = parser.parse_args()

    if args.cmd == "scan":
        findings = scan_path(Path(args.path))
        if args.format == "json":
            print(json.dumps([asdict(f) for f in findings], indent=2))
        elif not findings:
            print("OK: No quantum-vulnerable cryptographic patterns found.")
        else:
            for f in findings:
                print(f"[{f.severity.upper()}] {f.rule_id} {f.file}:{f.line} — {f.message}")
                print(f"  Snippet:   {f.snippet}")
                print(f"  Migration: {f.migration}")
            highs = sum(1 for f in findings if f.severity == "high")
            meds = sum(1 for f in findings if f.severity == "medium")
            print(f"\nSummary: {highs} high, {meds} medium.")
        if args.fail_on_high and any(f.severity == "high" for f in findings):
            return 1
        return 0

    if args.cmd == "sign":
        hmac_key = os.environ.get(args.hmac_key_env)
        rec = append_to_ledger(
            Path(args.artifact),
            Path(args.ledger),
            actor=args.actor,
            note=args.note,
            hmac_key=hmac_key,
        )
        print(f"SEALED: {rec['artifact']} -> sha3_512:{rec['artifact_hash'][:24]}... (ledger: {args.ledger})")
        return 0

    if args.cmd == "verify":
        hmac_key = os.environ.get(args.hmac_key_env)
        ok, errors = verify_ledger(Path(args.ledger), check_files=args.check_files, hmac_key=hmac_key)
        if ok:
            print(f"OK: Ledger '{args.ledger}' hash chain is intact.")
            return 0
        print("FAIL: Integrity verification failed:")
        for e in errors:
            print(f"  - {e}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
