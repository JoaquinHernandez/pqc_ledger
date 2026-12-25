import json
import tempfile
import unittest
from pathlib import Path

from pqc_ledger import append_to_ledger, scan_path, verify_ledger


class TestPqcLedger(unittest.TestCase):
    def test_scan_flags_quantum_vulnerable_crypto(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.py"
            p.write_text(
                "import hashlib\n"
                "h = hashlib.md5(b'data').hexdigest()\n"
                "key_type = 'RSA-2048'\n"
                "cipher = 'AES-128'\n",
                encoding="utf-8",
            )
            ids = {f.rule_id for f in scan_path(p)}
            self.assertIn("PQC001", ids)
            self.assertIn("PQC003", ids)
            self.assertIn("PQC004", ids)

    def test_ledger_sign_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp) / "release.txt"
            art.write_text("v1.0 binary payload", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"

            append_to_ledger(art, ledger, actor="ci-runner", note="initial release", hmac_key="secret-test-key")
            ok, errs = verify_ledger(ledger, check_files=True, hmac_key="secret-test-key")
            self.assertTrue(ok, msg=f"Unexpected errors: {errs}")

            # Tamper with artifact on disk -> verify must catch it
            art.write_text("tampered payload", encoding="utf-8")
            ok_after, errs_after = verify_ledger(ledger, check_files=True, hmac_key="secret-test-key")
            self.assertFalse(ok_after)
            self.assertTrue(any("modified on disk" in e for e in errs_after))

    def test_ledger_detects_chain_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp) / "a.txt"
            art.write_text("alpha", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            append_to_ledger(art, ledger, actor="human")
            append_to_ledger(art, ledger, actor="agent-01")

            lines = ledger.read_text(encoding="utf-8").splitlines()
            rec0 = json.loads(lines[0])
            rec0["note"] = "forged"
            lines[0] = json.dumps(rec0)
            ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok, errs = verify_ledger(ledger)
            self.assertFalse(ok)
            self.assertTrue(any("record_hash tampered" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
