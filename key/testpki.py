"""Unit tests for the Mini PKI system."""

import os
import sys
import json
import tempfile
import datetime
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from pki import (
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_message,
    verify_signature,
    issue_certificate,
    validate_certificate,
)


class TestKeyGeneration(unittest.TestCase):
    def test_generates_key_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            generate_keypair("test_user", key_dir=tmpdir)
            self.assertTrue(os.path.exists(f"{tmpdir}/test_user_private.pem"))
            self.assertTrue(os.path.exists(f"{tmpdir}/test_user_public.pem"))

    def test_encrypted_private_key(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            generate_keypair("secure_user", passphrase="s3cr3t", key_dir=tmpdir)
            # Should load successfully with correct passphrase
            key = load_private_key(f"{tmpdir}/secure_user_private.pem", passphrase="s3cr3t")
            self.assertIsNotNone(key)

    def test_wrong_passphrase_fails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            generate_keypair("locked", passphrase="correct", key_dir=tmpdir)
            from cryptography.exceptions import UnsupportedAlgorithm
            import cryptography
            with self.assertRaises(Exception):
                load_private_key(f"{tmpdir}/locked_private.pem", passphrase="wrong")


class TestSignAndVerify(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        generate_keypair("signer", key_dir=self.tmpdir)
        self.priv = f"{self.tmpdir}/signer_private.pem"
        self.pub  = f"{self.tmpdir}/signer_public.pem"
        self.sig  = f"{self.tmpdir}/sig.bin"

    def test_valid_signature(self):
        sign_message(self.priv, "Hello PKI", self.sig)
        result = verify_signature(self.pub, "Hello PKI", self.sig)
        self.assertTrue(result)

    def test_tampered_message_fails(self):
        sign_message(self.priv, "Original message", self.sig)
        result = verify_signature(self.pub, "Tampered message", self.sig)
        self.assertFalse(result)

    def test_wrong_key_fails(self):
        generate_keypair("other", key_dir=self.tmpdir)
        sign_message(self.priv, "Hello", self.sig)
        result = verify_signature(f"{self.tmpdir}/other_public.pem", "Hello", self.sig)
        self.assertFalse(result)


class TestCertificates(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.cert_dir = f"{self.tmpdir}/certs"
        generate_keypair("ca",    key_dir=self.tmpdir)
        generate_keypair("alice", key_dir=self.tmpdir)

    def test_issue_and_validate_cert(self):
        issue_certificate(
            f"{self.tmpdir}/ca_private.pem",
            "alice",
            f"{self.tmpdir}/alice_public.pem",
            validity_days=365,
            cert_dir=self.cert_dir,
        )
        result = validate_certificate(
            f"{self.cert_dir}/alice.cert.json",
            f"{self.tmpdir}/ca_public.pem",
        )
        self.assertTrue(result)

    def test_expired_cert_fails(self):
        issue_certificate(
            f"{self.tmpdir}/ca_private.pem",
            "expired_alice",
            f"{self.tmpdir}/alice_public.pem",
            validity_days=-1,   # already expired
            cert_dir=self.cert_dir,
        )
        result = validate_certificate(
            f"{self.cert_dir}/expired_alice.cert.json",
            f"{self.tmpdir}/ca_public.pem",
        )
        self.assertFalse(result)

    def test_tampered_cert_fails(self):
        issue_certificate(
            f"{self.tmpdir}/ca_private.pem",
            "tampered_alice",
            f"{self.tmpdir}/alice_public.pem",
            cert_dir=self.cert_dir,
        )
        cert_path = f"{self.cert_dir}/tampered_alice.cert.json"
        cert = json.loads(open(cert_path).read())
        cert["certificate"]["subject"] = "mallory"   # tamper!
        open(cert_path, "w").write(json.dumps(cert, indent=2))

        result = validate_certificate(cert_path, f"{self.tmpdir}/ca_public.pem")
        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)