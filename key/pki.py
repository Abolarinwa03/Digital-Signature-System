#!/usr/bin/env python3
"""
Digital Signature & Verification System (Mini PKI)
A Python-based public key infrastructure simulation.
"""

import argparse
import json
import os
import sys
import logging
import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


# ─── Logging Setup ───────────────────────────────────────────────────────────

LOG_PATH = Path("logs/pki.log")
LOG_PATH.parent.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.FileHandler(LOG_PATH),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("mini_pki")


# ─── Key Management ──────────────────────────────────────────────────────────

def generate_keypair(name: str, passphrase: str | None = None, key_dir: str = "keys"):
    """Generate an RSA-2048 key pair and save to disk."""
    key_dir = Path(key_dir)
    key_dir.mkdir(exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )

    # Encrypt private key if passphrase supplied
    encryption = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )

    priv_path = key_dir / f"{name}_private.pem"
    pub_path  = key_dir / f"{name}_public.pem"

    priv_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )
    )
    pub_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    log.info("Key pair generated for '%s' -> %s / %s", name, priv_path, pub_path)
    print(f"\n  Key pair saved:\n    Private: {priv_path}\n    Public:  {pub_path}")


def load_private_key(path: str, passphrase: str | None = None):
    data = Path(path).read_bytes()
    pw = passphrase.encode() if passphrase else None
    return serialization.load_pem_private_key(data, password=pw, backend=default_backend())


def load_public_key(path: str):
    data = Path(path).read_bytes()
    return serialization.load_pem_public_key(data, backend=default_backend())


# ─── Sign & Verify ────────────────────────────────────────────────────────────

def sign_message(private_key_path: str, message: str, out_path: str, passphrase: str | None = None):
    """Sign a message with the private key; write signature to file."""
    private_key = load_private_key(private_key_path, passphrase)
    sig = private_key.sign(
        message.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    Path(out_path).write_bytes(sig)
    log.info("Message signed. Signature written to %s", out_path)
    print(f"\n  Signature saved to: {out_path}")


def verify_signature(public_key_path: str, message: str, sig_path: str) -> bool:
    """Verify a signature against a message using the public key."""
    public_key = load_public_key(public_key_path)
    signature  = Path(sig_path).read_bytes()
    try:
        public_key.verify(
            signature,
            message.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        log.info("Signature VALID for message using key %s", public_key_path)
        print("\n  Signature is VALID — message is authentic and unaltered.")
        return True
    except InvalidSignature:
        log.warning("Signature INVALID for message using key %s", public_key_path)
        print("\n  Signature is INVALID — message may have been tampered with.")
        return False


# ─── Certificate Authority (Simulated PKI) ────────────────────────────────────

def issue_certificate(
    ca_private_key_path: str,
    subject_name: str,
    subject_pub_key_path: str,
    validity_days: int = 365,
    cert_dir: str = "certs",
    passphrase: str | None = None,
):
    """Issue a simple JSON certificate signed by the CA's private key."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(exist_ok=True)

    now     = datetime.datetime.utcnow()
    expires = now + datetime.timedelta(days=validity_days)

    subject_pub_pem = Path(subject_pub_key_path).read_text()

    cert_body = json.dumps(
        {
            "subject":    subject_name,
            "public_key": subject_pub_pem,
            "issued_at":  now.isoformat(),
            "expires_at": expires.isoformat(),
            "issuer":     "MiniPKI-CA",
        },
        indent=2,
    )

    ca_key = load_private_key(ca_private_key_path, passphrase)
    sig    = ca_key.sign(
        cert_body.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    cert = {"certificate": json.loads(cert_body), "signature": sig.hex()}
    cert_path = cert_dir / f"{subject_name}.cert.json"
    cert_path.write_text(json.dumps(cert, indent=2))

    log.info("Certificate issued for '%s', expires %s", subject_name, expires.date())
    print(f"\n  Certificate issued:\n    {cert_path}\n    Valid until: {expires.date()}")


def validate_certificate(cert_path: str, ca_pub_key_path: str) -> bool:
    """Validate a certificate's CA signature and check expiry."""
    cert      = json.loads(Path(cert_path).read_text())
    cert_body = json.dumps(cert["certificate"], indent=2)
    signature = bytes.fromhex(cert["signature"])

    # Expiry check
    expires_at = datetime.datetime.fromisoformat(cert["certificate"]["expires_at"])
    if datetime.datetime.utcnow() > expires_at:
        log.warning("Certificate %s has EXPIRED (expired %s)", cert_path, expires_at.date())
        print(f"\n  Certificate EXPIRED on {expires_at.date()}")
        return False

    # Signature check
    ca_pub = load_public_key(ca_pub_key_path)
    try:
        ca_pub.verify(
            signature,
            cert_body.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        subject = cert["certificate"]["subject"]
        log.info("Certificate for '%s' is VALID", subject)
        print(f"\n  Certificate is VALID\n    Subject: {subject}\n    Expires: {expires_at.date()}")
        return True
    except InvalidSignature:
        log.warning("Certificate %s has an INVALID CA signature", cert_path)
        print("\n  Certificate has an INVALID CA signature — possible forgery.")
        return False


# ─── CLI ─────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pki",
        description="Mini PKI — Digital Signature & Verification System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 1. Generate keys for CA and Alice
  python pki.py keygen --name ca
  python pki.py keygen --name alice --passphrase secret

  # 2. Sign a message
  python pki.py sign --key keys/alice_private.pem --message "Hello PKI" --out sig.bin

  # 3. Verify the signature
  python pki.py verify --key keys/alice_public.pem --message "Hello PKI" --sig sig.bin

  # 4. CA issues a certificate for Alice
  python pki.py issue-cert --ca-key keys/ca_private.pem --subject alice --pubkey keys/alice_public.pem

  # 5. Validate Alice's certificate
  python pki.py validate-cert --cert certs/alice.cert.json --ca-pubkey keys/ca_public.pem
        """,
    )
    sub = p.add_subparsers(dest="command", required=True)

    # keygen
    kg = sub.add_parser("keygen", help="Generate RSA key pair")
    kg.add_argument("--name",       required=True, help="Identity name (e.g. alice, ca)")
    kg.add_argument("--passphrase", default=None,  help="Encrypt private key with passphrase")
    kg.add_argument("--key-dir",    default="keys")

    # sign
    sg = sub.add_parser("sign", help="Sign a message with a private key")
    sg.add_argument("--key",        required=True, help="Path to private key (.pem)")
    sg.add_argument("--message",    required=True, help="Message string to sign")
    sg.add_argument("--out",        required=True, help="Output signature file path")
    sg.add_argument("--passphrase", default=None)

    # verify
    vr = sub.add_parser("verify", help="Verify a message signature")
    vr.add_argument("--key",     required=True, help="Path to public key (.pem)")
    vr.add_argument("--message", required=True, help="Original message string")
    vr.add_argument("--sig",     required=True, help="Signature file path")

    # issue-cert
    ic = sub.add_parser("issue-cert", help="CA issues a certificate for a subject")
    ic.add_argument("--ca-key",       required=True, help="CA private key path")
    ic.add_argument("--subject",      required=True, help="Subject name")
    ic.add_argument("--pubkey",       required=True, help="Subject public key path")
    ic.add_argument("--validity-days", type=int, default=365)
    ic.add_argument("--cert-dir",     default="certs")
    ic.add_argument("--passphrase",   default=None)

    # validate-cert
    vc = sub.add_parser("validate-cert", help="Validate a certificate against CA public key")
    vc.add_argument("--cert",      required=True, help="Certificate JSON file path")
    vc.add_argument("--ca-pubkey", required=True, help="CA public key path")

    return p


def main():
    parser = build_parser()
    args   = parser.parse_args()

    if args.command == "keygen":
        generate_keypair(args.name, args.passphrase, args.key_dir)

    elif args.command == "sign":
        sign_message(args.key, args.message, args.out, args.passphrase)

    elif args.command == "verify":
        ok = verify_signature(args.key, args.message, args.sig)
        sys.exit(0 if ok else 1)

    elif args.command == "issue-cert":
        issue_certificate(
            args.ca_key, args.subject, args.pubkey,
            args.validity_days, args.cert_dir, args.passphrase,
        )

    elif args.command == "validate-cert":
        ok = validate_certificate(args.cert, args.ca_pubkey)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()