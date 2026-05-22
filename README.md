# Mini PKI - Digital Signature & Verification System
A Python-based Public Key Infrastructure (PKI) simulation demonstrating RSA key generation, SHA-256 message signing, signature verification, and simple certificate issuance / validation.

---

## Features

| Feature | Description |
|---|---|
| RSA-2048 Key Pairs | Generate encrypted or unencrypted key pairs |
| Message Signing | Sign arbitrary messages with PSS padding + SHA-256 |
| Signature Verification | Verify authenticity and integrity |
| Certificate Issuance | CA issues JSON certificates with expiry |
| Certificate Validation | Verify CA signature + expiry check |
| Audit Logging | All operations logged to `logs/pki.log` |

---

## Setup

```bash
pip install -r requirements.txt
```

---

## Usage

### 1. Generate key pairs

```bash
# Unencrypted (CA)
python pki.py keygen --name ca

# Encrypted private key (recommended for real identities)
python pki.py keygen --name alice --passphrase mysecret
```

### 2. Sign a message

```bash
python pki.py sign \
  --key keys/alice_private.pem \
  --message "Transfer $1000 to Bob" \
  --out alice.sig \
  --passphrase mysecret
```

### 3. Verify a signature

```bash
python pki.py verify \
  --key keys/alice_public.pem \
  --message "Transfer $1000 to Bob" \
  --sig alice.sig
```

### 4. Issue a certificate (CA → Subject)

```bash
python pki.py issue-cert \
  --ca-key keys/ca_private.pem \
  --subject alice \
  --pubkey keys/alice_public.pem \
  --validity-days 365
```

### 5. Validate a certificate

```bash
python pki.py validate-cert \
  --cert certs/alice.cert.json \
  --ca-pubkey keys/ca_public.pem
```

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---


## Concepts Demonstrated

- **RSA public-key cryptography** — asymmetric encryption for authentication
- **PSS signature scheme** — probabilistic, salt-based signing for security
- **SHA-256 hashing** — content digest before signing
- **PKI trust model** — CA as root of trust, certificate chain
- **Secure key storage** — optional AES-encrypted private keys (PKCS#8)
- **Expiry enforcement** — certificates rejected after validity period
