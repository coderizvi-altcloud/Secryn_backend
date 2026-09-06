"""
AES-256-GCM encryption service.

Two encryption modes:

1. USER-ENCRYPTED (API keys):
   - User supplies a passphrase from the frontend.
   - A random 16-byte salt is generated per record and stored in the DB.
   - PBKDF2(passphrase, salt) → 256-bit AES key.
   - AES-256-GCM encrypts the plaintext → (ciphertext, nonce, auth_tag).
   - Only ciphertext + nonce + auth_tag + salt are stored.
   - The passphrase is NEVER stored — zero-knowledge.
   - Decryption: same passphrase + same salt → same key → decrypt.

2. SERVER-ENCRYPTED (MFA secrets):
   - The server generates the secret (e.g. TOTP secret).
   - A dedicated 32-byte key is derived from SECRET_KEY with a fixed context.
   - AES-256-GCM encrypts the secret → (ciphertext, nonce, auth_tag).
   - The server can decrypt autonomously (needed for TOTP verification).
   - If SECRET_KEY leaks, all server-encrypted data is compromised
     (expected — it is the master secret).

All PBKDF2 + encrypt/decrypt calls run in a thread executor via
asyncio.to_thread to avoid blocking the event loop.
"""

import asyncio
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import settings

# ─── Constants ─────────────────────────────────────────────────────────────────

PBKDF2_ITERATIONS = 600_000  # OWASP 2024 recommendation for PBKDF2-HMAC-SHA256
NONCE_LENGTH = 12            # 96 bits — standard for AES-GCM
AUTH_TAG_LENGTH = 16         # 128 bits — GCM default
KDF_SALT_LENGTH = 16         # 128 bits — per-record random salt for PBKDF2


# ─── Server-side key (for MFA secrets) ─────────────────────────────────────────


def _server_encryption_key() -> bytes:
    """
    Derive a dedicated 32-byte AES key from SECRET_KEY for server-side encryption.

    Uses a distinct context string ("mfa-secret-encryption") to avoid key
    reuse with the PBKDF2 application salt. Computed once per process.
    """
    return hashlib.pbkdf2_hmac(
        "sha256",
        settings.SECRET_KEY.encode(),
        b"mfa-secret-encryption-key-v1",
        iterations=10_000,
        dklen=32,
    )


_SERVER_KEY = _server_encryption_key()


# ─── Sync primitives (called inside to_thread) ────────────────────────────────


def _derive_key_sync(passphrase: str, salt: bytes) -> bytes:
    """PBKDF2 key derivation — runs synchronously, wrap in to_thread."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations=PBKDF2_ITERATIONS,
        dklen=32,
    )


def _encrypt_sync(plaintext: str, key: bytes) -> tuple[bytes, bytes, bytes]:
    """AES-256-GCM encrypt — runs synchronously, wrap in to_thread."""
    nonce = os.urandom(NONCE_LENGTH)
    aesgcm = AESGCM(key)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    ciphertext = ct_with_tag[:-AUTH_TAG_LENGTH]
    auth_tag = ct_with_tag[-AUTH_TAG_LENGTH:]
    return ciphertext, nonce, auth_tag


def _decrypt_sync(ciphertext: bytes, nonce: bytes, auth_tag: bytes, key: bytes) -> str:
    """AES-256-GCM decrypt — runs synchronously, wrap in to_thread."""
    aesgcm = AESGCM(key)
    ct_with_tag = ciphertext + auth_tag
    plaintext_bytes = aesgcm.decrypt(nonce, ct_with_tag, None)
    return plaintext_bytes.decode("utf-8")


# ─── User-encrypted API (passphrase + per-record salt) ─────────────────────────


def generate_kdf_salt() -> bytes:
    """Generate a cryptographically random 16-byte salt for PBKDF2."""
    return os.urandom(KDF_SALT_LENGTH)


async def encrypt(plaintext: str, passphrase: str, salt: bytes | None = None) -> tuple[bytes, bytes, bytes, bytes]:
    """
    Encrypt a plaintext string using AES-256-GCM with a user-supplied passphrase.

    Args:
        plaintext: The API key (or any secret) to encrypt.
        passphrase: The user-supplied passphrase for key derivation.
        salt: Optional pre-generated salt. If None, a new random salt is generated.

    Returns:
        (ciphertext, nonce, auth_tag, salt) — all raw bytes.
        Store all four values in the database; discard the plaintext.
    """
    if salt is None:
        salt = generate_kdf_salt()

    key = await asyncio.to_thread(_derive_key_sync, passphrase, salt)
    ciphertext, nonce, auth_tag = await asyncio.to_thread(_encrypt_sync, plaintext, key)
    return ciphertext, nonce, auth_tag, salt


async def decrypt(ciphertext: bytes, nonce: bytes, auth_tag: bytes, passphrase: str, salt: bytes) -> str:
    """
    Decrypt an AES-256-GCM ciphertext using the stored per-record salt.

    Args:
        ciphertext: The encrypted data from the database.
        nonce: The nonce used during encryption.
        auth_tag: The GCM authentication tag.
        passphrase: The user-supplied passphrase (must match the one used to encrypt).
        salt: The per-record salt stored alongside the ciphertext.

    Returns:
        The original plaintext string.

    Raises:
        cryptography.exceptions.InvalidTag: If the passphrase is wrong or data
            has been tampered with.
    """
    key = await asyncio.to_thread(_derive_key_sync, passphrase, salt)
    return await asyncio.to_thread(_decrypt_sync, ciphertext, nonce, auth_tag, key)


# ─── Server-encrypted API (MFA secrets) ────────────────────────────────────────


async def encrypt_server_side(plaintext: str) -> tuple[bytes, bytes, bytes]:
    """
    Encrypt a secret using the server-managed AES-256-GCM key.

    Used for MFA secrets — the server needs to decrypt these autonomously
    (to verify TOTP codes) without user involvement.

    Args:
        plaintext: The secret to encrypt (e.g. a TOTP secret).

    Returns:
        (ciphertext, nonce, auth_tag) — store all three; discard plaintext.
    """
    return await asyncio.to_thread(_encrypt_sync, plaintext, _SERVER_KEY)


async def decrypt_server_side(ciphertext: bytes, nonce: bytes, auth_tag: bytes) -> str:
    """
    Decrypt a server-encrypted secret.

    Args:
        ciphertext: The encrypted data from the database.
        nonce: The nonce used during encryption.
        auth_tag: The GCM authentication tag.

    Returns:
        The original plaintext secret.
    """
    return await asyncio.to_thread(_decrypt_sync, ciphertext, nonce, auth_tag, _SERVER_KEY)


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# Design decisions:
#
# 1. PBKDF2 with 600k iterations (OWASP 2024): balances security against
#    GPU/ASIC attacks with acceptable latency (~200ms on consumer hardware).
#
# 2. Per-record random salt: each API key record gets its own 16-byte salt,
#    stored in the DB. This means even two users with the same passphrase
#    produce different derived keys. The salt is not secret — it just
#    prevents cross-user rainbow tables.
#
# 3. Server-side key for MFA: derived from SECRET_KEY with a distinct context
#    string ("mfa-secret-encryption-key-v1") to avoid key reuse. The server
#    can decrypt MFA secrets autonomously (needed for TOTP verification).
#
# 4. 12-byte nonce (96 bits): NIST-recommended for AES-GCM. With random
#    nonces and a 64-bit block cipher, collision probability is negligible
#    up to ~2^32 encryptions per key.
#
# 5. All PBKDF2 + encrypt/decrypt calls run via asyncio.to_thread to avoid
#    blocking the event loop during concurrent requests.
#
# 6. The passphrase is NEVER stored — the server is zero-knowledge for
#    user-encrypted data. If the user loses their passphrase, the data
#    is irrecoverable.
#
# 7. `os.urandom` is used for nonce and salt generation (CSPRNG).
#
