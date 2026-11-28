"""Application-level encryption.

Envelope scheme, per user:

* A random 256-bit *vault key* (DEK) encrypts everything the user stores.
* The DEK is stored only *wrapped*: encrypted under a key-encryption key derived
  from the passphrase with Argon2id, and a second copy under a key derived from a
  one-time recovery code.  Changing the passphrase re-wraps the DEK; no document
  has to be re-encrypted.
* Encryption is XChaCha20-Poly1305 (libsodium AEAD) with a random 192-bit nonce.
  The associated data binds each ciphertext to its role ("index", "blob:<id>",
  ...), so files cannot be swapped around on disk without detection.

Blob layout:  b"FLG1" | nonce (24 bytes) | ciphertext+tag

Inbox (logged-out quick watermarks): each user also has an X25519 key pair. The public
half sits in users.json; the secret half is encrypted under the vault key. Anyone can
*add* a sealed entry for a user, but only an unlocked vault can read it.

Sealed layout: b"FLS1" | crypto_box_seal(ciphertext)
"""

from __future__ import annotations

import base64
import secrets
import unicodedata

from nacl import bindings, pwhash, utils
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox

MAGIC = b"FLG1"
SEALED_MAGIC = b"FLS1"
KEY_BYTES = bindings.crypto_aead_xchacha20poly1305_ietf_KEYBYTES  # 32
NONCE_BYTES = bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES  # 24
SALT_BYTES = pwhash.argon2id.SALTBYTES  # 16
_HEADER = len(MAGIC) + NONCE_BYTES


class DecryptionError(Exception):
    """Wrong key, wrong context, or tampered/corrupt ciphertext."""


def normalise_passphrase(passphrase: str) -> bytes:
    # NFKC so the same passphrase typed on a phone and a laptop derives the same key.
    return unicodedata.normalize("NFKC", passphrase).encode("utf-8")


def derive_key(secret: str, salt: bytes, ops: int, mem: int) -> bytearray:
    key = pwhash.argon2id.kdf(KEY_BYTES, normalise_passphrase(secret), salt, opslimit=ops, memlimit=mem)
    return bytearray(key)


def new_key() -> bytearray:
    return bytearray(utils.random(KEY_BYTES))


def new_salt() -> bytes:
    return utils.random(SALT_BYTES)


def encrypt(key: bytes | bytearray, plaintext: bytes, context: bytes) -> bytes:
    nonce = utils.random(NONCE_BYTES)
    ct = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, MAGIC + context, nonce, bytes(key))
    return MAGIC + nonce + ct


def decrypt(key: bytes | bytearray, blob: bytes, context: bytes) -> bytes:
    if len(blob) < _HEADER + 16 or not blob.startswith(MAGIC):
        raise DecryptionError("not a filigrane ciphertext")
    nonce = blob[len(MAGIC) : _HEADER]
    try:
        return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(blob[_HEADER:], MAGIC + context, nonce, bytes(key))
    except CryptoError as exc:
        raise DecryptionError("authentication failed") from exc


def new_box_keypair() -> tuple[bytes, bytearray]:
    """(public key, secret key) for the user's inbox."""
    sk = PrivateKey.generate()
    return bytes(sk.public_key), bytearray(bytes(sk))


def seal(public_key: bytes, plaintext: bytes) -> bytes:
    return SEALED_MAGIC + SealedBox(PublicKey(public_key)).encrypt(plaintext)


def unseal(secret_key: bytes | bytearray, blob: bytes) -> bytes:
    if not blob.startswith(SEALED_MAGIC):
        raise DecryptionError("not a sealed filigrane entry")
    try:
        return SealedBox(PrivateKey(bytes(secret_key))).decrypt(blob[len(SEALED_MAGIC):])
    except CryptoError as exc:
        raise DecryptionError("authentication failed") from exc


def wipe(buf: bytearray | None) -> None:
    """Best-effort zeroing.  Python may hold transient copies (bytes(key) above);
    this removes the long-lived one held by the session."""
    if buf is not None:
        buf[:] = b"\x00" * len(buf)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O/1/I/L


def new_recovery_code() -> str:
    """24 characters from a 31-symbol alphabet ≈ 119 bits, printed as 6 groups of 4."""
    chars = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(24))
    return "-".join(chars[i : i + 4] for i in range(0, 24, 4))


def normalise_recovery_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())
