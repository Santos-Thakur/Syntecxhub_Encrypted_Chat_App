"""Shared encryption and framing helpers for the Encrypted Chat App.

Design notes
------------
* Algorithm: AES-256-GCM (authenticated encryption). Every message is
  encrypted with a fresh, randomly generated 96-bit nonce, so identical
  plaintexts never produce identical ciphertexts and nonce reuse (which
  would be catastrophic for GCM) is avoided.
* Wire format of one encrypted message:  nonce (12 bytes) || ciphertext+tag
* Transport framing: a 4-byte big-endian length prefix followed by that
  many bytes of payload, so TCP stream boundaries are handled correctly.
* Key handling: a pre-shared 256-bit key. It is loaded from the
  ``CHAT_KEY`` environment variable (base64) if set, otherwise from a
  local key file (default ``chat.key``). ``--generate-key`` on the server
  creates a new key file with owner-only permissions. The key itself is
  never sent over the network.
"""

from __future__ import annotations

import base64
import os
import socket
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32          # 256-bit key
NONCE_SIZE = 12        # 96-bit nonce, the recommended size for GCM
MAX_FRAME_SIZE = 1_048_576  # refuse absurd frames (1 MiB) to limit abuse
DEFAULT_KEY_FILE = "chat.key"
ENV_KEY_VAR = "CHAT_KEY"


class DecryptionError(Exception):
    """Raised when a message cannot be decrypted/authenticated."""


def generate_key() -> bytes:
    """Return a fresh random 256-bit key."""
    return AESGCM.generate_key(bit_length=256)


def save_key_file(path: str = DEFAULT_KEY_FILE) -> bytes:
    """Generate a new key, write it base64-encoded to *path* (mode 0600)."""
    key = generate_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(base64.b64encode(key) + b"\n")
    return key


def load_key(path: str = DEFAULT_KEY_FILE) -> bytes:
    """Load the pre-shared key from the environment or a key file."""
    env_value = os.environ.get(ENV_KEY_VAR)
    if env_value:
        key = base64.b64decode(env_value.strip(), validate=True)
    else:
        with open(path, "rb") as fh:
            key = base64.b64decode(fh.read().strip(), validate=True)
    if len(key) != KEY_SIZE:
        raise ValueError(
            f"Key must be {KEY_SIZE} bytes (AES-256); got {len(key)} bytes."
        )
    return key


def encrypt_message(key: bytes, plaintext: str) -> bytes:
    """Encrypt *plaintext*; returns nonce || ciphertext (with GCM tag)."""
    nonce = os.urandom(NONCE_SIZE)  # fresh random nonce for every message
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce + ciphertext


def decrypt_message(key: bytes, payload: bytes) -> str:
    """Decrypt nonce || ciphertext. Raises DecryptionError on tampering."""
    if len(payload) <= NONCE_SIZE:
        raise DecryptionError("Payload too short to contain nonce + ciphertext.")
    nonce, ciphertext = payload[:NONCE_SIZE], payload[NONCE_SIZE:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise DecryptionError(
            "Authentication failed: wrong key or message was tampered with."
        ) from exc
    return plaintext.decode("utf-8")


# --------------------------------------------------------------------------
# Length-prefixed framing over a TCP stream
# --------------------------------------------------------------------------

def send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _recv_exactly(sock: socket.socket, count: int) -> bytes | None:
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            return None  # peer closed the connection
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket) -> bytes | None:
    """Read one frame. Returns None when the peer disconnects cleanly."""
    header = _recv_exactly(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME_SIZE:
        raise ValueError(f"Frame too large: {length} bytes.")
    return _recv_exactly(sock, length)
