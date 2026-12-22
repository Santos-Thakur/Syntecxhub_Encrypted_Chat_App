"""End-to-end test: server + two clients exchanging encrypted messages.

Run with:  python -m pytest tests/ -v     (or simply python tests/test_chat.py)
"""

import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crypto_utils import (  # noqa: E402
    DecryptionError,
    decrypt_message,
    encrypt_message,
    generate_key,
    recv_frame,
    send_frame,
)
from server import ChatServer  # noqa: E402


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_encrypt_decrypt_roundtrip_and_nonce_uniqueness():
    key = generate_key()
    first = encrypt_message(key, "hello")
    second = encrypt_message(key, "hello")
    assert first != second  # fresh random nonce per message
    assert decrypt_message(key, first) == "hello"
    assert decrypt_message(key, second) == "hello"


def test_tampered_ciphertext_is_rejected():
    key = generate_key()
    payload = bytearray(encrypt_message(key, "secret"))
    payload[-1] ^= 0x01
    try:
        decrypt_message(key, bytes(payload))
    except DecryptionError:
        pass
    else:
        raise AssertionError("tampered ciphertext must not decrypt")


def test_two_clients_exchange_encrypted_messages(tmp_path=None):
    key = generate_key()
    port = _free_port()
    log_file = os.path.join(str(tmp_path) if tmp_path else "/tmp", "test-chat.log")
    if os.path.exists(log_file):
        os.remove(log_file)

    server = ChatServer("127.0.0.1", port, log_file=log_file)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(0.3)

    alice = socket.create_connection(("127.0.0.1", port))
    bob = socket.create_connection(("127.0.0.1", port))
    try:
        send_frame(alice, b"Alice")
        send_frame(bob, b"Bob")
        time.sleep(0.2)

        # Alice -> Bob
        send_frame(alice, encrypt_message(key, "Alice: hello Bob"))
        received = recv_frame(bob)
        assert received is not None
        assert b"hello Bob" not in received  # ciphertext on the wire
        assert decrypt_message(key, received) == "Alice: hello Bob"

        # Bob -> Alice
        send_frame(bob, encrypt_message(key, "Bob: hi Alice"))
        received = recv_frame(alice)
        assert decrypt_message(key, received) == "Bob: hi Alice"
    finally:
        alice.close()
        bob.close()

    time.sleep(0.2)
    with open(log_file, encoding="utf-8") as fh:
        log = fh.read()
    assert "hello Bob" not in log and "hi Alice" not in log  # no plaintext logged
    assert "ciphertext_b64=" in log


if __name__ == "__main__":
    test_encrypt_decrypt_roundtrip_and_nonce_uniqueness()
    test_tampered_ciphertext_is_rejected()
    test_two_clients_exchange_encrypted_messages()
    print("All tests passed.")
