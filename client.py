"""Interactive client for the Encrypted Chat App.

Every message is encrypted locally with AES-256-GCM (fresh random nonce
per message) before it is sent over the TCP socket; incoming ciphertext
is decrypted locally. The pre-shared key comes from the CHAT_KEY
environment variable or a local key file (default ``chat.key``) and is
never transmitted.

Usage:
    python client.py --name Santos --host 127.0.0.1 --port 5555
    Type a message and press Enter. Type /quit to leave.
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading

from crypto_utils import (
    DEFAULT_KEY_FILE,
    DecryptionError,
    decrypt_message,
    encrypt_message,
    load_key,
    recv_frame,
    send_frame,
)


class ChatClient:
    def __init__(self, host: str, port: int, name: str, key: bytes):
        self.host = host
        self.port = port
        self.name = name
        self.key = key
        self.sock: socket.socket | None = None
        self._running = threading.Event()

    def connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port))
        send_frame(self.sock, self.name.encode("utf-8"))  # display name
        self._running.set()

    def send_message(self, text: str) -> None:
        """Encrypt ``<name>: <text>`` and send it to the server."""
        assert self.sock is not None
        payload = encrypt_message(self.key, f"{self.name}: {text}")
        send_frame(self.sock, payload)

    def _receive_loop(self) -> None:
        assert self.sock is not None
        while self._running.is_set():
            try:
                payload = recv_frame(self.sock)
            except (OSError, ValueError):
                break
            if payload is None:
                break
            try:
                print(f"\r{decrypt_message(self.key, payload)}\n> ", end="", flush=True)
            except DecryptionError as exc:
                print(f"\r[unreadable message: {exc}]\n> ", end="", flush=True)
        if self._running.is_set():
            print("\r[connection closed by server]", flush=True)
        self._running.clear()

    def run_interactive(self) -> None:
        self.connect()
        receiver = threading.Thread(target=self._receive_loop, daemon=True)
        receiver.start()
        print(f"Connected as {self.name}. Type /quit to leave.")
        try:
            while self._running.is_set():
                text = input("> ").strip()
                if not text:
                    continue
                if text == "/quit":
                    break
                self.send_message(text)
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            self.close()

    def close(self) -> None:
        self._running.clear()
        if self.sock is not None:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()
            self.sock = None


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypted chat client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--name", required=True, help="your display name")
    parser.add_argument("--key-file", default=DEFAULT_KEY_FILE)
    args = parser.parse_args()

    try:
        key = load_key(args.key_file)
    except (OSError, ValueError) as exc:
        sys.exit(
            f"Could not load the pre-shared key ({exc}).\n"
            "Generate one with `python server.py --generate-key`, copy "
            f"{args.key_file} to each participant securely, or set the "
            "CHAT_KEY environment variable."
        )

    client = ChatClient(args.host, args.port, args.name, key)
    try:
        client.run_interactive()
    except OSError as exc:
        sys.exit(f"Connection failed: {exc}")


if __name__ == "__main__":
    main()
