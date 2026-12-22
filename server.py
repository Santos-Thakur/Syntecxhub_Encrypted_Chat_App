"""Threaded TCP chat server for the Encrypted Chat App.

The server is a relay: clients encrypt messages with a pre-shared
AES-256-GCM key before sending, and the server broadcasts the ciphertext
to every other connected client without ever decrypting it. It therefore
never sees plaintext. For auditing, it appends one line per event to a
log file containing only metadata (time, sender, size) and the base64
ciphertext -- never plaintext.

Usage:
    python server.py --generate-key        # create chat.key (share it securely)
    python server.py --host 0.0.0.0 --port 5555
"""

from __future__ import annotations

import argparse
import base64
import socket
import threading
from datetime import datetime, timezone

from crypto_utils import DEFAULT_KEY_FILE, recv_frame, save_key_file, send_frame

LOG_FILE = "chat.log"


class ChatServer:
    def __init__(self, host: str, port: int, log_file: str = LOG_FILE):
        self.host = host
        self.port = port
        self.log_file = log_file
        self._clients: dict[socket.socket, str] = {}
        self._lock = threading.Lock()
        self._log_lock = threading.Lock()

    # -- logging -----------------------------------------------------------
    def log(self, event: str, detail: str = "") -> None:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        line = f"{timestamp} [{event}] {detail}".rstrip()
        print(line, flush=True)
        with self._log_lock:
            with open(self.log_file, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    # -- client management -------------------------------------------------
    def _broadcast(self, payload: bytes, sender: socket.socket) -> None:
        with self._lock:
            recipients = [c for c in self._clients if c is not sender]
        for client in recipients:
            try:
                send_frame(client, payload)
            except OSError:
                self._drop(client)

    def _drop(self, client: socket.socket) -> None:
        with self._lock:
            name = self._clients.pop(client, None)
        try:
            client.close()
        except OSError:
            pass
        if name:
            self.log("LEAVE", f"{name} disconnected")

    def _handle_client(self, client: socket.socket, address) -> None:
        name = f"{address[0]}:{address[1]}"
        try:
            # First frame from a client is its display name (plaintext
            # metadata only -- message content stays encrypted).
            first = recv_frame(client)
            if first is None:
                return
            name = first.decode("utf-8", errors="replace")[:32] or name
            with self._lock:
                self._clients[client] = name
            self.log("JOIN", f"{name} connected from {address[0]}:{address[1]}")

            while True:
                payload = recv_frame(client)
                if payload is None:
                    break
                # Log metadata + ciphertext only; the server cannot and
                # does not decrypt message content.
                self.log(
                    "MSG",
                    f"from={name} bytes={len(payload)} "
                    f"ciphertext_b64={base64.b64encode(payload).decode()}",
                )
                self._broadcast(payload, sender=client)
        except (OSError, ValueError) as exc:
            self.log("ERROR", f"{name}: {exc}")
        finally:
            self._drop(client)

    # -- main loop ---------------------------------------------------------
    def serve_forever(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen()
            self.log("START", f"listening on {self.host}:{self.port}")
            while True:
                client, address = listener.accept()
                thread = threading.Thread(
                    target=self._handle_client,
                    args=(client, address),
                    daemon=True,
                )
                thread.start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypted chat server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--log-file", default=LOG_FILE)
    parser.add_argument(
        "--generate-key",
        action="store_true",
        help=f"generate a new pre-shared key into {DEFAULT_KEY_FILE} and exit",
    )
    args = parser.parse_args()

    if args.generate_key:
        save_key_file(DEFAULT_KEY_FILE)
        print(f"New AES-256 key written to {DEFAULT_KEY_FILE} (permissions 600).")
        print("Share it with chat participants over a secure channel only.")
        return

    ChatServer(args.host, args.port, args.log_file).serve_forever()


if __name__ == "__main__":
    main()
