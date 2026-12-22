# Encrypted Chat App

A client/server chat application where every message is encrypted with
**AES-256-GCM** before it leaves the sender's machine. The server is a
blind relay: it broadcasts ciphertext to the other connected clients and
never sees plaintext.

Built by **Santosh Thakur** ([@Santos-Thakur](https://github.com/Santos-Thakur))
as **Week 2, Project 1** of the Syntecxhub Cybersecurity Virtual Training
& Internship.

## Features

- **AES-256-GCM authenticated encryption** — confidentiality plus
  tamper detection (a modified message fails authentication and is
  rejected, never displayed).
- **Fresh random 96-bit nonce (IV) per message** — identical messages
  produce different ciphertexts; nonce reuse, which would break GCM
  security, is avoided by construction.
- **TCP socket communication** with length-prefixed framing, so message
  boundaries survive TCP's byte-stream nature.
- **Multiple clients** — the server handles each connection on its own
  thread and broadcasts to everyone else.
- **Pre-shared key handling** — a 256-bit key generated once and shared
  out-of-band; loaded from the `CHAT_KEY` environment variable or a
  `chat.key` file (created with owner-only `600` permissions). The key
  is never sent over the network.
- **Message logging** — the server appends timestamped events to
  `chat.log` containing only metadata (time, sender, size) and the
  base64 ciphertext. Plaintext is never logged, because the server
  cannot decrypt it.

## How it works

```
Client A                                    Client B
   |  plaintext -> AES-256-GCM(key, nonce)      |
   |  frame = len || nonce || ciphertext+tag    |
   +--------------->  Server  ---------------->+
                     (relay + log                | decrypt + verify tag
                      ciphertext only)           v  plaintext shown
```

Wire format of one message: `nonce (12 bytes) || ciphertext || GCM tag`,
wrapped in a 4-byte big-endian length prefix.

## Requirements

- Python 3.10+
- `cryptography` library

```bash
pip install -r requirements.txt
```

## Usage

1. Generate the pre-shared key (once) and share `chat.key` with every
   participant over a secure channel:

   ```bash
   python server.py --generate-key
   ```

2. Start the server:

   ```bash
   python server.py --host 127.0.0.1 --port 5555
   ```

3. Connect clients (one terminal each, `chat.key` in the working
   directory or `CHAT_KEY` set):

   ```bash
   python client.py --name Santos
   python client.py --name Ankit
   ```

   Type a message and press Enter; `/quit` leaves the chat.

## Sample run

Client side (decrypted locally):

```
Ankit decrypted: Santos: Hello! This message is AES-256-GCM encrypted.
Santos decrypted: Ankit: Received and decrypted successfully.
```

What actually travelled over the socket was ciphertext, e.g.
`91d0cf5e68f99c82f28b4f8293a11a87395b94ec4b5be7f3bec1595432d472ec...`

Server log (`chat.log`) — metadata and ciphertext only, no plaintext:

```
2026-12-22T04:26:34+00:00 [START] listening on 127.0.0.1:5555
2026-12-22T04:26:36+00:00 [JOIN] Santos connected from 127.0.0.1:33192
2026-12-22T04:26:36+00:00 [MSG] from=Santos bytes=81 ciphertext_b64=kdDPXmj5nILyi0+Ck6EahzlblOxLW+fzvsFZVDLUcuz8TtQLqsLQE9X8Yf0KI4cmBJf8+36hpSbc+SL6J2MaSupAHBFUmGuWYa9tVtm2FyO7
2026-12-22T04:26:36+00:00 [LEAVE] Santos disconnected
```

## Tests

```bash
python tests/test_chat.py        # or: python -m pytest tests/ -v
```

Covers encrypt/decrypt round-trip, nonce uniqueness, tamper rejection,
and a live two-client exchange through the server verifying that neither
the wire traffic nor the log contains plaintext.

## Security notes & limitations

- **Pre-shared key**: everyone in the chat shares one key, so anyone
  holding it can read all messages and impersonate any display name.
  A production system would use per-user keys with an authenticated key
  exchange (e.g. X25519 + HKDF, as in the Signal protocol) to get
  forward secrecy and sender authentication.
- **Metadata is visible**: display names, message timing and sizes are
  not encrypted; only message content is.
- **Key distribution is out-of-band**: `chat.key` must reach participants
  over an already-secure channel. It is excluded from Git via
  `.gitignore` — never commit a real key.
- The server trusts clients to send well-formed frames; a 1 MiB frame
  cap limits abuse, but there is no rate limiting or authentication of
  connections.
