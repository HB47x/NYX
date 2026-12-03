# Wire protocol

Protocol version: `VER = 1`. Bump `VER` in both `implant/src/imp.rs` and
`server/bcn_server.py` together, or nothing interoperates.

## Frame

All frames, both directions, are identical in shape:

| offset | size | field |
|--------|------|-------|
| 0      | 1    | version, must equal `VER` |
| 1      | 24   | XChaCha20-Poly1305 nonce, CSPRNG |
| 25     | n    | ciphertext + 16-byte tag |

Key derivation:

    session_key = HKDF-SHA256(ikm = psk, salt = agent_id, info = "bcn/v1", len = 32)

The agent id is bound as AAD on every seal and open, so a frame cannot be
replayed under a different agent id.

Plaintext layout:

| offset | size | field |
|--------|------|-------|
| 0      | 4    | sequence number, big-endian |
| 4      | n    | kind, ASCII |
| 4+n    | 1    | `0x00` |
| 5+n    | *    | payload |

## Kinds

| kind  | direction | meaning |
|-------|-----------|---------|
| `reg` | implant → server | first contact, carries no payload. Server replies with the tenant transport policy (`tls`, `dns`, `both`) |
| `cmd` | server → implant | command line, no trailing newline. A single space is a keepalive |
| `res` | implant → server | result. First payload byte `1` ok / `0` fail, then `\n`, then body |

## Sequence numbers

Each agent id has a monotonic counter. The implant keeps three independent
replay floors (`last: [u32; 3]`, one per transport) and discards any reply whose
sequence is not strictly greater. The server persists the counter in
`agents.seq` and bumps it on every reply, so a replayed server frame is dropped
by the implant even after a restart.

## TLS transport

    POST /api/v1/<kind> HTTP/1.1
    Host: <zone>
    User-Agent: <CFG ua>
    Content-Type: application/octet-stream
    Content-Length: <len>
    X-Request-Id: <agent id>
    Connection: close

Body is the frame. A `200` reply carries a frame in the body, chunked or with
`Content-Length`. Anything else is a hard fail.

Tenant selection is Host header first, then SNI, then a PSK trial against the
frame. Per-tenant certs are served via the SNI callback.

## DNS transport

The frame hex is split into 30-byte chunks (60 hex characters each), packed into
labels of `<chunk>.<agent>.<zone>`, and sent as TXT queries. Total name length is
capped at 250 octets, so `budget = 250 - len(agent) - len(zone) - 2`.

The reply drain uses the non-hex label `p` as a poll: each poll returns the next
1000 hex characters of the pending server frame. A poll never touches the
inbound assembly buffer. The server drops a partial inbound frame older than 90s,
and rejects assembly above `2 * MAX_BODY`.

## Sizes

| constant | value | note |
|----------|-------|------|
| `MAX_BODY` | 512 KiB | server-side body ceiling, also the report truncation point |
| `CHUNK` | 96 KiB | file read size, 192 KiB of hex on the wire |
| `DNS_CHUNK` | 30 | 60-char labels, inside the 63-octet limit |
| `DNS_POLL_MAX` | 1024 | polls per reply, covers `MAX_BODY` |
| `queue_cap` | per tenant | pending commands before `send` refuses |

## Patch slots

Three slots live in the image. `#[used]` plus a dedicated section keeps them
past LTO.

`.bnc` / `CFG_SLOT`, magic `BNCFG001`, 192 bytes:

| offset | size | field |
|--------|------|-------|
| 8      | 1    | enabled flag, `1` = parse this slot |
| 10     | 2    | port, little-endian u16 |
| 12     | 16   | marker, NUL-padded |
| 28     | 32   | four 8-byte drop-name stems |
| 60     | 4    | sleep base, little-endian u32 |
| 64     | 96   | User-Agent, NUL-padded |
| 160    | 12   | build id, hex |

`.bnd` / `KEY_SLOT`, magic `BNKEY001`, 41 bytes: 8 magic, 32 key, 1 variant
byte at offset 40, valid only when `<= 2`.

`.bnd` / `BLOB_SLOT`, magic `BNBLB001`, 128 bytes: 8 magic, 1 variant at offset
8, u16 little-endian length at 9, ciphertext from 11.

Blob plaintext is `len(psk) as u8 || psk || zone`. Variant selects the cipher:

| variant | forward | inverse |
|---------|---------|---------|
| 0 | `xor_stream` | `xor_stream` |
| 1 | `rc4` | `rc4` |
| 2 | `rot_add` | `rot_sub` |

The first magic match that also passes its length check wins, so a stale slot
earlier in the image is skipped rather than trusted.