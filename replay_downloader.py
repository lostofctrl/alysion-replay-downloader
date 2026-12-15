#!/usr/bin/env python3
"""Alysion replay downloader: save your own match replays from the live game server.

Runs a small web UI on 127.0.0.1. You sign in once with your own game account, the tool
lists the matches the server returns for it, and downloads the replays you pick into one
.zip archive that the companion app can import.

Scope
-----
The server only hands a replay to the account that played the match: the request carries
your own role id and any other id is refused (error 1003). So there is no "download
anyone's replays" mode, and no way around signing in as the account that played them.
This tool does not register accounts and never asks for anyone else's credentials.

Security model
--------------
* The web UI binds to 127.0.0.1 and answers only an exact loopback Host header.
* State-changing requests need the exact Origin plus a per-launch CSRF token; nothing
  changes state over GET, and there is no third-party script, style or CORS wildcard.
* The password is used once, in memory, to obtain a session token. It is never written to
  disk, never logged, never put in a URL and never accepted as a command-line flag.
* The game socket is TLS-verified. Endpoints are handed out as bare IPs, so the
  certificate is checked against the officially signed game hostname rather than the IP.
  If verification fails, the tool stops; there is no insecure fallback.
* Archives are read in memory under explicit limits; unsafe paths, duplicates, unexpected
  members, encrypted entries and payloads that are not replays are rejected before any
  file is written.

Usage
-----
    python3 -m pip install -r requirements.txt
    python3 replay_downloader.py --proto /path/to/alysion.proto

Then open the URL it prints.

The .proto schema is NOT part of this repository: it is derived from the game client.
Point --proto at your own copy, or set ALYSION_PROTO.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ---------------------------------------------------------------- game transport constants
HTTP_BASE = "https://acc.digimonalysion.channel.or.jp/dcg/"
# Endpoints arrive as bare IPs. Their certificate is issued for this signed hostname, so
# the TLS identity check runs against it: chain *and* name stay verified.
TLS_SERVER_NAME = "acc.digimonalysion.channel.or.jp"
BUILD_VERSION = 1717
APP_VERSION = "1.0.0"
CLIENT_STORE_TYPE = "GOOGLE_PLAY"
PLATFORM_VISITOR = 0

PKG_HEAD_BYTES = 4
TYPE_REQ, TYPE_NOTIFY, TYPE_RESP, TYPE_PUSH = 0, 1, 2, 3
PKG_HANDSHAKE, PKG_HANDSHAKE_ACK, PKG_HEARTBEAT, PKG_DATA, PKG_KICK = 1, 2, 3, 4, 5

# ---------------------------------------------------------------- archive format constants
ARCHIVE_FORMAT = "alysion-replay-archive"
ARCHIVE_VERSION = 1
MANIFEST_NAME = "manifest.json"
REPLAY_DIR = "replays"
MAX_ENTRIES = 2000
MAX_ENTRY_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_REQUEST_BYTES = 64 * 1024
MAX_SCHEMA_BYTES = 2 * 1024 * 1024

MODES = {0: "Game", 1: "Match", 2: "Friend", 3: "Ranked", 4: "PvP", 5: "PvP", 6: "PvP event"}
FIGHT_RESULTS = {1: "win", 2: "loss", 3: "draw"}


class ProtocolError(RuntimeError):
    """The server answered with something this client will not trust."""


class AuthError(RuntimeError):
    """Sign-in failed. Nothing was registered."""


class ArchiveError(ValueError):
    """The archive is malformed, unsafe, or over a limit."""


# ---------------------------------------------------------------- protobuf schema (yours)
def load_types(proto_path):
    """Compile the .proto file at `proto_path`."""
    path = Path(proto_path)
    if not path.is_file():
        raise SystemExit("proto file not found: %s (pass --proto or set ALYSION_PROTO)" % path)
    return load_types_text(path.read_text(encoding="utf8"))


def load_types_text(text):
    """Compile .proto source into a descriptor pool, without protoc.

    The schema is derived from the game client and is not shipped here, so a binary asks
    for it once: --proto, ALYSION_PROTO, or the page's schema upload. A descriptor is inert
    data; nothing in the text is executed. The size is capped and a bad schema is an error,
    not a traceback.
    """
    from google.protobuf import descriptor_pb2, descriptor_pool

    if not isinstance(text, str) or not text.strip():
        raise ArchiveError("schema is empty")
    if len(text.encode("utf8")) > MAX_SCHEMA_BYTES:
        raise ArchiveError("schema is larger than %d bytes" % MAX_SCHEMA_BYTES)
    fdp = descriptor_pb2.FileDescriptorProto()
    fdp.name = "alysion.proto"
    fdp.package = "DcgProto"
    fdp.syntax = "proto3"

    scalar = {"int32": 5, "int64": 3, "uint32": 13, "uint64": 4, "bool": 8,
              "string": 9, "bytes": 12, "double": 1, "float": 2}
    for m in re.finditer(r"message (\w+) \{(.*?)\n\}", text, re.S):
        body = m.group(2)
        if "message " in body:
            raise SystemExit("proto has nested messages, which this loader does not handle: "
                             "%s" % m.group(1))
        msg = fdp.message_type.add()
        msg.name = m.group(1)
        for line in body.strip().splitlines():
            line = line.strip().rstrip(";").replace("=", " ").strip()
            if not line:
                continue
            repeated = line.startswith("repeated ")
            if repeated:
                line = line[len("repeated "):]
            ftype, fname, num = line.rsplit(None, 2)
            f = msg.field.add()
            f.name = fname
            f.number = int(num)
            f.label = (descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED if repeated
                       else descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL)
            if ftype in scalar:
                f.type = scalar[ftype]
            else:
                f.type = 11  # TYPE_MESSAGE
                f.type_name = ".DcgProto." + ftype

    pool = descriptor_pool.DescriptorPool()
    try:
        pool.Add(fdp)
    except Exception as e:  # noqa: BLE001 - any descriptor problem is a bad schema
        raise ArchiveError("schema does not compile: %s" % e) from e
    return pool


class Proto:
    """protobuf helpers bound to one message pool."""

    def __init__(self, pool):
        from google.protobuf import message_factory
        self._factory = message_factory
        self.pool = pool

    def cls(self, name):
        return self._factory.GetMessageClass(self.pool.FindMessageTypeByName("DcgProto." + name))

    def _fill(self, msg, obj):
        """Fill one message from a plain dict, recursing into sub-messages.

        Repeated fields are extended, never assigned: assigning to one raises.
        """
        for k, v in obj.items():
            if v is None:
                continue
            if isinstance(v, dict):
                self._fill(getattr(msg, k), v)
            elif isinstance(v, (list, tuple)):
                getattr(msg, k).extend(v)
            else:
                setattr(msg, k, v)

    def encode(self, name, obj):
        msg = self.cls(name)()
        self._fill(msg, obj)
        return msg.SerializeToString()

    def decode(self, name, raw):
        from google.protobuf import json_format
        msg = self.cls(name)()
        msg.ParseFromString(raw)
        return json_format.MessageToDict(msg, preserving_proto_field_name=True)

    def check_replay(self, payload_b64):
        """Validate one base64 replay payload -> (room id, {"mode", "replay_version", "seats"}).

        Raises ArchiveError when the text is not a usable replay, so nothing is ever
        written from a corrupt or wrong-shaped payload.
        """
        if not isinstance(payload_b64, str) or not payload_b64.strip():
            raise ArchiveError("empty replay payload")
        try:
            raw = base64.b64decode(payload_b64, validate=True)
        except (binascii.Error, ValueError) as e:
            raise ArchiveError("replay payload is not valid base64: %s" % e) from e
        if not raw:
            raise ArchiveError("replay payload decodes to nothing")
        if len(raw) > MAX_ENTRY_BYTES:
            raise ArchiveError("replay payload is larger than %d bytes" % MAX_ENTRY_BYTES)
        msg = self.cls("S_FightReplay")()
        try:
            msg.ParseFromString(raw)
        except Exception as e:  # noqa: BLE001
            raise ArchiveError("replay payload does not parse: %s" % e) from e
        try:
            room = int(msg.RoomIID or 0)
            bd = msg.BattleData
            a, b = bd.PlayerA, bd.PlayerB
            if not room or not (a.NickName or b.NickName or len(a.Deck) or len(b.Deck)):
                raise ArchiveError("payload is not a replay (no room or no players)")
            return room, {
                "mode": int(msg.RoomMode or 0),
                "replay_version": int(msg.Version or 0),
                "seats": {"A": {"id": str(a.PlayerId or ""), "name": a.NickName},
                          "B": {"id": str(b.PlayerId or ""), "name": b.NickName}},
                "action_player_id": str(bd.ActionPlayerId or ""),
            }
        except AttributeError as e:
            raise ArchiveError("payload is not a replay: %s" % e) from e


REQUIRED_MESSAGES = ("S_FightReplay", "Req_AccountLogin", "Req_GameAccountLogin",
                     "Req_GatewayEntry", "Req_ConnectorEntry", "Req_RoleLogin",
                     "Req_RoomRecordList", "Req_GetBattleReport")


def missing_messages(proto):
    """Message names this tool needs, that the loaded schema does not define."""
    missing = []
    for name in REQUIRED_MESSAGES:
        try:
            proto.pool.FindMessageTypeByName("DcgProto." + name)
        except Exception:  # noqa: BLE001 - absent message, whatever protobuf calls it
            missing.append(name)
    return missing


def ensure_ca_bundle():
    """Frozen builds (macOS, Windows) can start with no usable trust store.

    certifi ships one; point OpenSSL at it before any TLS context is created. This is what
    keeps verified TLS working in a bundle, instead of failing every connection.
    """
    try:
        import certifi
    except ImportError:
        return False
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.exists(paths.cafile):
        return True
    if not os.environ.get("SSL_CERT_FILE"):
        os.environ["SSL_CERT_FILE"] = certifi.where()
    return True


def default_out_dir():
    """Next to the executable when frozen: a double-clicked app has no sensible cwd."""
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve().parent / "replays")
    return "replays"


SELFTEST_SCHEMA = """
message T_Player {
  int64 PlayerId = 1;
  string NickName = 2;
  repeated int32 Deck = 3;
}
message T_Replay {
  int64 RoomIID = 1;
  int32 RoomMode = 2;
  T_Player PlayerA = 4;
}
"""


def selftest():
    """Prove a frozen bundle can do what the tool needs: protobuf, TLS, zip, JSON.

    Run with --selftest by the release job on every platform, so a build that silently
    lost a hidden import or a CA bundle fails there instead of on a player's machine.
    """
    import google.protobuf
    ok = True
    proto = Proto(load_types_text(SELFTEST_SCHEMA))
    raw = proto.encode("T_Replay", {"RoomIID": 123456789012345678, "RoomMode": 3,
                                    "PlayerA": {"PlayerId": 7, "NickName": "ok",
                                                "Deck": [1, 2]}})
    back = proto.decode("T_Replay", raw)
    if not (int(back["RoomIID"]) == 123456789012345678
            and back["PlayerA"]["NickName"] == "ok"
            and back["PlayerA"]["Deck"] == [1, 2]):
        ok = False
    print("protobuf round trip:", "ok" if ok else "FAILED")

    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(MANIFEST_NAME, "{}")
    zipped = zipfile.ZipFile(io.BytesIO(buf.getvalue())).read(MANIFEST_NAME) == b"{}"
    ok = ok and zipped
    print("zip round trip:", "ok" if zipped else "FAILED")

    certs = 0
    try:
        ensure_ca_bundle()
        certs = len(ssl.create_default_context().get_ca_certs())
    except Exception as e:  # noqa: BLE001
        print("tls trust store: FAILED (%s)" % e)
        ok = False
    print("tls trust store: %d certificates" % certs)
    if certs == 0 and ok:
        print("tls trust store: FAILED (no CA certificates, so no verified TLS)")
        ok = False

    print("python %s, protobuf %s, openssl %s" % (
        sys.version.split()[0], google.protobuf.__version__, ssl.OPENSSL_VERSION))
    print("selftest:", "ok" if ok else "FAILED")
    return 0 if ok else 1


# ---------------------------------------------------------------- websocket + framing
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def read_varint(buf, i):
    shift = 0
    val = 0
    while True:
        if i >= len(buf):
            raise ProtocolError("truncated varint")
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, i
        shift += 7
        if shift > 63:
            raise ProtocolError("varint too long")


def parse_package(data):
    """-> (package type, message bytes). Truncated packages are an error, not a slice."""
    if len(data) < PKG_HEAD_BYTES:
        raise ProtocolError("protocol package is shorter than its header")
    pkg_type = data[0]
    length = int.from_bytes(data[1:4], "big")
    if length > MAX_RESPONSE_BYTES:
        raise ProtocolError("protocol package claims %d bytes, over the limit" % length)
    if len(data) < PKG_HEAD_BYTES + length:
        raise ProtocolError("protocol package is truncated (%d of %d bytes)"
                            % (len(data) - PKG_HEAD_BYTES, length))
    return pkg_type, data[PKG_HEAD_BYTES:PKG_HEAD_BYTES + length]


def parse_message(payload):
    """-> (message type, route, request id, body).

    The request id is consumed exactly once, here; the body is returned intact.
    """
    if not payload:
        raise ProtocolError("empty protocol message")
    flag = payload[0]
    mtype = flag >> 1
    compress_route = flag & 1
    i = 1
    req_id = None
    if mtype in (TYPE_REQ, TYPE_RESP):
        req_id, i = read_varint(payload, i)
    route = None
    if mtype != TYPE_RESP:
        if compress_route:
            if i + 2 > len(payload):
                raise ProtocolError("truncated route code")
            route = struct.unpack_from(">H", payload, i)[0]
            i += 2
        else:
            if i >= len(payload):
                raise ProtocolError("truncated route name")
            n = payload[i]
            i += 1
            if i + n > len(payload):
                raise ProtocolError("truncated route name")
            route = payload[i:i + n].decode("utf8", "replace")
            i += n
    return mtype, route, req_id, payload[i:]


def code_package(pkg_type, msg):
    return bytes([pkg_type & 0xFF]) + struct.pack(">I", len(msg))[1:] + msg


def code_msg(req_id, mtype, route_code, proto_bytes):
    out = bytes([(mtype << 1) | 1])          # compressed route
    out += varint(req_id)
    out += struct.pack(">H", route_code)
    return out + proto_bytes


class WsClient:
    """Minimal RFC 6455 client: verified TLS, masked binary frames, no extensions."""

    def __init__(self, host, port, server_name=TLS_SERVER_NAME, path="/", timeout=20.0):
        self.host, self.port, self.path = host, int(port), path
        self.server_name = server_name
        self.timeout = timeout
        self.sock = None
        self.buf = b""

    def connect(self):
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            self.sock = ctx.wrap_socket(raw, server_hostname=self.server_name)
        except ssl.SSLError as e:
            raw.close()
            raise ProtocolError(
                "TLS verification failed for %s:%s (certificate checked against %s): %s"
                % (self.host, self.port, self.server_name, e)) from e

        key = base64.b64encode(os.urandom(16)).decode()
        req = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
               % (self.path, self.host, self.port, key))
        sock = self.sock
        if sock is None:
            raise ProtocolError("socket is not open")
        try:
            sock.sendall(req.encode())
            while b"\r\n\r\n" not in self.buf:
                self._fill()
            head, _, rest = self.buf.partition(b"\r\n\r\n")
            self.buf = rest
            lines = head.split(b"\r\n")
            if b" 101 " not in lines[0] + b" ":
                raise ProtocolError("websocket upgrade refused: %r" % lines[0][:120])
            accept = ""
            for line in lines[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"sec-websocket-accept":
                    accept = value.strip().decode()
            expected = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            if accept != expected:
                raise ProtocolError("websocket handshake was not acknowledged correctly")
        except Exception:
            self.close()
            raise

    def _fill(self):
        data = self.sock.recv(65536)
        if not data:
            raise ProtocolError("connection closed by the server")
        self.buf += data
        if len(self.buf) > MAX_RESPONSE_BYTES:
            raise ProtocolError("server response exceeded %d bytes" % MAX_RESPONSE_BYTES)

    def _send_frame(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        hdr = bytes([0x80 | opcode])
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(hdr + mask + body)

    def send(self, payload):
        self._send_frame(0x2, payload)

    def recv(self, timeout=None):
        """One complete binary message, reassembling continuation frames."""
        self.sock.settimeout(timeout or self.timeout)
        parts, opcode_of_parts = [], None
        while True:
            while len(self.buf) < 2:
                self._fill()
            b0, b1 = self.buf[0], self.buf[1]
            fin, opcode, masked, ln = b0 & 0x80, b0 & 0x0F, b1 & 0x80, b1 & 0x7F
            off = 2
            if ln == 126:
                while len(self.buf) < 4:
                    self._fill()
                ln = struct.unpack_from(">H", self.buf, 2)[0]
                off = 4
            elif ln == 127:
                while len(self.buf) < 10:
                    self._fill()
                ln = struct.unpack_from(">Q", self.buf, 2)[0]
                off = 10
            if ln > MAX_RESPONSE_BYTES:
                raise ProtocolError("frame of %d bytes is over the limit" % ln)
            if masked:
                while len(self.buf) < off + 4:
                    self._fill()
                mask = self.buf[off:off + 4]
                off += 4
            else:
                mask = None
            while len(self.buf) < off + ln:
                self._fill()
            payload = self.buf[off:off + ln]
            self.buf = self.buf[off + ln:]
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                self.close()
                raise ProtocolError("server closed the websocket")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2):
                opcode_of_parts = opcode
                parts = [payload]
            elif opcode == 0x0 and opcode_of_parts is not None:
                parts.append(payload)
            else:
                continue
            if fin:
                return b"".join(parts)

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass
        self.sock = None


def handshake(ws):
    """Exchange the route dictionary the server requires before any request."""
    ws.send(code_package(PKG_HANDSHAKE,
                         json.dumps({"sys": {"type": "js-websocket", "version": "0.0.1",
                                               "rsa": {}}, "user": {}}).encode()))
    pkg_type, payload = parse_package(ws.recv())
    if pkg_type != PKG_HANDSHAKE:
        raise ProtocolError("expected a handshake package, got %r" % pkg_type)
    try:
        routes = (json.loads(payload.decode()).get("sys") or {}).get("dict") or {}
    except (ValueError, UnicodeDecodeError) as e:
        raise ProtocolError("handshake route dictionary is not JSON: %s" % e) from e
    ws.send(code_package(PKG_HANDSHAKE_ACK, b""))
    return routes


class Session:
    """One request/response channel. Not safe for concurrent use; callers serialise."""

    def __init__(self, proto, ws, routes):
        self.proto, self.ws, self.routes = proto, ws, routes
        self.req_id = 0

    def request(self, route, msg_name, obj, resp_name, timeout=25):
        if route not in self.routes:
            raise ProtocolError("server did not offer the route %s" % route)
        self.req_id += 1
        rid = self.req_id
        body = self.proto.encode(msg_name, obj) if msg_name else b""
        self.ws.send(code_package(PKG_DATA, code_msg(rid, TYPE_REQ, self.routes[route], body)))
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("no response for %s" % route)
            pkg_type, payload = parse_package(self.ws.recv(timeout=left))
            if pkg_type == PKG_HANDSHAKE:
                self.ws.send(code_package(PKG_HANDSHAKE_ACK, b""))
                continue
            if pkg_type == PKG_HEARTBEAT:
                self.ws.send(code_package(PKG_HEARTBEAT, b""))
                continue
            if pkg_type == PKG_KICK:
                raise ProtocolError("the server closed the session (kicked)")
            if pkg_type != PKG_DATA:
                continue
            mtype, _route, got_id, rbody = parse_message(payload)
            if mtype != TYPE_RESP or got_id != rid:
                continue
            if not rbody:
                return {}
            return self.proto.decode(resp_name, rbody)

    def close(self):
        self.ws.close()


def http_post(proto, action, msg_name, obj, timeout=25):
    """POST a protobuf body to the official endpoint over verified HTTPS."""
    url = HTTP_BASE + action
    body = proto.encode(msg_name, obj) if msg_name else b""
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/x-protobuf",
        "Accept": "application/x-protobuf",
        "User-Agent": "alysion-replay-downloader/1.0",
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if r.status != 200:
            raise ProtocolError("%s answered HTTP %s" % (action, r.status))
        raw = r.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ProtocolError("%s answered with more than %d bytes" % (action, MAX_RESPONSE_BYTES))
    return proto.decode(msg_name.replace("Req_", "Resp_"), raw)


def split_hostport(value):
    """'1.2.3.4:3250' -> ('1.2.3.4', 3250). Anything else is refused."""
    host, sep, port = str(value or "").partition(":")
    if not sep or not host:
        raise ProtocolError("server endpoint is not host:port: %r" % value)
    if not re.fullmatch(r"[A-Za-z0-9.\-]+", host) and not re.fullmatch(r"\[[0-9A-Fa-f:]+\]", host):
        raise ProtocolError("server endpoint host is not a plain address: %r" % host)
    try:
        port_num = int(port)
    except ValueError:
        raise ProtocolError("server endpoint port is not a number: %r" % value) from None
    if not 0 < port_num < 65536:
        raise ProtocolError("server endpoint port is out of range: %r" % value)
    return host.strip("[]"), port_num


def connect_ws(proto, hostport, protocol="wss"):
    """Open a session to a game endpoint, refusing anything but verified TLS."""
    if (protocol or "wss").lower() != "wss":
        raise ProtocolError("refusing to send a session token over %r" % protocol)
    host, port = split_hostport(hostport)
    ws = WsClient(host, port)
    ws.connect()
    try:
        routes = handshake(ws)
    except Exception:
        ws.close()
        raise
    return Session(proto, ws, routes)


def sign_in(proto, user, password):
    """account/login -> gameaccount/login -> gateway -> connector -> role.login.

    Never registers: a failed sign-in raises AuthError and creates nothing.
    Returns (session, role). The session token stays in memory only.
    """
    r = http_post(proto, "account/login", "Req_AccountLogin", {"Name": user, "Pwd": password})
    if r.get("ErrorCode"):
        raise AuthError("sign-in failed (server error %s). Check the account name and "
                        "password; nothing was registered." % r.get("ErrorCode"))
    third_id = r.get("ThirdId")
    if not third_id:
        raise AuthError("sign-in returned no account id")

    r = http_post(proto, "gameaccount/login", "Req_GameAccountLogin", {
        "ThirdId": third_id, "Platform": PLATFORM_VISITOR, "ProductLine": 1,
        "ClientVersion": APP_VERSION, "AccountToken": "", "area": 0,
        "ClientStoreType": CLIENT_STORE_TYPE, "BuildVersion": BUILD_VERSION,
        "AppVersion": APP_VERSION, "AppCheckToken": "",
    })
    if r.get("ErrorCode"):
        raise AuthError("game account login failed (server error %s)" % r.get("ErrorCode"))
    servers = r.get("ServerList") or []
    if not servers:
        raise ProtocolError("the login response listed no servers")
    srv = next((s for s in servers if s.get("signToken")), None) \
        or next((s for s in servers if s.get("RoleInfo")), None) or servers[0]
    sign = r.get("signToken") or srv.get("signToken")
    token = r.get("TokenId") or sign
    if not sign:
        raise ProtocolError("the login response carried no session token")

    session = connect_ws(proto, srv.get("Ip"), srv.get("Protocol"))
    gateway = session.request("gateway.gateway.entry", "Req_GatewayEntry",
                              {"token": sign}, "Resp_GatewayEntry")
    if gateway.get("ErrorCode"):
        session.close()
        raise ProtocolError("gateway entry failed (server error %s)" % gateway.get("ErrorCode"))
    connector = gateway.get("ConnectorUrl")
    if not connector:
        session.close()
        raise ProtocolError("the gateway returned no connector address")
    session.close()
    session = connect_ws(proto, connector, "wss")
    entry = session.request("connector.connector.entry", "Req_ConnectorEntry",
                            {"token": token}, "Resp_ConnectorEntry")
    if entry.get("ErrorCode"):
        session.close()
        raise ProtocolError("connector entry failed (server error %s)" % entry.get("ErrorCode"))

    login = session.request("game.role.login", "Req_RoleLogin", {
        "Name": user, "platform": CLIENT_STORE_TYPE, "area": 0, "CharSet": 0, "Language": 1,
        "BirthDay": "", "PlatformUserID": third_id, "Country": "",
    }, "Resp_RoleLogin")
    if login.get("ErrorCode"):
        session.close()
        raise ProtocolError("role login failed (server error %s)" % login.get("ErrorCode"))
    role = ((login.get("Cmn") or {}).get("CommonUpdate") or {}).get("Role") or {}
    if not str(role.get("InstanceId") or "") or str(role.get("InstanceId")) == "0":
        session.close()
        raise ProtocolError("the role login returned no role id")
    return session, role


def list_records(session, role_id):
    """The matches the server returns for this role. Empty is normal for a fresh account."""
    r = session.request("game.room.recordlist", "Req_RoomRecordList",
                        {"RoleIID": int(role_id)}, "Resp_RoomRecordList")
    if r.get("ErrorCode"):
        raise ProtocolError("match history failed (server error %s)" % r.get("ErrorCode"))
    return [x for x in (r.get("RoomRecords") or []) if str(x.get("RoomIID") or "").isdigit()]


def fetch_replay(session, room, role_id):
    """One replay, as the base64 text the game itself returns."""
    r = session.request("game.role.battlereport", "Req_GetBattleReport",
                        {"iid": int(room), "playerId": int(role_id)}, "Resp_GetBattleReport")
    payload = r.get("BattleReport") or ""
    if r.get("ErrorCode") or not payload:
        raise ProtocolError("replay for room %s is unavailable (server error %s)"
                            % (room, r.get("ErrorCode") or "none returned"))
    return payload


def record_meta(record, role_id):
    """What this account's own history says about a match.

    The outcome is read from this role's PlayerResult, never from whichever entry happens
    to come first; an unknown outcome stays unknown instead of becoming a draw.
    """
    br = record.get("BattleResult") or {}
    results = br.get("PlayerResult") or []
    mine = next((p for p in results if str(p.get("PlayerIID")) == str(role_id)), None)
    fight = int((mine or {}).get("FightResult") or 0)
    return {
        "mode": int(record.get("RoomMode") or 0),
        "mode_name": MODES.get(int(record.get("RoomMode") or 0), ""),
        "replay_version": int(record.get("ReplayVersion") or 0),
        "result": FIGHT_RESULTS.get(fight, ""),
        "fight": fight,
        "rounds": int(br.get("TotalRound") or 0),
        "reason": int(br.get("Reason") or 0),
        "ended": int(br.get("EndTime") or 0),
        "players": [{"id": str(p.get("PlayerIID") or ""), "name": p.get("NickName") or ""}
                    for p in results],
    }


# ---------------------------------------------------------------- archive (ZIP) format
#  manifest.json            format/version, the account the archive belongs to, one entry
#                           per replay (room id as canonical ASCII decimal, result, seats)
#  replays/<room id>.dat    the replay payload as the game returns it (base64 text)
def build_manifest(entries, account=None):
    return {
        "format": ARCHIVE_FORMAT,
        "version": ARCHIVE_VERSION,
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "account": account or {},
        "count": len(entries),
        "entries": [{"room": str(e["room"]),
                     "file": "%s/%s.dat" % (REPLAY_DIR, e["room"]), **{
                         k: v for k, v in e.items() if k not in ("room", "payload")}}
                    for e in entries],
    }


def write_archive(path, entries, account=None):
    """Write the archive atomically, with the same limits the reader enforces."""
    entries = list(entries)
    if not entries:
        raise ArchiveError("refusing to write an archive with no replays")
    if len(entries) > MAX_ENTRIES:
        raise ArchiveError("too many entries (%d, limit %d)" % (len(entries), MAX_ENTRIES))
    total = 0
    for e in entries:
        room = str(e.get("room") or "")
        if not re.fullmatch(r"[0-9]{1,20}", room):
            raise ArchiveError("bad room id: %r" % room)
        payload = e.get("payload")
        if not isinstance(payload, str) or not payload.strip():
            raise ArchiveError("room %s has no payload" % room)
        size = len(payload.encode("utf8"))
        if size > MAX_ENTRY_BYTES:
            raise ArchiveError("room %s is larger than %d bytes" % (room, MAX_ENTRY_BYTES))
        total += size
    if total > MAX_TOTAL_BYTES:
        raise ArchiveError("archive would exceed %d bytes" % MAX_TOTAL_BYTES)

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".alysion-", suffix=".tmp")
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for e in entries:
                zf.writestr("%s/%s.dat" % (REPLAY_DIR, e["room"]), e["payload"])
            zf.writestr(MANIFEST_NAME, json.dumps(build_manifest(entries, account),
                                                  indent=1, ensure_ascii=False))
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def safe_member_name(name):
    """Reject member names that could escape the archive or collide with another."""
    if not isinstance(name, str) or not name:
        raise ArchiveError("empty member name")
    if "\\" in name or "\x00" in name:
        raise ArchiveError("member name has a backslash or NUL: %r" % name)
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise ArchiveError("member name is absolute: %r" % name)
    if posixpath.normpath(name) != name or name.startswith("../"):
        raise ArchiveError("member name is not normalised: %r" % name)
    return name


def read_archive(path, proto=None):
    """Read and validate an archive in memory -> (manifest, entries).

    Nothing is written anywhere. With `proto`, every payload must decode as a replay whose
    room id matches the file it came from; otherwise the payload is only checked as text.
    """
    path = Path(path)
    try:
        zf = zipfile.ZipFile(path, "r")
    except (OSError, zipfile.BadZipFile) as e:
        raise ArchiveError("not a readable zip: %s" % e) from e
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES + 1:
            raise ArchiveError("archive has %d members (limit %d)"
                               % (len(infos), MAX_ENTRIES + 1))
        total, seen, raw = 0, set(), {}
        for info in infos:
            name = safe_member_name(info.filename)
            if name in seen:
                raise ArchiveError("duplicate member %r" % name)
            seen.add(name)
            if info.flag_bits & 0x1:
                raise ArchiveError("member %r is encrypted" % name)
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ArchiveError("member %r is a symlink" % name)
            if info.is_dir():
                continue
            if info.file_size > MAX_ENTRY_BYTES:
                raise ArchiveError("member %r is larger than %d bytes"
                                   % (name, MAX_ENTRY_BYTES))
            with zf.open(info) as fh:
                data = fh.read(MAX_ENTRY_BYTES + 1)
            if len(data) > MAX_ENTRY_BYTES:
                raise ArchiveError("member %r expands past %d bytes" % (name, MAX_ENTRY_BYTES))
            total += len(data)
            if total > MAX_TOTAL_BYTES:
                raise ArchiveError("archive expands past %d bytes" % MAX_TOTAL_BYTES)
            raw[name] = data

        if MANIFEST_NAME not in raw:
            raise ArchiveError("archive has no %s" % MANIFEST_NAME)
        try:
            manifest = json.loads(raw[MANIFEST_NAME].decode("utf8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise ArchiveError("manifest is not JSON: %s" % e) from e
        if not isinstance(manifest, dict):
            raise ArchiveError("manifest is not an object")
        if manifest.get("format") != ARCHIVE_FORMAT:
            raise ArchiveError("not a %s archive (format %r)"
                               % (ARCHIVE_FORMAT, manifest.get("format")))
        if manifest.get("version") != ARCHIVE_VERSION:
            raise ArchiveError("archive version %r is not supported (this build reads %d)"
                               % (manifest.get("version"), ARCHIVE_VERSION))
        listed = manifest.get("entries")
        if not isinstance(listed, list):
            raise ArchiveError("manifest has no entries list")
        if len(listed) > MAX_ENTRIES:
            raise ArchiveError("manifest lists %d entries (limit %d)"
                               % (len(listed), MAX_ENTRIES))

        out, rooms = [], set()
        expected = {MANIFEST_NAME}
        for e in listed:
            if not isinstance(e, dict):
                raise ArchiveError("manifest entry is not an object")
            room = str(e.get("room") or "")
            if not re.fullmatch(r"[0-9]{1,20}", room):
                raise ArchiveError("manifest entry has a bad room id: %r" % room)
            if room in rooms:
                raise ArchiveError("manifest lists room %s twice" % room)
            rooms.add(room)
            name = safe_member_name(str(e.get("file") or ""))
            expected.add(name)
            if name != "%s/%s.dat" % (REPLAY_DIR, room):
                raise ArchiveError("manifest entry for room %s points at %r" % (room, name))
            if name not in raw:
                raise ArchiveError("archive is missing %r" % name)
            try:
                payload = raw[name].decode("utf8").strip()
            except UnicodeDecodeError as e:
                raise ArchiveError("replay for room %s is not text: %s" % (room, e)) from e
            if not payload:
                raise ArchiveError("replay for room %s is empty" % room)
            if proto is not None:
                found, info = proto.check_replay(payload)
                if str(found) != room:
                    raise ArchiveError("replay for room %s contains room %s" % (room, found))
                e = {**info, **e}
            out.append({**e, "room": room, "payload": payload})
        unexpected = set(raw) - expected
        if unexpected:
            raise ArchiveError("archive has members it does not declare: %s"
                               % ", ".join(sorted(unexpected)[:5]))
        return manifest, out


def digest_rooms(rooms):
    """Room ids as a validated, de-duplicated list of digit strings."""
    out = []
    for r in rooms or []:
        s = str(r)
        if not re.fullmatch(r"[0-9]{1,20}", s):
            raise ArchiveError("bad room id: %r" % s)
        out.append(s)
    return sorted(set(out))


# ---------------------------------------------------------------- local web UI
LOOPBACK = ("127.0.0.1", "localhost", "[::1]")
ARCHIVE_NAME_RE = re.compile(r"^alysion-replays-[A-Za-z0-9_-]{0,40}-\d{8}-\d{6}-[0-9a-f]{6}\.zip$")


def host_ok(host_header, port):
    """The Host header must name this server exactly: no DNS-rebinding names."""
    h = (host_header or "").strip().lower()
    return any(h == ("%s:%d" % (n, port)).lower() for n in LOOPBACK)


def origin_ok(origin, port):
    """A state-changing request must come from this exact origin, or from no browser."""
    if not origin:
        return True
    o = origin.strip().lower()
    return any(o == ("http://%s:%d" % (n, port)).lower() for n in LOOPBACK)


class State:
    """Everything the UI can see. No password and no token is ever stored here."""

    def __init__(self, out_dir, proto=None):
        self.lock = threading.RLock()
        self.proto = proto
        self.busy = threading.Lock()           # one sign-in / download at a time
        self.csrf = secrets.token_urlsafe(32)
        self.out_dir = Path(out_dir)
        self.session: "Session | None" = None
        self.role = {}
        self.records = []
        self.archives = []
        self.status = "signed out"

    def role_id(self):
        return str((self.role or {}).get("InstanceId") or "")

    def _ledger(self):
        p = self.out_dir / "downloaded.json"
        try:
            data = json.loads(p.read_text(encoding="utf8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def already_have(self):
        """Rooms already downloaded for this account, validated from the ledger."""
        if not self.role_id():
            return set()
        try:
            return set(digest_rooms(self._ledger().get(self.role_id()) or []))
        except ArchiveError:
            return set()

    def remember(self, rooms):
        rid = self.role_id()
        if not rid:
            return
        data = self._ledger()
        try:
            have = set(digest_rooms(data.get(rid) or []))
        except ArchiveError:
            have = set()
        data[rid] = sorted(have | set(digest_rooms(rooms)))
        p = self.out_dir / "downloaded.json"
        fd, tmp = tempfile.mkstemp(dir=str(self.out_dir), prefix=".ledger-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf8") as fh:
            json.dump(data, fh, indent=1)
        os.replace(tmp, p)


class Handler(BaseHTTPRequestHandler):
    server_version = "alysion-replay-downloader"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    state: "State" = None
    port = 0

    def log_message(self, fmt, *args):
        # method + path only: bodies, queries and headers could carry account data
        sys.stderr.write("%s %s\n" % (self.command, str(self.path).split("?")[0]))

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; connect-src 'self'; "
                         "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _deny(self, code, message):
        self._send(code, {"error": message})

    def _guard(self, post):
        if not host_ok(self.headers.get("Host"), self.port):
            self._deny(421, "wrong Host header")
            return False
        if post:
            if not origin_ok(self.headers.get("Origin"), self.port):
                self._deny(403, "cross-origin request refused")
                return False
            token = self.headers.get("X-CSRF-Token") or ""
            if not hmac.compare_digest(token, self.state.csrf):
                self._deny(403, "missing or wrong CSRF token")
                return False
        return True

    def _json_body(self, max_bytes=MAX_REQUEST_BYTES):
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ValueError("body must be application/json")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("bad Content-Length") from None
        if length <= 0 or length > max_bytes:
            raise ValueError("body must be 1..%d bytes" % max_bytes)
        body = json.loads(self.rfile.read(length).decode("utf8"))
        if not isinstance(body, dict):
            raise ValueError("body must be an object")
        return body

    def do_GET(self):
        if not self._guard(post=False):
            return
        if self.path in ("/", "/index.html"):
            return self._send(200, self._page(), "text/html; charset=utf-8")
        if self.path == "/api/state":
            return self._send(200, self._state())
        if self.path.startswith("/api/archive/"):
            return self._archive(self.path[len("/api/archive/"):])
        return self._deny(404, "not found")

    def do_POST(self):
        if not self._guard(post=True):
            return
        # a 2 MiB schema grows when JSON-escaped, so that route gets a wider envelope
        limit = MAX_SCHEMA_BYTES * 2 + 4096 if self.path == "/api/schema" else MAX_REQUEST_BYTES
        try:
            body = self._json_body(limit)
        except (ValueError, UnicodeDecodeError) as e:
            return self._deny(400, str(e))
        if self.path == "/api/signin":
            return self._signin(body)
        if self.path == "/api/download":
            return self._download(body)
        if self.path == "/api/schema":
            return self._schema(body)
        if self.path == "/api/signout":
            return self._signout()
        return self._deny(404, "not found")

    # ---- routes
    def _archive(self, name):
        if not ARCHIVE_NAME_RE.match(name or ""):
            return self._deny(404, "not found")
        path = self.state.out_dir / name
        if not path.is_file():
            return self._deny(404, "not found")
        return self._send(200, path.read_bytes(), "application/zip",
                          {"Content-Disposition": 'attachment; filename="%s"' % name})

    def _state(self):
        st = self.state
        with st.lock:
            have = st.already_have()
            replays = []
            for r in st.records:
                room = str(r.get("RoomIID") or "")
                meta = record_meta(r, st.role_id())
                replays.append({
                    "room": room,
                    "result": meta["result"],
                    "mode": meta["mode"],
                    "mode_name": meta["mode_name"],
                    "rounds": meta["rounds"],
                    "ended": meta["ended"],
                    "players": meta["players"],
                    "have": room in have,
                })
            return {"csrf": st.csrf, "status": st.status,
                    "has_schema": st.proto is not None,
                    "account": (st.role or {}).get("NickName") or "",
                    "role_id": st.role_id(), "replays": replays,
                    "archives": st.archives}

    def _signin(self, body):
        user = str(body.get("user") or "").strip()
        password = body.get("password")
        try:
            if not user or not isinstance(password, str) or not password:
                return self._deny(400, "account name and password are required")
            st = self.state
            if st.proto is None:
                return self._deny(409, "load the game schema first")
            if not st.busy.acquire(blocking=False):
                return self._deny(409, "another request is in progress")
            try:
                st.status = "signing in"
                try:
                    session, role = sign_in(self.state.proto, user, password)
                except AuthError as e:
                    st.status = "signed out"
                    return self._deny(401, str(e))
                except (ProtocolError, TimeoutError, OSError) as e:
                    st.status = "signed out"
                    sys.stderr.write("sign-in failed: %s\n" % type(e).__name__)
                    return self._deny(502, "could not sign in to the game server (%s). "
                                           "Check your connection and try again."
                                     % type(e).__name__)
                try:
                    records = list_records(session, str(role.get("InstanceId") or ""))
                except (ProtocolError, TimeoutError, OSError) as e:
                    session.close()
                    st.status = "signed out"
                    sys.stderr.write("history failed: %s\n" % type(e).__name__)
                    return self._deny(502, "signed in, but the match history could not be "
                                           "read (%s)" % type(e).__name__)
                with st.lock:
                    if st.session:
                        st.session.close()
                    st.session, st.role, st.records = session, role, records
                    st.status = "signed in"
            finally:
                st.busy.release()
            return self._send(200, self._state())
        finally:
            password = None                      # no reference survives this call
            body.clear()

    def _signout(self):
        st = self.state
        with st.busy:
            with st.lock:
                if st.session:
                    st.session.close()
                st.session, st.role, st.records = None, {}, []
                st.status = "signed out"
        return self._send(200, self._state())

    def _download(self, body):
        st = self.state
        if not st.session:
            return self._deny(401, "sign in first")
        try:
            rooms = digest_rooms(body.get("rooms") or [])
        except ArchiveError as e:
            return self._deny(400, str(e))
        if not rooms:
            return self._deny(400, "no replays selected")
        with st.lock:
            known = {str(r.get("RoomIID")): r for r in st.records}
            session, role_id = st.session, st.role_id()
            nickname = (st.role or {}).get("NickName") or ""
        unknown = [r for r in rooms if r not in known]
        if unknown:
            return self._deny(400, "rooms not in this account's history: %s"
                              % ", ".join(unknown[:5]))
        if not st.busy.acquire(blocking=False):
            return self._deny(409, "another request is in progress")
        try:
            st.status = "downloading"
            entries, failed = [], []
            for room in rooms:
                try:
                    payload = fetch_replay(session, room, role_id)
                    found, info = self.state.proto.check_replay(payload)
                    if str(found) != room:
                        raise ProtocolError("the server returned room %s for %s"
                                            % (found, room))
                    entries.append({**record_meta(known[room], role_id), **info,
                                    "room": room, "payload": payload})
                except (ProtocolError, TimeoutError, OSError, ArchiveError) as e:
                    failed.append({"room": room, "error": str(e)[:160]})

            result = {"downloaded": [], "failed": failed, "archive": None}
            if entries:
                safe_name = re.sub(r"[^A-Za-z0-9_-]", "", nickname)[:40] or "account"
                name = "alysion-replays-%s-%s-%s.zip" % (
                    safe_name, time.strftime("%Y%m%d-%H%M%S"), secrets.token_hex(3))
                write_archive(st.out_dir / name, entries,
                              account={"nickname": nickname, "role_id": role_id})
                st.remember([e["room"] for e in entries])
                with st.lock:
                    st.archives = (st.archives + [{"file": name, "count": len(entries)}])[-10:]
                result["archive"] = {"file": name, "count": len(entries),
                                     "url": "/api/archive/" + name}
                result["downloaded"] = [{"room": e["room"]} for e in entries]
            st.status = "signed in"
            return self._send(200, result)
        finally:
            st.busy.release()

    def _schema(self, body):
        """Load the game schema the binary needs, from the page's file picker."""
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            return self._deny(400, "schema text is required")
        if len(text.encode("utf8")) > MAX_SCHEMA_BYTES:
            return self._deny(413, "schema is larger than %d bytes" % MAX_SCHEMA_BYTES)
        try:
            proto = Proto(load_types_text(text))
        except ArchiveError as e:
            return self._deny(400, str(e))
        missing = missing_messages(proto)
        if missing:
            return self._deny(400, "that schema is missing %s: is it the game's alysion.proto?"
                              % ", ".join(missing[:4]))
        with self.state.lock:
            self.state.proto = proto
        return self._send(200, self._state())

    def _page(self):
        return PAGE.replace("__CSRF__", self.state.csrf).encode("utf8")


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Alysion replay downloader</title>
<style>
:root{color-scheme:dark light}
body{font:15px/1.5 system-ui,sans-serif;padding:24px;max-width:1000px;margin:auto}
h1{font-size:20px;margin:0 0 4px}h3{margin:0 0 8px}
p.hint{color:#888;margin:0 0 20px}
section{border:1px solid #8883;border-radius:10px;padding:16px;margin-bottom:16px}
label{display:block;margin:8px 0 4px;font-weight:600}
input[type=text],input[type=password]{width:100%;padding:8px;box-sizing:border-box;
  font:inherit;border:1px solid #8886;border-radius:6px}
button{font:inherit;padding:8px 14px;border-radius:6px;border:1px solid #8886;cursor:pointer}
button.primary{background:#2563eb;color:#fff;border-color:#2563eb}
button:disabled{opacity:.5;cursor:default}
a.button{display:inline-block;padding:8px 14px;border:1px solid #8886;border-radius:6px;
  text-decoration:none;color:inherit}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #8883}
th{font-weight:600;font-size:13px;color:#999}
.err{color:#dc2626}.ok{color:#16a34a}.have{color:#16a34a;font-size:12px;white-space:nowrap}
</style></head><body>
<h1>Alysion replay downloader</h1>
<p class="hint">Signs in with your own game account, lists the matches the server returns,
and saves the replays you pick into one .zip. Runs on 127.0.0.1 only.</p>

<section id="schema" hidden>
  <h3>Load the game schema</h3>
  <p class="hint">This build has no <code>alysion.proto</code> yet. Pick your copy of the
  schema once per session; it is only read to decode messages.</p>
  <p><input id="schema-file" type="file" accept=".proto,text/plain"></p>
  <p><button class="primary" id="schema-go">Load schema</button></p>
  <div id="schema-msg"></div>
</section>

<section id="signin">
  <label for="user">Game account name</label>
  <input id="user" type="text" autocomplete="username" spellcheck="false">
  <label for="pass">Password</label>
  <input id="pass" type="password" autocomplete="current-password">
  <p><button class="primary" id="go">Sign in</button></p>
  <p class="hint">The password is used once to obtain a session and is never stored.</p>
  <div id="msg"></div>
</section>

<section id="list" hidden>
  <p><strong id="who"></strong> &nbsp; <button id="out">Sign out</button></p>
  <p><button class="primary" id="new">Download new</button>
     <button id="sel">Download selected</button>
     <span id="count" class="hint"></span></p>
  <div id="rows"></div>
  <div id="msg2"></div>
</section>

<section id="done" hidden>
  <h3>Archive</h3>
  <div id="donebody"></div>
</section>

<script>
const CSRF = "__CSRF__";
let state = null;
const $ = (id) => document.getElementById(id);
const say = (id, text, cls) => {
  const d = $(id); d.textContent = text || ""; d.className = cls || "";
};

async function api(path, body) {
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? {}
      : { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function playersLabel(players) {
  if (!players || !players.length) return "?";
  if (players.length === 1) return players[0].name || "?";
  return (players[0].name || "?") + " vs " + (players[1].name || "?");
}

function row(r) {
  const tr = document.createElement("tr");
  const pick = document.createElement("td");
  const box = document.createElement("input");
  box.type = "checkbox"; box.checked = !r.have; box.value = r.room;
  pick.appendChild(box); tr.appendChild(pick);
  const cells = [
    r.room,
    r.result || "-",
    playersLabel(r.players),
    r.mode_name || String(r.mode),
    r.rounds ? r.rounds + " rounds" : "-",
    r.ended ? new Date(r.ended * 1000).toISOString().slice(0, 10) : "-",
    r.have ? "downloaded" : "",
  ];
  for (const c of cells) {
    const td = document.createElement("td");
    td.textContent = String(c);
    if (c === "downloaded") td.className = "have";
    tr.appendChild(td);
  }
  return tr;
}

function render() {
  const signedIn = state && state.account;
  const hasSchema = Boolean(state && state.has_schema);
  $("schema").hidden = hasSchema;
  $("signin").hidden = Boolean(signedIn) || !hasSchema;
  $("list").hidden = !signedIn;
  if (!signedIn) return;
  $("who").textContent = state.account + " (" + state.role_id + ")";
  const rows = $("rows"); rows.textContent = "";
  const table = document.createElement("table");
  const head = document.createElement("thead"); const hr = document.createElement("tr");
  for (const h of ["", "Room", "Result", "Players", "Mode", "Length", "Date", ""]) {
    const th = document.createElement("th"); th.textContent = h; hr.appendChild(th);
  }
  head.appendChild(hr); table.appendChild(head);
  const body = document.createElement("tbody");
  for (const r of state.replays) body.appendChild(row(r));
  table.appendChild(body); rows.appendChild(table);
  const fresh = state.replays.filter((r) => !r.have).length;
  $("count").textContent = state.replays.length + " matches, " + fresh + " not downloaded yet";
}

async function refresh() { state = await api("/api/state"); render(); }

$("schema-go").onclick = async () => {
  const f = $("schema-file").files && $("schema-file").files[0];
  if (!f) return say("schema-msg", "Choose alysion.proto first.", "err");
  $("schema-go").disabled = true; say("schema-msg", "Reading " + f.name + "\u2026");
  try {
    state = await api("/api/schema", { text: await f.text() });
    say("schema-msg", ""); render();
  } catch (e) { say("schema-msg", e.message, "err"); }
  finally { $("schema-go").disabled = false; }
};

$("go").onclick = async () => {
  $("go").disabled = true; say("msg", "Signing in\\u2026");
  try {
    state = await api("/api/signin", { user: $("user").value, password: $("pass").value });
    say("msg", ""); render();
  } catch (e) { say("msg", e.message, "err"); }
  finally { $("pass").value = ""; $("go").disabled = false; }
};

$("out").onclick = async () => { state = await api("/api/signout", {}); render(); };

async function download(rooms) {
  if (!rooms.length) return say("msg2", "Nothing selected.", "err");
  say("msg2", "Downloading " + rooms.length + " replay(s)\\u2026");
  $("done").hidden = true;
  try {
    const r = await api("/api/download", { rooms });
    const body = $("donebody"); body.textContent = "";
    $("done").hidden = false;
    if (r.archive) {
      const p = document.createElement("p");
      p.textContent = "Saved " + r.archive.count + " replay(s). ";
      const a = document.createElement("a");
      a.className = "button"; a.href = r.archive.url;
      a.setAttribute("download", r.archive.file);
      a.textContent = "Save ZIP";
      p.appendChild(a);
      p.appendChild(document.createTextNode("  " + r.archive.file));
      body.appendChild(p);
    } else {
      const p = document.createElement("p");
      p.textContent = "Nothing was downloaded.";
      body.appendChild(p);
    }
    if (r.failed && r.failed.length) {
      const ul = document.createElement("ul");
      for (const f of r.failed) {
        const li = document.createElement("li");
        li.textContent = "room " + f.room + ": " + f.error;
        ul.appendChild(li);
      }
      body.appendChild(ul);
    }
    say("msg2", "", "");
    await refresh();
  } catch (e) { say("msg2", e.message, "err"); }
}

$("new").onclick = () => download(state.replays.filter((r) => !r.have).map((r) => r.room));
$("sel").onclick = () => download(Array.from(document.querySelectorAll("input[type=checkbox]"))
  .filter((b) => b.checked).map((b) => b.value));

refresh().catch(() => {});
</script></body></html>
"""


def serve(proto, out_dir, port):
    state = State(out_dir, proto)
    handler = type("BoundHandler", (Handler,), {"state": state, "port": port})
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    httpd.daemon_threads = True
    print("listening on http://127.0.0.1:%d/ (loopback only) \u2014 press Ctrl+C to stop"
          % port)
    print("archives are written to %s" % Path(out_dir).resolve())
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()


def find_proto(explicit):
    for cand in (explicit, os.environ.get("ALYSION_PROTO")):
        if cand and Path(cand).is_file():
            return Path(cand)
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Download your own Alysion match replays as a .zip, from a local web UI.")
    ap.add_argument("--proto", help="path to alysion.proto (or set ALYSION_PROTO)")
    ap.add_argument("--out", default=None,
                    help="where archives are written (default: replays/ beside the app)")
    ap.add_argument("--port", type=int, default=8765, help="loopback port (default 8765)")
    ap.add_argument("--check-archive", metavar="ZIP",
                    help="validate an archive and exit (no server)")
    ap.add_argument("--selftest", action="store_true",
                    help="check protobuf/TLS/zip in this build and exit (used by the release job)")
    args = ap.parse_args(argv)

    ensure_ca_bundle()
    if args.selftest:
        return selftest()

    if args.check_archive:
        proto = None
        if find_proto(args.proto):
            proto = Proto(load_types(find_proto(args.proto)))
        try:
            manifest, entries = read_archive(args.check_archive, proto=proto)
        except ArchiveError as e:
            print("invalid archive: %s" % e, file=sys.stderr)
            return 2
        print("%d replays, created %s%s" % (
            len(entries), manifest.get("created"),
            "" if proto else "  (structure only: pass --proto to check payloads)"))
        for e in entries:
            print("  room %s  %-4s %d rounds" % (e["room"], e.get("result") or "-",
                                                  e.get("rounds") or 0))
        return 0

    proto = None
    proto_path = find_proto(args.proto)
    if proto_path:
        proto = Proto(load_types(proto_path))
    else:
        print("No schema loaded yet. Pass --proto /path/to/alysion.proto (or set "
              "ALYSION_PROTO),\nor load it on the page when it opens. The schema is "
              "derived from the game client and is not shipped with this tool.",
              file=sys.stderr)
    out = Path(args.out or default_out_dir())
    out.mkdir(parents=True, exist_ok=True)
    serve(proto, out, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
