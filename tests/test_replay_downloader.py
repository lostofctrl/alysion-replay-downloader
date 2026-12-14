"""Tests for the replay downloader: archive format, limits, and the loopback guards.

No network, no game schema, no real credentials: payloads are synthetic text and the
"proto" is a stub, so these run anywhere Python does.
"""
import base64
import http.client
import json
import os
import sys
import tempfile
import unittest
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import replay_downloader as rd  # noqa: E402


def payload(room):
    return base64.b64encode(("ROOM %d" % room).encode()).decode()


class FakeProto:
    """Stands in for the game schema: accepts 'ROOM <id>', rejects anything else."""

    def check_replay(self, payload_b64):
        if not isinstance(payload_b64, str) or not payload_b64.strip():
            raise rd.ArchiveError("empty replay payload")
        try:
            raw = base64.b64decode(payload_b64, validate=True)
        except Exception as e:  # noqa: BLE001
            raise rd.ArchiveError("not base64: %s" % e) from e
        text = raw.decode("utf8", "replace")
        if not text.startswith("ROOM "):
            raise rd.ArchiveError("not a replay")
        room = int(text.split()[1])
        return room, {"mode": 3, "replay_version": 2,
                      "seats": {"A": {"id": "11", "name": "Ann"},
                                "B": {"id": "22", "name": "Bob"}}}


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def entry(self, room, **extra):
        return {"room": str(room), "payload": payload(room), "result": "win",
                "rounds": 5, **extra}

    def test_round_trip_keeps_every_field(self):
        path = rd.write_archive(self.dir / "a.zip",
                                [self.entry(111), self.entry(222, result="loss")],
                                account={"nickname": "tester", "role_id": "9"})
        manifest, entries = rd.read_archive(path)
        self.assertEqual(manifest["format"], rd.ARCHIVE_FORMAT)
        self.assertEqual(manifest["version"], rd.ARCHIVE_VERSION)
        self.assertEqual(manifest["account"], {"nickname": "tester", "role_id": "9"})
        self.assertEqual(manifest["count"], 2)
        self.assertEqual([e["room"] for e in entries], ["111", "222"])
        self.assertEqual([e["result"] for e in entries], ["win", "loss"])
        self.assertEqual(entries[0]["payload"], payload(111))

    def test_manifest_lists_only_known_room_ids(self):
        path = rd.write_archive(self.dir / "a.zip", [self.entry(111)])
        with zipfile.ZipFile(path) as zf:
            self.assertEqual(sorted(zf.namelist()), ["manifest.json", "replays/111.dat"])

    def test_payload_must_be_a_replay_when_a_proto_is_given(self):
        path = rd.write_archive(self.dir / "a.zip", [self.entry(111)])
        manifest, entries = rd.read_archive(path, proto=FakeProto())
        self.assertEqual(entries[0]["seats"]["B"]["name"], "Bob")
        self.assertEqual(entries[0]["replay_version"], 2)

    def test_room_inside_must_match_the_file_name(self):
        path = rd.write_archive(self.dir / "a.zip", [self.entry(111)])
        manifest, entries = rd.read_archive(path)
        entries[0]["room"] = "999"
        # rebuild the zip so the manifest claims one room and the payload another
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("replays/111.dat", payload(111))
            zf.writestr("manifest.json", json.dumps({
                "format": rd.ARCHIVE_FORMAT, "version": rd.ARCHIVE_VERSION,
                "entries": [{"room": "999", "file": "replays/999.dat"}]}))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path, proto=FakeProto())

    def test_rejects_path_traversal_member(self):
        path = self.dir / "evil.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("../../escape.dat", "x")
            zf.writestr("manifest.json", json.dumps({"format": rd.ARCHIVE_FORMAT,
                                                     "version": 1, "entries": []}))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_rejects_absolute_member(self):
        path = self.dir / "evil.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("/etc/passwd", "x")
            zf.writestr("manifest.json", json.dumps({"format": rd.ARCHIVE_FORMAT,
                                                     "version": 1, "entries": []}))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_rejects_duplicate_members(self):
        path = self.dir / "dup.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("replays/111.dat", payload(111))
            zf.writestr("replays/111.dat", payload(111))
            zf.writestr("manifest.json", json.dumps({
                "format": rd.ARCHIVE_FORMAT, "version": 1,
                "entries": [{"room": "111", "file": "replays/111.dat"}]}))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_rejects_members_it_does_not_declare(self):
        path = self.dir / "extra.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("replays/111.dat", payload(111))
            zf.writestr("replays/222.dat", payload(222))
            zf.writestr("manifest.json", json.dumps({
                "format": rd.ARCHIVE_FORMAT, "version": 1,
                "entries": [{"room": "111", "file": "replays/111.dat"}]}))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_rejects_encrypted_member(self):
        path = self.dir / "enc.zip"
        with zipfile.ZipFile(path, "w") as zf:
            info = zipfile.ZipInfo("manifest.json")
            info.flag_bits |= 0x1
            zf.writestr(info, "{}")
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_rejects_wrong_format_and_version(self):
        for body in ({"format": "other", "version": 1, "entries": []},
                     {"format": rd.ARCHIVE_FORMAT, "version": 99, "entries": []}):
            path = self.dir / "bad.zip"
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("manifest.json", json.dumps(body))
            with self.assertRaises(rd.ArchiveError):
                rd.read_archive(path)

    def test_rejects_missing_manifest(self):
        path = self.dir / "raw.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("replays/111.dat", payload(111))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_enforces_the_entry_size_limit(self):
        path = self.dir / "big.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("replays/111.dat", "A" * (rd.MAX_ENTRY_BYTES + 10))
            zf.writestr("manifest.json", json.dumps({
                "format": rd.ARCHIVE_FORMAT, "version": 1,
                "entries": [{"room": "111", "file": "replays/111.dat"}]}))
        with self.assertRaises(rd.ArchiveError):
            rd.read_archive(path)

    def test_writer_refuses_an_empty_archive(self):
        with self.assertRaises(rd.ArchiveError):
            rd.write_archive(self.dir / "a.zip", [])

    def test_writer_refuses_a_bad_room_id(self):
        with self.assertRaises(rd.ArchiveError):
            rd.write_archive(self.dir / "a.zip", [{"room": "../../x", "payload": "QQ=="}])

    def test_archive_file_is_replaced_atomically(self):
        first = rd.write_archive(self.dir / "a.zip", [self.entry(111)])
        before = first.read_bytes()
        rd.write_archive(self.dir / "a.zip", [self.entry(222)])
        self.assertNotEqual(before, first.read_bytes())
        self.assertFalse([p for p in self.dir.iterdir() if p.name.startswith(".alysion-")])


class HelperTest(unittest.TestCase):
    def test_host_header_must_be_this_server(self):
        self.assertTrue(rd.host_ok("127.0.0.1:8765", 8765))
        self.assertTrue(rd.host_ok("localhost:8765", 8765))
        self.assertFalse(rd.host_ok("127.0.0.1:9999", 8765))
        self.assertFalse(rd.host_ok("evil.example:8765", 8765))
        self.assertFalse(rd.host_ok(None, 8765))

    def test_origin_must_be_loopback_or_absent(self):
        self.assertTrue(rd.origin_ok("http://127.0.0.1:8765", 8765))
        self.assertTrue(rd.origin_ok("", 8765))
        self.assertFalse(rd.origin_ok("http://evil.example", 8765))
        self.assertFalse(rd.origin_ok("http://127.0.0.1:8765.evil.example", 8765))

    def test_room_ids_are_digits_only(self):
        self.assertEqual(rd.digest_rooms([111, "222", "111"]), ["111", "222"])
        for bad in ("../1", "1 OR 1", "", "١٢٣"):
            with self.assertRaises(rd.ArchiveError):
                rd.digest_rooms([bad])

    def test_archive_names_cannot_traverse(self):
        for bad in ("../../etc/passwd", "alysion-replays-x.zip", "/tmp/a.zip"):
            self.assertIsNone(rd.ARCHIVE_NAME_RE.match(bad))
        self.assertTrue(rd.ARCHIVE_NAME_RE.match(
            "alysion-replays-lctrl-20261214-101500-abcdef.zip"))

    def test_server_endpoints_are_plain_host_and_port(self):
        self.assertEqual(rd.split_hostport("100.52.106.208:3250"), ("100.52.106.208", 3250))
        for bad in ("no-port", "host:abc", "host:0", "host:99999", "", "a/b:12"):
            with self.assertRaises(rd.ProtocolError):
                rd.split_hostport(bad)

    def test_plaintext_sessions_are_refused(self):
        with self.assertRaises(rd.ProtocolError):
            rd.connect_ws(None, "1.2.3.4:5", "ws")


class UiGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = rd.State(self.tmp.name)
        handler = type("H", (rd.Handler,), {"state": self.state, "proto": None, "port": 0})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        handler.port = self.httpd.server_address[1]
        self.port = handler.port
        import threading
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def call(self, method, path, host=None, origin=None, token=None, body=None, ctype=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host or ("127.0.0.1:%d" % self.port)}
        if origin:
            headers["Origin"] = origin
        if token:
            headers["X-CSRF-Token"] = token
        if body is not None:
            headers["Content-Type"] = ctype or "application/json"
            data = json.dumps(body).encode()
        else:
            data = None
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, raw

    def test_page_carries_the_csrf_token_and_no_script_from_elsewhere(self):
        status, raw = self.call("GET", "/")
        self.assertEqual(status, 200)
        text = raw.decode()
        self.assertIn(self.state.csrf, text)
        self.assertNotIn("http://", text.replace("http://127.0.0.1", ""))
        self.assertNotIn("https://", text)

    def test_foreign_host_header_is_refused(self):
        self.assertEqual(self.call("GET", "/", host="evil.example:%d" % self.port)[0], 421)

    def test_cross_origin_post_is_refused(self):
        status, _ = self.call("POST", "/api/download", origin="http://evil.example",
                              token=self.state.csrf, body={"rooms": []})
        self.assertEqual(status, 403)

    def test_post_without_csrf_token_is_refused(self):
        origin = "http://127.0.0.1:%d" % self.port
        status, _ = self.call("POST", "/api/signout", origin=origin, body={})
        self.assertEqual(status, 403)

    def test_post_requires_json_content_type(self):
        origin = "http://127.0.0.1:%d" % self.port
        status, _ = self.call("POST", "/api/signout", origin=origin,
                              token=self.state.csrf, body={}, ctype="text/plain")
        self.assertEqual(status, 400)

    def test_archive_route_rejects_paths_outside_the_output_dir(self):
        for path in ("/api/archive/../../etc/passwd", "/api/archive/..%2f..%2fetc%2fpasswd",
                     "/api/archive/x.zip"):
            self.assertEqual(self.call("GET", path)[0], 404, path)

    def test_state_never_contains_credentials(self):
        status, raw = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        text = raw.decode()
        self.assertNotIn("password", text.lower())
        for attr in vars(self.state):
            self.assertNotIn("password", attr.lower())

    def test_signed_out_state_is_empty(self):
        status, raw = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["replays"], [])
        self.assertEqual(data["status"], "signed out")


if __name__ == "__main__":
    unittest.main()
