"""Run: python3 -m unittest discover -s Linux. The secrets are RFC 6238 test vectors."""
import base64
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import glassotp_agent as agent

SEED = base64.b32encode(b"12345678901234567890").decode()
URI = f"otpauth://totp/Example:robin?secret={SEED}&issuer=Example"


def account(**changes):
    return {**agent.parse_uri(URI), **changes}


class Clock:
    def __init__(self, at):
        self.at = at

    def now(self):
        return self.at

    def sleep(self, seconds):
        self.at += seconds


class Codes(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for algorithm, seed, expected in (("SHA1", b"12345678901234567890", "94287082"),
                                          ("SHA256", b"12345678901234567890123456789012", "46119246"),
                                          ("SHA512", (b"1234567890" * 7)[:64], "90693936")):
            a = account(secret=base64.b32encode(seed).decode().rstrip("="), algorithm=algorithm, digits=8)
            self.assertEqual(agent.totp(a, 59 // 30), expected)

    def test_uri(self):
        a = agent.parse_uri(URI + "&digits=8&period=60&algorithm=SHA-256\n")
        self.assertEqual((agent.display(a), a["digits"], a["period"], a["algorithm"]), ("Example robin", 8, 60, "SHA256"))

    def test_bad_uris_never_repeat_the_secret(self):
        for uri in ("", "https://x", URI.replace("totp", "hotp"), URI + "&digits=9", URI + "&period=1", URI + "&algorithm=MD5",
                    f"otpauth://totp/a?secret={SEED}1", "otpauth://totp/a?secret=ABCD", f"otpauth://totp/?secret={SEED}", f"otpauth://totp/a%0Ab?secret={SEED}"):
            with self.subTest(uri=uri[:20]), self.assertRaises(ValueError) as caught:
                agent.parse_uri(uri)
            self.assertNotIn(SEED[:8], str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)

    def test_matching(self):
        two = [account(), account(id="B", issuer="Other", label="robin")]
        self.assertEqual(agent.find(two[:1], None), two[0])
        self.assertEqual(agent.find(two, "other"), two[1])
        for query, error in ((None, "account_ambiguous"), ("robin", "account_ambiguous"), ("nope", "account_not_found")):
            with self.assertRaises(agent.Refused) as caught:
                agent.find(two, query)
            self.assertEqual(caught.exception.error, error)


class Enrollment(unittest.TestCase):
    def enroll(self, given, *name, existing=()):
        saved = []
        with mock.patch.object(agent, "load_accounts", lambda: list(existing)), mock.patch.object(agent, "save_accounts", saved.append), \
                mock.patch("sys.stdin", io.StringIO(given + "\n")), mock.patch("sys.stdout", io.StringIO()) as out:
            agent.enroll(*name)
        self.assertNotIn(SEED[:8], out.getvalue())
        return saved[0]

    def test_a_setup_key_with_a_name_equals_the_uri(self):
        key = " ".join(SEED[i:i + 4] for i in range(0, len(SEED), 4)).lower()
        [a] = self.enroll(key, "Example:robin")
        self.assertEqual({**a, "id": 0}, {**account(), "id": 0})

    def test_a_new_key_replaces_the_old_one_and_keeps_its_id(self):
        old, other = account(id="A", secret="B" * 32), account(id="B", label="else")
        saved = self.enroll(URI, existing=[old, other])
        self.assertEqual([(a["id"], a["secret"]) for a in saved], [("B", SEED), ("A", SEED)])


class Windows(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.clock = Clock(3000.0)

    def service(self):
        return agent.Service([account(id="A")], self.dir.name, os.getuid(), self.clock.now, self.clock.sleep)

    def test_a_window_is_served_once_also_after_a_restart(self):
        first = self.service().code({})[1]
        second = self.service().code({})[1]
        self.assertEqual((first["expires_at"], first["waited"]), (3030, 0))
        self.assertEqual(second["expires_at"], 3060)
        self.assertNotEqual(first["code"], second["code"])

    def test_waits_when_too_little_is_left(self):
        self.clock.at = 3025.0
        self.assertEqual(self.service().code({})[1]["expires_at"], 3060)
        self.assertEqual(self.clock.at, 3030.05)

    def test_rate_limit_takes_no_window(self):
        s = self.service()
        s.code({})
        answer = s.handle({"op": "code", "timeout": 5}, 1)
        self.assertEqual((answer["error"], answer["retry_after"]), ("rate_limited", 31))
        self.assertEqual(s.used, {"A": 100})

    def test_log_has_no_code_and_a_failed_log_withholds_it(self):
        s = self.service()
        code = s.handle({"op": "code", "client": "t"}, 7)["code"]
        with open(s.log_path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn('"result": "served"', text)
        self.assertNotIn(code, text)
        s.log_path = os.path.join(self.dir.name, "missing", "x")
        with self.assertRaises(OSError):
            s.handle({"op": "code"}, 7)

    def test_a_damaged_state_stops_the_service(self):
        with open(os.path.join(self.dir.name, "used.json"), "w", encoding="utf-8") as f:
            f.write("{")
        with self.assertRaises(ValueError):
            self.service()


class Live(unittest.TestCase):
    """The real socket. SO_PEERCRED is Linux only."""

    def start(self, uid):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = os.path.join(folder.name, "s")
        threading.Thread(target=agent.Service([account()], folder.name, uid).listen, args=(path,), daemon=True).start()
        for _ in range(100):
            if os.path.exists(path):
                break
            time.sleep(0.01)
        patcher = mock.patch.multiple(agent, SOCKET=path)
        patcher.start()
        self.addCleanup(patcher.stop)
        environment = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": folder.name, "GLASSOTP_SOCKET": path})
        environment.start()
        self.addCleanup(environment.stop)
        return folder.name

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux only")
    def test_mcp_writes_a_private_file_and_never_shows_the_code(self):
        self.start(os.getuid())
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "t"}}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                 {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_otp_accounts"}},
                 {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_otp", "arguments": {"account": "example"}}}]
        done = subprocess.run([sys.executable, agent.__file__], input="\n".join(map(json.dumps, lines)) + "\n", capture_output=True, text=True, timeout=60, check=True)
        answers = {a["id"]: a["result"] for a in map(json.loads, done.stdout.splitlines())}
        self.assertEqual(sorted(answers), [1, 2, 3, 4])
        self.assertEqual([t["name"] for t in answers[2]["tools"]], ["get_otp", "list_otp_accounts"])
        text = answers[4]["content"][0]["text"]
        path = text.split(" written to ")[1].split(" (mode")[0]
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path, encoding="ascii") as f:
            code = f.read()
        self.assertRegex(code, r"^\d{6}$")
        self.assertNotIn(code, text)

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux only")
    def test_another_user_gets_nothing(self):
        folder = self.start(os.getuid() + 1)
        with self.assertRaises(OSError):
            agent.ask({"op": "list"}, 5)
        with open(os.path.join(folder, "access.log"), encoding="utf-8") as f:
            self.assertIn('"reason": "forbidden"', f.read())

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux only")
    def test_malformed_requests(self):
        self.start(os.getuid())
        for data, error in ((b"nope\n", "bad_request"), (b"[]\n", "bad_request"), (b'{"op":"code","account":3}\n', "bad_request")):
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(agent.SOCKET)
                s.sendall(data)
                self.assertEqual(json.loads(s.recv(4096))["error"], error)

    def test_service_down(self):
        with mock.patch.object(agent, "SOCKET", "/nonexistent/s"), mock.patch("sys.stderr", io.StringIO()) as err:
            self.assertEqual(agent.main(["code"]), 3)
        self.assertIn("sudo systemctl enable --now", err.getvalue())


if __name__ == "__main__":
    unittest.main()
