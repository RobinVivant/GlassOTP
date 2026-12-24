#!/usr/bin/python3
"""GlassOTP agent access for Linux: the same MCP tools and command line as the Mac app's glassotp-mcp.

  glassotp-mcp [mcp]                 stdio MCP server (tools get_otp and list_otp_accounts)
  glassotp-mcp list                  accounts enabled for agents
  glassotp-mcp code [ACCOUNT] [--inline] [--min-validity S] [--timeout S]
  sudo glassotp-mcp enroll [NAME]    enable one account: an otpauth://totp/ URI from stdin or a hidden prompt, or, with
                                     NAME as "Issuer:label", the setup key a site shows next to its QR code
  sudo glassotp-mcp remove ACCOUNT   forget an account
  glassotp-mcp serve --uid UID       the service (glassotp-agent.service runs it)

The service runs as its own system user and alone holds the secrets. systemd decrypts them for it from a file bound to
this machine's TPM. Only processes of UID may ask, and only for a code, once per account and time window.
Exit codes: 0 ok, 1 failure, 2 usage, 3 service not reachable, 4 refused, 5 rate limited.
"""
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone

VERSION = "1.0.0"
SOCKET = os.environ.get("GLASSOTP_SOCKET", "/run/glassotp-agent/agent.sock")
CREDENTIAL = "/etc/glassotp-agent/accounts.cred"
UNIT = "glassotp-agent.service"
DEFAULT_VALIDITY, MAX_VALIDITY = 8.0, 25.0
DEFAULT_TIMEOUT, MAX_TIMEOUT = 45.0, 110.0
MAX_REQUEST = 4096
MAX_CLIENTS = 32
PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"]
DIGESTS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


class Refused(Exception):
    def __init__(self, error, message, retry_after=None):
        super().__init__(message)
        self.error, self.retry_after = error, retry_after


# --- accounts and codes -------------------------------------------------------------------------

def parse_uri(uri):
    """One TOTP account from an otpauth URI. Messages never repeat any part of the URI."""
    try:
        parts = urllib.parse.urlsplit(uri.strip())
        query = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(parts.query).items()}
    except ValueError:
        raise ValueError("not a valid otpauth URI") from None
    if parts.scheme.lower() != "otpauth" or parts.netloc.lower() != "totp":
        raise ValueError("not an otpauth://totp/ URI")
    label = urllib.parse.unquote(parts.path.lstrip("/"))
    prefix, _, name = label.partition(":") if ":" in label else ("", "", label)
    issuer, name = (query.get("issuer") or prefix).strip(), name.strip()
    secret = "".join(query.get("secret", "").split()).replace("-", "").upper().rstrip("=")
    algorithm = query.get("algorithm", "SHA1").upper().replace("-", "")
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        digits, period = int(query.get("digits", 6)), int(query.get("period", 30))
    except (binascii.Error, ValueError):
        raise ValueError("the URI's secret, digits or period is not valid") from None
    if len(key) < 10 or digits not in (6, 7, 8) or not 15 <= period <= 120 or algorithm not in DIGESTS:
        raise ValueError("the URI's secret, digits, period or algorithm is not supported")
    if not (issuer or name) or any(not c.isprintable() for c in issuer + name):
        raise ValueError("the URI needs a printable account name")
    return {"id": str(uuid.uuid4()).upper(), "issuer": issuer, "label": name, "secret": secret,
            "digits": digits, "period": period, "algorithm": algorithm}


def display(account):
    return " ".join(p for p in (account["issuer"], account["label"]) if p)


def totp(account, counter):
    secret = account["secret"]
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), DIGESTS[account["algorithm"]]).digest()
    at = mac[-1] & 15
    number = struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** account["digits"]).zfill(account["digits"])


def find(accounts, query):
    """The account a request means: its only one, an exact match, else one unambiguous part of a name."""
    if not accounts:
        raise Refused("account_not_found", "No account is enabled for agent access.")
    names = ", ".join(display(a) for a in accounts)
    if not query:
        if len(accounts) == 1:
            return accounts[0]
        raise Refused("account_ambiguous", f"Several accounts are enabled; name one of: {names}.")
    wanted = query.strip().lower()
    exact = [a for a in accounts if wanted in (a["id"].lower(), display(a).lower(), a["issuer"].lower(), a["label"].lower())]
    hits = exact or [a for a in accounts if wanted and wanted in display(a).lower()]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise Refused("account_ambiguous", f"Several accounts match; name one of: {', '.join(display(a) for a in hits)}.")
    raise Refused("account_not_found", f"No enabled account matches. Enabled: {names}.")


def clamp(value, default, top):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return default
    return min(top, max(0.0, float(value)))


# --- the service --------------------------------------------------------------------------------

class Service:
    def __init__(self, accounts, state_dir, uid, now=time.time, sleep=time.sleep):
        self.accounts, self.uid, self.now, self.sleep = accounts, uid, now, sleep
        self.used_path = os.path.join(state_dir, "used.json")
        self.log_path = os.path.join(state_dir, "access.log")
        self.lock = threading.Lock()
        try:
            with open(self.used_path, encoding="utf-8") as f:
                self.used = {str(k): int(v) for k, v in json.load(f).items()}
        except FileNotFoundError:
            self.used = {}

    def reserve(self, account, validity, max_wait):
        """Takes the next free window and records it on disk first: no window is served twice, not even after a crash."""
        period = account["period"]
        with self.lock:
            now = self.now()
            counter = int(now // period)
            if (counter + 1) * period - now < validity:
                counter += 1
            counter = max(counter, self.used.get(account["id"], -1) + 1)
            wait = max(0.0, counter * period - now)
            if wait > max_wait:
                raise Refused("rate_limited", f"One code per account per {period} s window. The next free one opens in "
                              f"{int(wait) + 1} s, after this request's timeout.", retry_after=int(wait) + 1)
            used = {**self.used, account["id"]: counter}
            temporary = self.used_path + ".tmp"
            with open(temporary, "w", encoding="utf-8") as f:
                json.dump(used, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, self.used_path)
            self.used = used
        return counter, wait

    def code(self, request):
        account = find(self.accounts, request.get("account"))
        period = account["period"]
        validity = clamp(request.get("min_validity"), DEFAULT_VALIDITY, min(MAX_VALIDITY, period - 1))
        deadline = self.now() + clamp(request.get("timeout"), DEFAULT_TIMEOUT, MAX_TIMEOUT)
        waited = 0.0
        while True:
            counter, wait = self.reserve(account, validity, max(0.0, deadline - self.now()))
            if wait:
                self.sleep(wait + 0.05)
                waited += wait
            left = (counter + 1) * period - self.now()
            if left > 0.5 and left >= validity - 1:  # a wait can overrun; then take a later window
                break
        return account, {"name": display(account), "id": account["id"], "code": totp(account, counter),
                         "expires_at": (counter + 1) * period, "waited": round(waited, 1)}

    def log(self, **entry):
        line = json.dumps({"at": datetime.fromtimestamp(self.now(), timezone.utc).isoformat(timespec="seconds"), **entry})
        with self.lock, open(self.log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())

    def handle(self, request, pid):
        """Every answer is logged first, without codes. A code whose log line cannot be written is withheld."""
        op = request.get("op")
        who = {"op": op if op in ("list", "code") else "?", "pid": pid, "client": str(request.get("client", ""))[:60]}
        try:
            if op == "list":
                self.log(**who, result="listed")
                return {"ok": True, "accounts": [{"name": display(a), "id": a["id"], "digits": a["digits"], "period": a["period"]}
                                                 for a in self.accounts]}
            if op != "code":
                raise Refused("bad_request", "Unknown request.")
            if not isinstance(request.get("account", ""), (str, type(None))):
                raise Refused("bad_request", "account must be text.")
            account, answer = self.code(request)
            self.log(**who, result="served", account=display(account), waited=answer["waited"])
            return {"ok": True, **answer}
        except Refused as refusal:
            self.log(**who, result="refused", reason=refusal.error)
            return {"ok": False, "error": refusal.error, "message": str(refusal), "retry_after": refusal.retry_after}

    def client(self, connection):
        with connection:
            connection.settimeout(5)
            try:
                pid, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != self.uid:  # before anything it sent is read
                    self.log(op="?", pid=pid, uid=uid, result="refused", reason="forbidden")
                    return
                data = b""
                while not data.endswith(b"\n"):
                    part = connection.recv(MAX_REQUEST)
                    data += part
                    if not part or len(data) > MAX_REQUEST:
                        return
                try:
                    request = json.loads(data)
                    answer = self.handle(request if isinstance(request, dict) else {}, pid)
                except ValueError:
                    answer = {"ok": False, "error": "bad_request", "message": "The request is not valid JSON."}
                except OSError:
                    answer = {"ok": False, "error": "internal_error", "message": "The service could not write its state or log, so it withheld the code."}
                connection.sendall(json.dumps(answer).encode() + b"\n")
            except OSError:
                return

    def listen(self, path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        slots = threading.BoundedSemaphore(MAX_CLIENTS)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(path)
            os.chmod(path, 0o666)  # the peer's uid decides, not the file mode
            server.listen(16)
            while True:
                connection, _ = server.accept()
                if not slots.acquire(blocking=False):
                    connection.close()
                    continue

                def run(c=connection):
                    try:
                        self.client(c)
                    finally:
                        slots.release()
                threading.Thread(target=run, daemon=True).start()


def serve(arguments):
    if len(arguments) != 2 or arguments[0] != "--uid" or not arguments[1].isdigit() or arguments[1] == "0":
        return fail("serve needs --uid UID", 2)
    with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "accounts"), encoding="utf-8") as f:
        accounts = json.load(f)
    Service(accounts, os.environ["STATE_DIRECTORY"], int(arguments[1])).listen(SOCKET)


# --- clients ------------------------------------------------------------------------------------

def ask(request, timeout):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(SOCKET)
        except OSError:
            raise ConnectionError("The GlassOTP service is not running. The user starts it with: "
                                  f"sudo systemctl enable --now {UNIT}") from None
        s.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            part = s.recv(65536)
            if not part:
                raise ConnectionError("The GlassOTP service closed the connection without an answer.")
            data += part
    return json.loads(data)


def code_dir():
    base = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    if not os.path.isdir(base):
        base = tempfile.gettempdir()
    path = os.path.join(base, f"glassotp-{os.getuid()}")
    os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.lstat(path)
    if not os.path.isdir(path) or os.path.islink(path) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise OSError("the folder for code files is not private")
    return path


def write_code(code, expires_at):
    """A new 0600 file, in memory-backed storage where the session has it. Old ones go at each call."""
    folder = code_dir()
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        try:
            if name.startswith("code-") and os.lstat(path).st_mtime < time.time() - 180:
                os.unlink(path)
        except FileNotFoundError:
            pass
    fd, path = tempfile.mkstemp(prefix="code-", dir=folder)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(code)
    return path, max(0.0, expires_at + 60 - time.time())


def remove_later(path, seconds):
    subprocess.Popen(["/bin/sh", "-c", 'sleep "$1"; rm -f -- "$2"', "sh", str(int(seconds) + 1), path], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fail(message, status):
    print(f"glassotp-mcp: {message}", file=sys.stderr)
    return status


def refused(answer):
    text = f"{answer.get('error', 'error')}: {answer.get('message', 'refused')}"
    return text + (f" (retry after {answer['retry_after']} s)" if answer.get("retry_after") else "")


def cli(command, arguments):
    try:
        if command == "list":
            answer = ask({"op": "list", "client": "cli"}, 15)
            if answer["ok"]:
                for a in answer["accounts"]:
                    print(f"{a['name']}\t{a['id']}")
                return 0
        else:
            request, inline, rest = {"op": "code", "client": "cli"}, False, list(arguments)
            while rest:
                argument = rest.pop(0)
                if argument == "--inline":
                    inline = True
                elif argument in ("--min-validity", "--timeout"):
                    try:
                        request["timeout" if argument == "--timeout" else "min_validity"] = float(rest.pop(0))
                    except (IndexError, ValueError):
                        return fail(f"{argument} needs a number of seconds", 2)
                elif argument.startswith("-") or "account" in request:
                    return fail(f"unexpected argument {argument}", 2)
                else:
                    request["account"] = argument
            answer = ask(request, clamp(request.get("timeout"), DEFAULT_TIMEOUT, MAX_TIMEOUT) + 15)
            if answer["ok"]:
                if inline:
                    print(answer["code"])
                else:
                    path, seconds = write_code(answer["code"], answer["expires_at"])
                    remove_later(path, seconds)
                    print(path)
                print(f"{answer['name']}: valid for about {max(0, int(answer['expires_at'] - time.time()))} s more.", file=sys.stderr)
                return 0
    except ConnectionError as error:
        return fail(str(error), 3)
    except (OSError, ValueError) as error:
        return fail(str(error), 1)
    return fail(refused(answer), {"rate_limited": 5, "account_not_found": 4, "account_ambiguous": 4}.get(answer.get("error"), 1))


TOOLS = [
    {"name": "get_otp", "title": "Get a TOTP code from GlassOTP",
     "description": "Returns the current TOTP code of a GlassOTP account the user enabled for agent access, such as the JumpCloud MFA "
                    "code saml2aws needs. Default delivery \"file\": the code goes into a new 0600 file and only the path comes back, so "
                    "the code never enters the transcript. Run, for example: SAML2AWS_MFA_TOKEN=\"$(cat <path>)\" saml2aws login -a "
                    "<profile> --skip-prompt; rm -f <path>. One code per account per 30 s window: a call in a window already used waits "
                    "for the next one (up to timeout_seconds), because a code is never served twice. Call it right before the login.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "account": {"type": "string", "description": "Account name, issuer, label or id from list_otp_accounts. Optional when exactly one account is enabled."},
         "delivery": {"type": "string", "enum": ["file", "inline"], "default": "file",
                      "description": "\"file\" (default) returns a path to a 0600 file holding the code; \"inline\" returns the code itself. Use inline only when a file cannot work."},
         "min_validity_seconds": {"type": "number", "minimum": 0, "maximum": 25, "default": 8,
                                  "description": "If the current window has less time left than this, wait for the next one."},
         "timeout_seconds": {"type": "number", "minimum": 1, "maximum": 110, "default": 45,
                             "description": "Longest wait for a fresh window before giving up with rate_limited."}}},
     "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}},
    {"name": "list_otp_accounts", "title": "List GlassOTP accounts enabled for agents",
     "description": "Lists the GlassOTP accounts the user enabled for agent access (names only, never secrets or codes).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
     "annotations": {"readOnlyHint": True, "openWorldHint": False}},
]
INSTRUCTIONS = ("GlassOTP serves TOTP codes for accounts the user enabled for agent access on this machine (for example the JumpCloud code "
                "saml2aws asks for). Call get_otp right before the command that needs the code. By default the code is written to a private "
                "file and only its path is returned; read it straight into the command (SAML2AWS_MFA_TOKEN=\"$(cat <path>)\" saml2aws login "
                "-a <profile> --skip-prompt) and delete the file. Never print or echo the code. One code per account per 30 s window.")


def call_tool(name, arguments, client):
    if name == "list_otp_accounts":
        answer = ask({"op": "list", "client": client}, 15)
        if not answer["ok"]:
            return refused(answer), True
        lines = [f"- {a['name']} (id {a['id']}, {a['digits']} digits, {a['period']} s)" for a in answer["accounts"]]
        return ("Accounts enabled for agent access:\n" + "\n".join(lines)) if lines else "No account is enabled for agent access.", False
    delivery = arguments.get("delivery", "file")
    if delivery not in ("file", "inline"):
        return 'delivery must be "file" (default) or "inline".', True
    timeout = clamp(arguments.get("timeout_seconds"), DEFAULT_TIMEOUT, MAX_TIMEOUT)
    answer = ask({"op": "code", "client": client, "account": arguments.get("account"), "timeout": timeout,
                  "min_validity": arguments.get("min_validity_seconds")}, timeout + 15)
    if not answer["ok"]:
        return refused(answer), True
    until = datetime.fromtimestamp(answer["expires_at"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    left = f"about {max(0, int(answer['expires_at'] - time.time()))} s left"
    waited = f" Waited {round(answer['waited'])} s for a fresh window." if answer["waited"] >= 0.5 else ""
    if delivery == "inline":
        return f"Code for {answer['name']}: {answer['code']} (valid until {until}, {left}). Single use.{waited}", False
    path, seconds = write_code(answer["code"], answer["expires_at"])
    remove_later(path, seconds)
    return (f"Code for {answer['name']} written to {path} (mode 0600). Valid until {until} ({left}).{waited}\n"
            "Use it at once without printing it, then delete the file, for example:\n"
            f"SAML2AWS_MFA_TOKEN=\"$(cat '{path}')\" saml2aws login -a <profile> --skip-prompt; rm -f '{path}'\n"
            "The file is deleted about 60 s after the code expires."), False


def rpc(message, session):
    """The answer to one JSON-RPC message, or None for a notification."""
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    if "id" not in message or not isinstance(message.get("method"), str):
        return None
    method, params = message["method"], message.get("params") if isinstance(message.get("params"), dict) else {}
    answer = {"jsonrpc": "2.0", "id": message["id"]}
    if method == "initialize":
        info = params.get("clientInfo")
        if isinstance(info, dict) and isinstance(info.get("name"), str):
            session["client"] = f"mcp:{info['name']}"
        wanted = params.get("protocolVersion")
        return {**answer, "result": {"protocolVersion": wanted if wanted in PROTOCOLS else PROTOCOLS[0], "capabilities": {"tools": {"listChanged": False}},
                                     "serverInfo": {"name": "glassotp", "version": VERSION}, "instructions": INSTRUCTIONS}}
    if method == "ping":
        return {**answer, "result": {}}
    if method == "tools/list":
        return {**answer, "result": {"tools": TOOLS}}
    if method != "tools/call":
        return {**answer, "error": {"code": -32601, "message": "Method not found"}}
    if params.get("name") not in [t["name"] for t in TOOLS]:
        return {**answer, "error": {"code": -32602, "message": "Unknown tool"}}
    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    try:
        text, is_error = call_tool(params["name"], arguments, session.get("client", "mcp"))
    except (OSError, ValueError) as error:
        text, is_error = str(error), True
    return {**answer, "result": {"content": [{"type": "text", "text": text}], "isError": is_error}}


def mcp():
    session, lock = {}, threading.Lock()

    def answer(message):
        reply = [r for r in (rpc(m, session) for m in message) if r] if isinstance(message, list) and message else rpc(message, session)
        if reply:
            with lock:
                sys.stdout.write(json.dumps(reply) + "\n")
                sys.stdout.flush()

    threads = []
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError:
            with lock:
                print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}), flush=True)
            continue
        if isinstance(message, dict) and message.get("method") == "tools/call":  # a wait must not block a ping
            threads.append(threading.Thread(target=answer, args=(message,), daemon=True))
            threads[-1].start()
        else:
            answer(message)
    for thread in threads:
        thread.join()
    return 0


# --- enrollment, as root ------------------------------------------------------------------------

def load_accounts():
    if not os.path.exists(CREDENTIAL):
        return []
    done = subprocess.run(["systemd-creds", "decrypt", "--name=accounts", CREDENTIAL, "-"], capture_output=True, check=False)
    if done.returncode:
        raise OSError("this machine cannot decrypt the enrolled accounts")
    return json.loads(done.stdout)


def save_accounts(accounts):
    os.makedirs(os.path.dirname(CREDENTIAL), mode=0o700, exist_ok=True)
    temporary = CREDENTIAL + ".tmp"
    if os.path.exists(temporary):
        os.unlink(temporary)
    done = subprocess.run(["systemd-creds", "encrypt", "--with-key=host+tpm2", "--name=accounts", "-", temporary],
                          input=json.dumps(accounts).encode(), capture_output=True, check=False)
    if done.returncode:
        raise OSError("systemd-creds could not encrypt with this machine's TPM")
    os.chmod(temporary, 0o600)
    os.replace(temporary, CREDENTIAL)
    subprocess.run(["systemctl", "restart", UNIT], check=True)


def enroll(name=None):
    prompt = "setup key (hidden): " if name else "otpauth URI (hidden): "
    given = (getpass.getpass(prompt) if sys.stdin.isatty() else sys.stdin.readline()).strip()
    if name and not given.lower().startswith("otpauth:"):
        given = f"otpauth://totp/{urllib.parse.quote(name)}?secret={urllib.parse.quote(given)}"
    account = parse_uri(given)
    accounts = load_accounts()
    same = [a for a in accounts if (a["issuer"], a["label"]) == (account["issuer"], account["label"])]
    if same:  # keep the ID: its used windows still count
        account["id"] = same[0]["id"]
    save_accounts([a for a in accounts if a not in same] + [account])
    print(f"Enabled for agents: {display(account)}")
    return 0


def remove(arguments):
    if len(arguments) != 1:
        return fail("remove needs one account", 2)
    accounts = load_accounts()
    account = find(accounts, arguments[0])
    save_accounts([a for a in accounts if a["id"] != account["id"]])
    print(f"Removed: {display(account)}")
    return 0


def main(arguments):
    command, rest = (arguments[0], arguments[1:]) if arguments else ("mcp", [])
    if command == "mcp" and not rest:
        return mcp()
    if command in ("list", "code"):
        return cli(command, rest)
    if command == "serve":
        return serve(rest)
    if command in ("enroll", "remove"):
        if os.geteuid() != 0:
            return fail(f"{command} needs sudo", 2)
        try:
            return enroll(*rest) if command == "enroll" and len(rest) < 2 else remove(rest) if command == "remove" else fail("enroll takes one name", 2)
        except (Refused, OSError, ValueError, subprocess.CalledProcessError) as error:
            return fail("the service did not restart" if isinstance(error, subprocess.CalledProcessError) else str(error), 1)
    if command in ("--version", "version"):
        print(VERSION)
        return 0
    print(__doc__)
    return 0 if command in ("-h", "--help", "help") else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
