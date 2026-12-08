from datetime import datetime
import hashlib
import json
import os
import socket
import struct
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

from security_utils import (
    DEFAULT_PIN,
    NONCE_SIZE,
    StreamCipher,
    compute_auth_tag,
    derive_session_key,
)

HOST = "0.0.0.0"
PORT = 8001
BUFFER_SIZE = 4096
MAX_FILENAME_SIZE = 255

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAVE_DIR = os.path.join(BASE_DIR, "received_files")
HISTORY_FILE = os.path.join(BASE_DIR, "transfer_history.jsonl")
CONFIG_FILE = os.path.join(BASE_DIR, "server_config.json")

os.makedirs(SAVE_DIR, exist_ok=True)


def get_server_pin():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                pin = str(json.load(f).get("pin", "")).strip()
                if pin:
                    return pin
        except (OSError, json.JSONDecodeError):
            pass
    return DEFAULT_PIN


def set_server_pin(new_pin):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump({"pin": new_pin}, f)


def compute_sha256(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(BUFFER_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def append_history(filename, file_size, peer_ip, status, direction):
    record = {
        "filename": filename,
        "file_size": file_size,
        "sender_ip": peer_ip,
        "received_at": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "status": status,
        "direction": direction,
    }
    with open(HISTORY_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def recv_exact(conn, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = conn.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


def push_file_to_client(client_ip, client_port, pin, filename, filepath):
    filename_bytes = os.path.basename(filename).encode("utf-8")
    if not 1 <= len(filename_bytes) <= MAX_FILENAME_SIZE:
        return False, "Invalid filename length.", ""

    hex_hash = compute_sha256(filepath)
    file_size = os.path.getsize(filepath)
    header = struct.pack("!IQ64s", len(filename_bytes), file_size, hex_hash.encode("ascii"))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(12)
        sock.connect((client_ip, client_port))

        nonce = recv_exact(sock, NONCE_SIZE)
        if not nonce:
            return False, "Client closed connection.", ""

        sock.sendall(compute_auth_tag(pin, nonce))
        if recv_exact(sock, 9) != b"AUTH_OK__":
            return False, "Client rejected PIN authentication.", ""

        session_key = derive_session_key(pin, nonce)
        enc_cipher = StreamCipher(session_key + b"C2S")
        dec_cipher = StreamCipher(session_key + b"S2C")

        sock.sendall(enc_cipher.process(header + filename_bytes))
        with open(filepath, "rb") as f:
            while chunk := f.read(BUFFER_SIZE):
                sock.sendall(enc_cipher.process(chunk))

        reply_raw = bytearray()
        while chunk := sock.recv(1024):
            reply_raw.extend(dec_cipher.process(chunk))
        reply = reply_raw.decode("utf-8", errors="replace")
        ok = reply.startswith("OK:")
        append_history(
            os.path.basename(filename),
            file_size,
            client_ip,
            "Verified" if ok else "Failed",
            "Server -> Client (Direct Push)",
        )
        return ok, reply, hex_hash


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetTransfer | Secure Server Dashboard</title>
<style>
* { box-sizing: border-box; font-family: 'Segoe UI', sans-serif; }
body { margin: 0; background: #0f172a; color: #f8fafc; }
header {
    padding: 25px 40px; background: #1e293b; border-bottom: 1px solid #334155;
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
}
h1 { margin: 0; font-size: 25px; }
.subtitle { color: #94a3b8; margin-top: 6px; font-size: 13px; }
.status { color: #34d399; background: #064e3b; padding: 9px 16px; border-radius: 20px; font-size: 13px; }
.container { max-width: 1180px; margin: 35px auto; padding: 0 25px; }
h2 { font-size: 18px; margin: 0 0 14px; }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; margin: 20px 0 28px; }
.card { background: #1e293b; border: 1px solid #334155; padding: 20px; border-radius: 14px; }
.card p { color: #94a3b8; margin: 0 0 10px; font-size: 13px; }
.number { font-size: 26px; font-weight: bold; }
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 22px; margin-bottom: 28px; }
@media(max-width: 900px) { .two-col { grid-template-columns: 1fr; } .cards { grid-template-columns: repeat(2, 1fr); } }
.pin-row { display: flex; gap: 8px; margin-top: 6px; }
input[type="text"], input[type="number"] {
    padding: 8px 10px; border-radius: 8px; border: 1px solid #334155;
    background: #0f172a; color: #f8fafc; font-size: 14px;
}
.panel {
    background: #1e293b; border: 1px solid #334155; border-radius: 14px;
    padding: 24px; margin-bottom: 28px; overflow-x: auto;
}
.drop-area {
    border: 2px dashed #334155; border-radius: 10px; padding: 20px; text-align: center;
    cursor: pointer; background: rgba(15, 23, 42, 0.5); transition: 0.2s; margin-bottom: 12px;
}
.drop-area:hover { border-color: #3b82f6; background: rgba(59, 130, 246, 0.08); }
table { width: 100%; border-collapse: collapse; text-align: left; min-width: 920px; }
th, td { padding: 14px 12px; border-bottom: 1px solid #334155; font-size: 13px; }
th { color: #94a3b8; }
.verified { color: #34d399; background: #064e3b; padding: 5px 10px; border-radius: 15px; font-size: 11px; }
.failed { color: #fca5a5; background: #7f1d1d; padding: 5px 10px; border-radius: 15px; font-size: 11px; }
.unknown { color: #cbd5e1; background: #334155; padding: 5px 10px; border-radius: 15px; font-size: 11px; }
.dir-badge { color: #93c5fd; background: #1e3a8a; padding: 5px 10px; border-radius: 15px; font-size: 11px; }
.empty { color: #94a3b8; text-align: center; padding: 30px; }
.btn {
    background: #2563eb; color: white; border: none; border-radius: 8px;
    padding: 10px 16px; cursor: pointer; font-weight: 600;
}
.btn-green { background: #059669; }
.btn-sm { padding: 6px 12px; font-size: 12px; }
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.section-heading { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
.msg { margin-top: 10px; font-size: 13px; display: none; word-break: break-all; }
footer { color: #64748b; text-align: center; padding: 25px; font-size: 12px; }
</style>
</head>
<body>

<header>
    <div>
        <h1>NetTransfer &middot; Secure Server Dashboard</h1>
        <div class="subtitle">
            CIA Triad Protected &middot; Pull Pool + Direct Client Push &middot; SHA-256 Verified
        </div>
    </div>
    <div class="status">&#128274; Encrypted Server Online</div>
</header>

<div class="container">

    <div class="cards">
        <div class="card">
            <p>Available / Shared Files</p>
            <div class="number" id="totalFiles">0</div>
        </div>
        <div class="card">
            <p>Total Storage Used</p>
            <div class="number" id="totalStorage">0 B</div>
        </div>
        <div class="card">
            <p>Server TCP Port</p>
            <div class="number">5001</div>
        </div>
        <div class="card">
            <p>Access Security PIN</p>
            <div class="pin-row">
                <input type="text" id="pinInput" maxlength="12" style="width:90px;font-weight:bold;" />
                <button class="btn btn-sm" onclick="updatePin()">Save</button>
            </div>
            <div id="pinMsg" style="font-size:11px;color:#34d399;margin-top:5px;"></div>
        </div>
    </div>

    <div class="two-col">
        <!-- Option A: Publish to Shared Pool (Client Pull) -->
        <div class="panel" style="margin-bottom:0;">
            <h2>1. Publish to Shared Pool (Client Pull)</h2>
            <div class="drop-area" id="dropArea">
                <span id="dropLabel"><strong>Click to select a file</strong> or drop here for Clients to browse &amp; download</span>
                <input type="file" id="serverFileInput" hidden />
            </div>
            <button class="btn" id="publishBtn" disabled style="width:100%;">Publish to Shared Pool</button>
            <div class="msg" id="publishMsg"></div>
        </div>

        <!-- Option B: Direct Push to Client IP -->
        <div class="panel" style="margin-bottom:0;">
            <h2>2. Push Directly to Client Laptop</h2>
            <div style="display:flex;gap:10px;margin-bottom:12px;">
                <input type="text" id="targetClientIp" value="127.0.0.1" placeholder="Client IP (e.g. 192.168.1.15)" style="flex:2;" />
                <input type="number" id="targetClientPort" value="5002" style="flex:1;" />
            </div>
            <div class="drop-area" id="pushDropArea">
                <span id="pushDropLabel"><strong>Select file to push directly</strong> to Client's Downloads</span>
                <input type="file" id="pushFileInput" hidden />
            </div>
            <button class="btn btn-green" id="pushBtn" disabled style="width:100%;">Encrypt &amp; Push Directly to Client</button>
            <div class="msg" id="pushMsg"></div>
        </div>
    </div>

    <div class="section-heading">
        <h2>Server File Pool &amp; Two-Way Transfer History</h2>
        <button class="btn" onclick="loadFiles()">&#8635; Refresh</button>
    </div>

    <div class="panel">
        <table>
            <thead>
                <tr>
                    <th>File Name</th>
                    <th>Direction</th>
                    <th>File Size</th>
                    <th>Peer IP</th>
                    <th>Timestamp</th>
                    <th>SHA-256 Status</th>
                    <th>Download</th>
                </tr>
            </thead>
            <tbody id="fileTable">
                <tr><td colspan="7" class="empty">Loading transfer history...</td></tr>
            </tbody>
        </table>
    </div>

</div>

<footer>
    NetTransfer &middot; Confidentiality (Stream Cipher) &middot; Integrity (SHA-256) &middot; Availability (Multi-Threaded TCP)
</footer>

<script>
const dropArea = document.getElementById("dropArea");
const serverFileInput = document.getElementById("serverFileInput");
const dropLabel = document.getElementById("dropLabel");
const publishBtn = document.getElementById("publishBtn");
const publishMsg = document.getElementById("publishMsg");
let chosenFile = null;

const pushDropArea = document.getElementById("pushDropArea");
const pushFileInput = document.getElementById("pushFileInput");
const pushDropLabel = document.getElementById("pushDropLabel");
const pushBtn = document.getElementById("pushBtn");
const pushMsg = document.getElementById("pushMsg");
let pushFile = null;

function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, i)).toFixed(2) + " " + units[i];
}

async function loadPin() {
    try {
        const res = await fetch("/api/pin");
        const data = await res.json();
        document.getElementById("pinInput").value = data.pin;
    } catch {}
}

async function updatePin() {
    const newPin = document.getElementById("pinInput").value.trim();
    if (!newPin) return;
    const res = await fetch("/api/pin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin: newPin })
    });
    const data = await res.json();
    const msg = document.getElementById("pinMsg");
    msg.textContent = data.ok ? "PIN updated live!" : "Failed";
    setTimeout(() => msg.textContent = "", 2500);
}

dropArea.addEventListener("click", () => serverFileInput.click());
serverFileInput.addEventListener("change", e => {
    chosenFile = e.target.files[0];
    if (chosenFile) {
        dropLabel.textContent = `Selected: ${chosenFile.name} (${formatBytes(chosenFile.size)})`;
        publishBtn.disabled = false;
    }
});

publishBtn.addEventListener("click", async () => {
    if (!chosenFile) return;
    publishBtn.disabled = true;
    publishMsg.style.display = "block";
    publishMsg.style.color = "#93c5fd";
    publishMsg.textContent = "Publishing file & computing SHA-256...";
    try {
        const res = await fetch("/api/publish", {
            method: "POST",
            headers: { "X-Filename": encodeURIComponent(chosenFile.name) },
            body: chosenFile
        });
        const data = await res.json();
        if (data.ok) {
            publishMsg.style.color = "#34d399";
            publishMsg.textContent = `✔ Published '${data.filename}' (SHA-256: ${data.sha256})`;
            chosenFile = null;
            dropLabel.innerHTML = "<strong>Click to select a file</strong> or drop here for Clients to browse &amp; download";
            loadFiles();
        } else {
            publishMsg.style.color = "#fca5a5";
            publishMsg.textContent = "✖ " + data.message;
            publishBtn.disabled = false;
        }
    } catch {
        publishMsg.style.color = "#fca5a5";
        publishMsg.textContent = "✖ Failed to publish.";
        publishBtn.disabled = false;
    }
});

pushDropArea.addEventListener("click", () => pushFileInput.click());
pushFileInput.addEventListener("change", e => {
    pushFile = e.target.files[0];
    if (pushFile) {
        pushDropLabel.textContent = `Ready to push: ${pushFile.name} (${formatBytes(pushFile.size)})`;
        pushBtn.disabled = false;
    }
});

pushBtn.addEventListener("click", async () => {
    if (!pushFile) return;
    const targetIp = document.getElementById("targetClientIp").value.trim() || "127.0.0.1";
    const targetPort = document.getElementById("targetClientPort").value.trim() || "5002";
    pushBtn.disabled = true;
    pushMsg.style.display = "block";
    pushMsg.style.color = "#93c5fd";
    pushMsg.textContent = `Authenticating & pushing directly to ${targetIp}:${targetPort}...`;
    try {
        const res = await fetch("/api/push-to-client", {
            method: "POST",
            headers: {
                "X-Filename": encodeURIComponent(pushFile.name),
                "X-Client-IP": targetIp,
                "X-Client-Port": targetPort
            },
            body: pushFile
        });
        const data = await res.json();
        if (data.ok) {
            pushMsg.style.color = "#34d399";
            pushMsg.textContent = `✔ ${data.message} (SHA-256: ${data.sha256})`;
            pushFile = null;
            pushDropLabel.innerHTML = "<strong>Select file to push directly</strong> to Client's Downloads";
            loadFiles();
        } else {
            pushMsg.style.color = "#fca5a5";
            pushMsg.textContent = "✖ " + data.message;
            pushBtn.disabled = false;
        }
    } catch {
        pushMsg.style.color = "#fca5a5";
        pushMsg.textContent = "✖ Could not reach Client listener.";
        pushBtn.disabled = false;
    }
});

async function loadFiles() {
    const table = document.getElementById("fileTable");
    try {
        const response = await fetch("/api/files");
        const data = await response.json();
        document.getElementById("totalFiles").textContent = data.total_files;
        document.getElementById("totalStorage").textContent = formatBytes(data.total_size);
        table.innerHTML = "";

        if (data.transfers.length === 0) {
            table.innerHTML = '<tr><td colspan="7" class="empty">No files or transfer history available.</td></tr>';
            return;
        }

        data.transfers.forEach(transfer => {
            const row = document.createElement("tr");
            const name = document.createElement("td");
            name.textContent = transfer.name;

            const dirCell = document.createElement("td");
            const dirBadge = document.createElement("span");
            dirBadge.className = "dir-badge";
            dirBadge.textContent = transfer.direction || "Client -> Server";
            dirCell.appendChild(dirBadge);

            const size = document.createElement("td");
            size.textContent = formatBytes(transfer.size);

            const sender = document.createElement("td");
            sender.textContent = transfer.sender_ip;

            const date = document.createElement("td");
            date.textContent = transfer.received_at;

            const status = document.createElement("td");
            const badge = document.createElement("span");
            if (transfer.status === "Verified") badge.className = "verified";
            else if (transfer.status === "Failed") badge.className = "failed";
            else badge.className = "unknown";
            badge.textContent = transfer.status;
            status.appendChild(badge);

            const downloadCell = document.createElement("td");
            const downloadLink = document.createElement("a");
            downloadLink.textContent = "Download";
            downloadLink.href = "/download?name=" + encodeURIComponent(transfer.name);
            downloadLink.style.color = "#60a5fa";
            downloadLink.style.textDecoration = "none";
            downloadLink.style.fontWeight = "600";
            downloadCell.appendChild(downloadLink);

            row.append(name, dirCell, size, sender, date, status, downloadCell);
            table.appendChild(row);
        });
    } catch {
        table.innerHTML = '<tr><td colspan="7" class="empty">Unable to load transfer history.</td></tr>';
    }
}

loadPin();
loadFiles();
setInterval(loadFiles, 5000);
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode("utf-8"))

        elif parsed.path == "/api/pin":
            self._send_json(200, {"pin": get_server_pin()})

        elif parsed.path == "/download":
            query = parse_qs(parsed.query)
            requested_name = query.get("name", [""])[0]
            safe_name = os.path.basename(requested_name.replace("\\", "/"))
            filepath = os.path.join(SAVE_DIR, safe_name)
            if not safe_name or not os.path.isfile(filepath):
                self.send_error(404, "File not found")
                return

            file_size = os.path.getsize(filepath)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(file_size))
            self.send_header(
                "Content-Disposition",
                "attachment; filename*=UTF-8''" + quote(safe_name),
            )
            self.end_headers()

            with open(filepath, "rb") as source:
                while chunk := source.read(64 * 1024):
                    self.wfile.write(chunk)

        elif parsed.path == "/api/files":
            files = []
            total_size = 0
            for filename in os.listdir(SAVE_DIR):
                filepath = os.path.join(SAVE_DIR, filename)
                if os.path.isfile(filepath):
                    size = os.path.getsize(filepath)
                    total_size += size
                    files.append(filename)

            transfers = []
            recorded_names = set()
            if os.path.exists(HISTORY_FILE):
                with open(HISTORY_FILE, "r", encoding="utf-8") as history:
                    for line in history:
                        try:
                            record = json.loads(line)
                            transfers.append({
                                "name": record["filename"],
                                "size": record["file_size"],
                                "sender_ip": record["sender_ip"],
                                "received_at": record["received_at"],
                                "status": record["status"],
                                "direction": record.get("direction", "Client -> Server"),
                            })
                            recorded_names.add(record["filename"])
                        except (json.JSONDecodeError, KeyError):
                            continue

            for filename in files:
                if filename not in recorded_names:
                    filepath = os.path.join(SAVE_DIR, filename)
                    transfers.append({
                        "name": filename,
                        "size": os.path.getsize(filepath),
                        "sender_ip": "Local Server",
                        "received_at": datetime.fromtimestamp(
                            os.path.getmtime(filepath)
                        ).strftime("%d-%m-%Y %H:%M:%S"),
                        "status": "Verified",
                        "direction": "Server Pool",
                    })

            transfers.reverse()
            self._send_json(200, {
                "transfers": transfers,
                "total_files": len(files),
                "total_size": total_size,
            })
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == "/api/pin":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            new_pin = str(body.get("pin", "")).strip()
            if not new_pin:
                self._send_json(400, {"ok": False})
                return
            set_server_pin(new_pin)
            self._send_json(200, {"ok": True, "pin": new_pin})
            return

        if self.path == "/api/push-to-client":
            raw_name = unquote(self.headers.get("X-Filename", "push.bin"))
            safe_name = os.path.basename(raw_name.replace("\\", "/"))
            client_ip = self.headers.get("X-Client-IP", "127.0.0.1")
            client_port = int(self.headers.get("X-Client-Port", "5002"))
            content_length = int(self.headers.get("Content-Length", "0"))

            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(delete=False) as tmp:
                    tmp_path = tmp.name
                    remaining = content_length
                    while remaining > 0:
                        chunk = self.rfile.read(min(BUFFER_SIZE, remaining))
                        if not chunk:
                            break
                        tmp.write(chunk)
                        remaining -= len(chunk)

                ok, msg, sha256_hex = push_file_to_client(
                    client_ip, client_port, get_server_pin(), safe_name, tmp_path
                )
                self._send_json(200, {"ok": ok, "message": msg, "sha256": sha256_hex})
            except Exception as exc:
                self._send_json(200, {"ok": False, "message": str(exc), "sha256": ""})
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    os.remove(tmp_path)
            return

        if self.path == "/api/publish":
            raw_name = unquote(self.headers.get("X-Filename", ""))
            safe_name = os.path.basename(raw_name.replace("\\", "/"))
            content_length = int(self.headers.get("Content-Length", "0"))
            save_path = os.path.join(SAVE_DIR, safe_name)
            try:
                remaining = content_length
                with open(save_path, "wb") as out:
                    while remaining > 0:
                        chunk = self.rfile.read(min(BUFFER_SIZE, remaining))
                        if not chunk:
                            break
                        out.write(chunk)
                        remaining -= len(chunk)

                file_size = os.path.getsize(save_path)
                sha256_hex = compute_sha256(save_path)
                append_history(safe_name, file_size, "Server Host", "Verified", "Server -> Pool")
                self._send_json(200, {"ok": True, "filename": safe_name, "sha256": sha256_hex})
            except OSError as exc:
                self._send_json(500, {"ok": False, "message": str(exc)})
            return

        self.send_error(404)

    def _send_json(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    print("[DASHBOARD] Secure Two-Way Server Dashboard running")
    print(f"[DASHBOARD] Open http://127.0.0.1:{PORT}")
    ThreadingHTTPServer((HOST, PORT), DashboardHandler).serve_forever()