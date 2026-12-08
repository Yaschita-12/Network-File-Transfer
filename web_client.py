from datetime import datetime
import hashlib
import json
import os
import socket
import struct
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

from security_utils import (
    AUTH_TAG_SIZE,
    DEFAULT_PIN,
    NONCE_SIZE,
    StreamCipher,
    compute_auth_tag,
    derive_session_key,
    generate_nonce,
    verify_auth_tag,
)

BUFFER_SIZE = 4096
HEADER_SIZE = 76
MAX_FILENAME_SIZE = 255
WEB_PORT = 8000
CLIENT_LISTEN_PORT = 5002

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOWNLOAD_DIR = os.path.join(BASE_DIR, "client_downloads")
CLIENT_HISTORY_FILE = os.path.join(BASE_DIR, "client_history.jsonl")
os.makedirs(DOWNLOAD_DIR, exist_ok=True)

history_lock = threading.Lock()
ACTIVE_CLIENT_PIN = DEFAULT_PIN


def recv_exact(conn, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = conn.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


def open_secure_channel(target_ip, port, pin):
    """Connect, complete HMAC-SHA256 PIN handshake, and return (socket, enc_cipher, dec_cipher)."""
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(12)
    client.connect((target_ip, port))

    nonce = recv_exact(client, NONCE_SIZE)
    if nonce is None:
        client.close()
        raise ConnectionError("Peer closed connection before sending challenge nonce.")

    tag = compute_auth_tag(pin, nonce)
    client.sendall(tag)

    auth_reply = recv_exact(client, 9)
    if auth_reply != b"AUTH_OK__":
        client.close()
        raise PermissionError("Authentication Failed: Invalid Security PIN.")

    session_key = derive_session_key(pin, nonce)
    enc_cipher = StreamCipher(session_key + b"C2S")
    dec_cipher = StreamCipher(session_key + b"S2C")
    return client, enc_cipher, dec_cipher


def log_client_history(filename, file_size, peer_ip, direction, status, sha256_hex=""):
    record = {
        "filename": filename,
        "file_size": file_size,
        "server_ip": peer_ip,
        "direction": direction,
        "timestamp": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "status": status,
        "sha256": sha256_hex,
    }
    with history_lock:
        with open(CLIENT_HISTORY_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")


def handle_server_push(conn, addr):
    """Receive a file pushed directly from the Server on Port 5002."""
    save_path = None
    file_started = False
    verified = False
    try:
        nonce = generate_nonce()
        conn.sendall(nonce)

        tag = recv_exact(conn, AUTH_TAG_SIZE)
        if tag is None:
            return

        pin = ACTIVE_CLIENT_PIN
        if not verify_auth_tag(pin, nonce, tag):
            print(f"[CLIENT LISTENER] Rejected push from {addr[0]} (Invalid PIN)")
            conn.sendall(b"AUTH_FAIL")
            return

        conn.sendall(b"AUTH_OK__")

        session_key = derive_session_key(pin, nonce)
        dec_cipher = StreamCipher(session_key + b"C2S")
        enc_cipher = StreamCipher(session_key + b"S2C")

        header_raw = recv_exact(conn, HEADER_SIZE)
        if not header_raw:
            return
        name_len, file_size, expected_hash = struct.unpack("!IQ64s", dec_cipher.process(header_raw))

        name_raw = recv_exact(conn, name_len)
        if not name_raw:
            return
        safe_name = os.path.basename(dec_cipher.process(name_raw).decode("utf-8").replace("\\", "/"))
        expected_hash = expected_hash.decode("ascii")
        save_path = os.path.join(DOWNLOAD_DIR, safe_name)

        sha256 = hashlib.sha256()
        received = 0
        with open(save_path, "wb") as f:
            file_started = True
            while received < file_size:
                chunk = conn.recv(min(BUFFER_SIZE, file_size - received))
                if not chunk:
                    break
                plain = dec_cipher.process(chunk)
                f.write(plain)
                sha256.update(plain)
                received += len(plain)

        if received == file_size and sha256.hexdigest() == expected_hash:
            verified = True
            conn.sendall(enc_cipher.process(b"OK: Direct push received & SHA-256 verified."))
            log_client_history(safe_name, file_size, addr[0], "Server -> Client (Direct Push)", "Verified", expected_hash)
            print(f"[DIRECT PUSH RECEIVED] '{safe_name}' from {addr[0]} | SHA-256 verified.")
        else:
            if save_path and os.path.exists(save_path):
                os.remove(save_path)
            conn.sendall(enc_cipher.process(b"FAIL: Integrity mismatch."))
            log_client_history(safe_name, file_size, addr[0], "Server -> Client (Direct Push)", "Failed", "")
    except Exception as exc:
        print(f"[CLIENT LISTENER ERROR] {exc}")
        if file_started and not verified and save_path and os.path.exists(save_path):
            os.remove(save_path)
    finally:
        conn.close()


def start_client_push_listener():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", CLIENT_LISTEN_PORT))
    listener.listen(5)
    print(f"[CLIENT PUSH LISTENER] Ready for direct server pushes on 0.0.0.0:{CLIENT_LISTEN_PORT}")
    while True:
        conn, addr = listener.accept()
        threading.Thread(target=handle_server_push, args=(conn, addr), daemon=True).start()


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NetTransfer | Secure Two-Way Client</title>
<style>
  :root {
    --bg: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --primary: #3b82f6;
    --primary-hover: #2563eb;
    --text: #f8fafc;
    --muted: #94a3b8;
    --success: #10b981;
    --error: #ef4444;
  }
  * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { margin: 0; min-height: 100vh; background: var(--bg); color: var(--text); padding: 28px 20px; }
  .wrapper { max-width: 1080px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
  h1 { margin: 0 0 4px; font-size: 1.5rem; }
  .subtitle { color: var(--muted); font-size: 0.86rem; }
  .conn-bar {
    display: flex; gap: 10px; background: var(--card); padding: 12px 16px;
    border: 1px solid var(--border); border-radius: 12px; align-items: center; flex-wrap: wrap;
  }
  .conn-bar input {
    padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border);
    background: #0f172a; color: var(--text); font-size: 0.9rem;
  }
  .grid { display: grid; grid-template-columns: 1fr 1.25fr; gap: 22px; }
  @media (max-width: 850px) { .grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 16px; padding: 24px; box-shadow: 0 12px 28px rgba(0,0,0,0.3);
  }
  h2 { margin: 0 0 14px; font-size: 1.15rem; }
  .drop-zone {
    border: 2px dashed var(--border); border-radius: 12px; padding: 30px 18px;
    text-align: center; cursor: pointer; transition: 0.2s; background: rgba(15,23,42,0.5);
  }
  .drop-zone:hover, .drop-zone.dragover { border-color: var(--primary); background: rgba(59,130,246,0.08); }
  .file-info {
    margin-top: 12px; padding: 10px 12px; background: #0f172a;
    border-radius: 8px; font-size: 0.86rem; display: none; justify-content: space-between; align-items: center;
  }
  .btn {
    padding: 11px 16px; border: none; border-radius: 9px;
    background: var(--primary); color: white; font-size: 0.95rem; font-weight: 600; cursor: pointer; transition: 0.2s;
  }
  .btn:hover:not(:disabled) { background: var(--primary-hover); }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-full { width: 100%; margin-top: 16px; }
  .btn-sm { padding: 6px 12px; font-size: 0.82rem; border-radius: 7px; }
  .progress-wrap { margin-top: 14px; display: none; }
  .progress-bar { width: 100%; height: 9px; background: #0f172a; border-radius: 99px; overflow: hidden; }
  .progress-fill { height: 100%; width: 0%; background: var(--primary); transition: width 0.15s; }
  .status-box {
    margin-top: 14px; padding: 11px 13px; border-radius: 10px; font-size: 0.85rem;
    display: none; line-height: 1.4; word-break: break-all;
  }
  .status-ok { background: rgba(16,185,129,0.12); border: 1px solid var(--success); color: #6ee7b7; }
  .status-err { background: rgba(239,68,68,0.12); border: 1px solid var(--error); color: #fca5a5; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { padding: 11px 8px; border-bottom: 1px solid var(--border); text-align: left; }
  th { color: var(--muted); font-weight: 600; }
  .badge-ok { background: #064e3b; color: #34d399; padding: 3px 8px; border-radius: 10px; font-size: 0.75rem; }
  .badge-dir { background: #1e3a8a; color: #93c5fd; padding: 3px 8px; border-radius: 10px; font-size: 0.75rem; }
  .sec-pill { background: #064e3b; color: #34d399; padding: 4px 10px; border-radius: 99px; font-size: 0.75rem; font-weight: 600; }
  .empty { color: var(--muted); text-align: center; padding: 24px; }
</style>
</head>
<body>
<div class="wrapper">
  <div class="header">
    <div>
      <h1>NetTransfer &middot; Secure Client Node <span class="sec-pill">Push Receiver Active :5002</span></h1>
      <div class="subtitle">Send &bull; Pull from Server &bull; Receive Direct Server Push &bull; SHA-256 Verified</div>
    </div>
    <div class="conn-bar">
      <label style="font-size:0.8rem;color:var(--muted);">Server IP:</label>
      <input type="text" id="serverIp" value="127.0.0.1" style="width:130px;" />
      <label style="font-size:0.8rem;color:var(--muted);">Port:</label>
      <input type="number" id="serverPort" value="5001" style="width:75px;" />
      <label style="font-size:0.8rem;color:var(--muted);">PIN:</label>
      <input type="password" id="serverPin" value="1234" style="width:75px;" />
      <button class="btn btn-sm" onclick="syncPinAndFiles()">Connect &amp; Sync</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Send Encrypted File to Server</h2>
      <div class="drop-zone" id="dropZone">
        <div style="font-size:1.8rem;margin-bottom:6px;">&#128274;</div>
        <div><strong>Click to choose a file</strong> or drag &amp; drop</div>
        <div style="color:var(--muted);font-size:0.78rem;margin-top:4px;">Encrypted with session key + SHA-256 verified</div>
        <input type="file" id="fileInput" hidden />
      </div>
      <div class="file-info" id="fileInfo">
        <span id="fileName"></span>
        <span id="fileSize" style="color:var(--muted);"></span>
      </div>
      <button class="btn btn-full" id="sendBtn" disabled>Encrypt &amp; Send File</button>
      <div class="progress-wrap" id="progressWrap">
        <div class="progress-bar"><div class="progress-fill" id="progressFill"></div></div>
        <div style="font-size:0.78rem;color:var(--muted);margin-top:5px;text-align:right;" id="progressText">0%</div>
      </div>
      <div class="status-box" id="statusBox"></div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <h2 style="margin:0;">Available Files on Server (Pull)</h2>
        <button class="btn btn-sm" onclick="syncPinAndFiles()">&#8635; Sync</button>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>File Name</th>
              <th>Size</th>
              <th>Updated</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody id="serverFilesBody">
            <tr><td colspan="4" class="empty">Connecting to server...</td></tr>
          </tbody>
        </table>
      </div>
      <div class="status-box" id="dlStatusBox"></div>
    </div>
  </div>

  <div class="card" style="margin-top:22px;">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <h2 style="margin:0;">Client Transfer History (Uploads, Pulls &amp; Direct Server Pushes)</h2>
      <button class="btn btn-sm" onclick="loadHistory()">&#8635; Refresh</button>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>File Name</th>
            <th>Direction</th>
            <th>Size</th>
            <th>Peer IP</th>
            <th>Time</th>
            <th>Status</th>
            <th>Local File</th>
          </tr>
        </thead>
        <tbody id="historyBody">
          <tr><td colspan="7" class="empty">No client transfers recorded yet.</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</div>

<script>
  const dropZone = document.getElementById('dropZone');
  const fileInput = document.getElementById('fileInput');
  const fileInfo = document.getElementById('fileInfo');
  const fileNameEl = document.getElementById('fileName');
  const fileSizeEl = document.getElementById('fileSize');
  const sendBtn = document.getElementById('sendBtn');
  const progressWrap = document.getElementById('progressWrap');
  const progressFill = document.getElementById('progressFill');
  const progressText = document.getElementById('progressText');
  const statusBox = document.getElementById('statusBox');
  const dlStatusBox = document.getElementById('dlStatusBox');
  let selectedFile = null;

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const k = 1024, sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  function selectFile(file) {
    if (!file) return;
    selectedFile = file;
    fileNameEl.textContent = file.name;
    fileSizeEl.textContent = formatBytes(file.size);
    fileInfo.style.display = 'flex';
    sendBtn.disabled = false;
    statusBox.style.display = 'none';
  }

  dropZone.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', e => selectFile(e.target.files[0]));
  dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
  dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    selectFile(e.dataTransfer.files[0]);
  });

  sendBtn.addEventListener('click', () => {
    if (!selectedFile) return;
    const serverIp = document.getElementById('serverIp').value.trim() || '127.0.0.1';
    const serverPort = document.getElementById('serverPort').value.trim() || '5001';
    const serverPin = document.getElementById('serverPin').value.trim() || '1234';

    sendBtn.disabled = true;
    progressWrap.style.display = 'block';
    progressFill.style.width = '0%';
    progressText.textContent = 'Authenticating & encrypting...';
    statusBox.style.display = 'none';

    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/transfer', true);
    xhr.setRequestHeader('X-Server-IP', serverIp);
    xhr.setRequestHeader('X-Server-Port', serverPort);
    xhr.setRequestHeader('X-Server-PIN', serverPin);
    xhr.setRequestHeader('X-Filename', encodeURIComponent(selectedFile.name));

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        progressFill.style.width = pct + '%';
        progressText.textContent = pct + '%';
      }
    };

    xhr.onload = () => {
      sendBtn.disabled = false;
      progressFill.style.width = '100%';
      progressText.textContent = '100% Complete';
      statusBox.style.display = 'block';
      try {
        const res = JSON.parse(xhr.responseText);
        if (res.ok) {
          statusBox.className = 'status-box status-ok';
          statusBox.innerHTML = `<strong>&#10004; ${res.message}</strong><div style="font-family:monospace;font-size:0.75rem;margin-top:4px;">SHA-256: ${res.sha256}</div>`;
          loadServerFiles();
          loadHistory();
        } else {
          statusBox.className = 'status-box status-err';
          statusBox.textContent = '✖ ' + res.message;
        }
      } catch {
        statusBox.className = 'status-box status-err';
        statusBox.textContent = '✖ Unexpected error.';
      }
    };

    xhr.onerror = () => {
      sendBtn.disabled = false;
      statusBox.style.display = 'block';
      statusBox.className = 'status-box status-err';
      statusBox.textContent = '✖ Could not reach local web client bridge.';
    };

    xhr.send(selectedFile);
  });

  async function syncPinAndFiles() {
    const pin = document.getElementById('serverPin').value.trim() || '1234';
    await fetch('/api/set-pin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin })
    });
    loadServerFiles();
  }

  async function loadServerFiles() {
    const tbody = document.getElementById('serverFilesBody');
    const ip = document.getElementById('serverIp').value.trim() || '127.0.0.1';
    const port = document.getElementById('serverPort').value.trim() || '5001';
    const pin = document.getElementById('serverPin').value.trim() || '1234';
    try {
      const res = await fetch(`/api/server-files?ip=${encodeURIComponent(ip)}&port=${encodeURIComponent(port)}&pin=${encodeURIComponent(pin)}`);
      const data = await res.json();
      if (!data.ok) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty" style="color:#fca5a5;">${data.message || 'Server unreachable'}</td></tr>`;
        return;
      }
      if (!data.files.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty">No files available on server yet.</td></tr>';
        return;
      }
      tbody.innerHTML = '';
      data.files.forEach(f => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>${f.name}</td>
          <td>${formatBytes(f.size)}</td>
          <td>${f.modified}</td>
          <td><button class="btn btn-sm" onclick="downloadFromServer('${encodeURIComponent(f.name)}')">Download</button></td>
        `;
        tbody.appendChild(tr);
      });
    } catch {
      tbody.innerHTML = '<tr><td colspan="4" class="empty">Could not connect to TCP server.</td></tr>';
    }
  }

  function downloadFromServer(encodedName) {
    const ip = document.getElementById('serverIp').value.trim() || '127.0.0.1';
    const port = document.getElementById('serverPort').value.trim() || '5001';
    const pin = document.getElementById('serverPin').value.trim() || '1234';
    dlStatusBox.style.display = 'block';
    dlStatusBox.className = 'status-box status-ok';
    dlStatusBox.textContent = 'Authenticating, decrypting stream & verifying SHA-256...';
    window.location.href = `/download-from-server?ip=${encodeURIComponent(ip)}&port=${encodeURIComponent(port)}&pin=${encodeURIComponent(pin)}&name=${encodedName}`;
    setTimeout(loadHistory, 1500);
  }

  async function loadHistory() {
    const tbody = document.getElementById('historyBody');
    try {
      const res = await fetch('/api/history');
      const data = await res.json();
      if (!data.records.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty">No client transfers recorded yet.</td></tr>';
        return;
      }
      tbody.innerHTML = '';
      data.records.forEach(r => {
        const tr = document.createElement('tr');
        const canDownloadLocal = r.direction.includes('Server -> Client') && r.status === 'Verified';
        const localLink = canDownloadLocal
          ? `<a href="/local-download?name=${encodeURIComponent(r.filename)}" style="color:#60a5fa;font-weight:600;text-decoration:none;">Save File</a>`
          : '<span style="color:var(--muted);">-</span>';
        tr.innerHTML = `
          <td>${r.filename}</td>
          <td><span class="badge-dir">${r.direction}</span></td>
          <td>${formatBytes(r.file_size)}</td>
          <td>${r.server_ip}</td>
          <td>${r.timestamp}</td>
          <td><span class="badge-ok">${r.status}</span></td>
          <td>${localLink}</td>
        `;
        tbody.appendChild(tr);
      });
    } catch {}
  }

  loadServerFiles();
  loadHistory();
  setInterval(() => { loadServerFiles(); loadHistory(); }, 4000);
</script>
</body>
</html>
"""


def tcp_send_file(server_ip, port, pin, original_filename, temp_filepath):
    filename_bytes = os.path.basename(original_filename).encode("utf-8")
    if not 1 <= len(filename_bytes) <= MAX_FILENAME_SIZE:
        return False, f"Filename must be 1-{MAX_FILENAME_SIZE} bytes.", ""

    sha256 = hashlib.sha256()
    with open(temp_filepath, "rb") as f:
        while chunk := f.read(BUFFER_SIZE):
            sha256.update(chunk)
    hex_hash = sha256.hexdigest()

    file_size = os.path.getsize(temp_filepath)
    header = struct.pack("!IQ64s", len(filename_bytes), file_size, hex_hash.encode("ascii"))

    client, enc_cipher, dec_cipher = open_secure_channel(server_ip, port, pin)
    try:
        client.sendall(enc_cipher.process(b"U" + header + filename_bytes))

        with open(temp_filepath, "rb") as f:
            while chunk := f.read(BUFFER_SIZE):
                client.sendall(enc_cipher.process(chunk))

        response = bytearray()
        while chunk := client.recv(1024):
            response.extend(dec_cipher.process(chunk))

        reply = response.decode("utf-8", errors="replace")
        ok = reply.startswith("OK:")
        log_client_history(
            os.path.basename(original_filename),
            file_size,
            server_ip,
            "Client -> Server",
            "Verified" if ok else "Failed",
            hex_hash,
        )
        return ok, reply, hex_hash
    finally:
        client.close()


def tcp_list_files(server_ip, port, pin):
    client, enc_cipher, dec_cipher = open_secure_channel(server_ip, port, pin)
    try:
        client.sendall(enc_cipher.process(b"L"))
        len_raw = recv_exact(client, 4)
        if not len_raw:
            return False, "No response from server", []
        (payload_len,) = struct.unpack("!I", dec_cipher.process(len_raw))
        payload_raw = recv_exact(client, payload_len)
        payload = dec_cipher.process(payload_raw)
        data = json.loads(payload.decode("utf-8"))
        return True, "", data.get("files", [])
    finally:
        client.close()


def tcp_download_file(server_ip, port, pin, filename):
    encoded_name = filename.encode("utf-8")
    client, enc_cipher, dec_cipher = open_secure_channel(server_ip, port, pin)
    try:
        client.sendall(enc_cipher.process(b"D" + struct.pack("!I", len(encoded_name)) + encoded_name))

        header_raw = recv_exact(client, HEADER_SIZE)
        if not header_raw or len(header_raw) < HEADER_SIZE:
            return False, "File not found on server.", None

        header = dec_cipher.process(header_raw)
        name_len, file_size, expected_hash = struct.unpack("!IQ64s", header)
        if name_len == 0:
            return False, "File not found on server.", None

        name_raw = recv_exact(client, name_len)
        if not name_raw:
            return False, "Connection lost during filename read.", None

        safe_name = os.path.basename(dec_cipher.process(name_raw).decode("utf-8"))
        expected_hash = expected_hash.decode("ascii")
        save_path = os.path.join(DOWNLOAD_DIR, safe_name)

        sha256 = hashlib.sha256()
        received = 0
        with open(save_path, "wb") as f:
            while received < file_size:
                chunk = client.recv(min(BUFFER_SIZE, file_size - received))
                if not chunk:
                    break
                plain_chunk = dec_cipher.process(chunk)
                f.write(plain_chunk)
                sha256.update(plain_chunk)
                received += len(plain_chunk)

        if received == file_size and sha256.hexdigest() == expected_hash:
            client.sendall(enc_cipher.process(b"OK: Verified"))
            log_client_history(safe_name, file_size, server_ip, "Server -> Client (Pull)", "Verified", expected_hash)
            return True, "Verified", save_path
        else:
            if os.path.exists(save_path):
                os.remove(save_path)
            client.sendall(enc_cipher.process(b"FAIL: Checksum mismatch"))
            log_client_history(safe_name, file_size, server_ip, "Server -> Client (Pull)", "Failed", "")
            return False, "SHA-256 verification failed.", None
    finally:
        client.close()


class FileTransferHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode("utf-8"))

        elif parsed.path == "/api/server-files":
            qs = parse_qs(parsed.query)
            ip = qs.get("ip", ["127.0.0.1"])[0]
            port = int(qs.get("port", ["5001"])[0])
            pin = qs.get("pin", [DEFAULT_PIN])[0]
            try:
                ok, msg, files = tcp_list_files(ip, port, pin)
                self._send_json(200, {"ok": ok, "message": msg, "files": files})
            except Exception as exc:
                self._send_json(200, {"ok": False, "message": str(exc), "files": []})

        elif parsed.path in ("/download-from-server", "/local-download"):
            qs = parse_qs(parsed.query)
            filename = qs.get("name", [""])[0]
            if parsed.path == "/download-from-server":
                ip = qs.get("ip", ["127.0.0.1"])[0]
                port = int(qs.get("port", ["5001"])[0])
                pin = qs.get("pin", [DEFAULT_PIN])[0]
                try:
                    ok, msg, saved_path = tcp_download_file(ip, port, pin, filename)
                    if not ok or not saved_path:
                        self.send_error(403 if "Authentication" in msg else 404, msg)
                        return
                except Exception as exc:
                    self.send_error(500, str(exc))
                    return
            else:
                safe = os.path.basename(filename.replace("\\", "/"))
                saved_path = os.path.join(DOWNLOAD_DIR, safe)
                if not safe or not os.path.isfile(saved_path):
                    self.send_error(404, "File not found")
                    return

            safe_name = os.path.basename(saved_path)
            file_size = os.path.getsize(saved_path)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(file_size))
            self.send_header(
                "Content-Disposition",
                "attachment; filename*=UTF-8''" + quote(safe_name),
            )
            self.end_headers()
            with open(saved_path, "rb") as f:
                while chunk := f.read(64 * 1024):
                    self.wfile.write(chunk)

        elif parsed.path == "/api/history":
            records = []
            if os.path.exists(CLIENT_HISTORY_FILE):
                with open(CLIENT_HISTORY_FILE, "r", encoding="utf-8") as f:
                    for line in f:
                        try:
                            records.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
            records.reverse()
            self._send_json(200, {"records": records})
        else:
            self.send_error(404)

    def do_POST(self):
        global ACTIVE_CLIENT_PIN
        if self.path == "/api/set-pin":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            pin = str(body.get("pin", "")).strip()
            if pin:
                ACTIVE_CLIENT_PIN = pin
            self._send_json(200, {"ok": True})
            return

        if self.path != "/transfer":
            self.send_error(404)
            return

        server_ip = self.headers.get("X-Server-IP", "127.0.0.1")
        server_port = int(self.headers.get("X-Server-Port", "5001"))
        server_pin = self.headers.get("X-Server-PIN", DEFAULT_PIN)
        ACTIVE_CLIENT_PIN = server_pin
        filename = unquote(self.headers.get("X-Filename", "upload.bin"))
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

            ok, message, sha256_hex = tcp_send_file(server_ip, server_port, server_pin, filename, tmp_path)
            self._send_json(200, {"ok": ok, "message": message, "sha256": sha256_hex})
        except Exception as exc:
            self._send_json(500, {"ok": False, "message": str(exc), "sha256": ""})
        finally:
            if tmp_path and os.path.exists(tmp_path):
                os.remove(tmp_path)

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
    threading.Thread(target=start_client_push_listener, daemon=True).start()
    print(f"[SECURE CLIENT WEB UI] Open http://127.0.0.1:{WEB_PORT} in your browser")
    ThreadingHTTPServer(("0.0.0.0", WEB_PORT), FileTransferHandler).serve_forever()