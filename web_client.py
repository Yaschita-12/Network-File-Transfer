import hashlib
import json
import os
import socket
import struct
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BUFFER_SIZE = 4096
MAX_FILENAME_SIZE = 255
WEB_PORT = 8000

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>LAN TCP File Transfer</title>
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
  body {
    margin: 0; min-height: 100vh; background: var(--bg); color: var(--text);
    display: flex; align-items: center; justify-content: center; padding: 20px;
  }
  .container {
    width: 100%; max-width: 540px; background: var(--card);
    border: 1px solid var(--border); border-radius: 16px; padding: 28px;
    box-shadow: 0 20px 40px rgba(0,0,0,0.4);
  }
  h1 { margin: 0 0 6px; font-size: 1.45rem; }
  .subtitle { color: var(--muted); font-size: 0.9rem; margin-bottom: 22px; }
  .row { display: flex; gap: 12px; margin-bottom: 18px; }
  .field { flex: 1; }
  label { display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 6px; }
  input[type="text"], input[type="number"] {
    width: 100%; padding: 10px 12px; border-radius: 8px;
    border: 1px solid var(--border); background: #0f172a; color: var(--text);
    font-size: 0.95rem; outline: none;
  }
  input:focus { border-color: var(--primary); }
  .drop-zone {
    border: 2px dashed var(--border); border-radius: 12px; padding: 32px 20px;
    text-align: center; cursor: pointer; transition: 0.2s; background: rgba(15,23,42,0.5);
  }
  .drop-zone:hover, .drop-zone.dragover {
    border-color: var(--primary); background: rgba(59,130,246,0.08);
  }
  .drop-icon { font-size: 2rem; margin-bottom: 8px; }
  .file-info {
    margin-top: 14px; padding: 10px 14px; background: #0f172a;
    border-radius: 8px; font-size: 0.88rem; display: none;
    justify-content: space-between; align-items: center;
  }
  button {
    width: 100%; margin-top: 18px; padding: 12px; border: none; border-radius: 10px;
    background: var(--primary); color: white; font-size: 1rem; font-weight: 600;
    cursor: pointer; transition: 0.2s;
  }
  button:hover:not(:disabled) { background: var(--primary-hover); }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .progress-wrap {
    margin-top: 18px; display: none;
  }
  .progress-bar {
    width: 100%; height: 10px; background: #0f172a; border-radius: 99px; overflow: hidden;
  }
  .progress-fill {
    height: 100%; width: 0%; background: var(--primary); transition: width 0.15s;
  }
  .status-box {
    margin-top: 16px; padding: 12px 14px; border-radius: 10px; font-size: 0.88rem;
    display: none; line-height: 1.45; word-break: break-all;
  }
  .status-ok { background: rgba(16,185,129,0.12); border: 1px solid var(--success); color: #6ee7b7; }
  .status-err { background: rgba(239,68,68,0.12); border: 1px solid var(--error); color: #fca5a5; }
  .meta-tag {
    display: inline-block; margin-top: 8px; font-family: monospace;
    font-size: 0.78rem; color: var(--muted);
  }
</style>
</head>
<body>
<div class="container">
  <h1>TCP Network File Transfer</h1>
  <div class="subtitle">76B Binary Header (!IQ64s) &bull; 4 KB Chunking &bull; SHA-256 Verified</div>

  <div class="row">
    <div class="field" style="flex: 2;">
      <label for="serverIp">Target Server IP</label>
      <input type="text" id="serverIp" value="127.0.0.1" placeholder="e.g. 172.17.3.73" />
    </div>
    <div class="field" style="flex: 1;">
      <label for="serverPort">TCP Port</label>
      <input type="number" id="serverPort" value="5001" />
    </div>
  </div>

  <div class="drop-zone" id="dropZone">
    <div class="drop-icon">&#128228;</div>
    <div><strong>Click to choose a file</strong> or drag &amp; drop it here</div>
    <div style="color: var(--muted); font-size: 0.8rem; margin-top: 4px;">Supports any file type</div>
    <input type="file" id="fileInput" hidden />
  </div>

  <div class="file-info" id="fileInfo">
    <span id="fileName"></span>
    <span id="fileSize" style="color: var(--muted);"></span>
  </div>

  <button id="sendBtn" disabled>Send File via TCP Socket</button>

  <div class="progress-wrap" id="progressWrap">
    <div class="progress-bar"><div class="progress-fill" id="progressFill"></div></div>
    <div style="font-size: 0.8rem; color: var(--muted); margin-top: 6px; text-align: right;" id="progressText">0%</div>
  </div>

  <div class="status-box" id="statusBox"></div>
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

  let selectedFile = null;

  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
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

    sendBtn.disabled = true;
    progressWrap.style.display = 'block';
    progressFill.style.width = '0%';
    progressText.textContent = 'Uploading & hashing...';
    statusBox.style.display = 'none';

    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/transfer', true);
    xhr.setRequestHeader('X-Server-IP', serverIp);
    xhr.setRequestHeader('X-Server-Port', serverPort);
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
          statusBox.innerHTML = `<strong>&#10004; ${res.message}</strong><div class="meta-tag">SHA-256: ${res.sha256}</div>`;
        } else {
          statusBox.className = 'status-box status-err';
          statusBox.textContent = '✖ ' + res.message;
        }
      } catch {
        statusBox.className = 'status-box status-err';
        statusBox.textContent = '✖ Unexpected server error.';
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
</script>
</body>
</html>
"""


def tcp_send_file(server_ip, port, original_filename, temp_filepath):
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

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(15)
        client.connect((server_ip, port))
        client.sendall(header + filename_bytes)

        with open(temp_filepath, "rb") as f:
            while chunk := f.read(BUFFER_SIZE):
                client.sendall(chunk)

        response = bytearray()
        while chunk := client.recv(1024):
            response.extend(chunk)

    reply = response.decode("utf-8", errors="replace")
    return reply.startswith("OK:"), reply, hex_hash


class FileTransferHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode("utf-8"))
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/transfer":
            self.send_error(404)
            return

        from urllib.parse import unquote

        server_ip = self.headers.get("X-Server-IP", "127.0.0.1")
        server_port = int(self.headers.get("X-Server-Port", "5001"))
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

            ok, message, sha256_hex = tcp_send_file(server_ip, server_port, filename, tmp_path)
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
        pass  # Keep terminal output clean


if __name__ == "__main__":
    print(f"[WEB UI] Open http://127.0.0.1:{WEB_PORT} in your browser")
    ThreadingHTTPServer(("127.0.0.1", WEB_PORT), FileTransferHandler).serve_forever()