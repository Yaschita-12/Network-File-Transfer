
import os
import json
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
PORT = 8001

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAVE_DIR = os.path.join(BASE_DIR, "received_files")
HISTORY_FILE = os.path.join(BASE_DIR, "transfer_history.jsonl")

os.makedirs(SAVE_DIR, exist_ok=True)


HTML_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetTransfer | Receiver Dashboard</title>

<style>
* {
    box-sizing: border-box;
    font-family: 'Segoe UI', sans-serif;
}

body {
    margin: 0;
    background: #0f172a;
    color: #f8fafc;
}

header {
    padding: 25px 40px;
    background: #1e293b;
    border-bottom: 1px solid #334155;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

h1 {
    margin: 0;
    font-size: 25px;
}

.subtitle {
    color: #94a3b8;
    margin-top: 6px;
    font-size: 13px;
}

.status {
    color: #34d399;
    background: #064e3b;
    padding: 9px 16px;
    border-radius: 20px;
    font-size: 13px;
}

.container {
    max-width: 1150px;
    margin: 35px auto;
    padding: 0 25px;
}

h2 {
    font-size: 19px;
}

.cards {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 20px;
    margin: 25px 0 35px;
}

.card {
    background: #1e293b;
    border: 1px solid #334155;
    padding: 25px;
    border-radius: 14px;
}

.card p {
    color: #94a3b8;
    margin: 0 0 12px;
    font-size: 13px;
}

.number {
    font-size: 30px;
    font-weight: bold;
}

.panel {
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 14px;
    padding: 24px;
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    min-width: 900px;
}

th, td {
    padding: 16px 12px;
    border-bottom: 1px solid #334155;
    font-size: 13px;
}

th {
    color: #94a3b8;
}

.verified {
    color: #34d399;
    background: #064e3b;
    padding: 6px 10px;
    border-radius: 15px;
    font-size: 11px;
}

.failed {
    color: #fca5a5;
    background: #7f1d1d;
    padding: 6px 10px;
    border-radius: 15px;
    font-size: 11px;
}

.unknown {
    color: #cbd5e1;
    background: #334155;
    padding: 6px 10px;
    border-radius: 15px;
    font-size: 11px;
}

.empty {
    color: #94a3b8;
    text-align: center;
    padding: 35px;
}

.refresh {
    background: #2563eb;
    color: white;
    border: none;
    border-radius: 8px;
    padding: 10px 17px;
    cursor: pointer;
}

.section-heading {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 18px;
}

footer {
    color: #64748b;
    text-align: center;
    padding: 30px;
    font-size: 12px;
}

@media(max-width: 700px) {
    header {
        padding: 20px;
    }

    .cards {
        grid-template-columns: 1fr;
    }

    .container {
        margin-top: 20px;
    }
}
</style>
</head>

<body>

<header>
    <div>
        <h1>NetTransfer</h1>
        <div class="subtitle">
            Network File Transfer · Receiver Dashboard
        </div>
    </div>

    <div class="status">● Server Dashboard Online</div>
</header>

<div class="container">

    <h2>Server Overview</h2>

    <div class="cards">

        <div class="card">
            <p>Received Files</p>
            <div class="number" id="totalFiles">0</div>
        </div>

        <div class="card">
            <p>Total Storage Used</p>
            <div class="number" id="totalStorage">0 B</div>
        </div>

        <div class="card">
            <p>Server Port</p>
            <div class="number">5001</div>
        </div>

    </div>

    <div class="section-heading">
        <h2>Transfer History</h2>
        <button class="refresh" onclick="loadFiles()">
            ↻ Refresh
        </button>
    </div>

    <div class="panel">

        <table>
            <thead>
                <tr>
                    <th>File Name</th>
                    <th>File Size</th>
                    <th>Sender IP</th>
                    <th>Received At</th>
                    <th>SHA-256 Status</th>
                </tr>
            </thead>

            <tbody id="fileTable">
                <tr>
                    <td colspan="5" class="empty">
                        Loading transfer history...
                    </td>
                </tr>
            </tbody>
        </table>

    </div>

</div>

<footer>
    NetTransfer · TCP File Transfer · SHA-256 Integrity Verification
</footer>

<script>

function formatBytes(bytes) {
    if (bytes === 0) return "0 B";

    const units = ["B", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));

    return (bytes / Math.pow(1024, i)).toFixed(2)
        + " " + units[i];
}


async function loadFiles() {

    const table = document.getElementById("fileTable");

    try {

        const response = await fetch("/api/files");

        if (!response.ok) {
            throw new Error("Could not load files");
        }

        const data = await response.json();

        document.getElementById("totalFiles").textContent =
            data.total_files;

        document.getElementById("totalStorage").textContent =
            formatBytes(data.total_size);

        table.innerHTML = "";

        if (data.transfers.length === 0) {

            table.innerHTML =
                '<tr><td colspan="5" class="empty">No transfer history available.</td></tr>';

            return;
        }

        data.transfers.forEach(transfer => {

            const row = document.createElement("tr");

            const name = document.createElement("td");
            name.textContent = transfer.name;

            const size = document.createElement("td");
            size.textContent = formatBytes(transfer.size);

            const sender = document.createElement("td");
            sender.textContent = transfer.sender_ip;

            const date = document.createElement("td");
            date.textContent = transfer.received_at;

            const status = document.createElement("td");
            const badge = document.createElement("span");

            if (transfer.status === "Verified") {
                badge.className = "verified";
            }
            else if (transfer.status === "Failed") {
                badge.className = "failed";
            }
            else {
                badge.className = "unknown";
            }

            badge.textContent = transfer.status;

            status.appendChild(badge);

            row.append(name, size, sender, date, status);

            table.appendChild(row);

        });

    }
    catch (error) {

        console.error(error);

        table.innerHTML =
            '<tr><td colspan="5" class="empty">Unable to load transfer history.</td></tr>';

    }
}


loadFiles();
setInterval(loadFiles, 5000);

</script>

</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path == "/":

            self.send_response(200)
            self.send_header(
                "Content-Type",
                "text/html; charset=utf-8"
            )
            self.end_headers()

            self.wfile.write(HTML_PAGE.encode("utf-8"))

        elif self.path == "/api/files":

            files = []
            total_size = 0

            # Read files currently present in received_files
            for filename in os.listdir(SAVE_DIR):

                filepath = os.path.join(SAVE_DIR, filename)

                if os.path.isfile(filepath):

                    size = os.path.getsize(filepath)
                    total_size += size
                    files.append(filename)

            transfers = []
            recorded_names = set()

            # Read transfer verification history
            if os.path.exists(HISTORY_FILE):

                with open(
                    HISTORY_FILE,
                    "r",
                    encoding="utf-8"
                ) as history:

                    for line in history:

                        try:

                            record = json.loads(line)

                            transfers.append({
                                "name": record["filename"],
                                "size": record["file_size"],
                                "sender_ip": record["sender_ip"],
                                "received_at": record["received_at"],
                                "status": record["status"]
                            })

                            recorded_names.add(record["filename"])

                        except (json.JSONDecodeError, KeyError):
                            continue

            # Display older files without recorded history
            for filename in files:

                if filename not in recorded_names:

                    filepath = os.path.join(SAVE_DIR, filename)

                    transfers.append({
                        "name": filename,
                        "size": os.path.getsize(filepath),
                        "sender_ip": "Unknown",
                        "received_at": datetime.fromtimestamp(
                            os.path.getmtime(filepath)
                        ).strftime("%d-%m-%Y %H:%M:%S"),
                        "status": "Not recorded"
                    })

            transfers.reverse()

            data = json.dumps({
                "transfers": transfers,
                "total_files": len(files),
                "total_size": total_size
            }).encode("utf-8")

            self.send_response(200)
            self.send_header(
                "Content-Type",
                "application/json"
            )
            self.send_header(
                "Content-Length",
                str(len(data))
            )
            self.end_headers()

            self.wfile.write(data)

        else:

            self.send_error(404)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":

    print("[DASHBOARD] Receiver dashboard running")
    print(f"[DASHBOARD] Open http://127.0.0.1:{PORT}")

    server = ThreadingHTTPServer(
        (HOST, PORT),
        DashboardHandler
    )

    server.serve_forever()
