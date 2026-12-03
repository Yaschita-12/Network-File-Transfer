import hashlib
import os
import socket
import struct
import threading
import json
from datetime import datetime
HOST = "0.0.0.0"
PORT = 5001
BUFFER_SIZE = 4096
HEADER_SIZE = 76
MAX_FILENAME_SIZE = 255
SAVE_DIR = "received_files"
HISTORY_FILE = "transfer_history.jsonl"
history_lock = threading.Lock()


def save_transfer_history(filename, file_size, status, sender_ip, checksum):
    record = {
        "filename": filename,
        "file_size": file_size,
        "status": status,
        "sender_ip": sender_ip,
        "sha256": checksum,
        "received_at": datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    }

    with history_lock:
        with open(HISTORY_FILE, "a", encoding="utf-8") as history:
            history.write(json.dumps(record) + "\n")

os.makedirs(SAVE_DIR, exist_ok=True)


def recv_exact(conn, num_bytes):
    """Read exactly num_bytes from the TCP stream, or return None on disconnect."""
    data = bytearray()
    while len(data) < num_bytes:
        packet = conn.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


def handle_client(conn, addr):
    print(f"[CONNECTED] Client connected from {addr[0]}:{addr[1]}")
    save_path = None
    file_started = False
    transfer_verified = False
    try:
        header = recv_exact(conn, HEADER_SIZE)
        if header is None:
            return

        name_len, file_size, expected_hash = struct.unpack("!IQ64s", header)
        if not 1 <= name_len <= MAX_FILENAME_SIZE:
            conn.sendall(b"FAIL: Invalid filename length.")
            return

        filename_bytes = recv_exact(conn, name_len)
        if filename_bytes is None:
            return

        filename = filename_bytes.decode("utf-8")
        safe_name = os.path.basename(filename.replace("\\", "/"))
        if safe_name in ("", ".", "..") or "\0" in safe_name:
            conn.sendall(b"FAIL: Invalid filename.")
            return

        expected_hash = expected_hash.decode("ascii")
        if len(expected_hash) != 64:
            conn.sendall(b"FAIL: Invalid checksum.")
            return
        try:
            int(expected_hash, 16)
        except ValueError:
            conn.sendall(b"FAIL: Invalid checksum.")
            return

        save_path = os.path.join(SAVE_DIR, safe_name)
        print(f"[RECEIVING] '{safe_name}' ({file_size} bytes) from {addr[0]}")

        sha256 = hashlib.sha256()
        received = 0
        with open(save_path, "wb") as file:
            file_started = True
            while received < file_size:
                chunk = conn.recv(min(BUFFER_SIZE, file_size - received))
                if not chunk:
                    break
                file.write(chunk)
                sha256.update(chunk)
                received += len(chunk)

        if received == file_size and sha256.hexdigest() == expected_hash:
           transfer_verified = True

           save_transfer_history(
               safe_name,
               file_size,
               "Verified",
               addr[0],
               sha256.hexdigest()
            )
           print(f"[SUCCESS] Saved '{save_path}' | SHA-256 verified.")
           conn.sendall(b"OK: Transfer complete and integrity verified.")
        else:
           if os.path.exists(save_path):
               os.remove(save_path)
               save_path = None
           save_transfer_history(
               safe_name,
               file_size,
               "Failed",
               addr[0],
               sha256.hexdigest()
           )
           print(f"[ERROR] Integrity mismatch for '{safe_name}'.")
           conn.sendall(b"FAIL: File corrupted or incomplete.")
        
           

    except (OSError, UnicodeDecodeError, struct.error, ValueError) as error:
        print(f"[ERROR] {addr}: {error}")
        if file_started and not transfer_verified and os.path.exists(save_path):
            os.remove(save_path)
    finally:
        conn.close()
        print(f"[DISCONNECTED] {addr[0]}:{addr[1]}\n")


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)
    print(f"[LISTENING] File Transfer Server running on {HOST}:{PORT}...")

    try:
        while True:
            conn, addr = server.accept()
            thread = threading.Thread(
                target=handle_client, args=(conn, addr), daemon=True
            )
            thread.start()
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Server stopped.")
    finally:
        server.close()


if __name__ == "__main__":
    start_server()
