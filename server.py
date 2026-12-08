from datetime import datetime
import hashlib
import json
import os
import socket
import struct
import threading

from security_utils import (
    AUTH_TAG_SIZE,
    DEFAULT_PIN,
    NONCE_SIZE,
    StreamCipher,
    derive_session_key,
    generate_nonce,
    verify_auth_tag,
)

HOST = "0.0.0.0"
PORT = 5001
BUFFER_SIZE = 4096
HEADER_SIZE = 76
MAX_FILENAME_SIZE = 255

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAVE_DIR = os.path.join(BASE_DIR, "received_files")
HISTORY_FILE = os.path.join(BASE_DIR, "transfer_history.jsonl")
CONFIG_FILE = os.path.join(BASE_DIR, "server_config.json")

os.makedirs(SAVE_DIR, exist_ok=True)
history_lock = threading.Lock()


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


def compute_sha256(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(BUFFER_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def log_transfer(filename, file_size, peer_ip, status, direction="Client -> Server"):
    record = {
        "filename": filename,
        "file_size": file_size,
        "sender_ip": peer_ip,
        "received_at": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "status": status,
        "direction": direction,
    }
    with history_lock:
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


def recv_encrypted(conn, num_bytes, cipher):
    raw = recv_exact(conn, num_bytes)
    if raw is None:
        return None
    return cipher.process(raw)


def send_encrypted(conn, data, cipher):
    conn.sendall(cipher.process(data))


def handle_upload(conn, addr, dec_cipher, enc_cipher):
    save_path = None
    file_started = False
    transfer_verified = False
    safe_name = "unknown"
    file_size = 0

    try:
        header = recv_encrypted(conn, HEADER_SIZE, dec_cipher)
        if header is None:
            return

        name_len, file_size, expected_hash = struct.unpack("!IQ64s", header)
        if not 1 <= name_len <= MAX_FILENAME_SIZE:
            send_encrypted(conn, b"FAIL: Invalid filename length.", enc_cipher)
            return

        filename_bytes = recv_encrypted(conn, name_len, dec_cipher)
        if filename_bytes is None:
            return

        filename = filename_bytes.decode("utf-8")
        safe_name = os.path.basename(filename.replace("\\", "/"))
        if safe_name in ("", ".", "..") or "\0" in safe_name:
            send_encrypted(conn, b"FAIL: Invalid filename.", enc_cipher)
            return

        expected_hash = expected_hash.decode("ascii")
        if len(expected_hash) != 64:
            send_encrypted(conn, b"FAIL: Invalid checksum.", enc_cipher)
            return
        int(expected_hash, 16)

        save_path = os.path.join(SAVE_DIR, safe_name)
        print(f"[RECEIVING ENCRYPTED] '{safe_name}' ({file_size} bytes) from {addr[0]}")

        sha256 = hashlib.sha256()
        received = 0
        with open(save_path, "wb") as file:
            file_started = True
            while received < file_size:
                chunk = conn.recv(min(BUFFER_SIZE, file_size - received))
                if not chunk:
                    break
                plain_chunk = dec_cipher.process(chunk)
                file.write(plain_chunk)
                sha256.update(plain_chunk)
                received += len(plain_chunk)

        if received == file_size and sha256.hexdigest() == expected_hash:
            transfer_verified = True
            print(f"[SUCCESS] Decrypted & saved '{save_path}' | SHA-256 verified.")
            log_transfer(safe_name, file_size, addr[0], "Verified", "Client -> Server")
            send_encrypted(conn, b"OK: Encrypted transfer complete & SHA-256 verified.", enc_cipher)
        else:
            if save_path and os.path.exists(save_path):
                os.remove(save_path)
            save_path = None
            print(f"[ERROR] Integrity mismatch for '{safe_name}'.")
            log_transfer(safe_name, file_size, addr[0], "Failed", "Client -> Server")
            send_encrypted(conn, b"FAIL: File corrupted or incomplete.", enc_cipher)

    except (OSError, UnicodeDecodeError, struct.error, ValueError) as error:
        print(f"[ERROR] Upload from {addr}: {error}")
        if file_started and not transfer_verified and save_path and os.path.exists(save_path):
            os.remove(save_path)
        if safe_name != "unknown":
            log_transfer(safe_name, file_size, addr[0], "Failed", "Client -> Server")


def handle_list(conn, addr, enc_cipher):
    try:
        items = []
        for fname in sorted(os.listdir(SAVE_DIR)):
            fpath = os.path.join(SAVE_DIR, fname)
            if os.path.isfile(fpath):
                items.append({
                    "name": fname,
                    "size": os.path.getsize(fpath),
                    "modified": datetime.fromtimestamp(os.path.getmtime(fpath)).strftime("%d-%m-%Y %H:%M:%S"),
                })
        payload = json.dumps({"ok": True, "files": items}).encode("utf-8")
        send_encrypted(conn, struct.pack("!I", len(payload)) + payload, enc_cipher)
        print(f"[LIST] Sent encrypted inventory ({len(items)} files) to {addr[0]}")
    except OSError as error:
        print(f"[ERROR] List for {addr}: {error}")


def handle_download(conn, addr, dec_cipher, enc_cipher):
    try:
        len_bytes = recv_encrypted(conn, 4, dec_cipher)
        if len_bytes is None:
            return
        (name_len,) = struct.unpack("!I", len_bytes)
        if not 1 <= name_len <= MAX_FILENAME_SIZE:
            send_encrypted(conn, struct.pack("!I", 0), enc_cipher)
            return

        name_bytes = recv_encrypted(conn, name_len, dec_cipher)
        if name_bytes is None:
            return

        requested_name = name_bytes.decode("utf-8")
        safe_name = os.path.basename(requested_name.replace("\\", "/"))
        filepath = os.path.join(SAVE_DIR, safe_name)

        if not safe_name or safe_name != requested_name or not os.path.isfile(filepath):
            print(f"[DOWNLOAD MISS] '{requested_name}' not found for {addr[0]}")
            send_encrypted(conn, struct.pack("!I", 0), enc_cipher)
            return

        file_size = os.path.getsize(filepath)
        file_hash = compute_sha256(filepath).encode("ascii")
        encoded_name = safe_name.encode("utf-8")

        header = struct.pack("!IQ64s", len(encoded_name), file_size, file_hash)
        send_encrypted(conn, header + encoded_name, enc_cipher)

        print(f"[SENDING ENCRYPTED] '{safe_name}' ({file_size} bytes) to {addr[0]}")
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(BUFFER_SIZE)
                if not chunk:
                    break
                send_encrypted(conn, chunk, enc_cipher)

        ack_raw = conn.recv(1024)
        ack = dec_cipher.process(ack_raw).decode("utf-8", errors="replace") if ack_raw else ""
        status = "Verified" if ack.startswith("OK:") else "Failed"
        log_transfer(safe_name, file_size, addr[0], status, "Server -> Client")
        print(f"[DOWNLOAD {status.upper()}] '{safe_name}' -> {addr[0]}")

    except (OSError, UnicodeDecodeError, struct.error) as error:
        print(f"[ERROR] Download for {addr}: {error}")


def handle_client(conn, addr):
    print(f"[CONNECTED] Client connected from {addr[0]}:{addr[1]}")
    try:
        # 1. Challenge-Response Authentication Handshake
        nonce = generate_nonce()
        conn.sendall(nonce)

        client_tag = recv_exact(conn, AUTH_TAG_SIZE)
        if client_tag is None:
            return

        pin = get_server_pin()
        if not verify_auth_tag(pin, nonce, client_tag):
            print(f"[AUTH FAILED] Invalid PIN from {addr[0]}:{addr[1]}")
            conn.sendall(b"AUTH_FAIL")
            return

        conn.sendall(b"AUTH_OK__")

        # 2. Initialize independent send/receive stream ciphers from session key
        session_key = derive_session_key(pin, nonce)
        dec_cipher = StreamCipher(session_key + b"C2S")
        enc_cipher = StreamCipher(session_key + b"S2C")

        cmd = recv_encrypted(conn, 1, dec_cipher)
        if cmd is None:
            return

        if cmd == b"L":
            handle_list(conn, addr, enc_cipher)
        elif cmd == b"D":
            handle_download(conn, addr, dec_cipher, enc_cipher)
        elif cmd == b"U":
            handle_upload(conn, addr, dec_cipher, enc_cipher)
    finally:
        conn.close()
        print(f"[DISCONNECTED] {addr[0]}:{addr[1]}\n")


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)
    print(f"[LISTENING] Secure Two-Way File Transfer Server on {HOST}:{PORT} (PIN: {get_server_pin()})...")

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