import hashlib
import json
import os
import socket
import struct

BUFFER_SIZE = 4096
HEADER_SIZE = 76
MAX_FILENAME_SIZE = 255

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOWNLOAD_DIR = os.path.join(BASE_DIR, "client_downloads")
os.makedirs(DOWNLOAD_DIR, exist_ok=True)


def recv_exact(conn, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = conn.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


def compute_sha256(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as file:
        while True:
            chunk = file.read(BUFFER_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def send_file(server_ip, port, filepath):
    if not os.path.isfile(filepath):
        print(f"[ERROR] File not found: {filepath}")
        return

    filename = os.path.basename(filepath).encode("utf-8")
    if not 1 <= len(filename) <= MAX_FILENAME_SIZE:
        print(f"[ERROR] Filename must be between 1 and {MAX_FILENAME_SIZE} UTF-8 bytes.")
        return

    file_size = os.path.getsize(filepath)
    file_hash = compute_sha256(filepath).encode("ascii")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        print(f"[CONNECTING] Connecting to {server_ip}:{port}...")
        client.connect((server_ip, port))

        header = struct.pack("!IQ64s", len(filename), file_size, file_hash)
        client.sendall(b"U" + header + filename)

        sent = 0
        with open(filepath, "rb") as file:
            while True:
                chunk = file.read(BUFFER_SIZE)
                if not chunk:
                    break
                client.sendall(chunk)
                sent += len(chunk)
                percent = (sent / file_size) * 100 if file_size else 100
                print(
                    f"\r[SENDING] {sent}/{file_size} bytes ({percent:.1f}%)",
                    end="",
                    flush=True,
                )

        print()
        response = bytearray()
        while True:
            chunk = client.recv(1024)
            if not chunk:
                break
            response.extend(chunk)
        print(f"[SERVER RESPONSE] {response.decode('utf-8', errors='replace')}")


def list_server_files(server_ip, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect((server_ip, port))
        client.sendall(b"L")

        len_bytes = recv_exact(client, 4)
        if not len_bytes:
            print("[ERROR] No response from server.")
            return []
        (payload_len,) = struct.unpack("!I", len_bytes)
        payload = recv_exact(client, payload_len)
        data = json.loads(payload.decode("utf-8"))
        files = data.get("files", [])

        print("\n--- Files Available on Server ---")
        if not files:
            print("(No files available on server)")
        else:
            for idx, item in enumerate(files, 1):
                print(f"{idx}. {item['name']} ({item['size']} bytes) | Modified: {item['modified']}")
        print("---------------------------------\n")
        return files


def download_file(server_ip, port, filename):
    encoded_name = filename.encode("utf-8")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(15)
        client.connect((server_ip, port))
        client.sendall(b"D" + struct.pack("!I", len(encoded_name)) + encoded_name)

        header = recv_exact(client, HEADER_SIZE)
        if header is None or len(header) < HEADER_SIZE:
            print("[ERROR] File not found on server or transfer aborted.")
            return

        name_len, file_size, expected_hash = struct.unpack("!IQ64s", header)
        if name_len == 0:
            print("[ERROR] Server reported file not found.")
            return

        name_bytes = recv_exact(client, name_len)
        if name_bytes is None:
            print("[ERROR] Disconnected while reading filename.")
            return

        safe_name = os.path.basename(name_bytes.decode("utf-8"))
        expected_hash = expected_hash.decode("ascii")
        save_path = os.path.join(DOWNLOAD_DIR, safe_name)

        sha256 = hashlib.sha256()
        received = 0
        with open(save_path, "wb") as f:
            while received < file_size:
                chunk = client.recv(min(BUFFER_SIZE, file_size - received))
                if not chunk:
                    break
                f.write(chunk)
                sha256.update(chunk)
                received += len(chunk)
                percent = (received / file_size) * 100 if file_size else 100
                print(
                    f"\r[DOWNLOADING] {received}/{file_size} bytes ({percent:.1f}%)",
                    end="",
                    flush=True,
                )
        print()

        if received == file_size and sha256.hexdigest() == expected_hash:
            client.sendall(b"OK: Verified")
            print(f"[SUCCESS] Downloaded to '{save_path}' | SHA-256 verified.")
        else:
            if os.path.exists(save_path):
                os.remove(save_path)
            client.sendall(b"FAIL: Checksum mismatch")
            print("[ERROR] Download corrupted or SHA-256 mismatch.")


if __name__ == "__main__":
    server_ip = input("Enter Server IP (default 127.0.0.1): ").strip() or "127.0.0.1"
    while True:
        print("\n1. Send file to Server")
        print("2. View files on Server")
        print("3. Download file from Server")
        print("4. Exit")
        choice = input("Choose option (1-4): ").strip()

        if choice == "1":
            filepath = input("Enter path of file to send: ").strip().strip('"')
            send_file(server_ip, 5001, filepath)
        elif choice == "2":
            list_server_files(server_ip, 5001)
        elif choice == "3":
            files = list_server_files(server_ip, 5001)
            if files:
                sel = input("Enter filename or number to download: ").strip()
                if sel.isdigit() and 1 <= int(sel) <= len(files):
                    download_file(server_ip, 5001, files[int(sel) - 1]["name"])
                else:
                    download_file(server_ip, 5001, sel)
        elif choice == "4":
            break