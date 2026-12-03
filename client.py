import hashlib
import os
import socket
import struct

BUFFER_SIZE = 4096
MAX_FILENAME_SIZE = 255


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
        client.sendall(header + filename)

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


if __name__ == "__main__":
    server_ip = input("Enter Server IP (default 127.0.0.1): ").strip() or "127.0.0.1"
    filepath = input("Enter path of file to send: ").strip().strip('"')
    send_file(server_ip, 5001, filepath)
