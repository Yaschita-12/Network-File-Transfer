# NetTransfer — Secure Two-Way TCP Network File Transfer System

A bidirectional client-server file transfer application built with **Python TCP Socket Programming**, implementing the **CIA Triad (Confidentiality, Integrity, Availability)** alongside custom binary framing, 4 KB chunked streaming, real-time web dashboards, and persistent transfer audit logs.

---

## Core Capabilities

* **Full Two-Way File Transfer (`Client ↔ Server`):**
  * **Client → Server Upload (Port `5001`):** Client authenticates with the shared PIN, encrypts file chunks, and uploads directly to the Server.
  * **Server → Shared Pool + Client Pull (Port `5001`):** Server publishes files to a shared pool; authenticated Clients browse live inventory and download selected files on demand.
  * **Server → Client Direct Push (Port `5002`):** Server authenticates and pushes files directly to an active Client IP in real time.
* **CIA Triad Security Architecture (`security_utils.py`):**
  * **Authentication:** Challenge-response handshake using a random 16-byte nonce and `HMAC-SHA256` PIN verification (raw PIN is never sent over the network).
  * **Confidentiality:** Derives a unique 256-bit session key per transfer via `PBKDF2-HMAC-SHA256` and encrypts all headers, filenames, and file chunks using a SHA-256 CTR-mode stream cipher.
  * **Integrity:** Computes end-to-end `SHA-256` digests before transmission and verifies every byte on arrival, automatically discarding corrupted/incomplete files.
  * **Availability:** Multi-threaded TCP servers (`threading`) handle concurrent client connections without blocking.

---

## Project Structure

```text
CNS/
├── security_utils.py       # HMAC-SHA256 PIN auth, PBKDF2 key derivation & stream cipher
├── server.py               # Multi-threaded Two-Way TCP Server (Port 5001)
├── server_dashboard.py     # Server Web UI: Publish, Direct Push, PIN & Logs (Port 8001)
├── web_client.py           # Client Web UI: Send, Pull, Push Listener & Logs (Ports 8000 & 5002)
├── client.py               # Interactive CLI Two-Way TCP Client
├── received_files/         # Server file storage pool
├── client_downloads/       # Verified files received/downloaded by Client
├── transfer_history.jsonl  # Server-side transfer audit log
└── client_history.jsonl    # Client-side transfer audit log