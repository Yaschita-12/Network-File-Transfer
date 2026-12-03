\# Network File Transfer Application



A Python-based network file transfer application that uses TCP socket programming to transfer files between computers over a network. The application includes web-based sender and receiver dashboards and SHA-256 checksum verification to ensure file integrity.



\## Features



\- \*\*TCP File Transfer:\*\* Transfers files reliably using TCP socket communication.

\- \*\*Web-Based Sender Interface:\*\* Allows users to select and send files through a browser.

\- \*\*Receiver Dashboard:\*\* Displays received files, file sizes, sender IP addresses, and transfer details.

\- \*\*SHA-256 Integrity Verification:\*\* Verifies file integrity by comparing checksums calculated before and after transfer.

\- \*\*Transfer History:\*\* Stores transfer details, timestamps, and verification status.

\- \*\*Multi-Client Support:\*\* Uses threading to handle multiple client connections.



\## Technologies Used



\- Python

\- TCP Socket Programming

\- HTML

\- CSS

\- JavaScript

\- HTTP Server

\- SHA-256 Hashing

\- Git and GitHub



\## Project Structure



```text

Network-File-Transfer/

│

├── client.py

├── server.py

├── web\_client.py

├── server\_dashboard.py

├── .gitignore

└── README.md

```



\## System Architecture



The application consists of three main components:



1\. \*\*Sender Interface (`web\_client.py`):\*\* Provides a browser-based interface for selecting files and specifying the receiver's IP address.

2\. \*\*TCP Server (`server.py`):\*\* Receives files through TCP socket connections, verifies their SHA-256 checksums, and saves them in the `received\_files` directory.

3\. \*\*Receiver Dashboard (`server\_dashboard.py`):\*\* Displays received files and their transfer verification details.



The sender interface forwards uploaded files to the receiver using the TCP transfer protocol.



\## How File Transfer Works



1\. The sender selects a file through the web interface.

2\. The sender interface calculates the file's SHA-256 checksum.

3\. File metadata, including filename, file size, and checksum, is sent to the receiver.

4\. The file is transferred in chunks using TCP.

5\. The receiver calculates the SHA-256 checksum of the received file.

6\. The sender and receiver checksums are compared.

7\. The receiver records the transfer status as \*\*Verified\*\* or \*\*Failed\*\*.



\## Installation and Execution



\### Prerequisites



\- Python 3 installed on both computers.

\- Both computers connected to the same Wi-Fi network for LAN transfers.



\### 1. Clone the Repository



```bash

git clone https://github.com/Yaschita-12/Network-File-Transfer.git

```



Navigate to the project directory:



```bash

cd Network-File-Transfer

```



\### 2. Start the Receiver



On the receiver computer, open a terminal and run:



```bash

python server.py

```



Open another terminal and run:



```bash

python server\_dashboard.py

```



The TCP server listens on port `5001`, and the receiver dashboard runs on port `8001`.



\### 3. Start the Sender



On the sender computer, run:



```bash

python web\_client.py

```



Open the sender interface in a browser:



```text

http://127.0.0.1:8000

```



Enter the receiver computer's IPv4 address and port `5001`, select a file, and initiate the transfer.



\### 4. Access the Receiver Dashboard



On the receiver computer:



```text

http://127.0.0.1:8001

```



From another computer on the same network, use:



```text

http://RECEIVER-IP:8001

```



Replace `RECEIVER-IP` with the receiver computer's actual IPv4 address.



\*\*Note:\*\* For transfers between two computers, allow the required TCP ports (`5001` and `8001`) through Windows Firewall on the receiver's private network.



\## Security and Integrity



SHA-256 checksum verification helps detect accidental file corruption or incomplete transfers. It does not encrypt file contents or authenticate the sender. Use the application only on trusted networks.



\## Future Enhancements



\- User authentication and access control.

\- Encrypted file transfers.

\- Improved transfer progress and error reporting.

\- Support for larger-scale file sharing.



\## Author



Developed as a Computer Networks project using Python TCP socket programming.

