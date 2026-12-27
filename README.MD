# QuantumMessenger

**QuantumMessenger** is a learning project that explores secure communication between two applications using TCP networking and modern cryptographic algorithms.

The project allows a client and a server to exchange messages through an encrypted communication channel. It combines post-quantum key encapsulation with symmetric authenticated encryption.

> **Project status:** Educational prototype. Some important security features are not yet implemented. It is not intended for production use.

## Features

- TCP client-server communication.
- Post-quantum key establishment using **ML-KEM-768**.
- Symmetric key derivation using **HKDF-SHA-256**.
- Message encryption and authentication using **AES-256-GCM**.
- Separate encryption keys for each communication direction.
- Basic bidirectional messaging.
- Cryptographic tests for key agreement, key derivation and message encryption.

## Technologies

- C#
- .NET
- TCP networking (`TcpClient`, `TcpListener`, `NetworkStream`)
- [Bouncy Castle](https://www.bouncycastle.org/) for ML-KEM-768
- ML-KEM-768
- HKDF-SHA-256
- AES-256-GCM

## Project Structure

```text
QuantumMessenger/
│
├── QuantumMessenger.sln
├── README.md
├── DOCUMENTATION.md
│
├── QuantumMessenger.Server/
│   └── Server application
│
├── QuantumMessenger.Client/
│   └── Client application
│
├── QuantumMessenger.Cryptography/
│   └── Cryptographic services
│
└── QuantumMessenger.Tests/
    └── Cryptographic tests
```

## How It Works

1. The server starts listening for TCP connections.
2. The client connects to the server.
3. The server generates an ML-KEM-768 key pair and sends its public key to the client.
4. The client uses that public key to encapsulate a shared secret.
5. The client sends the encapsulation ciphertext to the server.
6. The server decapsulates the ciphertext using its private key.
7. Both sides derive matching AES keys using HKDF-SHA-256.
8. Messages are encrypted and authenticated using AES-256-GCM.
9. Both client and server can send and receive encrypted messages.

For more technical details, see [DOCUMENTATION.md](DOCUMENTATION.md).

## Running the Project

Open a terminal in the solution directory.

### 1. Build the solution

```bash
dotnet build
```

### 2. Start the server

In the first terminal:

```bash
dotnet run --project QuantumMessenger.Server
```

### 3. Start the client

In a second terminal:

```bash
dotnet run --project QuantumMessenger.Client
```

The client connects to the server using the loopback address (`127.0.0.1`) and port `5000`.

Once connected, both applications can exchange messages through their respective terminals.

### 4. Run the cryptographic tests

```bash
dotnet run --project QuantumMessenger.Tests
```

## Current Limitations

The current implementation is a prototype and still requires important security improvements:

- Server authentication and protection against Man-in-the-Middle attacks.
- Replay attack protection.
- Explicit nonce lifecycle and reuse prevention.
- More robust connection termination and error handling.
- Improved TCP protocol validation.
- Testing communication between different computers.

**Do not use this implementation to protect real-world sensitive information.**

## Purpose

The main purpose of QuantumMessenger is to understand how post-quantum key establishment, symmetric encryption, key derivation and network communication can work together in a secure messaging application.