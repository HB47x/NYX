# NYX-C2

NYX-C2 is a Command-and-Control (C2) framework developed for research, testing, and educational purposes. It demonstrates how an implant communicates with a C2 server, receives commands, and returns execution results.

## Overview

The project consists of two primary components:

- **Implant:** A Rust-based client responsible for communicating with the C2 server and performing configured operations on the endpoint.
- **C2 Server:** A Python-based server that manages implant registration, command distribution, and result collection.

The project demonstrates several techniques commonly studied in malware analysis and defensive security research.

## Key Capabilities

### 1. Command and Control Communication

- HTTPS-based communication between the implant and C2 server.
- DNS TXT record-based communication mechanism.
- Implant registration and identification.
- Command retrieval and execution-result reporting.

### 2. Encryption and Configuration Protection

- XChaCha20-Poly1305 authenticated encryption.
- HKDF-SHA256-based key derivation.
- Configuration obfuscation mechanisms.
- Additional encoding and transformation routines.

### 3. Endpoint Operations

- Command execution.
- File transfer operations.
- Process-related operations.
- Endpoint information collection.

## Protocol Overview

The project implements the following communication paths:

| Endpoint / Mechanism | Purpose |
|---|---|
| `/api/v1/reg` | Implant registration |
| `/api/v1/cmd` | Command retrieval |
| `/api/v1/res` | Execution-result submission |
| DNS TXT | Alternative communication mechanism |

## Security Considerations

The project contains functionality associated with remote command execution, persistence, defense evasion, and process manipulation.

These capabilities should be handled carefully and tested only in isolated, authorized environments.

For defensive security research, the project can be used to study:

- Command-and-control communication patterns.
- Endpoint detection and response telemetry.
- Malware execution behavior.
- Process injection and memory manipulation.
- Network-based detection opportunities.
- MITRE ATT&CK technique mapping.

## Disclaimer

This project is intended strictly for educational purposes, malware analysis, and authorized security research.

Do not deploy or execute the implant on systems without explicit authorization. The author is not responsible for misuse, damage, or unauthorized activity involving this project.

