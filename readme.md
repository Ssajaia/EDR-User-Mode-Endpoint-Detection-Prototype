# EDR – User‑Mode Endpoint Detection Prototype

## Overview
This project is a **minimal, user‑mode Endpoint Detection & Response (EDR) prototype for Windows**. It focuses on **process‑level threat detection** using lightweight heuristics and native Windows APIs.

The goal of this project is not to replicate a full commercial EDR, but to demonstrate **how real EDR engines start**: visibility, telemetry, and decision logic.

This implementation intentionally avoids kernel drivers, filesystem crawling, persistence, or networking to keep the scope tight, auditable, and ethical.

---

## Key Capabilities

- Enumerates all running processes
- Collects security‑relevant metadata
- Verifies Authenticode signatures
- Analyzes parent–child relationships
- Detects common malware execution patterns
- Produces a bounded risk score (0–100)
- Generates actionable alerts

---

## Detection Logic

The engine uses **rule‑based heuristics**, each contributing to a cumulative risk score.

### Implemented Rules

| Rule | Description | Risk Impact |
|----|----|----|
| Suspicious location | Execution from AppData, Temp, Downloads | High |
| Unsigned binary | No valid Authenticode signature | High |
| Parent anomaly | explorer.exe launching non‑Windows binaries | Medium |
| Double extension | e.g. document.pdf.exe | High |

Alerts are raised when the total risk score reaches or exceeds **50**.

---

## Example Output

```
[!] ALERT
   PID: 4120
   Name: updater.exe
   Path: C:\Users\User\AppData\Local\Temp\updater.exe
   Signed: No
   Risk Score: 75
```

---

## Architecture

The binary is organized around logical components:

```
edr.exe
 ├─ Process Enumeration
 ├─ Process Inspection
 ├─ Signature Verification
 ├─ Rule Engine
 ├─ Risk Scoring
 └─ Reporting
```

All functionality is implemented in a **single user‑mode executable**.

---

## Technology Stack

- **Language:** C++
- **Platform:** Windows 10 / 11
- **APIs:** Win32, ToolHelp32, WinTrust
- **Compiler:** MSVC (Visual Studio)

MinGW is intentionally unsupported due to incomplete Windows SDK coverage.

---

## Build Instructions

### Requirements

- Visual Studio (Desktop development with C++)
- Windows 10/11 SDK
- Developer Command Prompt

### Compile

```
cl /EHsc main.cpp wintrust.lib crypt32.lib
```

For x64 builds, use the **x64 Native Tools Command Prompt**.

---

## Execution

Run the compiled binary from an elevated command prompt:

```
main.exe
```

Administrator privileges are recommended for maximum visibility.

---

## Design Decisions

- **User‑mode only:** avoids instability and ethical concerns
- **No filesystem crawling:** reduces noise and performance impact
- **No persistence:** ensures non‑intrusive operation
- **Heuristic‑based:** transparent and explainable detections

---

## Limitations

This prototype intentionally does **not** include:

- Kernel‑mode drivers
- Real‑time event tracing
- Memory scanning
- Network telemetry
- Evasion resistance

As a result, very short‑lived or fileless threats may not be detected.

---

## Ethical Notice

This project is **defensive security software** intended for:

- Learning operating system internals
- Understanding endpoint detection logic
- Blue‑team research and experimentation

It does **not** exploit vulnerabilities, collect user data, or persist on the system.

---

## Future Extensions

The architecture is designed to be extended with:

- ETW‑based real‑time process monitoring
- Command‑line analysis
- JSON telemetry output
- Baseline allow‑listing
- Kernel visibility (optional)

---

## License

Educational and research use only.

---

## Author

Saba Sajaia

Computer Science – Cybersecurity Focus

