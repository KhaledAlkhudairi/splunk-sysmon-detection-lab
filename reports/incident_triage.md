# SOC Incident Triage Report — Lab Simulation

## Incident Overview
* **Date:** December 9, 2026
* **Affected Endpoint:** `win-endpoint` (Windows Server 2022)
* **SIEM Platform:** Splunk Enterprise (`index=homelab`)
* **Telemetry Sources:** Windows Security Event Log (`4624`, `4625`) & Sysmon (`Event ID 1`)

---

## Alert 1: Windows Brute-Force Attempt
* **MITRE ATT&CK Mapping:** `T1110` — Brute Force
* **Severity:** Medium / High
* **Trigger Logic:** `>= 10` failed logon events (`EventCode=4625`) within a 5-minute window grouped by source IP and host.
* **Investigation Findings:**
  * Observed **12 consecutive failed SMB/IPC$ authentication attempts** (`EventCode=4625`) targeting the local `Administrator` account within a single 5-minute bucket.
  * Confirmed whether any subsequent `EventCode=4624` (successful logon) occurred from the same source IP to rule out credential compromise.
* **Containment & Remediation:**
  1. Block the offending source IP at the host firewall and perimeter Network Security Group (NSG).
  2. Enforce account lockout thresholds and strong password policies on local administrative accounts.
  3. Disable SMBv1 and restrict administrative share access (`IPC$`, `ADMIN$`).
* **False-Positive Tuning:** Exclude known vulnerability scanners or misconfigured service accounts after verifying authorized change tickets.

---

## Alert 2: Encoded PowerShell Execution
* **MITRE ATT&CK Mapping:** `T1059.001` (PowerShell) & `T1027` (Obfuscated Files or Information)
* **Severity:** High
* **Trigger Logic:** Sysmon `Event ID 1` (Process Create) where `powershell.exe` executes with `-enc` or `-EncodedCommand` arguments.
* **Investigation Findings:**
  * **Parent Process:** `C:\Windows\System32\cmd.exe`
  * **Child Process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  * **Command Line:** `powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA`
  * **Decoded Payload:** Base64 UTF-16LE string decodes to `whoami` (benign discovery command used for detection validation).
* **Containment & Remediation:**
  1. Decode the Base64 payload in an isolated environment to assess intent and check for secondary payload downloads (`IEX`, `DownloadString`).
  2. Inspect child network connections (`Sysmon Event ID 3`) and file creations (`Sysmon Event ID 11`) tied to the parent process GUID.
  3. Isolate the endpoint if unauthorized command-and-control or lateral movement indicators appear.
* **False-Positive Tuning:** Baseline legitimate IT management scripts (e.g., SCCM, Intune, or Azure VM extensions) and whitelist known signed parent paths if needed.
