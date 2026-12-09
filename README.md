# Splunk & Sysmon Cloud Detection Lab

A cloud-hosted blue-team detection engineering and SOC triage lab built on Microsoft Azure. This project demonstrates end-to-end Windows endpoint telemetry collection using **Sysmon** and the **Splunk Universal Forwarder**, custom **SPL detection rules**, scheduled alerting, and structured **MITRE ATT&CK** incident triage.

## Lab Architecture

```text
[ win-endpoint (Windows Server 2022) ]
   ├── Sysmon64 (SwiftOnSecurity config) ──► Microsoft-Windows-Sysmon/Operational
   ├── Windows Security Log ───────────────► Event IDs 4624, 4625
   └── Splunk Universal Forwarder (TCP 9997)
                  │
                  ▼
[ splunk-server (Ubuntu 24.04 LTS) ]
   └── Splunk Enterprise ──► index=homelab ──► Scheduled SPL Alerts
```

## Technologies Used
* **Cloud Infrastructure:** Microsoft Azure (Ubuntu 24.04 LTS & Windows Server 2022 VMs, NSG firewall rules)
* **SIEM & Log Forwarding:** Splunk Enterprise, Splunk Universal Forwarder
* **Endpoint Telemetry:** Microsoft Sysinternals Sysmon (`SwiftOnSecurity` baseline configuration)
* **Frameworks:** MITRE ATT&CK (`T1110`, `T1059.001`, `T1027`)

## Detections Implemented

1. **Windows Brute-Force Attempt (`detections/brute_force_rdp.spl`)**
   * Aggregates `EventCode=4625` (failed logons) into 5-minute time buckets (`bin _time span=5m`) and triggers an alert when failed attempts reach `>= 10` against a host.
2. **Encoded PowerShell Execution (`detections/encoded_powershell.spl`)**
   * Parses XML-rendered Sysmon `Event ID 1` process creation logs using `rex` to detect `powershell.exe` invoked with `-enc` or `-EncodedCommand` flags, surfacing parent-child process lineage (`cmd.exe` -> `powershell.exe`) and file hashes.

## Screenshots

### Brute-Force Detection Query (`EventCode=4625`)
![Brute-Force Detection](screenshots/bruteforce_detection.png)

### Encoded PowerShell Detection Query (`Sysmon Event ID 1`)
![Encoded PowerShell Detection](screenshots/powershell_detection.png)

### Triggered Alert Queue
![Triggered Alerts](screenshots/triggered_alerts.png)

## Key Takeaways
* **Service Account Permissions:** Windows custom event channels such as `Microsoft-Windows-Sysmon/Operational` require elevated service read access (`LocalSystem` or explicit channel ACLs) on the Splunk Universal Forwarder to avoid `errorCode=5` ingestion failures.
* **XML Field Extraction:** Enabling `renderXml = true` in `inputs.conf` preserves full Sysmon metadata while allowing targeted `rex` extraction in SPL.
* **Cloud Hardening:** Restricting inbound NSG rules strictly to trusted IP addresses prevents automated internet scanners from targeting management ports (`22`, `3389`, `8000`).
