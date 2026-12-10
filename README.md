# 🛡️ Home SOC Lab & Detection Engineering (Splunk, AD, Sysmon)

An isolated enterprise network laboratory built from scratch to simulate real-world cyberattacks (mapped to **MITRE ATT&CK**), analyze endpoint and Active Directory telemetry, and develop custom detection rules and operational dashboards in **Splunk**.

---

## 🎯 Project Objectives
* **Infrastructure & Telemetry:** Deploy a functional Active Directory environment (`lab.local`) with centralized log ingestion via Splunk Universal Forwarder and Sysmon (`SwiftOnSecurity` configuration).
* **Threat Hunting & Detection Engineering:** Write custom **SPL (Search Processing Language)** queries and scheduled alerts to detect reconnaissance, obfuscated PowerShell, brute-force attacks, persistence, and lateral movement.
* **Incident Analysis & Reporting:** Document simulated attacks end-to-end—including execution steps, raw log indicators (IOCs), SPL detection logic, and remediation recommendations.
* **SIEM Visualization:** Build a multi-panel SOC operational dashboard for real-time monitoring of authentication anomalies and suspicious process execution.

---

## 🏗️ Lab Architecture

All virtual machines operate inside an isolated NAT virtual network (`VMnet2` – `192.168.135.0/24`) in VMware Workstation.

```mermaid
graph TD
    subgraph VMnet2 [Isolated Lab Network: 192.168.135.0/24]
        DC01["<b>DC01 (Domain Controller)</b><br/>Windows Server 2022<br/>IP: 192.168.135.20<br/>AD DS, DNS, Sysmon, Splunk UF"]
        PC01["<b>PC01 (Workstation)</b><br/>Windows 11 Pro<br/>IP: 192.168.135.30<br/>Domain-joined, Sysmon, Splunk UF"]
        SIEM["<b>SIEM Server</b><br/>Ubuntu Server<br/>IP: 192.168.135.10<br/>Splunk Enterprise (Port 8000 / 9997)"]
        KALI["<b>Attacker Machine (Planned - Phase 2)</b><br/>Kali Linux<br/>IP: 192.168.135.50"]
        WAZUH["<b>XDR / FIM Server (Planned - Phase 3)</b><br/>Wazuh Manager & Agents<br/>IP: 192.168.135.40"]
    end

    DC01 -->|Logs: WinEventLog & Sysmon :9997| SIEM
    PC01 -->|Logs: WinEventLog & Sysmon :9997| SIEM
    PC01 <-->|Auth / DNS / GPO| DC01
    KALI -.->|Attack Simulations| PC01
    KALI -.->|Attack Simulations| DC01
    DC01 -.->|FIM / SCA / Active Response| WAZUH
    PC01 -.->|FIM / SCA / Active Response| WAZUH
```

### Tech Stack & Log Sources

| Component | Role | IP Address | Telemetry / Indexes |
| :--- | :--- | :--- | :--- |
| **Ubuntu Server** | SIEM Indexer & Search Head (Splunk Enterprise) | `192.168.135.10` | `index=wineventlog`, `index=sysmon` |
| **DC01** | Active Directory Domain Controller (`lab.local`) | `192.168.135.20` | Security, System, Application, Sysmon (`Event ID 1, 3, 11, 13, 22`) |
| **PC01** | Corporate Endpoint (Windows 11 Pro) | `192.168.135.30` | Security, System, Application, Sysmon (`SwiftOnSecurity` config) |
| **Wazuh Server** | XDR, FIM & Vulnerability Detection *(Planned - Phase 3)* | `192.168.135.40` | File Integrity Monitoring, CIS Benchmarks, Active Response |
| **Kali Linux** | Red Team / Adversary Simulation *(Planned - Phase 2)* | `192.168.135.50` | Network & AD attack simulation (`nmap`, `Impacket`, `CrackMapExec`) |

---

## 📂 Repository Structure

```text
├── README.md                  # Project overview, architecture diagram, and roadmap
├── setup-notes/               # Deployment steps & real-world troubleshooting notes
│   └── 01-lab-deployment.md   # Network config, Splunk disk limits, Sysmon ACL fixes
├── detection-rules/           # Standalone SPL queries mapped to MITRE ATT&CK
│   └── (Coming soon)
├── incident-reports/          # Detailed step-by-step attack & detection walkthroughs
│   └── (Coming soon)
└── images/                    # Screenshots of Splunk queries, alerts, and dashboards
```

---

## 🧪 Attack Scenarios & Detection Roadmap

### Phase 1: Endpoint & Active Directory Telemetry (Splunk)
* [X] **Scenario 1:** Active Directory Discovery (`T1087`, `T1069`) & Encoded PowerShell Execution (`T1059.001`)
* [X] **Scenario 2:** Password Spraying / Brute-Force Detection (`T1110`) & Automated Alerting
* [ ] **Scenario 3:** Registry Run Key Persistence (`T1547.001`) & Scheduled Task Creation (`T1053.005`)
* [ ] **Scenario 4:** Privilege Escalation & Domain Admin Group Modification (`T1098`, `T1136`)
* [ ] **Scenario 5:** Multi-Panel SOC Operational Dashboard in Splunk

### Phase 2: External Adversary Simulation (Kali Linux)
* [ ] **Scenario 6:** Network & SMB Enumeration (`T1046`)
* [ ] **Scenario 7:** Kerberoasting Attack Detection (`T1558.003` – Event ID 4769 RC4)
* [ ] **Scenario 8:** LSASS Credential Dumping (`T1003.001` – Sysmon Event ID 10)
* [ ] **Scenario 9:** Lateral Movement via PsExec / WinRM (`T1021.002`)

### Phase 3: XDR & Active Defense (Wazuh Integration)
* [ ] Deploy Wazuh Manager & Agents for File Integrity Monitoring (FIM), CIS Benchmarks (SCA), and Active Response.
