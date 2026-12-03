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
    PC01 -.->|FIM / SCA / Active Response| WAZUH ```
