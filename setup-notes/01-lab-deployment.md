# 🛠️ Lab Deployment & Telemetry Pipeline Setup

This document outlines the deployment architecture, network configuration, log ingestion pipeline, and key troubleshooting steps resolved during the initial build of the SOC home lab.

---

## 1. Network Architecture (`VMnet2`)
To isolate attack simulations from the host network while maintaining outbound internet access for updates and tool downloads, a dedicated NAT virtual network (`VMnet2`) was configured in VMware Workstation:

* **Subnet:** `192.168.135.0/24`
* **Default Gateway:** `192.168.135.2`
* **Primary DNS Server:** `192.168.135.20` (`DC01` — required for Active Directory service discovery and Kerberos authentication)

| Hostname | Operating System | IP Address | Role & Installed Services |
| :--- | :--- | :--- | :--- |
| `splunk-siem` | Ubuntu Server | `192.168.135.10` | Splunk Enterprise (Web UI `:8000`, Receiving `:9997`) |
| `DC01` | Windows Server 2022 | `192.168.135.20` | Active Directory (`lab.local`), DNS, Sysmon, Splunk UF |
| `PC01` | Windows 11 Pro | `192.168.135.30` | Domain-joined Endpoint, Sysmon, Splunk UF |

---

## 2. Telemetry & Log Ingestion Pipeline
To achieve full visibility across both authentication events and low-level endpoint activity, each Windows host was configured with:
1. **Sysmon64** deployed using the community-standard `SwiftOnSecurity` configuration (`sysmonconfig-export.xml`) to capture process creation (`Event ID 1`), network connections (`Event ID 3`), registry modifications (`Event ID 13`), and DNS queries (`Event ID 22`).
2. **Splunk Universal Forwarder** configured via `inputs.conf` (`renderXml = true`) to ship logs over TCP port `9997` into two dedicated indexes:
   * `index=wineventlog` — Windows Security, System, and Application logs.
   * `index=sysmon` — `Microsoft-Windows-Sysmon/Operational` channel.

---

## 3. Troubleshooting & Challenges Resolved

Building the environment from scratch surfaced several real-world administrative and telemetry issues that were diagnosed and resolved:

### Issue 1: Splunk Search Blocked by LVM Disk Space Allocation
* **Symptom:** Splunk Web UI displayed a warning banner and paused search execution due to reaching the minimum free disk space threshold on the Ubuntu SIEM server, despite adequate virtual disk size.
* **Root Cause:** Ubuntu Server's default LVM configuration did not allocate 100% of the underlying virtual disk space to the root logical volume (`ubuntu-lv`).
* **Resolution:** Extended the logical volume to consume all unallocated disk space (`lvextend -l +100%FREE` followed by `resize2fs`) and verified free space via `df -h`, immediately restoring Splunk indexing and search operations.

### Issue 2: Sysmon Logs Missing from `PC01` (`errorCode=5` / Access Denied)
* **Symptom:** Windows Security logs (`wineventlog`) arrived from `PC01`, but `index=sysmon` returned zero events for the workstation. Inspecting `splunkd.log` revealed:
  `WinEventLogChannel::subscribeToEvtChannel: Could not subscribe to Windows Event Log channel 'Microsoft-Windows-Sysmon/Operational': errorCode=5`
* **Root Cause:** The `SplunkForwarder` service on `PC01` was running under a restricted service account lacking read permissions to the protected Sysmon Operational channel.
* **Resolution:** Reconfigured the `SplunkForwarder` service identity to `LocalSystem` via WMI (`Win32_Service.Change`) and restarted the service, establishing full Sysmon telemetry ingestion.

### Issue 3: Windows 11 OOBE Network & Disk Requirements in VMware
* **Symptom:** Windows 11 Setup rejected the initial `40 GB` virtual disk (requiring at least `52 GB`) and blocked offline local account creation during OOBE.
* **Resolution:** Expanded the virtual NVMe disk to `64 GB`, bypassed online Microsoft Account enforcement using `oobe\bypassnro` / *Domain join instead*, assigned a static IP (`192.168.135.30`) pointing DNS to `DC01`, and joined the host to `lab.local`.

---

## 4. Baseline Snapshots
Clean VMware snapshots (`DC01_Ready`, `PC01_Sysmon_OK`, `Splunk_Ready`) were taken after verifying bidirectional log ingestion so the lab can be reverted instantly between attack simulations.
