# 📊 Scenario 5: Multi-Panel SOC Operational Dashboard in Splunk

A centralized **Single Pane of Glass** dashboard built in Splunk Classic Dashboards (Dark Theme) consolidating telemetry from Scenarios 1–4 across `DC01` and `PC01`.

![SOC Operations Dashboard](../images/05-soc-dashboard-splunk.png)

## Included Panels
1. **Total Failed Logons (`Event ID 4625`)** – KPI counter tracking authentication failures across the domain.
2. **AD Account & Group Changes (`Event ID 4720 / 4728 / 4732`)** – KPI counter highlighting account creation and privileged group modifications on `DC01`.
3. **Failed Logons Over Time (`T1110`)** – Hourly `timechart` split by host to spot sudden Password Spraying / Brute-Force spikes.
4. **Top Targeted Accounts (`Event ID 4625`)** – Bar chart identifying the most frequently targeted domain accounts.
5. **Recent Suspicious Endpoint Activity** – Unified table correlating Sysmon `Event ID 1` and `Event ID 13` activity mapped directly to MITRE ATT&CK (`T1087`, `T1059.001`, `T1547.001`, `T1053.005`).
