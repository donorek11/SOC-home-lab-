# 🔍 Incident Report 03: Windows Persistence via Registry Run Keys & Scheduled Tasks

## 1. Executive Summary
During an adversary simulation on workstation `PC01` (`192.168.135.30`), an unprivileged domain user account (`LAB\j.kowalski`) established two distinct persistence mechanisms to maintain execution across system logons and time intervals:
1. **Registry Run Key Modification (`T1547.001`):** Adding an arbitrary executable (`calc.exe`) disguised as `UpdaterService` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
2. **Scheduled Task Creation (`T1053.005`):** Registering a recurring task (`WindowsHealthCheck`) via `schtasks.exe` executing every 30 minutes.

Both techniques were captured via Sysmon (`Event ID 13` and `Event ID 1`) and detected in Splunk, including iterative alert tuning to eliminate benign Windows and browser noise.

---

## 2. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name |
| :--- | :--- | :--- |
| **Persistence** | `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| **Persistence** | `T1053.005` | Scheduled Task/Job: Scheduled Task |

---

## 3. Attack Simulation Steps
From a standard, non-elevated `cmd.exe` session on `PC01`, the following commands were executed:

```cmd
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "UpdaterService" /t REG_SZ /d "C:\Windows\System32\calc.exe" /f
schtasks /create /tn "WindowsHealthCheck" /tr "C:\Windows\System32\calc.exe" /sc minute /mo 30 /f
```

### Key Telemetry Observations
* **HKCU to HKU SID Translation:** Although the command targeted `HKCU\...\Run`, Sysmon `Event ID 13` logged the canonical registry path containing the user's Security Identifier (`HKU\S-1-5-21-...\Software\Microsoft\Windows\CurrentVersion\Run\UpdaterService`). Detection logic must match on `*\\CurrentVersion\\Run\\*` rather than literal `HKCU` strings.
* **Privilege Boundaries in Task Scheduler:** Attempting `schtasks /create` with `/sc onlogon` as a standard user failed with `Access is denied` because global logon triggers require local administrator privileges. Switching to a time-based trigger (`/sc minute /mo 30`) allowed persistence under standard user context.

---

## 4. Detection Rules (SPL)

### A. Registry Run / RunOnce Key Persistence (`Severity: High`)
```spl
index=sysmon EventCode=13 (TargetObject="*\\CurrentVersion\\Run\\*" OR TargetObject="*\\CurrentVersion\\RunOnce\\*") Image!="*\\sihost.exe" Image!="*\\msedge.exe"
| eval mitre_tactic="Persistence", mitre_technique_id="T1547.001", mitre_technique_name="Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"
| table _time, host, User, Image, TargetObject, Details, mitre_tactic, mitre_technique_id
| sort - _time
```

![Registry Run Key Detection Results](../images/03-registry-run-splunk.png)

### B. Scheduled Task Creation via CLI (`Severity: Medium`)
```spl
index=sysmon EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"
| eval mitre_tactic="Persistence", mitre_technique_id="T1053.005", mitre_technique_name="Scheduled Task/Job: Scheduled Task"
| table _time, host, User, ParentImage, Image, CommandLine, mitre_tactic, mitre_technique_id
| sort - _time
```

![Scheduled Task Detection Results](../images/03-scheduled-task-splunk.png)

---

## 5. False Positives & Remediation Recommendations
* **Alert Tuning Performed:** Initial broad matching on `*\\CurrentVersion\\Run*` generated false positives from `sihost.exe` creating Windows startup notification keys (`...\RunNotification\StartupTNoti...`) and `msedge.exe` registering `MicrosoftEdgeAutoLaunch` entries. Appending a trailing backslash (`*\\CurrentVersion\\Run\\*`) and excluding verified system/browser binaries eliminated this noise.
* **Mitigation:**
  1. Enable **Windows Security Event ID 4698** (*A scheduled task was created*) via Advanced Audit Policy (`Audit Other Object Access Events`) to detect tasks registered via PowerShell (`Register-ScheduledTask`) or COM APIs without invoking `schtasks.exe`.
  2. Enforce **AppLocker** or **Windows Defender Application Control (WDAC)** to prevent untrusted binaries located in user-writable directories (`%TEMP%`, `%APPDATA%`, `Downloads`) from executing via `Run` keys or scheduled tasks.
  3. Restrict standard user access to `schtasks.exe` and `reg.exe` via Group Policy or EDR behavioral blocking rules where operationally feasible.
