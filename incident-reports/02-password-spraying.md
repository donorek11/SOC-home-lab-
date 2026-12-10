# 🔍 Incident Report 02: Active Directory Password Spraying & Brute-Force Detection

## 1. Executive Summary
During an adversary simulation originating from workstation `PC01` (`192.168.135.30`), two credential access techniques were executed against Domain Controller `DC01` (`lab.local`) using the .NET `System.DirectoryServices.AccountManagement` namespace:
1. **Password Spraying (`T1110.003`):** Testing a single common password across 6 distinct domain accounts.
2. **Brute-Force (`T1110.001`):** Testing 6 sequential passwords against a single target account (`j.kowalski`).

Both attacks generated bursts of Windows Security `Event ID 4625` logon failures, which were parsed from raw XML telemetry and detected in Splunk via dual-threshold aggregation (`dc(target_user) >= 3 OR failed_attempts >= 5`).

---

## 2. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name |
| :--- | :--- | :--- |
| **Credential Access** | `T1110.003` | Brute Force: Password Spraying |
| **Credential Access** | `T1110.001` | Brute Force: Password Guessing |

---

## 3. Attack Simulation Steps
To simulate realistic in-memory credential validation without triggering SMB session limits (`Error 1219`) or spawning child processes (`net.exe`), the following PowerShell loops were executed on `PC01`:

### A. Password Spraying (`T1110.003`)
```powershell
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', 'lab.local')
"Administrator","j.kowalski","a.nowak","svc_sql","it.support","m.wisniewski" | ForEach-Object {
    $ctx.ValidateCredentials($_, "ZleHaslo123!") | Out-Null
}
```

### B. Single-Account Brute-Force (`T1110.001`)
```powershell
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', 'lab.local')
"Haslo1!","Haslo2!","Haslo3!","Haslo4!","Haslo5!","Haslo6!" | ForEach-Object {
    $ctx.ValidateCredentials("j.kowalski", $_) | Out-Null
}
```

### Key Telemetry Observations
* **SubStatus Differentiation (`0xC000006A` vs. `0xC0000064`):** `DC01` logged `Event ID 4625` for all authentication attempts. Existing domain accounts (`Administrator`) returned `SubStatus: 0xc000006a` (bad password), whereas non-existent accounts returned `SubStatus: 0xc0000064` (account does not exist) — a side-channel indicator attackers leverage to enumerate valid usernames.
* **Lockout Policy Evasion:** During the Password Spraying simulation, distributing attempts across 6 accounts prevented any single user from reaching the AD account lockout threshold (`Event ID 4740`).

---

## 4. Detection Rule (SPL)

```spl
index=wineventlog EventCode=4625
| rex field=_raw "<Data Name="TargetUserName">(?<target_user>[^<]+)</Data>"
| rex field=_raw "<Data Name="IpAddress">(?<src_ip>[^<]+)</Data>"
| rex field=_raw "<Data Name="SubStatus">(?<sub_status>[^<]+)</Data>"
| search target_user!="*$"
| stats count as failed_attempts, dc(target_user) as unique_users, values(target_user) as targeted_accounts, values(sub_status) as error_codes by src_ip, host
| where unique_users >= 3 OR failed_attempts >= 5
| eval mitre_tactic="Credential Access", mitre_technique_id="T1110.003", mitre_technique_name="Brute Force: Password Spraying"
```

![Password Spraying Detection Results](../images/02-password-spraying-splunk.png)

*(Optional: If you uploaded the second screenshot, keep the line below; otherwise remove it)*
![Brute-Force Detection Results](../images/02-bruteforce-splunk.png)

---

## 5. False Positives & Remediation Recommendations
* **Tuning / False Positives:** Misconfigured vulnerability scanners (e.g., Nessus/Qualys) or legacy application servers caching expired service credentials can generate repeated `4625` events from a single source IP. Maintain an allowlist lookup for authorized scanner IPs.
* **Mitigation:**
  1. Enforce **Microsoft Entra Password Protection** (or Fine-Grained Password Policies) to block commonly sprayed seasonal and organization-specific passwords.
  2. Correlate **Kerberos Pre-Authentication Failures (`Event ID 4771`)** alongside `Event ID 4625` to catch spraying conducted strictly over Kerberos AS-REQ traffic.
  3. Deploy **Windows Defender Credential Guard** and restrict legacy NTLM authentication across domain endpoints.
