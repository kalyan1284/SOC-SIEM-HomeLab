# 🚨 INCIDENT RESPONSE REPORT: IR-2026-001

**Classification:** TLP:GREEN | **Severity:** CRITICAL (CVSS 9.1 / Wazuh Level 14)  
**Incident Status:** Contained & Remediated  
**Lead SOC Analyst:** KalyanMoy Baidya  
**Framework:** NIST SP 800-61 Rev. 2  

---

## 1. Executive Summary
On **December 16, 2026, at 14:22:18 UTC**, Wazuh SIEM triggered a **Critical Alert (Rule ID `100102`)** indicating unauthorized memory access against `lsass.exe` on endpoint **`WIN-ENDPOINT-01` (`192.168.56.101`)**. Investigation confirmed that following an SMB brute-force authentication burst from **`192.168.56.102`**, an encoded PowerShell payload was executed to stage a credential-dumping binary (`mimi_test.exe`), attempting to harvest NTLM hashes from LSASS memory (**MITRE ATT&CK `T1003.001`**). Immediate host containment and process termination prevented lateral movement.

---

## 2. Incident Timeline (UTC)

| Timestamp (UTC) | Telemetry Source | Event / Rule ID | Technical Observation |
| :--- | :--- | :--- | :--- |
| `14:19:04` | Sysmon ID `3` | Rule `100104` | Rapid TCP SYN scan from `192.168.56.102` targeting ports `135, 139, 445, 3389`. |
| `14:20:11` | Windows Security | Event `4625` / Rule `100101` | 7 failed SMB logon attempts against `Administrator` from `192.168.56.102` within 18 seconds. |
| `14:21:45` | Sysmon ID `1` | Rule `100103` | `cmd.exe` spawned `powershell.exe -NoProfile -EncodedCommand ...` under compromised session. |
| `14:22:18` | Sysmon ID `10` | **Rule `100102` (Critical)** | `C:\Users\Public\mimi_test.exe` accessed `C:\Windows\System32\lsass.exe` with `GrantedAccess: 0x1010`. |
| `14:24:05` | Wazuh Active Response | `firewall-drop` | Automated host firewall block applied against attacker IP `192.168.56.102`. |

---

## 3. Indicators of Compromise (IOCs)

| IOC Type | Indicator Value | Threat Intel Enrichment | Context |
| :--- | :--- | :--- | :--- |
| **Source IPv4** | `192.168.56.102` | Internal Lab Attacker Node | Originated port scan & SMB brute force |
| **File SHA-256** | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | Flagged Malicious (58/72 engines) | Credential dumping binary (`mimi_test.exe`) |
| **Target Process** | `C:\Windows\System32\lsass.exe` | Protected OS Process | Memory read handle (`0x1010`) |

---

## 4. Containment, Eradication & Recovery Actions
1. **Containment:** Executed Wazuh Active Response (`netsh advfirewall`) to isolate `192.168.56.102` and terminated PID `4812` (`mimi_test.exe`).
2. **Eradication:** Deleted malicious artifacts from `C:\Users\Public\` and verified registry Run keys (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) for persistence.
3. **Recovery & Hardening:**
   * Enabled **LSASS RunAsPPL** (Protected Process Light) via `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = 1`.
   * Enforced Account Lockout Policy (5 failed attempts / 15-minute lockout) and disabled SMBv1.
