# 📊 Detection Engineering & False Positive Tuning Log

A critical differentiator between a raw lab setup and a production-ready SOC pipeline is **alert tuning**. Below is the baseline noise reduction record documented over a 48-hour monitoring window.

| Rule ID | Detection Target | Initial Alert Volume (24h) | Root Cause of False Positives | Tuning & Allowlist Logic Applied | Post-Tuning Volume (24h) | Noise Reduction |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `100102` | LSASS Process Access (`Sysmon ID 10`) | 142 alerts | Windows Defender (`MsMpEng.exe`), `csrss.exe`, and `svchost.exe` routinely inspect process memory with `0x1010` masks. | Excluded signed system binaries under `C:\Windows\System32\` and filtered specifically for `GrantedAccess` masks `0x1010`, `0x1410`, `0x1438`, `0x1fffff`. | 3 alerts (True Positives) | **97.8%** |
| `100103` | Encoded PowerShell (`Sysmon ID 1`) | 38 alerts | Administrative software inventory scripts and VS Code extensions spawning base64-encoded commands. | Correlated `-enc` / `-EncodedCommand` flags with suspicious child network connections (`Sysmon ID 3`) or non-admin parent processes (`winword.exe`, `cmd.exe`). | 4 alerts (True Positives) | **89.4%** |
| `100101` | Failed Logon Brute Force (`Win 4625`) | 54 alerts | Cached expired credentials from mapped network drives triggering bursts of 3 failed attempts. | Increased frequency threshold from `3` to `6` failed attempts within a `60-second` sliding window (`same_source_ip`). | 2 alerts (True Positives) | **96.2%** |
