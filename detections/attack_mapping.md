# MITRE ATT&CK mapping

Every scheduled detection lives in [`kql/`](kql/). Its header comments (`name`, `severity`, `tactics`, `techniques`, `frequency`, `period`, `description`) are the single source of truth: [`siem/infra/deploy.ps1`](../siem/infra/deploy.ps1) turns them into Sentinel analytics rules, and [`local_rules.py`](local_rules.py) mirrors each query in Python so the pipeline runs offline.

Two portable views are generated from the same headers:

- [`sigma/`](sigma/): every rule as Sigma, so it can be converted to Splunk, Elastic, QRadar or any other pySigma backend. Count-based rules (01, 04, 06) use Sigma v2 correlation rules; 04 chains a failure count into an ordered success. Tests check each Sigma rule's title, level and ATT&CK tags against its KQL header, and parse every file with pySigma.
- [`attack-navigator-layer.json`](attack-navigator-layer.json): coverage for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), scored by the number of rules per technique. Regenerate with `python -m detections.navigator`; CI fails if it is stale.

## Detections

| Rule | Severity | Tactic | Technique(s) | Fires on | Schedule |
|---|---|---|---|---|---|
| [01 SSH brute force](kql/01_ssh_bruteforce.kql) | Medium | Credential Access | T1110.001 Password Guessing | >20 failed logins from one IP in a 10-minute bin | every 10 min |
| [02 Payload download command](kql/02_download_command.kql) | High | Command and Control | T1105 Ingress Tool Transfer | `wget`, `curl`, `tftp`, `ftpget` in a session | every 10 min |
| [03 Execution from world-writable dir](kql/03_tmp_execution.kql) | High | Execution, Defense Evasion | T1059.004 Unix Shell, T1222.002 Linux File Permissions Modification | `chmod` on `/tmp`, `/var/tmp`, `/dev/shm` | every 10 min |
| [04 Successful login after brute force](kql/04_success_after_bruteforce.kql) | High | Credential Access, Initial Access | T1110.001, T1078 Valid Accounts | login success from an IP with ≥5 failures in the window | hourly |
| [05 SSH authorized_keys modification](kql/05_ssh_key_persistence.kql) | High | Persistence | T1098.004 SSH Authorized Keys | any command touching `authorized_keys` | every 10 min |
| [06 Host reconnaissance burst](kql/06_system_discovery.kql) | Low | Discovery | T1082 System Information Discovery, T1033 System Owner/User Discovery | ≥3 distinct recon commands (`uname`, `nproc`, `cpuinfo`, `whoami`…) in one session | every 10 min |
| [07 Cryptominer deployment](kql/07_cryptominer.kql) | High | Impact | T1496 Resource Hijacking | miner binaries or pool protocols (`xmrig`, `stratum+tcp`, `--donate-level`…) | every 10 min |
| [08 Busybox probe](kql/08_busybox_probe.kql) | Medium | Discovery, Defense Evasion | T1082, T1497.001 System Checks | `/bin/busybox` + a random UPPERCASE token (e.g. `ECCHI`), the Mirai-family check for a real shell before loading | every 10 min |
| [09 Shell history clearing](kql/09_clear_history.kql) | Medium | Defense Evasion | T1070.003 Clear Command History | `history -c`, `unset HISTFILE`, removing `~/.bash_history` | every 10 min |
| [10 Cron persistence](kql/10_cron_persistence.kql) | High | Persistence | T1053.003 Cron | `crontab` install/edit, writes to `/etc/cron.d` or `/var/spool/cron` | every 10 min |
| [11 Account password change](kql/11_password_change.kql) | High | Persistence | T1098 Account Manipulation | `chpasswd`, `usermod -p` | every 10 min |
| [12 Credential file access](kql/12_credential_file_access.kql) | High | Credential Access | T1003.008 /etc/passwd and /etc/shadow | reading `/etc/shadow` or `/etc/gshadow` | every 10 min |
| [13 Reverse shell](kql/13_reverse_shell.kql) | High | Execution, Command and Control | T1059.004 Unix Shell, T1571 Non-Standard Port | `/dev/tcp/`, `nc -e`, `bash -i`… | every 10 min |
| [14 Encoded command execution](kql/14_encoded_execution.kql) | High | Defense Evasion, Execution | T1027 Obfuscated Files or Information, T1140 Deobfuscate/Decode, T1059.004 | `base64 -d`, `base64 --decode`, `openssl enc`, `xxd -r` | every 10 min |
| [15 Host firewall or security tampering](kql/15_firewall_tampering.kql) | High | Defense Evasion | T1562.004 Disable or Modify System Firewall, T1562.001 Disable or Modify Tools | `ufw disable`, `iptables -F`, `systemctl stop firewalld`, `setenforce 0` | every 10 min |

Sentinel's `techniques` field only takes parent IDs, so the deploy script sends `T1110`, `T1059`, and so on. Sub-techniques stay in the KQL header and in the alerts the triage agent sees.

## Coverage of what the honeypot actually sees

| Attacker behaviour | ATT&CK | Covered by |
|---|---|---|
| Password spraying / brute force | T1110.001, T1110.003 | 01, 04 |
| Logging in with default credentials | T1078.001 | 04 (after failures); a first-try default login is only caught by what follows it (02/03/05/06) |
| Reading hashed credential files (`/etc/shadow`) | T1003.008 | 12 |
| Spawning a reverse shell / interactive upgrade | T1059.004, T1571 | 13 |
| Fingerprinting the host before deciding what to drop | T1082, T1033, T1057 | 06 |
| Fetching a payload | T1105 | 02, plus `cowrie.session.file_download` in [hunting/captured_payloads.kql](hunting/captured_payloads.kql) |
| Making it executable and running it from /tmp | T1059.004, T1222.002 | 03 |
| Planting an SSH key | T1098.004 | 05 |
| Cron persistence | T1053.003 | 10 |
| Changing the root password | T1098 | 11 |
| Clearing shell history | T1070.003 | 09 |
| Decoding obfuscated inline stagers (`base64 -d`, `xxd -r`) | T1027, T1140 | 14 |
| Flushing firewall rules or disabling SELinux | T1562.004, T1562.001 | 15 |
| Mining | T1496 | 07 |
| IoT loader checking for a real busybox (or a honeypot) | T1082, T1497.001 | 08 |
| Using the sensor as a proxy (direct-tcpip) | T1090 | disabled in [cowrie.cfg](../honeypot/cowrie.cfg) (`forwarding = false`) |

History clearing (09), cron persistence (10) and password changes (11) each have their own rule because those commands are unambiguous and cheap to tune, even though they usually follow a download or key plant that already alerted.

## Hunting queries

Ad-hoc queries in [`hunting/`](hunting/), not scheduled:

- [top_credentials.kql](hunting/top_credentials.kql): most-tried username/password pairs, and which ones worked.
- [top_commands.kql](hunting/top_commands.kql): the most common post-login commands across sessions.
- [captured_payloads.kql](hunting/captured_payloads.kql): every captured file by SHA-256, ready to pivot into VirusTotal or MalwareBazaar.
- [ssh_client_fingerprints.kql](hunting/ssh_client_fingerprints.kql): HASSH fingerprints shared across many source IPs, which usually means one toolkit or botnet.
- [honeypot_iocs_in_network.kql](hunting/honeypot_iocs_in_network.kql): honeypot-derived IOCs (from the `CowrieIOCs` watchlist, see `triage/iocs.py`) appearing in production firewall, EDR or NSG-flow telemetry.
- [reverse_shells.kql](hunting/reverse_shells.kql): reverse shells and interactive shell upgrades (`/dev/tcp/`, `nc -e`, `socat`, inline `python`/`perl`/`php` one-liners).
- [base64_commands.kql](hunting/base64_commands.kql): base64/hex-obfuscated command lines (`base64 -d`, `openssl enc`, `xxd -r`).
- [defense_evasion.kql](hunting/defense_evasion.kql): firewall disabling, SELinux tampering, `chattr` immutable-bit abuse, and anti-forensics commands across sessions.

## Known limitations

- Rule 01 bins by 10 minutes and runs every 10 minutes, so a burst that straddles a run boundary can split into two halves under the threshold. Rule 04 still catches the actor if they get in.
- Rule 04 looks back one hour. Slow, low-volume guessing spread over hours does not trip it.
- Keyword rules (02, 03, 05, 07, 09–15) match obfuscated commands only if the keyword survives (rule 14 catches common base64/hex decode pipelines, e.g. `base64 -d`, `openssl enc`, `xxd -r`, though not shell-quote splitting like `w''get`). The triage agent sees the raw command text and is told to judge intent, not keywords.
