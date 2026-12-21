# IITP_MAC

> **Origin and modification notice**
> This project is based on [triagectl](https://github.com/plonxyz/triagectl) by plonxyz, distributed under the GNU General Public License v3.0.
> It has been modified by PLAINBIT Co., Ltd. in 2026 (macOS anti-forensics detection: collector/analyzer split, anti-forensic tool signatures, evidence-class scoring, and behavior timeline reconstruction).
> This project was created with the help of generative AI(Claude).
> The modified version is distributed under the same license (GPL-3.0). See [License](#license).



## Features

- **26 collectors** covering persistence, user activity, network, security posture, and more
- **Automated analysis** -- suspicious process detection, network anomaly scoring, persistence analysis
- **IOC matching** against a custom indicator file (IPs, domains, hashes, paths)
- **Multiple output formats** -- SQLite, CSV, interactive HTML report, Timesketch timeline
- **Concurrent collection** with configurable parallelism and per-collector timeouts
- **Single binary** -- no Python, no agents, no runtime dependencies on the target system
- **Root-aware** -- collects what it can without root, unlocks more with `sudo`



## Installation

### From Source

Requires Go 1.25+ (see `go.mod`) and CGO (for SQLite).

```bash
git clone https://github.com/<organization>/<repository>.git
cd <repository>
go mod download
go build -o iitpmac-collect ./cmd/triagectl-collect
go build -o iitpmac-analyze ./cmd/triagectl-analyze
```

### Release Build

```bash
go build -ldflags="-s -w" -o iitpmac-collect ./cmd/triagectl-collect
go build -ldflags="-s -w" -o iitpmac-analyze ./cmd/triagectl-analyze
```

### Type-checking without a Mac



## Collectors

### System

| Collector             | Description                                         | Root |
| --------------------- | --------------------------------------------------- | ---- |
| `system_info`         | OS version, hardware, boot time, serial number      | No   |
| `running_processes`   | All processes with CPU, memory, network connections | No   |
| `network_connections` | Active TCP/UDP connections                          | No   |
| `network_interfaces`  | Interfaces, routing table, DNS configuration        | No   |
| `user_accounts`       | Local user accounts and details                     | No   |

### Persistence

| Collector         | Description                                        | Root    |
| ----------------- | -------------------------------------------------- | ------- |
| `launch_agents`   | LaunchAgents and LaunchDaemons (user and system)   | Partial |
| `scheduled_tasks` | Cron jobs, at jobs, periodic tasks                 | Partial |
| `login_items`     | Login items and background task management entries | No      |

### User Activity

| Collector           | Description                                             | Root |
| ------------------- | ------------------------------------------------------- | ---- |
| `browser_history`   | Safari and Chrome browsing history                      | No   |
| `recent_files`      | Recently accessed files (Downloads, Desktop, Documents) | No   |
| `shell_history`     | Bash and Zsh command history                            | No   |
| `quarantine_events` | macOS quarantine database (downloaded files)            | No   |
| `knowledgec`        | App usage and screen time from KnowledgeC.db            | No   |

### Security & Privacy

| Collector         | Description                                                  | Root    |
| ----------------- | ------------------------------------------------------------ | ------- |
| `tcc_permissions` | TCC privacy permissions database                             | Partial |
| `ssh_config`      | SSH keys, config, known hosts, authorized keys               | No      |
| `gatekeeper`      | Gatekeeper, XProtect, and SIP status                         | No      |
| `firewall`        | Application firewall configuration                           | No      |
| `filevault`       | FileVault disk encryption status                             | No      |
| `extensions`      | System extensions, kernel extensions, third-party extensions | No      |
| `environment`     | Environment variables (flags suspicious ones like DYLD_INSERT_LIBRARIES) | No      |

### Network

| Collector    | Description                                 | Root |
| ------------ | ------------------------------------------- | ---- |
| `arp_cache`  | ARP cache entries for network mapping       | No   |
| `open_files` | Open network files and connections via lsof | No   |

### Logs

| Collector        | Description                                                  | Root    |
| ---------------- | ------------------------------------------------------------ | ------- |
| `installed_apps` | Installed applications (system and user)                     | No      |
| `system_logs`    | Crash reports and diagnostic logs                            | Partial |
| `unified_logs`   | Recent unified log entries (security, network, process, errors) | No      |
| `fsevents`       | File system events via fs_usage                              | **Yes** |



### HTML Report

- Security posture overview (Gatekeeper, SIP, Firewall, FileVault)
- Findings sorted by risk score with expandable raw data
- TCC privacy permissions
- User accounts and SSH configuration
- Running processes with risk scoring
- Persistence mechanisms (LaunchAgents/Daemons, cron, login items)
- Browser history (Safari + Chrome), shell history, downloads
- Network connections and configuration
- Unified logs and crash reports
- Full event timeline
- Per-collector execution statistics



## Querying with SQLite

```bash
sqlite3 artifacts.db
```

```sql
-- High-risk findings
SELECT artifact_type, risk_score, tags,
       json_extract(data, '$.name') AS name
FROM artifacts WHERE risk_score >= 40
ORDER BY risk_score DESC;

-- Persistence mechanisms
SELECT artifact_type,
       json_extract(data, '$.name') AS name,
       json_extract(data, '$.path') AS path
FROM artifacts WHERE artifact_type LIKE '%launch%';

-- External network connections
SELECT json_extract(data, '$.remote_addr') AS remote_ip,
       json_extract(data, '$.remote_port') AS remote_port,
       json_extract(data, '$.status') AS status
FROM artifacts
WHERE artifact_type = 'network_connection'
  AND json_extract(data, '$.remote_addr') != '';

-- Browser history
SELECT json_extract(data, '$.url') AS url,
       json_extract(data, '$.title') AS title,
       COALESCE(json_extract(data, '$.visit_time'),
                json_extract(data, '$.last_visit_time')) AS visited
FROM artifacts
WHERE artifact_type IN ('safari_history', 'chrome_history')
ORDER BY visited DESC LIMIT 20;

-- Downloaded files (quarantine)
SELECT json_extract(data, '$.data_url') AS file,
       json_extract(data, '$.origin_url') AS source,
       json_extract(data, '$.agent_name') AS app
FROM artifacts WHERE artifact_type = 'quarantine_event';

-- TCC privacy permissions
SELECT json_extract(data, '$.client') AS app,
       json_extract(data, '$.service') AS permission,
       json_extract(data, '$.auth_value') AS allowed
FROM artifacts WHERE artifact_type = 'tcc_permission';
```



## Project Structure

```
cmd/triagectl-collect/         CLI 수집기 (대상 머신)
cmd/triagectl-analyze/         CLI 분석기 (조사자 머신)
cmd/triagectl-collect-gui/     GUI 수집기
cmd/triagectl-analyze-gui/     GUI 분석기
internal/
  collectors/                  26 artifact collectors
  analysis/                    Analysis pipeline (4 analyzers)
  models/artifact.go           Core data model
  output/                      Writers (SQLite, CSV, timeline)
  report/                      HTML report generator + template
  progress/                    Terminal progress display
```



## License

This project is licensed under the **GNU General Public License v3.0** -- see [`LICENSE`](LICENSE) for the full text.

- Original work: [triagectl](https://github.com/plonxyz/triagectl) by plonxyz (GPL-3.0)
- Modifications: Copyright (C) 2026 PLAINBIT Co., Ltd., distributed under GPL-3.0

Third-party components keep their own licenses. In particular, [sql.js](https://github.com/sql-js/sql.js) (MIT), bundled in `internal/report/vendor/`, and SQLite (Public Domain). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Acknowledgment

This work was supported by an Institute of Information & communications Technology Planning & Evaluation (IITP) grant funded by the Korea government (MSIT) (No. RS-2024-00398745, 디지털 환경에서의 증거인멸행위 증명 및 대응 기술 개발).

## Disclaimer

This tool is intended for authorized forensic investigations and incident response only. Always obtain proper authorization before running on any system.
