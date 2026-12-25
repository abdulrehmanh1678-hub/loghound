# loghound

[![CI](https://github.com/abdulrehmanh1678-hub/loghound/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulrehmanh1678-hub/loghound/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**loghound sniffs through your server logs and tells you who is attacking you.**

Point it at an SSH `auth.log`, an Apache/Nginx access log or a JSON Lines log and it
reports brute-force logins, accounts that were broken into, port and directory scans,
known attack tools, injection payloads and sudden error spikes. You get a readable
terminal summary, a JSON report for scripts and a self-contained HTML report you can
send to someone.

It is a single, dependency-free Python package: no database, no agent, no cloud.

```text
$ loghound analyze samples/auth.log --year 2026

loghound report
===============
  samples/auth.log  (ssh, 400 lines, 258 events)
  Time range: 2026-12-21 08:07:40 -> 2026-12-21 19:54:33 UTC

Findings: 5   (critical: 1  high: 2  medium: 1  low: 1)

[CRITICAL]   Successful login from brute-forcing IP 203.0.113.45
             203.0.113.45 logged in successfully as admin after 64 failed attempts. Treat the
             account as possibly compromised.
             rule=success_after_bruteforce  events=1  2026-12-21 11:15:20 -> 2026-12-21 11:15:20

[HIGH]       Brute-force login attempts from 203.0.113.45
             64 failed logins, up to 64 within 300s (threshold 5). Targeted: admin, ubuntu, root.
             rule=brute_force  events=64  2026-12-21 11:12:02 -> 2026-12-21 11:15:17

[HIGH]       Brute-force login attempts from 198.51.100.23
             45 failed logins, up to 32 within 300s (threshold 5). Targeted: deploy, oracle, ftp,
             ansible, support.
             rule=brute_force  events=45  2026-12-21 14:40:07 -> 2026-12-21 14:47:26

[MEDIUM]     Username enumeration from 198.51.100.23
             17 different non-existent user names tried, e.g. deploy, oracle, ftp, ansible, support,
             www-data.
             rule=user_enumeration  events=90  2026-12-21 14:40:06 -> 2026-12-21 14:47:26

[LOW]        SSH probing from 198.51.100.200
             6 connections that never completed the SSH handshake (typical of scanners).
             rule=ssh_probe  events=6  2026-12-21 10:00:28 -> 2026-12-21 10:04:42
```

In a terminal the severities are colored. An HTML report generated from all three sample
logs is in [`examples/report.html`](examples/report.html) (download it and open it in a
browser), and the matching JSON is in [`examples/report.json`](examples/report.json).

## What it detects

| Rule | What it looks for | Default severity |
| --- | --- | --- |
| `brute_force` | An IP with at least 5 failed logins inside 5 minutes (SSH, JSON auth events, or HTTP 401/403 on login pages) | high |
| `success_after_bruteforce` | A successful login from an IP that was brute forcing: the account may be compromised | **critical** |
| `user_enumeration` | One IP trying 5+ different non-existent user names | medium |
| `ssh_probe` | Connections that never complete the SSH handshake (classic scanner behaviour) | low |
| `port_scan` | One IP hitting 15+ distinct destination ports inside 60s (firewall-style JSON logs) | high |
| `path_scan` | One IP getting 20+ distinct 404s inside 60s (gobuster / dirb style directory brute forcing) | medium |
| `suspicious_user_agent` | Known attack tools (sqlmap, nikto, nuclei, gobuster, hydra, nmap, masscan …), scripted clients and empty user agents | info to high |
| `suspicious_request` | Log4Shell, command injection, SQL injection, path traversal, XSS, secret-file and admin-panel probes in the URL or user agent (URL-decoded too) | low to critical |
| `error_spike` | Minutes with far more 5xx / error-level records than usual | medium |

Windows are sliding, not fixed buckets, so a burst that straddles a minute boundary is
still caught, and a patient attacker who tries once an hour is not mistaken for a brute
force. Every threshold, window and severity can be changed (see
[Configuration](#configuration)).

## Install

```bash
pip install git+https://github.com/abdulrehmanh1678-hub/loghound.git
```

Or from a clone, for development:

```bash
git clone https://github.com/abdulrehmanh1678-hub/loghound.git
cd loghound
pip install -e ".[dev]"
```

Python 3.11 or newer; nothing else is needed at runtime.

## Usage

```bash
# Format is detected per file; several files are analyzed together.
loghound analyze /var/log/auth.log /var/log/nginx/access.log

# Compressed logs and stdin work too.
loghound analyze /var/log/nginx/access.log.2.gz
journalctl -u ssh -o short-iso | loghound analyze - --format ssh

# Reports for humans and machines.
loghound analyze access.log --html report.html --json report.json

# Only show what matters, and show the log lines behind each finding.
loghound analyze auth.log --min-severity high --verbose

# Use it as a check: exit status 1 when anything high or worse is found.
loghound analyze /var/log/auth.log --quiet --fail-on high || notify-me "check the server"

# Print the default rules, the starting point for your own config.
loghound rules > my-rules.toml
loghound analyze access.log --config my-rules.toml
```

| Option | Meaning |
| --- | --- |
| `-f, --format {auto,ssh,access,json}` | Force a format instead of detecting it |
| `-c, --config FILE` | TOML file that overrides the default rules |
| `--json FILE` | Write a JSON report (`-` writes to stdout) |
| `--html FILE` | Write a self-contained HTML report |
| `--min-severity LEVEL` | Hide findings below `info`/`low`/`medium`/`high`/`critical` |
| `--fail-on LEVEL` | Exit with status 1 if a finding at `LEVEL` or above remains |
| `--year YEAR` | Year in which a classic syslog file starts, since its timestamps have none (default: the latest year that puts no line in the future) |
| `-v, --verbose` | Show evidence lines under each finding |
| `-q, --quiet` | No terminal summary |
| `--color / --no-color` | Force or disable colors (`NO_COLOR` is respected) |

Exit status: `0` success, `1` a finding reached `--fail-on`, `2` an error (unreadable
file, bad config, unknown format).

### Supported log formats

- **SSH**: OpenSSH messages (`sshd`, and `sshd-session` and `sshd-auth` on newer servers) in syslog /
  `auth.log` / `secure`, with classic (`Dec 21 10:00:01`) or ISO 8601 timestamps. Lines that rsyslog
  folded ("message repeated 5 times") count as often as they say. PAM's lines about failed logins are
  used when `sshd`'s own are missing. Other programs in the same file (sudo, cron …) are skipped.
- **Access logs**: Apache and Nginx Common and Combined Log Format, including escaped
  quotes and garbage request lines such as TLS handshakes sent to a plain-HTTP port.
- **JSON Lines**: one object per line. Fields are found through a list of common names
  (`ip`, `client_ip`, `remote_addr`, `source.ip`, `status`, `http.response.status_code`,
  `@timestamp`, epoch seconds or milliseconds …), so Elastic Common Schema and most
  application loggers work without any setup. Unusual names can be mapped in the config.

All timestamps are converted to UTC.

## Configuration

Run `loghound rules` to see every setting with comments. A config file only needs the
values you want to change; everything else keeps its default. Unknown keys and wrong
types are rejected with a clear message instead of being silently ignored.

```toml
[allowlist]
# Monitoring hosts, your office VPN ... never produce findings.
ips = ["10.0.0.5", "192.168.0.0/16"]

[rules.brute_force]
threshold = 4
window_seconds = 600

[rules.path_scan]
statuses = [403, 404]

[rules.suspicious_user_agent]
patterns = [
  # Added to the built-in list; the same name replaces a built-in pattern.
  { name = "headless browser", pattern = "headlesschrome|phantomjs", severity = "low" },
]

[json]
# Extra field names for your application's JSON logs.
fields = { ip = ["peer.address"], status = ["resp.code"] }
```

A complete example lives in [`examples/rules.toml`](examples/rules.toml).

## JSON report

The JSON report is stable and easy to feed into other tools (jq, a SIEM, a Slack bot):

```json
{
  "tool": "loghound",
  "version": "0.1.0",
  "summary": {"files": 1, "events": 258, "findings": 5,
              "by_severity": {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 0}},
  "findings": [
    {
      "rule": "success_after_bruteforce",
      "severity": "critical",
      "ip": "203.0.113.45",
      "count": 1,
      "first_seen": "2026-12-21T11:15:20+00:00",
      "details": {"users": ["admin"], "failed_attempts": 64},
      "evidence": [{"location": "samples/auth.log:135",
                    "line": "Dec 21 11:15:20 bastion sshd[5013]: Accepted password for admin from 203.0.113.45 port 51122 ssh2"}]
    }
  ]
}
```

```bash
# Every IP with a high or critical finding, ready for a firewall block list.
loghound analyze access.log --json - --min-severity high | jq -r '.findings[].ip // empty' | sort -u
```

## How it works

```text
log files ──► parsers ──► LogEvent stream ──► detectors ──► findings ──► terminal / JSON / HTML
             (ssh, access,   (one normalized      (sliding windows,
              json, auto)     record type)         pattern rules)
```

- `loghound/parsers/` turns each format into the same `LogEvent` record, so detectors never
  care where a line came from. Adding a format means adding one parser.
- `loghound/detectors/` holds small, independent functions that take events and the
  config and return `Finding`s. Windowed counts use a two-pointer sliding window, so a
  run is linear in the number of events.
- `loghound/config.py` merges your TOML over the bundled `default_rules.toml` and
  validates it.
- `loghound/reporting/` renders the results. The HTML report escapes all log content
  (logs are attacker-controlled input) and has no external assets.

## Sample data

Everything in [`samples/`](samples/) is synthetic and generated by
[`scripts/generate_samples.py`](scripts/generate_samples.py) with a fixed seed. Attacker
addresses come from the IP ranges reserved for documentation (RFC 5737:
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and normal users from private
`10.0.0.0/8` space, so no real host is named. The samples contain:

- an SSH brute force that ends in a successful login, a username-spraying run, a slow
  guesser that should *not* be flagged, and a scanner that never speaks SSH;
- a gobuster directory scan, a sqlmap run, a Log4Shell / traversal / `.env` prober,
  a WordPress login brute force and a checkout outage in the access log;
- a firewall port scan, an app credential-stuffing attack and a database error burst
  in the JSON log.

## Development

```bash
pip install -e ".[dev]"
pytest --cov          # 130+ tests, ~99% coverage
ruff check . && ruff format --check .
python scripts/generate_samples.py   # regenerate samples/
```

CI runs lint, the test suite on Linux, macOS and Windows with Python 3.11 to 3.13, and an
end-to-end run over the samples whose HTML/JSON reports are kept as a build artifact.

## Roadmap

- Follow mode (`--follow`) for live tailing with alerts
- Windows Event Log (EVTX) and Linux audit log parsers
- GeoIP / ASN enrichment for attacker IPs
- Output to Slack / webhook and a SARIF report for code-scanning dashboards

## Tried on real logs

The samples in this repository are invented. I also ran loghound on two real server logs of 2,000 lines each from
[Loghub](https://github.com/logpai/loghub) (Zhu et al., ISSRE 2023), which aren't copied here:

- **An SSH server's `auth.log`.** 11 addresses had 5 or more failed logins within 5 minutes, by a separate count
  that shares no code with loghound. It reported those 11 and no others. Before I read this log it found 9: two
  attackers were hidden in folded lines.
- **A Linux server from 2005 where only PAM wrote about logins.** It went from an unknown format to 39 reported
  attackers. There is no list of the real ones to compare with.

Two logs say little about how it does on yours.

## Responsible use

loghound is a defensive tool for analyzing logs from systems you own or are allowed to
monitor. Findings are leads for a human to check, not proof: tune thresholds and
allowlists for your environment.

## License

[MIT](LICENSE)
