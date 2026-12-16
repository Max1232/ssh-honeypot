# ssh-honeypot

A Cowrie SSH honeypot on AWS, built to be deployed, locked down and torn down from code. One AWS CDK stack builds everything and removes it again. Cowrie's own JSON event log and its TTY session logs are copied to S3, VPC flow logs land in the same bucket, and the analysis runs offline on the operator's machine over an export.

## Why

A server with password logins turned off still gets attacked within minutes of going online, but it only sees the failed logins. It never learns what the attacker wanted to do next. A honeypot accepts the login and records what comes after: the commands, the downloads and the timing of every keystroke.

Most honeypot projects stop at a table of the top usernames and passwords. That shows the volume of attacks, but not who is behind them. This project goes further and asks the questions a security analyst needs answered:

- **Who is it?** Is a source IP a known benign scanner, known malicious infrastructure, known AI-agent attack infrastructure, or unknown? Did it scan other ports first, and does it come back?
- **Is it the same actor?** Which sessions belong to one campaign, across different IPs, judged by client fingerprint, credential lists and command sequences? Which MITRE ATT&CK techniques does each campaign use?
- **What kind of actor?** Was a session likely automated, a human typing, or no interaction at all? Threat feeds have started to track AI-agent attack infrastructure, but these timing rules do not tell an agent from a script: both send whole lines fast. Sessions that send one command with the login are counted, not labelled.

A honeypot is also a liability if it is built carelessly. An attacker who can use it to download malware or scan other hosts turns it into an attack platform. So the lock-down is part of the project, and tests prove it holds after every deploy.

## Status

- **Built and tested:** the CDK stack, the Cowrie config, the S3 sync, the export, the TTY log reader, the analysis modules, the report builder, the lock-down tests and the secret scan.
- **Running:** the honeypot is deployed and still collecting data. The results are in [`report/REPORT.md`](report/REPORT.md), updated weekly.
- **Done:** the validation sessions, recorded in [`docs/validation.md`](docs/validation.md).
- **Not started:** the end of the run (the final export and the teardown), when the operator decides to stop collecting.

## Architecture

```
                 internet
                    |  tcp/22 only
          +---------v----------------------------+
          | EC2 t3.micro, Amazon Linux 2023      |
          |  no key pair, sshd off, SSM only     |
          |                                      |
          |  Docker: cowrie/cowrie:3.1.8         |
          |   (pinned by digest, unmodified)     |
          |   egress dropped by iptables         |
          |                                      |
          |  systemd timer, every 15 min:        |
          |   aws s3 sync  -> events/, tty/      |
          +---------+----------------------------+
                    | S3 gateway endpoint
          +---------v----------------------------+      VPC flow logs
          | S3 bucket: events/ tty/ flowlogs/    | <---- (all traffic, 1 min)
          +---------+----------------------------+
                    | analysis/export.py (laptop)
                    v
          data/ -> analysis/ -> report/REPORT.md
```

- **Network.** One VPC, one public subnet, no NAT gateway. An S3 gateway endpoint carries the sync traffic. The security group allows inbound TCP 22 from anywhere and outbound TCP 443 only (SSM, the image pull, `dnf` and S3).
- **Instance.** No key pair, and `sshd` is disabled at boot, because Cowrie owns port 22. The operator gets on the box through SSM Session Manager only. IMDSv2 is required with a hop limit of 1.
- **Cowrie.** The official image, pinned by digest and run unchanged. The config and user database are bind-mounted in. There is no fork, no patch and no derived image. The container runs as uid 999 with every capability dropped, `no-new-privileges`, and limits on PIDs and memory. Its SSH host keys live on the host, so they survive container restarts.
- **Logs.** A systemd timer copies `cowrie.json*` and the finished TTY logs to S3 every 15 minutes. VPC flow logs record every connection attempt, including scans of ports Cowrie never sees, and expire after 30 days.
- **Storage.** The bucket blocks all public access, uses SSE-S3 encryption and refuses non-TLS requests.
- **IAM.** The instance role has `AmazonSSMManagedInstanceCore`, plus `PutObject` and `ListBucket` on the `events/` and `tty/` prefixes only. Both S3 statements require the request to come through the stack's gateway endpoint (`aws:SourceVpce`), so the role's credentials are useless for S3 if they are taken off the box. Every statement is written out by hand rather than through CDK's `grant_*` helpers, so it can be reviewed line by line.
- **Cost.** An AWS Budget alerts by email at 80% of actual and 100% of forecast spend against $5 a month.
- **No bootstrap.** The stack uses `LegacyStackSynthesizer` and has no assets and no Lambda-backed custom resources, so `cdk bootstrap` is never needed. It also sets no account in its environment, so the account ID never lands in `cdk.context.json`.

## Safety design

A honeypot invites attackers in. These are the controls that keep it from being used against anyone else, or leaking anything about its operator.

- **Container egress is dropped.** The `DOCKER-USER` iptables chain drops every packet from the container except replies to inbound connections. Two `INPUT` rules do the same for traffic to the host itself. The rules are applied in one atomic `iptables-restore` before every Cowrie start, so a restart never opens a gap. This matters because Cowrie's fake `wget` and `curl` really fetch the URL. Here every attempt fails.
- **Lock-down tests run after every deploy.** Four tests: a download from the fake shell fails, the fake shell never returns IMDS credentials, only port 22 accepts connections, and a probe run inside the container over SSM confirms its traffic is dropped. The only pass is all four passed and none skipped. `tests/conftest.py` turns any skip into a failure, so a missing variable can never look like a pass.
- **Never on a home network.** The honeypot runs only on AWS. The local Cowrie runs used to test the config publish to `127.0.0.1` only and never run `wget` or `curl`.
- **No secrets in the repo.** The AWS account ID, the operator's IP and the budget email come from the environment only and are never written to a file. `scripts/secret_scan.sh` checks the working tree and the full git history for them, and for the honeypot's IPs, before every push.
- **Attacker text is handled as hostile.** Every attacker-controlled string that reaches the report is stripped of control characters, defanged and escaped. The report removes the operator's IPs, the honeypot's IPs and the account ID in raw, defanged, dashed and zero-padded forms.

## Analysis

The pipeline runs over `data/`, which is git-ignored and never leaves the operator's machine.

- `analysis/export.py` copies the bucket to `data/` and records each deploy's instance and IPs, so the report knows what to scrub.
- `analysis/load.py` turns Cowrie events into one row per session. `analysis/ttylog.py` reads Cowrie's binary TTY log format.
- `analysis/flows.py` parses the flow logs into per-IP port scans.
- `analysis/enrich.py` adds each IP's ASN and country and labels it: known benign scanner, known malicious, known AI-agent attack infrastructure (the ThreatDefence `agentic-attack-detections` feed), or unknown. It also counts how often an IP comes back and how long it waits.
- `analysis/campaigns.py` groups sessions by SSH client fingerprint (HASSH), client version, credential lists and the normalised command sequence. `analysis/mitre.py` maps each group to MITRE ATT&CK techniques.
- `analysis/actors.py` labels each interactive session as likely automated, human, no interaction or unknown from TTY timing: automated when at least three quarters of its typing, measured over 8-character windows inside lines, is faster than 15 characters per second (adapted from Piet et al., USENIX Security 2023), human when it has a pause over 0.1 s between keys of one line, or a backspace anywhere, and is not automated (adapted from Barron and Nikiforakis, "Picky Attackers", ACSAC 2017). It uses hand-written rules, not machine learning, adapted from published work and not validated on this data. The three validation sessions with known actors (`docs/validation.md`) check a separate script, human or AI agent labeller, not these rules. Every label is reported as "likely" with a confidence, never as fact.
- `analysis/report.py` builds `report/REPORT.md`. It opens by comparing the first 24 hours against a public baseline: a real, password-rejecting Ubuntu server on AWS that saw its first login attempt 74 seconds after boot. A honeypot sees what comes after the login.

## Run it yourself

This creates billed AWS resources. You need an AWS account with a CLI profile named `honeypot`, Python 3.12, Node.js for the CDK CLI, and Docker for the local tests.

`docs/RUNBOOK.md` covers every step: setup, deploy, the lock-down tests, health checks, export, backup, the report and a full destroy, with a check that nothing is left behind.

The offline tests need no AWS access. The lock-down tests carry the `aws` marker too, so this skips them:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest -m "not aws"
```

## Repo layout

| Path | What it holds |
|---|---|
| `infra/` | The CDK app (`app.py`) and the instance boot script (`user-data.sh`) |
| `docker/` | Cowrie config, user database, and a local Compose file bound to `127.0.0.1` |
| `analysis/` | Export, loading, parsing, enrichment, grouping, classification and the report |
| `tests/` | Unit tests, infra tests over the synthesized template, and the smoke and lock-down tests |
| `scripts/` | The secret scan and the scripted validation session |
| `docs/` | `RUNBOOK.md`, `image-facts.md` (facts read from the pinned Cowrie image), `validation.md` |

## Credits

- [Cowrie](https://github.com/cowrie/cowrie), BSD-3-Clause. The default user list in `docker/userdb.txt` is copied from it; see `THIRD-PARTY-NOTICES.md`.
- [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) IPv4 feed, MIT.
- StackMonsters, ["I Put a Server Online. It Got Attacked in 74 Seconds."](https://youtu.be/z6wgq8uUwV8): the real Ubuntu server on AWS whose numbers are the report's baseline.
- Natural Earth 1:110m countries v5.1.2, public domain, for the report's map.
- Team Cymru (ASN and country) and the GreyNoise community API, for IP enrichment.
