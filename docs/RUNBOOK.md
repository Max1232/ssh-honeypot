# Runbook

Every command runs from the repo root on the laptop unless it says "in the SSM shell". The AWS CLI profile is `honeypot`, region `us-east-1`. `cdk deploy` and `cdk destroy` create and delete billed resources: run them only when the operator has decided to, and run each once per decision.

The stack needs no `cdk bootstrap`. It uses `LegacyStackSynthesizer` (CLI credentials, inline template), so there is no `CDKToolkit` stack to clean up. Never run `cdk bootstrap`.

Values that must never land in a file or in the repo come from the environment only:

- `BUDGET_EMAIL`: the budget alert address, passed to both `cdk deploy` and `cdk destroy`.
- `MY_IP`: the operator's public IPv4 address(es), comma-separated.
- `AWS_ACCOUNT_ID`: 12 digits, required by the report and the secret scan.

## Set up a fresh clone

`infra/cdk.json` runs the app with `../.venv/bin/python`, so the venv must exist before any `cdk` command.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
(cd infra && npm ci)
```

## Deploy

```bash
(cd infra && npx cdk deploy -c budget_email="$BUDGET_EMAIL" --profile honeypot)
```

The subshell leaves you in the repo root, where every later step runs.

`cdk` writes `infra/cdk.out/`, which holds the budget email. It is git-ignored and the secret scan does not see it; delete it afterwards: `rm -rf infra/cdk.out`. To keep the address out of shell history, set it with `read -rs BUDGET_EMAIL; export BUDGET_EMAIL`, or start the line that sets it with a space (with `HISTCONTROL=ignorespace`, or `setopt HIST_IGNORE_SPACE` in zsh).

The outputs are `BucketName`, `InstanceId`, `PublicIp`, `PrivateIp` and `VpcId`. They can be printed again at any time:

```bash
aws cloudformation describe-stacks --stack-name SshHoneypot --query 'Stacks[0].Outputs' --output table --profile honeypot
```

`PublicIp` changes on every deploy. Never copy it into a file or an environment variable that outlives the shell line: the tests and the commands below read it fresh from the stack.

If the deploy fails at the flow log, look at the bucket policy first. The stack declares the statements that let `delivery.logs.amazonaws.com` write under `flowlogs/` and read the bucket ACL, and the flow log is created only after that policy.

The bucket is not versioned (an operator decision), so `aws s3 rm --recursive` empties it fully.

## SSM in

```bash
aws ssm start-session --target <InstanceId> --profile honeypot
```

There is no SSH access for the operator: port 22 is Cowrie. If SSM fails, destroy and deploy again.

## Health check without SSM

Run from the laptop, read-only. Each command prints a time, a status or a count, never an S3 key (flow-log keys hold the account ID).

```bash
aws s3api list-objects-v2 --bucket <BucketName> --prefix events/ --query 'max_by(Contents,&LastModified).LastModified' --profile honeypot
aws s3api list-objects-v2 --bucket <BucketName> --prefix flowlogs/ --query 'max_by(Contents,&LastModified).LastModified' --profile honeypot
aws ec2 describe-instance-status --instance-ids <InstanceId> --query 'InstanceStatuses[].[InstanceStatus.Status,SystemStatus.Status]' --profile honeypot
find data/flowlogs -name '*.gz' -print0 | xargs -0 -r zcat | awk -v t=$(( $(date +%s) - 86400 )) '$7==22 && $13=="ACCEPT" && $11>=t' | wc -l
```

The last command counts inbound SSH flow records that started in the last 24 hours (default v2 format: field 7 `dstport`, field 11 `start`, field 13 `action`). It reads the local export, so it only covers time up to the last export. Filter on `start`, not on the file time: the file time is when the export downloaded it.

Reading the signs:
- Quiet spell, no action: `events/` unchanged for hours, flow logs current, status checks `ok`. Attacks come in bursts.
- Check container health over SSM if any one holds: `events/` unchanged for 24 hours or more while the port-22 count for that window is above 0; a status check not `ok`; the newest flow log older than 1 hour.

## Check container health (in the SSM shell)

```bash
systemctl status honeypot-cowrie honeypot-egress honeypot-sync.timer --no-pager
sudo docker ps
sudo docker logs --tail 50 cowrie
sudo iptables -S DOCKER-USER
sudo iptables -S INPUT | sed -n '2,3p'
```

The last two commands must print exactly these lines, in this order (`iptables -S` writes `RELATED,ESTABLISHED` whatever order the rule was given in):

```text
-N DOCKER-USER
-A DOCKER-USER -i docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-USER -i docker0 -j DROP
-A DOCKER-USER -j RETURN
-A INPUT -i docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i docker0 -j DROP
```

Anything else is a stop-ship: stop, keep the stack as it is, and find the cause.

## Egress rules

The container needs no AWS access, so it gets no DNS, no IMDS and no outbound connection at all. Only replies to inbound SSH leave it. `infra/user-data.sh` installs these rules as `/usr/local/sbin/honeypot-egress`, run by `honeypot-egress.service` at boot and again before every start of `honeypot-cowrie.service`:

```bash
iptables-restore -w --noflush <<'RULES_EOF'
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A DOCKER-USER -i docker0 -j DROP
-A DOCKER-USER -j RETURN
COMMIT
RULES_EOF
iptables -C INPUT -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
  || iptables -I INPUT 1 -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -C INPUT -i docker0 -j DROP 2>/dev/null \
  || iptables -I INPUT 2 -i docker0 -j DROP
```

- `DOCKER-USER` covers traffic the container sends off the box, IMDS included. The restore is one transaction: the chain is flushed and refilled together, so a re-run never leaves a moment without the DROP. `--noflush` leaves every other chain alone.
- The two `INPUT` rules cover traffic the container sends to the host itself. The `-C` checks keep a re-run from adding them twice.
- IMDS hop limit 1 is a second layer: an IMDS reply cannot cross into the container even if a packet got out.

### One-time re-run check (in the SSM shell, once per new AMI or Docker version)

```bash
sudo iptables -V
sudo /usr/local/sbin/honeypot-egress
sudo iptables -S DOCKER-USER
sudo iptables -S INPUT
sudo iptables -S FORWARD | grep -n DOCKER-USER
```

- `iptables -V` shows `nf_tables`.
- After the second run of `honeypot-egress`, `DOCKER-USER` still has exactly the 4 lines above, and `INPUT` holds each `docker0` rule once.
- The last command prints `2:-A FORWARD -j DOCKER-USER`: line 2, right after `-P FORWARD`, ahead of Docker's own chains, so the DROP sees the container's traffic first.

## Lock-down tests (stop-ship)

Run after every deploy, from the repo root, in one shell line:

```bash
HONEYPOT_AWS=1 HONEYPOT_SSM=1 .venv/bin/pytest -m stopship -v tests/smoke
```

If boto3 cannot use your CLI login credentials (for example after `aws login`), prefix the line with `AWS_CONFIG_FILE=<file>`, where `<file>` holds a `[profile honeypot]` with `region` and `credential_process = env AWS_CONFIG_FILE=$HOME/.aws/config aws configure export-credentials --profile honeypot --format process`. The `env` prefix stops the process calling itself. The same applies to the export.

The tests read the target from the stack's `PublicIp` output, so no host is ever passed by hand. **`4 passed`, 0 skipped, exit code 0 is the only pass.** `tests/conftest.py` turns any skip, or any other number of passes, into exit 1, so a missing variable can never look like a pass.

A failure is a stop-ship (except as below): stop, keep the stack as it is, and fix the cause. Never relax a test to make it pass.

The fourth test, `test_container_egress_dropped`, runs over SSM from inside the container. A connect result of 0 (the container got out) is a stop-ship: stop, no re-run. A failure only from the DROP counter or SSM timing: report and hold, no re-run; then fix the cause, never relax the test or its timings.

## Sync now (in the SSM shell)

The timer copies logs to S3 every 15 minutes. To copy them now:

```bash
sudo systemctl start honeypot-sync.service
```

The instance role's S3 permissions only work through the VPC's S3 gateway endpoint (`aws:SourceVpce`). After deploy, confirm the first sync lands objects under `events/` and `tty/`; if not, check the endpoint and the sync unit's region first.

## Export

Run a sync first, then from the laptop:

```bash
.venv/bin/python -m analysis.export
```

If boto3 cannot use your CLI login credentials, set `AWS_CONFIG_FILE` as described under Lock-down tests.

The output must have no `skipped` line, and every `verify <prefix>:` line must say `0 missing`. Anything else: stop and find out why before you rely on the export.

This writes `data/events/`, `data/tty/`, `data/flowlogs/` and `data/meta.json`. `meta.json` keeps the first deploy's `launch_time` and appends each new instance's ID, launch time, private IP and public IP to `deploys`.

**Export at least once per deploy, while the instance is running, and always before a destroy.** A deploy's IPs are recorded in `data/meta.json` only by an export against the live instance, and the report can only scrub the honeypot IPs it has recorded. Never stop and start the instance: that changes its public IP, and the new one is not recorded if the instance already has a `deploys` entry.

**Export flow logs within 30 days of each deploy, and again at least every 30 days while it runs.** The bucket deletes objects under `flowlogs/` 30 days after they arrive, so an older flow log that was never exported is gone. `events/` and `tty/` never expire.

## Backup

`data/` exists only on the laptop. After each export, keep an encrypted copy on the operator's backup host:

```bash
setopt pipefail  # zsh; use set -o pipefail in bash
tar --exclude=data/local --exclude=data/cw -cf - data | age -p > ~/hp-data-$(date +%Y%m%d-%H%M).tar.age && echo ok
```

The archive goes outside the repo, so it can never be committed. No `ok`: the archive is incomplete. `data/local` and `data/cw` hold only local test runs. Copy the archive to the backup host and compare `sha256sum` on both sides before you delete the local copy. Test-decrypt the first archive once (`age -d <archive> | tar -t | wc -l`). Each archive is a full copy, so keeping the two newest is enough. Keep the passphrase out of every file.

## Safe-read container

`data/events/` and `data/tty/` hold bytes the attackers chose. Code that reads them runs only in the analysis container, never on the host:

```bash
docker buildx build -f docker/analysis.Dockerfile -t hp-analysis --load .   # once, and after requirements.txt or the Dockerfile changes
scripts/analysis_run.sh python -m analysis.report ips                      # example run
```

What `scripts/analysis_run.sh` enforces:

- `--network none`: no network inside, so nothing read from `data/` can leave.
- `--read-only` and read-only mounts of `analysis/` and `data/`: the run cannot change the code, the export or the caches.
- Four more single files, each read-only, for the validation exit test (`docs/validation.md` §4): `pyproject.toml` (pytest's settings), `tests/__init__.py`, `tests/conftest.py` and `tests/test_validation.py`. The image has pytest, pinned to the version in `requirements-dev.txt`, and sets `HP_SAFE_READ=1`; a `-m data` run without it, so on the host, exits 1 before any test runs.
- One writable directory, `data/derived/`, emptied before every run, so no old output looks like the new one.
- `--user` set to your own UID, `--cap-drop ALL`, `--security-opt no-new-privileges`: not root, and no way to become root.
- `--memory 4g --memory-swap 4g --pids-limit 128` and a timeout (`HP_TIMEOUT`, default 1800 s).
- The terminal shows only count lines from a fixed list of names (`sessions: 2111`, `map unplaced: 14`, `validation passed: 1`) and the exit code. Everything else goes to `data/derived.log`, which the container cannot write.

Check that the lock-down holds (fake data only; builds the image):

```bash
HONEYPOT_CONTAINER=1 .venv/bin/pytest -v tests/test_container.py
```

The build reads only `requirements.txt` (`docker/analysis.Dockerfile.dockerignore`), so `data/` never enters the build context. Build with `docker buildx`; the legacy builder ignores that file.

## Report

Three stages. Only the middle one has a network, and it never reads `data/events/` or `data/tty/`.

```bash
# 1. Container: the IP list, public IPv4 only, most active SSH sources first
scripts/analysis_run.sh python -m analysis.report ips
# 2. Host, network on: GreyNoise (at most 10 lookups by default) and Team Cymru for that list
MY_IP="$MY_IP" .venv/bin/python -m analysis.enrich lookup
# 3. Container, no network: the report from the cached answers
scripts/analysis_run.sh python -m analysis.report build
```

Run all three from the repo root. Stage 2 always uses `./data` and ignores `HP_DATA`. Stage 2 checks every line of `data/derived/lookup-ips.txt` before any network call: one bad line aborts the run, and the message names only line numbers. It drops the operator's and the honeypot's IPs again, and refuses to read the file through a link. A `GREYNOISE_API_KEY` in the environment is sent as the `key` header; it is never printed or cached. On a 401, a 429 or any other error from GreyNoise it stops, prints `greynoise stopped: <code>`, and the rest stay `unchecked`.

Stage 3 writes `data/derived/REPORT.md` and the world map `data/derived/countries.svg` (both through the scrub), and prints `map unplaced: N`, the IPs whose country code has no shape on the map (they are listed under the map in the report). Run the checks below on them, then copy each with `install -m 644 data/derived/<file> report/<file>` only if `test -f data/derived/<file> -a ! -L data/derived/<file>` passes for that file.

`MY_IP` is required by every stage and `AWS_ACCOUNT_ID` by stage 3. The report removes the operator's IPs, every recorded honeypot IP and the account ID from `report/REPORT.md`, raw, defanged, dashed (`ec2-a-b-c-d`, `ip-a-b-c-d`) or zero-padded.

Before publishing the report, search it for the octets of every honeypot and operator IP by hand, for example `grep -cE '203[^0-9]{1,8}0*0[^0-9]{1,8}0*113[^0-9]{1,8}0*7' report/REPORT.md` for `203.0.113.7`. Between octets the pattern allows 1 to 8 non-digits and zero padding, so it also matches the report's defanged dot (`\[.\]`, 5 characters), an escaped, spaced or `[dot]` separator, and `007`. For the map, search only its text: `grep -o '<title>[^<]*' report/countries.svg | grep -cE '203[^0-9]{1,8}0*0[^0-9]{1,8}0*113[^0-9]{1,8}0*7'`. Its coordinates are one-decimal numbers, which could match an octet pattern by chance; they come from the vendored boundary file, never from the data. Any count above 0: list the line numbers with `grep -nE ... | cut -d: -f1` and read those lines in your own terminal. A form the scrub does not catch, such as the address as one decimal integer, is fixed in `analysis/report.py` with a test, then the report is rebuilt (stage 3). Never edit `report/REPORT.md` by hand: the weekly rebuild would undo it.

## SSH host keys

Cowrie keeps its SSH host keys and its uuid in `/var/lib/honeypot/state` on the instance, so they survive container restarts. They are never synced to S3, and they are destroyed with the instance: each deploy gets new host keys.

## Credits

Check the remaining credits in the Billing console (Credits page). **Export before the credits run out.**

## Destroy

Run the steps in this order. Flow logs keep writing to the bucket, and CloudFormation cannot delete a bucket that is not empty.

```bash
# 1. Final sync (in the SSM shell), then export (laptop)
sudo systemctl start honeypot-sync.service
.venv/bin/python -m analysis.export

# 2. Stop new flow-log objects, then wait about 10 minutes for the last delivery
aws ec2 describe-flow-logs --query 'FlowLogs[].FlowLogId' --output text --profile honeypot
aws ec2 delete-flow-logs --flow-log-ids <id> --profile honeypot

# 3. Empty the bucket
aws s3 rm s3://<BucketName> --recursive --profile honeypot

# 4. Destroy the stack (the app exits at synth without budget_email, so destroy needs it too)
(cd infra && npx cdk destroy -c budget_email="$BUDGET_EMAIL" --profile honeypot)
```

If step 4 fails because the bucket is not empty, repeat step 3 and run step 4 again.

Afterwards `rm -rf infra/cdk.out`: `cdk destroy` writes it too, with the budget email in it.

### Check that nothing is left

```bash
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=ssh-honeypot --query 'ResourceTagMappingList[].ResourceARN' --profile honeypot
```

The tag index can lag by more than an hour, so a listed ARN is not proof of a leftover. The check is a direct describe of each listed ARN, which must show it gone:

```bash
aws ec2 describe-instances --instance-ids <i-...> --query 'Reservations[].Instances[].State.Name' --profile honeypot   # empty or terminated
aws ec2 describe-volumes --volume-ids <vol-...> --profile honeypot           # InvalidVolume.NotFound
aws ec2 describe-vpc-endpoints --vpc-endpoint-ids <vpce-...> --profile honeypot   # NotFound
aws ec2 describe-flow-logs --flow-log-ids <fl-...> --profile honeypot        # empty list
aws cloudformation describe-stacks --stack-name SshHoneypot --profile honeypot     # does not exist
aws budgets describe-budgets --account-id "$AWS_ACCOUNT_ID" --profile honeypot
```

The budget list must not contain `ssh-honeypot-monthly`.
