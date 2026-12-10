#!/bin/bash
# Instance boot script. app.py replaces each double-at marker at synth.
# No ${...} shell expansion anywhere: CDK passes this file through unchanged apart from those markers.
set -euo pipefail

# (1) No admin SSH: Cowrie takes port 22. Access is SSM only.
systemctl disable --now sshd

# (2) Docker
dnf install -y docker
systemctl enable --now docker

# (3) Cowrie config, read by uid 999 inside the container
install -d -m 755 /opt/honeypot
cat > /opt/honeypot/cowrie.cfg <<'COWRIE_CFG_EOF'
@@COWRIE_CFG@@
COWRIE_CFG_EOF
cat > /opt/honeypot/userdb.txt <<'USERDB_EOF'
@@USERDB@@
USERDB_EOF
chmod 644 /opt/honeypot/cowrie.cfg /opt/honeypot/userdb.txt

# (4) Host dirs for the JSON log and the TTY logs, and Cowrie's state dir (SSH host keys, uuid)
install -d -o 999 -g 999 -m 755 /var/lib/honeypot/log /var/lib/honeypot/tty
install -d -o 999 -g 999 -m 700 /var/lib/honeypot/state

# (5) Egress lock-down: the container may only answer inbound connections.
cat > /usr/local/sbin/honeypot-egress <<'EGRESS_EOF'
#!/bin/bash
set -euo pipefail
# One atomic commit: the ":DOCKER-USER" line flushes the chain and the three rules replace it in
# the same transaction, so a re-run never leaves a moment without the DROP. --noflush keeps every
# other chain (Docker's own rules, INPUT) as it is.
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
EGRESS_EOF
chmod 755 /usr/local/sbin/honeypot-egress

cat > /etc/systemd/system/honeypot-egress.service <<'UNIT_EOF'
[Unit]
Description=Drop all traffic the Cowrie container starts
Requires=docker.service
After=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/honeypot-egress

[Install]
WantedBy=multi-user.target
UNIT_EOF

# (6) Cowrie, started only after the egress rules are in place
cat > /etc/systemd/system/honeypot-cowrie.service <<'UNIT_EOF'
[Unit]
Description=Cowrie SSH honeypot on port 22
Requires=docker.service honeypot-egress.service
After=docker.service honeypot-egress.service

[Service]
ExecStartPre=/usr/local/sbin/honeypot-egress
ExecStartPre=-/usr/bin/docker rm -f cowrie
ExecStart=/usr/bin/docker run --rm --name cowrie -p 22:2222 --network bridge \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 512m \
  --log-opt max-size=50m --log-opt max-file=2 \
  --tmpfs /cowrie/cowrie-git/var/lib/cowrie/downloads:size=64m,uid=999,gid=999,mode=0700 \
  -v /opt/honeypot/cowrie.cfg:/cowrie/cowrie-git/etc/cowrie.cfg:ro \
  -v /opt/honeypot/userdb.txt:/cowrie/cowrie-git/etc/userdb.txt:ro \
  -v /var/lib/honeypot/state:/cowrie/cowrie-git/var/lib/cowrie \
  -v /var/lib/honeypot/log:/cowrie/cowrie-git/var/log/cowrie \
  -v /var/lib/honeypot/tty:/cowrie/cowrie-git/var/lib/cowrie/tty \
  @@IMAGE@@
ExecStop=/usr/bin/docker stop cowrie
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT_EOF

# (7) Copy logs to S3 every 15 minutes. "*.log" in the TTY dir are logs of sessions still open.
cat > /etc/systemd/system/honeypot-sync.service <<'UNIT_EOF'
[Unit]
Description=Copy Cowrie logs to S3

[Service]
Type=oneshot
Environment=AWS_REGION=@@REGION@@
ExecStart=/usr/bin/aws s3 sync /var/lib/honeypot/tty s3://@@BUCKET@@/tty/ --no-follow-symlinks --exclude "*.log"
ExecStart=/usr/bin/aws s3 sync /var/lib/honeypot/log s3://@@BUCKET@@/events/ --no-follow-symlinks --exclude "*" --include "cowrie.json*"
UNIT_EOF

cat > /etc/systemd/system/honeypot-sync.timer <<'UNIT_EOF'
[Unit]
Description=Copy Cowrie logs to S3 every 15 minutes

[Timer]
OnBootSec=15min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
UNIT_EOF

systemctl daemon-reload
systemctl enable --now honeypot-egress.service honeypot-cowrie.service honeypot-sync.timer
