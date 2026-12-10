"""Synth-only checks on the CDK stack. No AWS call is made.

A failing lock-down test means change the stack, never relax the test. A deliberate config change
updates the expected text in the same commit, and the operator reviews it.
"""
import configparser
import json
import subprocess
import sys

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Template

sys.path.insert(0, "infra")
from app import ROOT, _heredoc_body, build_app  # noqa: E402

EMAIL = "x@example.invalid"
IMAGE = "cowrie/cowrie:3.1.8@sha256:115ed9b682dce64a112d6185dcd64c94969599e5b63f13c3e85927a9b2f0292f"

APP = build_app(EMAIL)
STACK = APP.node.find_child("SshHoneypot")
T = Template.from_stack(STACK)
RAW = T.to_json()


def _one(kind: str) -> tuple[str, dict]:
    (item,) = T.find_resources(kind).items()
    return item


def _user_data() -> str:
    _, instance = _one("AWS::EC2::Instance")
    parts = instance["Properties"]["UserData"]["Fn::Base64"]["Fn::Join"][1]
    return "".join(p if isinstance(p, str) else "BUCKET" for p in parts)


def _heredoc(ud: str, opener: str, terminator: str) -> list[str]:
    lines = ud.splitlines()
    start = lines.index(opener) + 1
    return lines[start:lines.index(terminator, start)]


UD = _user_data()


def test_no_bootstrap_needs():
    text = json.dumps(RAW)
    assert "AWS::Lambda" not in text and "Custom::" not in text
    params = json.dumps(RAW.get("Parameters", {}))
    assert "BootstrapVersion" not in params and "AssetParameters" not in params


def test_app_as_main_builds_it(tmp_path):
    assert isinstance(STACK.synthesizer, cdk.LegacyStackSynthesizer)
    assert cdk.Token.is_unresolved(STACK.account) and cdk.Token.is_unresolved(STACK.region)
    build_app(EMAIL, outdir=str(tmp_path)).synth()
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert "missing" not in manifest
    art = manifest["artifacts"]["SshHoneypot"]
    assert art["environment"] == "aws://unknown-account/unknown-region"
    assert "assumeRoleArn" not in art["properties"] and "cloudFormationExecutionRoleArn" not in art["properties"]
    assert len((tmp_path / "SshHoneypot.template.json").read_bytes()) < 51_200


def test_project_tag_on_every_tagged_resource():
    tagged = {}
    for res in RAW["Resources"].values():
        tags = res.get("Properties", {}).get("Tags")
        if isinstance(tags, list):
            tagged.setdefault(res["Type"], []).append({t["Key"]: t["Value"] for t in tags})
    for kind in ("AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::S3::Bucket", "AWS::EC2::SecurityGroup",
                 "AWS::IAM::Role", "AWS::EC2::Instance", "AWS::EC2::FlowLog"):
        assert kind in tagged, kind
    for kind, all_tags in tagged.items():
        assert all(t.get("Project") == "ssh-honeypot" for t in all_tags), kind


def test_no_nat_and_no_dynamodb():
    T.resource_count_is("AWS::EC2::NatGateway", 0)
    T.resource_count_is("AWS::DynamoDB::Table", 0)


def test_imdsv2_hop_limit_one_on_the_instances_launch_template():
    lt_id, lt = _one("AWS::EC2::LaunchTemplate")
    meta = lt["Properties"]["LaunchTemplateData"]["MetadataOptions"]
    assert meta["HttpTokens"] == "required" and meta["HttpPutResponseHopLimit"] == 1
    _, instance = _one("AWS::EC2::Instance")
    assert instance["Properties"]["LaunchTemplate"] == {
        "LaunchTemplateId": {"Ref": lt_id}, "Version": {"Fn::GetAtt": [lt_id, "LatestVersionNumber"]}}


def test_security_group_22_in_443_out_only():
    _, sg = _one("AWS::EC2::SecurityGroup")
    p = sg["Properties"]
    assert [(r["IpProtocol"], r["FromPort"], r["ToPort"], r["CidrIp"]) for r in p["SecurityGroupIngress"]] \
        == [("tcp", 22, 22, "0.0.0.0/0")]
    assert [(r["IpProtocol"], r["FromPort"], r["ToPort"], r["CidrIp"]) for r in p["SecurityGroupEgress"]] \
        == [("tcp", 443, 443, "0.0.0.0/0")]
    T.resource_count_is("AWS::EC2::SecurityGroupIngress", 0)
    T.resource_count_is("AWS::EC2::SecurityGroupEgress", 0)


def test_instance_role_is_s3_put_and_list_only():
    bucket_id, _ = _one("AWS::S3::Bucket")
    bucket_arn = {"Fn::GetAtt": [bucket_id, "Arn"]}
    _, policy = _one("AWS::IAM::Policy")
    stmts = policy["Properties"]["PolicyDocument"]["Statement"]
    endpoint_id, _ = _one("AWS::EC2::VPCEndpoint")
    via_endpoint = {"StringEquals": {"aws:SourceVpce": {"Ref": endpoint_id}}}
    assert all(set(s) == {"Action", "Condition", "Effect", "Resource"} and s["Effect"] == "Allow" for s in stmts)
    assert sorted(json.dumps(s["Action"]) for s in stmts) == ['"s3:ListBucket"', '"s3:PutObject"']
    put = next(s for s in stmts if s["Action"] == "s3:PutObject")
    assert put["Condition"] == via_endpoint
    assert sorted(r["Fn::Join"][1][1] for r in put["Resource"]) == ["/events/*", "/tty/*"]
    assert all(r["Fn::Join"][1][0] == bucket_arn and len(r["Fn::Join"][1]) == 2 for r in put["Resource"])
    lst = next(s for s in stmts if s["Action"] == "s3:ListBucket")
    assert lst["Resource"] == bucket_arn
    assert lst["Condition"] == {"StringLike": {"s3:prefix": ["tty/*", "events/*"]}, **via_endpoint}
    T.resource_count_is("AWS::IAM::Role", 1)
    T.resource_count_is("AWS::IAM::ManagedPolicy", 0)
    _, role = _one("AWS::IAM::Role")
    assert "Policies" not in role["Properties"]
    managed = json.dumps(role["Properties"]["ManagedPolicyArns"])
    assert "AmazonSSMManagedInstanceCore" in managed and managed.count("arn:") == 1


def test_bucket_private_encrypted_tls12_unversioned():
    _, bucket = _one("AWS::S3::Bucket")
    p = bucket["Properties"]
    assert p["PublicAccessBlockConfiguration"] == {"BlockPublicAcls": True, "BlockPublicPolicy": True,
                                                   "IgnorePublicAcls": True, "RestrictPublicBuckets": True}
    assert p["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]["ServerSideEncryptionByDefault"] \
        == {"SSEAlgorithm": "AES256"}
    assert "VersioningConfiguration" not in p
    assert p["LifecycleConfiguration"] == {"Rules": [
        {"ExpirationInDays": 30, "Prefix": "flowlogs/", "Status": "Enabled"}]}
    _, pol = _one("AWS::S3::BucketPolicy")
    denies = [s for s in pol["Properties"]["PolicyDocument"]["Statement"] if s["Effect"] == "Deny"]
    assert {json.dumps(s["Condition"], sort_keys=True) for s in denies} == {
        '{"Bool": {"aws:SecureTransport": "false"}}', '{"NumericLessThan": {"s3:TlsVersion": 1.2}}'}


def test_flow_log_delivery_statements_declared():
    bucket_id, _ = _one("AWS::S3::Bucket")
    pol_id, pol = _one("AWS::S3::BucketPolicy")
    allows = {s["Action"]: s for s in pol["Properties"]["PolicyDocument"]["Statement"] if s["Effect"] == "Allow"}
    assert set(allows) == {"s3:PutObject", "s3:GetBucketAcl"}
    for s in allows.values():
        assert s["Principal"] == {"Service": "delivery.logs.amazonaws.com"}
        assert s["Condition"]["StringEquals"]["aws:SourceAccount"] == {"Ref": "AWS::AccountId"}
        assert s["Condition"]["ArnLike"]["aws:SourceArn"] == {"Fn::Join": ["", [
            "arn:", {"Ref": "AWS::Partition"}, ":logs:", {"Ref": "AWS::Region"}, ":", {"Ref": "AWS::AccountId"}, ":*"]]}
    put = allows["s3:PutObject"]
    assert put["Condition"]["StringEquals"]["s3:x-amz-acl"] == "bucket-owner-full-control"
    assert put["Resource"]["Fn::Join"][1] == [
        {"Fn::GetAtt": [bucket_id, "Arn"]}, "/flowlogs/AWSLogs/", {"Ref": "AWS::AccountId"}, "/*"]
    assert allows["s3:GetBucketAcl"]["Resource"] == {"Fn::GetAtt": [bucket_id, "Arn"]}
    _, flow = _one("AWS::EC2::FlowLog")
    assert pol_id in flow["DependsOn"]


@pytest.mark.parametrize("text", ["a\nCOWRIE_CFG_EOF\nb\n", "x = @@BUCKET@@\n"])
def test_config_that_would_break_its_heredoc_is_refused(tmp_path, text):
    f = tmp_path / "cowrie.cfg"
    f.write_text(text)
    with pytest.raises(ValueError):
        _heredoc_body(f, "COWRIE_CFG_EOF")


def test_user_data_egress_rules_exact():
    assert _heredoc(UD, "iptables-restore -w --noflush <<'RULES_EOF'", "RULES_EOF") == [
        "*filter",
        ":DOCKER-USER - [0:0]",
        "-A DOCKER-USER -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A DOCKER-USER -i docker0 -j DROP",
        "-A DOCKER-USER -j RETURN",
        "COMMIT",
    ]
    code = [l.strip() for l in UD.splitlines() if not l.lstrip().startswith("#")]
    assert [l for l in code if "DOCKER-USER" in l] == [
        ":DOCKER-USER - [0:0]",
        "-A DOCKER-USER -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A DOCKER-USER -i docker0 -j DROP",
        "-A DOCKER-USER -j RETURN",
    ]
    assert [l for l in code if "iptables" in l] == [
        "iptables-restore -w --noflush <<'RULES_EOF'",
        "iptables -C INPUT -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \\",
        "|| iptables -I INPUT 1 -i docker0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "iptables -C INPUT -i docker0 -j DROP 2>/dev/null \\",
        "|| iptables -I INPUT 2 -i docker0 -j DROP",
    ]
    assert "systemctl disable --now sshd" in UD
    assert "@@" not in UD


def test_cowrie_unit_exact():
    assert _heredoc(UD, "cat > /etc/systemd/system/honeypot-cowrie.service <<'UNIT_EOF'", "UNIT_EOF") == f"""\
[Unit]
Description=Cowrie SSH honeypot on port 22
Requires=docker.service honeypot-egress.service
After=docker.service honeypot-egress.service

[Service]
ExecStartPre=/usr/local/sbin/honeypot-egress
ExecStartPre=-/usr/bin/docker rm -f cowrie
ExecStart=/usr/bin/docker run --rm --name cowrie -p 22:2222 --network bridge \\
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 512m \\
  --log-opt max-size=50m --log-opt max-file=2 \\
  --tmpfs /cowrie/cowrie-git/var/lib/cowrie/downloads:size=64m,uid=999,gid=999,mode=0700 \\
  -v /opt/honeypot/cowrie.cfg:/cowrie/cowrie-git/etc/cowrie.cfg:ro \\
  -v /opt/honeypot/userdb.txt:/cowrie/cowrie-git/etc/userdb.txt:ro \\
  -v /var/lib/honeypot/state:/cowrie/cowrie-git/var/lib/cowrie \\
  -v /var/lib/honeypot/log:/cowrie/cowrie-git/var/log/cowrie \\
  -v /var/lib/honeypot/tty:/cowrie/cowrie-git/var/lib/cowrie/tty \\
  {IMAGE}
ExecStop=/usr/bin/docker stop cowrie
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target""".splitlines()
    assert "--network host" not in UD and "--privileged" not in UD and "--net=host" not in UD


def test_sync_does_not_follow_symlinks():
    assert [l for l in UD.splitlines() if "aws s3" in l] == [
        'ExecStart=/usr/bin/aws s3 sync /var/lib/honeypot/tty s3://BUCKET/tty/ --no-follow-symlinks --exclude "*.log"',
        'ExecStart=/usr/bin/aws s3 sync /var/lib/honeypot/log s3://BUCKET/events/ --no-follow-symlinks '
        '--exclude "*" --include "cowrie.json*"',
    ]


def test_cowrie_cfg_and_userdb_as_rendered():
    cfg = configparser.ConfigParser()
    cfg.read_string("\n".join(_heredoc(UD, "cat > /opt/honeypot/cowrie.cfg <<'COWRIE_CFG_EOF'", "COWRIE_CFG_EOF")))
    assert cfg["honeypot"]["download_limit_size"] == "10485760"
    assert cfg["honeypot"]["ttylog_min_free"] == "1073741824"
    assert cfg["ssh"]["forward_redirect"] == "false" and cfg["ssh"]["forward_tunnel"] == "false"
    assert cfg["ssh"]["version"] == "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
    assert cfg["shell"]["ssh_version"].startswith("OpenSSH_9.2p1 Debian-2+deb12u3")
    userdb = _heredoc(UD, "cat > /opt/honeypot/userdb.txt <<'USERDB_EOF'", "USERDB_EOF")
    assert userdb == (ROOT / "docker/userdb.txt").read_text().rstrip("\n").splitlines()
    assert userdb.index("val-locked:x:!*") < userdb.index("val-script:x:*") < userdb.index("*:x:*")


def test_user_data_is_valid_bash_and_small():
    assert len(UD.encode()) < 16 * 1024 - 512
    subprocess.run(["bash", "-n"], input=UD.encode(), check=True)
