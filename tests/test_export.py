import datetime as dt
import json
import os

import sys
import types

import pytest

from analysis import export
from analysis.export import download_prefix, record_meta, stack_outputs, verify_prefix

OLD = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


class FakeS3:
    def __init__(self, pages):
        self.pages, self.downloaded = pages, []

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        return self

    def paginate(self, Bucket, Prefix):
        for page in self.pages:
            yield {"Contents": [{"LastModified": OLD, **o} for o in page if o["Key"].startswith(Prefix)]}

    def download_file(self, bucket, key, filename):
        self.downloaded.append(key)
        with open(filename, "wb") as f:
            f.write(b"x" * next(o["Size"] for p in self.pages for o in p if o["Key"] == key))


def test_download_follows_pagination(tmp_path):
    s3 = FakeS3([[{"Key": "tty/a", "Size": 1}], [{"Key": "tty/b", "Size": 2}], [{"Key": "tty/sub/c", "Size": 3}]])
    assert download_prefix(s3, "bkt", "tty/", str(tmp_path)) == 3
    assert (tmp_path / "sub/c").read_bytes() == b"xxx"


def test_download_skips_existing(tmp_path):
    (tmp_path / "a").write_bytes(b"x")
    s3 = FakeS3([[{"Key": "events/a", "Size": 1}, {"Key": "events/b", "Size": 2}]])
    assert download_prefix(s3, "bkt", "events/", str(tmp_path)) == 1
    assert s3.downloaded == ["events/b"]


def test_download_refetches_a_grown_file(tmp_path):  # cowrie.json grows between syncs
    (tmp_path / "cowrie.json").write_bytes(b"x")
    s3 = FakeS3([[{"Key": "events/cowrie.json", "Size": 5}]])
    assert download_prefix(s3, "bkt", "events/", str(tmp_path)) == 1


def test_stack_outputs_parsed():
    class Cfn:
        def describe_stacks(self, StackName):
            return {"Stacks": [{"Outputs": [{"OutputKey": "BucketName", "OutputValue": "b1"},
                                            {"OutputKey": "InstanceId", "OutputValue": "i-1"}]}]}
    assert stack_outputs(Cfn()) == {"BucketName": "b1", "InstanceId": "i-1"}


def _ec2_at(t, private, public):
    class Ec2:
        def describe_instances(self, InstanceIds):
            return {"Reservations": [{"Instances": [{"LaunchTime": t, "PrivateIpAddress": private,
                                                     "PublicIpAddress": public}]}]}
    return Ec2()


def test_meta_keeps_t0_and_adds_each_deploy(tmp_path):
    path = tmp_path / "meta.json"
    t0 = dt.datetime(2026, 12, 5, 10, 0, tzinfo=dt.timezone.utc)
    first = record_meta(_ec2_at(t0, "10.0.0.5", "203.0.113.5"), "i-1", str(path))
    same = record_meta(_ec2_at(t0 + dt.timedelta(hours=1), "10.0.0.9", "203.0.113.9"), "i-1", str(path))
    again = record_meta(_ec2_at(t0 + dt.timedelta(days=1), "10.0.0.6", "203.0.113.6"), "i-2", str(path))
    assert first == same and again == json.loads(path.read_text())
    assert again["launch_time"] == "2026-12-05T10:00:00+00:00"  # t0 never moves
    assert again["deploys"] == [
        {"instance_id": "i-1", "launch_time": "2026-12-05T10:00:00+00:00", "private_ip": "10.0.0.5", "public_ip": "203.0.113.5"},
        {"instance_id": "i-2", "launch_time": "2026-12-06T10:00:00+00:00", "private_ip": "10.0.0.6", "public_ip": "203.0.113.6"},
    ]


def test_meta_public_ip_falls_back_to_stack_output(tmp_path):
    t0 = dt.datetime(2026, 12, 5, 10, 0, tzinfo=dt.timezone.utc)
    meta = record_meta(_ec2_at(t0, "10.0.0.5", None), "i-1", str(tmp_path / "m.json"), public_ip="203.0.113.5")
    assert meta["deploys"][0]["public_ip"] == "203.0.113.5"


def test_download_refuses_keys_outside_out_dir(tmp_path, capsys):
    out = tmp_path / "out"
    s3 = FakeS3([[{"Key": f"events/{tmp_path}/evil", "Size": 1}, {"Key": "events/../../x", "Size": 1},
                  {"Key": "events/.", "Size": 1}, {"Key": "events/ok", "Size": 1}]])
    assert download_prefix(s3, "bkt", "events/", str(out)) == 1
    assert s3.downloaded == ["events/ok"]
    assert not (tmp_path / "evil").exists() and not (tmp_path.parent / "x").exists()
    out_text = capsys.readouterr().out
    assert "skipped events/: 3 outside" in out_text
    assert "evil" not in out_text and ".." not in out_text  # keys can hold the account ID: never printed


def test_download_refetches_a_newer_same_size_object(tmp_path):
    (tmp_path / "a").write_bytes(b"x")
    os.utime(tmp_path / "a", (OLD.timestamp(), OLD.timestamp()))
    s3 = FakeS3([[{"Key": "events/a", "Size": 1, "LastModified": OLD + dt.timedelta(hours=1)}]])
    assert download_prefix(s3, "bkt", "events/", str(tmp_path)) == 1
    assert download_prefix(s3, "bkt", "events/", str(tmp_path)) == 0  # mtime set from LastModified


def test_download_skips_huge_objects(tmp_path, capsys):
    s3 = FakeS3([[{"Key": "tty/big", "Size": 2**40}]])
    assert download_prefix(s3, "bkt", "tty/", str(tmp_path)) == 0 and s3.downloaded == []
    out_text = capsys.readouterr().out
    assert "skipped tty/: 1 too large" in out_text and "big" not in out_text


def test_meta_requires_a_public_ip(tmp_path):
    t0 = dt.datetime(2026, 12, 5, 10, 0, tzinfo=dt.timezone.utc)
    with pytest.raises(ValueError) as err:
        record_meta(_ec2_at(t0, "10.0.0.5", None), "i-secret", str(tmp_path / "m.json"))
    assert "i-secret" not in str(err.value)
    assert not (tmp_path / "m.json").exists()


def test_verify_counts_old_keys_missing_or_wrong_size(tmp_path):
    (tmp_path / "ok").write_bytes(b"x")
    (tmp_path / "short").write_bytes(b"x")
    start = OLD + dt.timedelta(hours=1)
    s3 = FakeS3([[{"Key": "tty/ok", "Size": 1}, {"Key": "tty/short", "Size": 2}, {"Key": "tty/gone", "Size": 1},
                  {"Key": "tty/new", "Size": 1, "LastModified": start},  # landed during the run: not checked
                  {"Key": "tty/../../x", "Size": 1}]])  # outside out_dir: missing, never looked up
    (tmp_path.parent / "x").write_bytes(b"x")
    assert verify_prefix(s3, "bkt", "tty/", str(tmp_path), start) == (4, 3)


def test_main_prints_counts_only(tmp_path, monkeypatch, capsys):
    t0 = dt.datetime(2026, 12, 5, 10, 0, tzinfo=dt.timezone.utc)
    s3 = FakeS3([[{"Key": "events/cowrie.json", "Size": 3}]])

    class Cfn:
        def describe_stacks(self, StackName):
            return {"Stacks": [{"Outputs": [{"OutputKey": "BucketName", "OutputValue": "bkt-secret"},
                                            {"OutputKey": "InstanceId", "OutputValue": "i-secret"},
                                            {"OutputKey": "PublicIp", "OutputValue": "203.0.113.5"}]}]}

    clients = {"cloudformation": Cfn(), "s3": s3, "ec2": _ec2_at(t0, "10.0.0.5", "203.0.113.5")}
    session = types.SimpleNamespace(client=clients.__getitem__)
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(Session=lambda **kw: session))
    monkeypatch.chdir(tmp_path)
    export.main()
    out_text = capsys.readouterr().out
    assert "meta: 1 deploys recorded" in out_text
    assert "verify events/: 1 checked, 0 missing" in out_text
    for secret in ("bkt-secret", "i-secret", "203.0.113.5", "10.0.0.5"):
        assert secret not in out_text
