"""Copy the honeypot's data from S3 to data/. Run the final sync on the instance first.

CLI: python -m analysis.export   (profile "honeypot", stack "SshHoneypot")
"""
import json
import os

STACK = "SshHoneypot"
DATA = "data"
PREFIXES = {"events/": "events", "tty/": "tty", "flowlogs/": "flowlogs"}
MAX_OBJECT = 512 * 2**20  # bytes; the instance role can write the bucket, so a planted object must not fill the disk


def _local_path(real_out: str, prefix: str, key: str) -> str | None:
    """Where key lands under real_out, or None if it would land outside it."""
    local = os.path.realpath(os.path.join(real_out, key[len(prefix):]))
    if local == real_out or os.path.commonpath([real_out, local]) != real_out:
        return None
    return local


def download_prefix(s3_client, bucket: str, prefix: str, out_dir: str) -> int:
    """Download new or changed objects under prefix into out_dir; returns the number downloaded.

    Skipped keys are counted, never printed: flow-log keys contain the account ID.
    """
    real_out = os.path.realpath(out_dir)
    count = outside = large = 0
    for page in s3_client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key.endswith("/"):
                continue
            local = _local_path(real_out, prefix, key)
            if local is None:
                outside += 1
                continue
            if obj["Size"] > MAX_OBJECT:
                large += 1
                continue
            modified = obj["LastModified"].timestamp()
            if (os.path.exists(local) and os.path.getsize(local) == obj["Size"]
                    and os.path.getmtime(local) >= modified):
                continue
            os.makedirs(os.path.dirname(local), exist_ok=True)
            s3_client.download_file(bucket, key, local)
            os.utime(local, (modified, modified))
            count += 1
    if outside:
        print(f"skipped {prefix}: {outside} outside {out_dir}")
    if large:
        print(f"skipped {prefix}: {large} too large")
    return count


def verify_prefix(s3_client, bucket: str, prefix: str, out_dir: str, before) -> tuple[int, int]:
    """(checked, missing): every key modified before `before` must exist locally with the same size.

    Newer keys landed during the run and are left to the next export. S3 expires flow logs after
    30 days while data/ keeps them, so a plain count compare would not work.
    """
    real_out = os.path.realpath(out_dir)
    checked = missing = 0
    for page in s3_client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith("/") or obj["LastModified"] >= before:
                continue
            checked += 1
            local = _local_path(real_out, prefix, obj["Key"])
            if local is None or not os.path.isfile(local) or os.path.getsize(local) != obj["Size"]:
                missing += 1
    return checked, missing


def stack_outputs(cfn_client, stack: str = STACK) -> dict[str, str]:
    outputs = cfn_client.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in outputs}


def record_meta(ec2_client, instance_id: str, path: str, public_ip: str | None = None) -> dict:
    """t0 and every deploy's IPs for the report.

    launch_time (t0) is the first deploy's and never changes: a redeploy replaces the instance and moves
    LaunchTime. Each new instance appends its instance_id, launch_time, private_ip and public_ip to
    deploys, so the report can scrub the honeypot's own addresses from every deploy.
    """
    meta = {"deploys": []}
    if os.path.exists(path):
        with open(path) as f:
            meta = json.load(f)
        if any(d["instance_id"] == instance_id for d in meta["deploys"]):
            return meta
    (res,) = ec2_client.describe_instances(InstanceIds=[instance_id])["Reservations"]
    inst = res["Instances"][0]
    launch = inst["LaunchTime"].isoformat()
    public = inst.get("PublicIpAddress") or public_ip
    if not public:
        raise ValueError("this instance has no public IP to record, so the report could not scrub it")
    meta.setdefault("launch_time", launch)
    meta["deploys"].append({"instance_id": instance_id, "launch_time": launch, "private_ip": inst["PrivateIpAddress"],
                            "public_ip": public})
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        json.dump(meta, f)
    return meta


def main() -> None:
    import datetime as dt

    import boto3

    start = dt.datetime.now(dt.timezone.utc)

    session = boto3.Session(profile_name="honeypot", region_name="us-east-1")
    out = stack_outputs(session.client("cloudformation"))
    s3 = session.client("s3")
    for prefix, sub in PREFIXES.items():
        n = download_prefix(s3, out["BucketName"], prefix, os.path.join(DATA, sub))
        print(f"{prefix}: {n} downloaded")
    for prefix, sub in PREFIXES.items():
        checked, missing = verify_prefix(s3, out["BucketName"], prefix, os.path.join(DATA, sub), start)
        print(f"verify {prefix}: {checked} checked, {missing} missing")
    meta = record_meta(session.client("ec2"), out["InstanceId"], os.path.join(DATA, "meta.json"), out.get("PublicIp"))
    print(f"meta: {len(meta['deploys'])} deploys recorded")


if __name__ == "__main__":
    main()
