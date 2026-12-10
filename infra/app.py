"""CDK app for the SSH honeypot: one stack, no bootstrap, no assets.

Synth:   cd infra && npx cdk synth -c budget_email=you@example.com
Deploy:  npx cdk deploy -c budget_email=<real> --profile honeypot   (creates billed resources)
"""
from pathlib import Path

import aws_cdk as cdk
from aws_cdk import aws_budgets as budgets
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_s3 as s3
from constructs import Construct

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "cowrie/cowrie:3.1.8@sha256:115ed9b682dce64a112d6185dcd64c94969599e5b63f13c3e85927a9b2f0292f"
USER_DATA_LIMIT = 16 * 1024


def _heredoc_body(path: Path, terminator: str) -> str:
    """A config file's text for a quoted heredoc; refuses text that would end it early or hold a marker."""
    text = path.read_text().rstrip("\n")
    if terminator in text or "@@" in text:
        raise ValueError(f"{path} contains {terminator!r} or '@@', which would corrupt the boot script")
    return text


def user_data_script(bucket_name: str, region: str) -> str:
    script = (ROOT / "infra/user-data.sh").read_text()
    for marker, value in {
        "@@COWRIE_CFG@@": _heredoc_body(ROOT / "docker/cowrie.cfg", "COWRIE_CFG_EOF"),
        "@@USERDB@@": _heredoc_body(ROOT / "docker/userdb.txt", "USERDB_EOF"),
        "@@IMAGE@@": IMAGE,
        "@@BUCKET@@": bucket_name,
        "@@REGION@@": region,
    }.items():
        script = script.replace(marker, value)
    if "@@" in script:
        raise ValueError("user-data.sh has a marker app.py does not fill")
    return script


class HoneypotStack(cdk.Stack):
    def __init__(self, scope: Construct, construct_id: str, *, budget_email: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # --- Network and storage ---
        vpc = ec2.Vpc(
            self, "Vpc",
            ip_addresses=ec2.IpAddresses.cidr("10.42.0.0/16"),
            max_azs=1,
            nat_gateways=0,
            subnet_configuration=[ec2.SubnetConfiguration(
                name="public", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24, map_public_ip_on_launch=True)],
            restrict_default_security_group=False,  # True adds a Lambda custom resource, which needs bootstrap
        )
        # Same construct ID as the Vpc's gateway_endpoints option would use, so the logical ID is unchanged.
        s3_endpoint = vpc.add_gateway_endpoint(
            "S3", service=ec2.GatewayVpcEndpointAwsService.S3,
            subnets=[ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC)])

        # No auto_delete_objects: it needs a Lambda. The runbook empties the bucket before destroy.
        bucket = s3.Bucket(
            self, "Data",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            minimum_tls_version=1.2,
            lifecycle_rules=[s3.LifecycleRule(prefix="flowlogs/", expiration=cdk.Duration.days(30))],
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        # The statements AWS would otherwise add to the bucket policy by itself when the flow log is
        # created; declared here so a later stack update to the policy cannot drop them.
        log_delivery = iam.ServicePrincipal("delivery.logs.amazonaws.com")
        account = cdk.Aws.ACCOUNT_ID
        log_arns = {"aws:SourceArn": f"arn:{cdk.Aws.PARTITION}:logs:{cdk.Aws.REGION}:{account}:*"}
        bucket.add_to_resource_policy(iam.PolicyStatement(
            principals=[log_delivery],
            actions=["s3:PutObject"],
            resources=[bucket.arn_for_objects(f"flowlogs/AWSLogs/{account}/*")],
            conditions={"StringEquals": {"aws:SourceAccount": account, "s3:x-amz-acl": "bucket-owner-full-control"},
                        "ArnLike": log_arns},
        ))
        bucket.add_to_resource_policy(iam.PolicyStatement(
            principals=[log_delivery],
            actions=["s3:GetBucketAcl"],
            resources=[bucket.bucket_arn],
            conditions={"StringEquals": {"aws:SourceAccount": account}, "ArnLike": log_arns},
        ))

        ec2.FlowLog(
            self, "FlowLog",
            resource_type=ec2.FlowLogResourceType.from_vpc(vpc),
            traffic_type=ec2.FlowLogTrafficType.ALL,
            destination=ec2.FlowLogDestination.to_s3(bucket, "flowlogs/"),
            max_aggregation_interval=ec2.FlowLogMaxAggregationInterval.ONE_MINUTE,
        )

        def alert(kind: str, percent: int) -> budgets.CfnBudget.NotificationWithSubscribersProperty:
            return budgets.CfnBudget.NotificationWithSubscribersProperty(
                notification=budgets.CfnBudget.NotificationProperty(
                    notification_type=kind, comparison_operator="GREATER_THAN",
                    threshold=percent, threshold_type="PERCENTAGE"),
                subscribers=[budgets.CfnBudget.SubscriberProperty(subscription_type="EMAIL", address=budget_email)],
            )

        budgets.CfnBudget(
            self, "Budget",
            budget=budgets.CfnBudget.BudgetDataProperty(
                budget_name="ssh-honeypot-monthly", budget_type="COST", time_unit="MONTHLY",
                budget_limit=budgets.CfnBudget.SpendProperty(amount=5, unit="USD")),
            notifications_with_subscribers=[alert("ACTUAL", 80), alert("FORECASTED", 100)],
        )

        # --- Instance, IAM, lock-down ---
        sg = ec2.SecurityGroup(self, "Honeypot", vpc=vpc, allow_all_outbound=False,
                               description="SSH honeypot: 22 in from anywhere, 443 out for SSM, image pull, dnf, S3")
        sg.add_ingress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(22), "Cowrie")
        sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "SSM, Docker Hub, dnf, S3")

        # Explicit statements only (no grant_* helpers): every permission is visible for line-by-line review.
        role = iam.Role(
            self, "InstanceRole",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore")],
        )
        # Both S3 statements work only through the VPC's S3 gateway endpoint, so the instance's role
        # credentials are useless for these actions if they are taken off the box.
        via_endpoint = {"aws:SourceVpce": s3_endpoint.vpc_endpoint_id}
        role.add_to_policy(iam.PolicyStatement(
            actions=["s3:PutObject"],
            resources=[bucket.arn_for_objects("tty/*"), bucket.arn_for_objects("events/*")],
            conditions={"StringEquals": via_endpoint},
        ))
        role.add_to_policy(iam.PolicyStatement(
            actions=["s3:ListBucket"],
            resources=[bucket.bucket_arn],
            conditions={"StringLike": {"s3:prefix": ["tty/*", "events/*"]}, "StringEquals": via_endpoint},
        ))

        script = user_data_script(bucket.bucket_name, cdk.Aws.REGION)
        # Tokens make the synth-time length approximate; the real bucket name adds under 70 bytes.
        if len(script.encode()) > USER_DATA_LIMIT - 512:
            raise ValueError(f"user-data is {len(script.encode())} bytes, limit {USER_DATA_LIMIT}")
        user_data = ec2.UserData.custom(script)

        # AWS::EC2::Instance has no metadata options, so IMDS settings go on a launch template.
        metadata = ec2.LaunchTemplate(
            self, "Metadata",
            http_tokens=ec2.LaunchTemplateHttpTokens.REQUIRED,
            http_put_response_hop_limit=1,
            http_endpoint=True,
        )

        instance = ec2.Instance(
            self, "Instance",
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC),
            instance_type=ec2.InstanceType("t3.micro"),
            machine_image=ec2.MachineImage.latest_amazon_linux2023(),  # SSM parameter, resolved at deploy
            security_group=sg,
            role=role,
            user_data=user_data,
            user_data_causes_replacement=True,
            block_devices=[ec2.BlockDevice(
                device_name="/dev/xvda", volume=ec2.BlockDeviceVolume.ebs(10, encrypted=True))],
        )
        instance.instance.launch_template = ec2.CfnInstance.LaunchTemplateSpecificationProperty(
            launch_template_id=metadata.launch_template_id,
            version=metadata.latest_version_number,
        )

        for name, value in {
            "BucketName": bucket.bucket_name,
            "VpcId": vpc.vpc_id,
            "InstanceId": instance.instance_id,
            "PublicIp": instance.instance_public_ip,
            "PrivateIp": instance.instance_private_ip,
        }.items():
            cdk.CfnOutput(self, name, value=value)


def build_app(budget_email: str, outdir: str | None = None) -> cdk.App:
    """The app exactly as `cdk synth` and `cdk deploy` see it; the tests build it the same way."""
    app = cdk.App(outdir=outdir)
    # No env: no account lookups, so cdk.context.json never holds the account ID.
    # Legacy synthesizer: deploys with the CLI credentials and an inline template, no bootstrap roles.
    # BootstraplessSynthesizer still assumes the cdk-hnb659fds-* roles, so it needs a bootstrap.
    HoneypotStack(app, "SshHoneypot", budget_email=budget_email, synthesizer=cdk.LegacyStackSynthesizer())
    cdk.Tags.of(app).add("Project", "ssh-honeypot")
    return app


def main() -> None:
    budget_email = cdk.App().node.try_get_context("budget_email")
    if not budget_email:
        raise SystemExit("pass the budget address on the command line: -c budget_email=...")
    build_app(budget_email).synth()


if __name__ == "__main__":
    main()
