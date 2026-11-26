import base64
import gzip
import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def world_open_permissions(record):
    params = record.get("requestParameters") or {}
    items = (params.get("ipPermissions") or {}).get("items", [])
    result = []
    for perm in items:
        ranges = (perm.get("ipRanges") or {}).get("items", [])
        if any(r.get("cidrIp") == "0.0.0.0/0" for r in ranges):
            entry = {
                "IpProtocol": perm.get("ipProtocol"),
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
            if perm.get("fromPort") is not None:
                entry["FromPort"] = perm["fromPort"]
                entry["ToPort"] = perm["toPort"]
            result.append(entry)
    return result


def lambda_handler(event, context):
    payload = base64.b64decode(event["awslogs"]["data"])
    data = json.loads(gzip.decompress(payload))

    for log_event in data["logEvents"]:
        record = json.loads(log_event["message"])

        if record.get("errorCode"):
            continue

        perms = world_open_permissions(record)
        if not perms:
            continue

        group_id = record["requestParameters"]["groupId"]
        region = record["awsRegion"]
        ec2 = boto3.client("ec2", region_name=region)

        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=perms)

        user = (record.get("userIdentity") or {}).get("arn", "unknown")
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject="Auto-remediation: removed world-open rule",
            Message=(
                f"Removed 0.0.0.0/0 from {group_id} in {region}\n"
                f"Opened by: {user}\n"
                f"From: {record.get('sourceIPAddress', 'unknown')}\n"
            ),
        )

    return {"status": "done"}