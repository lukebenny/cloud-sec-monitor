import base64
import gzip
import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def send_alert(record):
    identity = record.get("userIdentity", {})
    user = identity.get("arn") or identity.get("userName", "unknown")
    ip = record.get("sourceIPAddress", "unknown")
    action = record.get("eventName", "unknown")
    region = record.get("awsRegion", "unknown")

    message = (
        f"Who:    {user}\n"
        f"From:   {ip}\n"
        f"Action: {action}\n"
        f"Region: {region}\n"
    )
    sns.publish(
        TopicArn=TOPIC_ARN,
        Subject=f"Security alert: {action}",
        Message=message,
    )


def lambda_handler(event, context):
    payload = base64.b64decode(event["awslogs"]["data"])
    data = json.loads(gzip.decompress(payload))

    for log_event in data["logEvents"]:
        record = json.loads(log_event["message"])
        send_alert(record)

    return {"status": "sent"}