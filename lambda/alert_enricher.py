import base64
import gzip
import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]

from botocore.exceptions import ClientError

dynamodb = boto3.client("dynamodb")
TABLE_NAME = os.environ["TABLE_NAME"]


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

def is_new_ip(user, ip):
    try:
        dynamodb.put_item(
            TableName=TABLE_NAME,
            Item={"pk": {"S": f"{user}|{ip}"}},
            ConditionExpression="attribute_not_exists(pk)",
        )
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise

def lambda_handler(event, context):
    payload = base64.b64decode(event["awslogs"]["data"])
    data = json.loads(gzip.decompress(payload))

    for log_event in data["logEvents"]:
        record = json.loads(log_event["message"])
        elements = record.get("responseElements") or {}

        if record.get("eventName") == "ConsoleLogin" and elements.get("ConsoleLogin") == "Success":
            identity = record.get("userIdentity", {})
            user = identity.get("arn") or identity.get("userName", "unknown")
            ip = record.get("sourceIPAddress", "unknown")
            if is_new_ip(user, ip):
                send_alert(record)
        else:
            send_alert(record)

    return {"status": "sent"}