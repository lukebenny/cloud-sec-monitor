import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def lambda_handler(event, context):
    detail = event["detail"]

    user = detail["userIdentity"].get("arn", "unknown")
    ip = detail.get("sourceIPAddress", "unknown")
    action = detail.get("eventName", "unknown")
    region = detail.get("awsRegion", "unknown")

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
    return {"status": "sent"}