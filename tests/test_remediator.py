import os
import sys

os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-1:123456789012:fake"
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))

import sg_remediator


def test_world_open_rule_is_found():
    record = {
        "requestParameters": {
            "ipPermissions": {
                "items": [
                    {
                        "ipProtocol": "tcp",
                        "fromPort": 22,
                        "toPort": 22,
                        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                    }
                ]
            }
        }
    }
    result = sg_remediator.world_open_permissions(record)
    assert len(result) == 1


def test_private_rule_is_ignored():
    record = {
        "requestParameters": {
            "ipPermissions": {
                "items": [
                    {
                        "ipProtocol": "tcp",
                        "fromPort": 22,
                        "toPort": 22,
                        "ipRanges": {"items": [{"cidrIp": "203.0.113.5/32"}]},
                    }
                ]
            }
        }
    }
    result = sg_remediator.world_open_permissions(record)
    assert len(result) == 0
