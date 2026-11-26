terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "logs" {
  bucket        = "cloud-sec-monitor-logs-817662661858"
  force_destroy = true
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = <<POLICY
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AWSCloudTrailAclCheck20150319-09de7548-6c77-4a99-8385-02694c8d3a89",
            "Effect": "Allow",
            "Principal": {
                "Service": "cloudtrail.amazonaws.com"
            },
            "Action": "s3:GetBucketAcl",
            "Resource": "${aws_s3_bucket.logs.arn}",
            "Condition": {
                "StringEquals": {
                    "AWS:SourceArn": "arn:aws:cloudtrail:us-east-1:817662661858:trail/cloud-sec-monitor-trail"
                }
            }
        },
        {
            "Sid": "AWSCloudTrailWrite20150319-992049f7-564f-4219-b3dd-fa5f170d3578",
            "Effect": "Allow",
            "Principal": {
                "Service": "cloudtrail.amazonaws.com"
            },
            "Action": "s3:PutObject",
            "Resource": "${aws_s3_bucket.logs.arn}/AWSLogs/817662661858/*",
            "Condition": {
                "StringEquals": {
                    "s3:x-amz-acl": "bucket-owner-full-control",
                    "AWS:SourceArn": "arn:aws:cloudtrail:us-east-1:817662661858:trail/cloud-sec-monitor-trail"
                }
            }
        }
    ]
}
POLICY
}

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/cloud-sec-monitor/cloudtrail"
  retention_in_days = 14
}

resource "aws_iam_role" "cloudtrail" {
  name               = "cloud-sec-monitor-cloudtrail-role"
  assume_role_policy = <<POLICY
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "Service": "cloudtrail.amazonaws.com"
            },
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {
                    "aws:SourceAccount": "817662661858",
                    "aws:SourceArn": "arn:aws:cloudtrail:us-east-1:817662661858:trail/cloud-sec-monitor-trail"
                }
            }
        }
    ]
}
POLICY
}

resource "aws_iam_role_policy" "cloudtrail" {
  name   = "write-to-cloudwatch"
  role   = aws_iam_role.cloudtrail.id
  policy = <<POLICY
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AWSCloudTrailCreateLogStream2014110",
            "Effect": "Allow",
            "Action": [
                "logs:CreateLogStream"
            ],
            "Resource": [
                "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
            ]
        },
        {
            "Sid": "AWSCloudTrailPutLogEvents20141101",
            "Effect": "Allow",
            "Action": [
                "logs:PutLogEvents"
            ],
            "Resource": "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
        }
    ]
}
POLICY
}

resource "aws_cloudtrail" "main" {
  name                          = "cloud-sec-monitor-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail.arn
  depends_on                    = [aws_s3_bucket_policy.logs]
}

resource "aws_sns_topic" "alerts" {
  name = "cloud-sec-monitor-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  detections = {
    ConsoleLoginFailures = {
      pattern     = "{ ($.eventName = ConsoleLogin) && ($.responseElements.ConsoleLogin = \"Failure\") }"
      threshold   = 3
      description = "3 or more failed console logins in 5 minutes"
    }
    IAMPolicyChanges = {
      pattern     = "{ ($.eventName=DeleteGroupPolicy) || ($.eventName=DeleteRolePolicy) || ($.eventName=DeleteUserPolicy) || ($.eventName=PutGroupPolicy) || ($.eventName=PutRolePolicy) || ($.eventName=PutUserPolicy) || ($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=CreatePolicyVersion) || ($.eventName=DeletePolicyVersion) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy) || ($.eventName=AttachGroupPolicy) || ($.eventName=DetachGroupPolicy) }"
      threshold   = 1
      description = "IAM permissions were changed"
    }
    RootAccountUsage = {
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      threshold   = 1
      description = "The root account was used"
    }
    ConsoleLoginNoMFA = {
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.userIdentity.type = \"IAMUser\") && ($.responseElements.ConsoleLogin = \"Success\") }"
      threshold   = 1
      description = "Console login without MFA"
    }
    SecurityGroupChanges = {
      pattern     = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
      threshold   = 1
      description = "A security group was created, deleted, or changed"
    }
    UnauthorizedApiCalls = {
      pattern     = "{ (($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\")) && ($.eventSource != \"ce.amazonaws.com\") && ($.sourceIPAddress != \"*.amazonaws.com\") }"
      threshold   = 5
      description = "5 or more denied API calls in 5 minutes"
    }
    ActivityOutsideHomeRegion = {
      pattern     = "{ ($.awsRegion != \"us-east-1\") && ($.userIdentity.invokedBy NOT EXISTS) && ($.eventSource != \"signin.amazonaws.com\") && ($.sourceIPAddress != \"*.amazonaws.com\") }"
      threshold   = 1
      description = "API activity outside us-east-1"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "detections" {
  for_each = local.detections

  name           = each.key
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = each.value.pattern

  metric_transformation {
    name      = each.key
    namespace = "CloudSecMonitor"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "detections" {
  for_each = local.detections

  alarm_name          = each.key
  alarm_description   = each.value.description
  namespace           = "CloudSecMonitor"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

#resource "aws_guardduty_detector" "main" {
#  enable = true
#}

data "aws_vpc" "default" {
  default = true
}

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/cloud-sec-monitor/vpc-flow-logs"
  retention_in_days = 14
}

resource "aws_iam_role" "flow_logs" {
  name = "cloud-sec-monitor-flowlogs-role"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "vpc-flow-logs.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "cloud-sec-monitor-flowlogs-policy"
  role = aws_iam_role.flow_logs.id

  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogStreams"
      ],
      "Resource": "${aws_cloudwatch_log_group.flow_logs.arn}:*"
    }
  ]
}
EOF
}

resource "aws_flow_log" "main" {
  vpc_id          = data.aws_vpc.default.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn    = aws_iam_role.flow_logs.arn
}

resource "aws_iam_role" "enricher" {
  name = "cloud-sec-monitor-enricher-role"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "lambda.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "enricher" {
  name = "cloud-sec-monitor-enricher-policy"
  role = aws_iam_role.enricher.id

  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "${aws_sns_topic.alerts.arn}"
    },
    {
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "arn:aws:logs:*:*:*"
    },
    {
      "Effect": "Allow",
      "Action": "dynamodb:PutItem",
      "Resource": "${aws_dynamodb_table.known_ips.arn}"
    }
  ]
}
EOF
}
data "archive_file" "enricher" {
  type        = "zip"
  source_file = "${path.module}/lambda/alert_enricher.py"
  output_path = "${path.module}/lambda/alert_enricher.zip"
}

resource "aws_lambda_function" "enricher" {
  function_name    = "cloud-sec-monitor-enricher"
  role             = aws_iam_role.enricher.arn
  runtime          = "python3.12"
  handler          = "alert_enricher.lambda_handler"
  filename         = data.archive_file.enricher.output_path
  source_code_hash = data.archive_file.enricher.output_base64sha256

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
      TABLE_NAME    = aws_dynamodb_table.known_ips.name

    }
  }
}

resource "aws_lambda_permission" "allow_cloudwatch_logs" {
  statement_id  = "AllowCWLogsInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.enricher.function_name
  principal     = "logs.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
}

resource "aws_cloudwatch_log_subscription_filter" "login_failures" {
  name            = "cloud-sec-monitor-login-failures"
  log_group_name  = aws_cloudwatch_log_group.cloudtrail.name
  filter_pattern  = "{ ($.eventName = ConsoleLogin) || ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) || (($.userIdentity.type = \"Root\") && ($.userIdentity.invokedBy NOT EXISTS) && ($.eventType != \"AwsServiceEvent\")) }"
  destination_arn = aws_lambda_function.enricher.arn
  depends_on      = [aws_lambda_permission.allow_cloudwatch_logs]
}

resource "aws_dynamodb_table" "known_ips" {
  name         = "cloud-sec-monitor-known-ips"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }
}

resource "aws_iam_role" "sg_remediator" {
  name = "cloud-sec-monitor-sg-remediator-role"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "lambda.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "sg_remediator" {
  name = "cloud-sec-monitor-sg-remediator-policy"
  role = aws_iam_role.sg_remediator.id

  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "ec2:RevokeSecurityGroupIngress",
      "Resource": "arn:aws:ec2:*:817662661858:security-group/*"
    },
    {
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "${aws_sns_topic.alerts.arn}"
    },
    {
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "arn:aws:logs:*:*:*"
    }
  ]
}
EOF
}

data "archive_file" "sg_remediator" {
  type        = "zip"
  source_file = "${path.module}/lambda/sg_remediator.py"
  output_path = "${path.module}/lambda/sg_remediator.zip"
}

resource "aws_lambda_function" "sg_remediator" {
  function_name    = "cloud-sec-monitor-sg-remediator"
  role             = aws_iam_role.sg_remediator.arn
  runtime          = "python3.12"
  handler          = "sg_remediator.lambda_handler"
  timeout          = 30
  filename         = data.archive_file.sg_remediator.output_path
  source_code_hash = data.archive_file.sg_remediator.output_base64sha256

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }
}

resource "aws_lambda_permission" "allow_cloudwatch_logs_sg" {
  statement_id  = "AllowCWLogsInvokeSG"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.sg_remediator.function_name
  principal     = "logs.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
}

resource "aws_cloudwatch_log_subscription_filter" "sg_open" {
  name            = "cloud-sec-monitor-sg-open"
  log_group_name  = aws_cloudwatch_log_group.cloudtrail.name
  filter_pattern  = "{ $.eventName = AuthorizeSecurityGroupIngress }"
  destination_arn = aws_lambda_function.sg_remediator.arn
  depends_on      = [aws_lambda_permission.allow_cloudwatch_logs_sg]
}