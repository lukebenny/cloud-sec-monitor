# Cloud Security Monitor

A cloud security monitoring system on AWS that detects suspicious activity and unauthorized access, enriches alerts with who/where/what, and automatically removes one dangerous misconfiguration. All infrastructure is defined in Terraform.

## What it does

- **Records activity:** a multi-region CloudTrail trail (log file validation on) delivers to an S3 bucket and to a CloudWatch Logs group (14-day retention).
- **Detects:** seven CloudWatch metric filters and alarms send email through SNS:

  | Detection | What it catches |
  |---|---|
  | ConsoleLoginFailures | 3+ failed console logins in 5 minutes |
  | IAMPolicyChanges | IAM policy changes |
  | RootAccountUsage | use of the root account |
  | ConsoleLoginNoMFA | console logins without MFA |
  | SecurityGroupChanges | any security group create/delete/rule change |
  | UnauthorizedApiCalls | 5+ denied API calls in 5 minutes |
  | ActivityOutsideHomeRegion | API activity outside us-east-1 |

- **Enriches alerts:** a Lambda function, triggered by a CloudWatch Logs subscription filter on the CloudTrail log group, emails the user, source IP, action and region for failed console logins, security group changes and root usage.
- **Flags new locations:** successful console logins are checked against a DynamoDB table of known user + IP pairs, using a conditional write. A login from a pair that has not been seen before sends an alert; a repeat does not.
- **Responds automatically:** a second Lambda removes inbound security group rules open to `0.0.0.0/0` and emails what it removed. Its IAM role can only call `ec2:RevokeSecurityGroupIngress` (plus SNS publish and logging).
- **Records network traffic:** VPC Flow Logs for the default VPC go to CloudWatch Logs.

## Architecture

```
                CloudTrail (all regions)
                         |
                         v
        CloudWatch Logs: /cloud-sec-monitor/cloudtrail
           |                    |                       |
   metric filters         subscription filter     subscription filter
   + alarms (x7)          (enricher)              (sg remediator)
           |                    |                       |
           v                    v                       v
          SNS  <------- Lambda: alert_enricher    Lambda: sg_remediator
           |                    |                       |
         email            DynamoDB (known IPs)    EC2: revoke 0.0.0.0/0 rule
                                                        |
                                                       SNS -> email
```

## Results (measured in my own account)

- 8,091 CloudTrail events in a 24-hour window, about 800 of them with an error code (mostly harmless console probes).
- Alerts arrive roughly 5-10 minutes after the event, because CloudTrail delivery and the 5-minute alarm window both add delay.
- Tested end to end with real events: failed logins, IAM policy change, security group create/delete, activity outside the home region, new-IP login, and removal of a world-open SSH rule (a rule from a single IP was correctly left in place).

## Tuning

| Alarm | Problem | Change | Result (24 hours, same query) |
|---|---|---|---|
| UnauthorizedApiCalls | Denied calls from Cost Explorer widgets on the console home page and from AWS service roles | Excluded `ce.amazonaws.com` and calls whose source is an `amazonaws.com` name | 98 denied calls down to 23, all from users or root |
| ActivityOutsideHomeRegion | My own console sign-ins (logged in other regions) and AWS service-role scans | Excluded sign-in events (covered by the login detections) and AWS-originated calls | 86 matches down to 34, from users or root |

Root activity is deliberately never excluded.

## Lessons learned

- **Sign-in events are not always logged in us-east-1.** My failed logins were recorded in us-east-2, so an EventBridge rule in us-east-1 never saw them. I switched to a subscription filter on the multi-region trail's log group, which receives events from every region.
- **`&&` binds tighter than `||` in filter patterns.** A pattern written as `A || B && C` did not apply the exclusions to `A`. Parentheses fix it.
- **A log group allows only two subscription filters,** so detections that share a Lambda have to be combined into one pattern.
- Resource names in policies must match exactly (CloudTrail's `SourceArn` trail name, service principals like `vpc-flow-logs.amazonaws.com`); a typo fails silently or at apply time.

## Limitations and not done

- **GuardDuty is not enabled.** The Terraform is written but commented out: my new account returned `SubscriptionRequiredException` when creating the detector.
- **VPC Flow Logs are enabled, but I did not analyze traffic.** The default VPC has no running resources, so the log group has no records.
- The remediator only handles IPv4 `0.0.0.0/0`, not `::/0`.
- New-IP detection only covers successful console logins, and the first login after deployment always alerts.
- `ConsoleLoginNoMFA` and `RootAccountUsage` are deployed but I have not triggered them in testing.

## Repo layout

```
main.tf            all AWS resources
variables.tf       alert_email
lambda/            alert_enricher.py, sg_remediator.py
tests/             unit tests for the remediator's rule matching (pytest)
tuning-log.md      notes on what fired and what I changed
```

## Run it

Prerequisites: an AWS account, the AWS CLI configured with credentials, Terraform, Python 3.12.

1. Create `terraform.tfvars` containing `alert_email = "you@example.com"` (this file is git-ignored).
2. Replace the account ID and trail name placeholders in the bucket policy and role policies with your own values.
3. `terraform init`, then `terraform plan`, then `terraform apply`.
4. Confirm the SNS subscription from the email AWS sends you; alerts are not delivered until you do.
5. Tests: `python -m pip install pytest boto3` then `python -m pytest tests -v`.

To remove everything: `terraform destroy` (the log bucket has `force_destroy` set so it deletes with its contents).

## Safety

The remediator deletes firewall rules automatically. Use a test AWS account, and test with a throwaway security group, never the default one.