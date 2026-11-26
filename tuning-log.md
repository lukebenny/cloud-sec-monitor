# Tuning log

Measured in my own AWS account on 2026-11-26. All counts are from CloudWatch Logs Insights over a 24-hour window.

## Baseline
- 8,091 CloudTrail events in 24 hours.
- About 800 events had an error code, mostly harmless console probes (for example `NoSuchTagSet`, `NoSuchWebsiteConfiguration` from the S3 console).

## UnauthorizedApiCalls
- Problem: this alarm fired when I only loaded the console home page. The cause was denied Cost Explorer calls (`GetCostAndUsage`, `GetCostForecast`) plus AWS service roles probing services my account isn't set up for.
- Change: excluded `ce.amazonaws.com` and calls whose source IP is an `amazonaws.com` name. Root and IAM user denials are still alerted.
- Result: 98 denied calls down to 23, all from IAM users or root.

## ActivityOutsideHomeRegion
- Problem: it fired on my own console sign-ins, which AWS logs in other regions (for example us-east-2), plus AWS service-role scans.
- Change: excluded sign-in events (covered by the login detections) and AWS-originated calls.
- Result: 86 matching events down to 34, all from users or root.

## Detection gap found while testing
- My first enricher trigger was an EventBridge rule in us-east-1. It never fired for failed logins, because the events were recorded in us-east-2.
- Fix: switched to a subscription filter on the multi-region CloudTrail log group, which receives events from every region.

## Observed, not changed yet
- CloudTrail sometimes records a `Failure` and a `Success` for the same login in the same second, which can produce an extra failed-login alert.
- GuardDuty creation returned `SubscriptionRequiredException`, so it is commented out until the account is activated.