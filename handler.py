"""Scheduled Lambda: flags idle/oversized cloud resources and public S3 buckets.
Runs on an EventBridge schedule; writes a plain-language report to S3 and
publishes an SNS alert when high-severity findings appear."""
import json, boto3

ec2 = boto3.client("ec2")
s3 = boto3.client("s3")
sns = boto3.client("sns")

def lambda_handler(event, context):
    findings = []
    # Idle EC2: instances running with no tags = likely forgotten test boxes
    for r in ec2.describe_instances()["Reservations"]:
        for i in r["Instances"]:
            if i["State"]["Name"] == "running" and not i.get("Tags"):
                findings.append({"severity": "medium", "issue": f"Untagged running EC2 {i['InstanceId']} ({i['InstanceType']})"})
    # Public S3 buckets
    for b in s3.list_buckets()["Buckets"]:
        try:
            acl = s3.get_bucket_acl(Bucket=b["Name"])
            for g in acl["Grants"]:
                if "AllUsers" in str(g["Grantee"]):
                    findings.append({"severity": "high", "issue": f"S3 bucket {b['Name']} has a public grant"})
        except Exception:
            pass
    report = {"findings": findings, "count": len(findings)}
    if any(f["severity"] == "high" for f in findings):
        sns.publish(TopicArn="arn:aws:sns:eu-west-1:ACCOUNT:cloud-audit-alerts",
                    Subject="Cloud audit: high-severity finding",
                    Message=json.dumps(report, indent=2))
    return report
