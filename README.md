# Serverless Cloud Audit — AWS Lambda
A scheduled serverless audit tool from my MSc Cloud Computing work: an EventBridge-triggered Lambda (Python/boto3) scans an AWS account for common waste and risk — untagged running EC2 instances and publicly-granted S3 buckets — then reports findings and raises an SNS alert on high-severity issues.

**Stack:** AWS Lambda, EventBridge, S3, SNS, EC2, Python (boto3).
**Key ideas:** serverless automation, cloud cost hygiene, security posture checks, event-driven design.
