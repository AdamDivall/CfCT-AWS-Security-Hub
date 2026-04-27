# Data Models

## CloudFormation Parameters

**Source:** `enable-securityhub.yaml` (Parameters section) and `enable-securityhub.json`

| Parameter | Type | Constraints | Default | Description |
|-----------|------|------------|---------|-------------|
| `OrganizationId` | String | `^[o][\-][a-z0-9]{10}$`, 12 chars | (required) | AWS Organizations ID |
| `SecurityHubMasterAccountId` | String | `^[0-9]{12}$`, 12 chars | (required) | Delegated admin account ID |
| `LogArchiveAccountId` | String | `^[0-9]{12}$`, 12 chars | (required) | Log Archive account ID |
| `S3SourceBucket` | String | - | (required) | S3 bucket for Lambda code |
| `S3Key` | String | - | (required) | S3 key for Lambda zip |
| `RoleToAssume` | String | - | `AWSControlTowerExecution` | Cross-account IAM role |
| `EnableAWSFoundations` | String | `Yes` or `No` | `Yes` | Enable AWS Foundational Best Practices |
| `EnableCISFoundations` | String | `Yes` or `No` | `Yes` | Enable CIS Foundations Benchmark |
| `EnablePCIDSS` | String | `Yes` or `No` | `No` | Enable PCI DSS standard |

## Step Functions State Machine Input/Output

### Input Schema (passed to state machine via `start_execution`)
**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 191-198

```json
{
  "SecurityHubMasterAccountId": "string (12-digit AWS account ID)",
  "LogArchiveAccountId": "string (12-digit AWS account ID)",
  "Region": "string (AWS region code, e.g., 'us-east-1')",
  "ControlTowerHomeRegion": "string (AWS region code)",
  "AccountId": "string (12-digit AWS account ID)",
  "RoleToAssume": "string (IAM role name)"
}
```

### Output After Standards Lambda (enriched event)
**Source:** `lambda/lambda-enable-security-hub-standards.py` lines 87-91

```json
{
  "SecurityHubMasterAccountId": "string",
  "LogArchiveAccountId": "string",
  "Region": "string",
  "ControlTowerHomeRegion": "string",
  "AccountId": "string",
  "RoleToAssume": "string",
  "AWSFoundationEnabled": "Yes|No",
  "CISFoundationEnabled": "Yes|No",
  "PCIDSSEnabled": "Yes|No"
}
```

## Organization Account Object

**Source:** Returned by `organizations.list_accounts()`, filtered in `get_all_accounts()`

```json
{
  "Id": "string (12-digit account ID)",
  "Arn": "string",
  "Email": "string",
  "Name": "string",
  "Status": "ACTIVE|SUSPENDED",
  "JoinedMethod": "INVITED|CREATED",
  "JoinedTimestamp": "datetime"
}
```

## STS Assume Role Response

**Source:** Used in `assume_role()` across all Lambda files

```json
{
  "Credentials": {
    "AccessKeyId": "string",
    "SecretAccessKey": "string",
    "SessionToken": "string",
    "Expiration": "datetime"
  },
  "AssumedRoleUser": {
    "AssumedRoleId": "string",
    "Arn": "string"
  }
}
```

## Security Hub Standards ARNs

| Standard | ARN Pattern | Subscription ARN Pattern |
|----------|------------|------------------------|
| AWS Foundational Best Practices v1.0.0 | `arn:aws:securityhub:{region}::standards/aws-foundational-security-best-practices/v/1.0.0` | `arn:aws:securityhub:{region}:{account_id}:subscription/aws-foundational-security-best-practices/v/1.0.0` |
| CIS AWS Foundations Benchmark v1.2.0 | `arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0` | `arn:aws:securityhub:{region}:{account_id}:subscription/cis-aws-foundations-benchmark/v/1.2.0` |
| PCI DSS v3.2.1 | `arn:aws:securityhub:{region}::standards/pci-dss/v/3.2.1` | `arn:aws:securityhub:{region}:{account_id}:subscription/pci-dss/v/3.2.1` |

## IAM Policy Document Structures

### Lambda Trust Policy
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Service": "lambda.amazonaws.com" },
    "Action": "sts:AssumeRole"
  }]
}
```

### Organization-Scoped AssumeRole Permission
```json
{
  "Effect": "Allow",
  "Action": "sts:AssumeRole",
  "Resource": "arn:aws:iam::*:role/{RoleToAssume}",
  "Condition": {
    "StringEquals": { "aws:PrincipalOrgId": "{OrganizationId}" }
  }
}
```

---

## Related Documentation

- [Program Structure](program-structure.md) | [Interfaces](interfaces.md) | [API Reference](api-reference.md) | [Modules](modules.md)
- [Architecture — Dependencies](../architecture/dependencies.md)
- [← Back to README](../README.md)
