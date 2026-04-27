# Components

## Lambda Functions

### 1. Lambda-Enable-Organization-Security-Hub (Orchestrator)

**Source:** `lambda/lambda-enable-organization-security-hub.py` (250 lines)  
**CloudFormation Resource:** `LambdaEnableOrganizationSecurityHub`  
**Deployment:** S3 (`S3Bucket`/`S3Key`)  
**Runtime:** Python 3.9 | Memory: 256 MB | Timeout: 600s  
**Layers:** boto3, cfnresponse

**Responsibility:**
- Main entry point for all Security Hub operations
- Handles CloudFormation Custom Resource lifecycle (Create/Update/Delete)
- Handles EventBridge lifecycle event triggers (no `RequestType` in event)
- Iterates over Control Tower regions and active Organization accounts
- Configures Security Hub delegated admin and findings aggregator
- Enables Security Hub in member accounts
- Manages AWS Config global resource recording
- Triggers Step Functions state machine for each account/region pair

**Functions Defined:**
- `lambda_handler(event, context)` — lines 21-50
- `get_control_tower_regions()` — lines 52-65
- `assume_role(aws_account_id, role_to_assume)` — lines 67-79
- `get_all_accounts()` — lines 81-96
- `enable_security_hub_master(session, region)` — lines 98-153
- `enable_security_hub_member(session, region, accounts, ct_home_region)` — lines 155-210
- `disable_security_hub(session, region, accounts)` — lines 212-250

### 2. Lambda-Enable-Security-Hub-Standards

**Source:** `lambda/lambda-enable-security-hub-standards.py` (107 lines)  
**CloudFormation Resource:** `LambdaEnableSecurityHubStandards`  
**Deployment:** Inline ZipFile in CloudFormation template  
**Runtime:** Python 3.9 | Memory: 128 MB | Timeout: 300s

**Responsibility:**
- Enables or disables three security standards per account/region based on environment variables
- Standards: AWS Foundational Best Practices v1.0.0, CIS AWS Foundations Benchmark v1.2.0, PCI DSS v3.2.1
- Returns enriched event with standard enablement status for downstream Lambdas

**Functions Defined:**
- `lambda_handler(event, context)` — lines 13-91
- `assume_role(aws_account_id, role_to_assume)` — lines 93-105

### 3. Lambda-Security-Hub-Disable-AWS-Foundations-Global-Controls

**Source:** `lambda/lambda-disable-aws-foundations-controls.py` (96 lines)  
**CloudFormation Resource:** `LambdaDisableSecurityHubControlsAWSFoundations`  
**Deployment:** Inline ZipFile  
**Runtime:** Python 3.9 | Memory: 128 MB | Timeout: 300s

**Responsibility:**
- Disables 10 global/non-applicable AWS Foundational Best Practices controls in non-home regions
- Controls disabled: IAM.1–IAM.8, IAM.21, Config.1

**Functions Defined:**
- `lambda_handler(event, context)` — lines 12-83
- `assume_role(aws_account_id, role_to_assume)` — lines 85-96

### 4. Lambda-Security-Hub-Disable-CIS-Foundations-Global-Controls

**Source:** `lambda/lambda-disable-cis-foundations-controls.py` (236 lines)  
**CloudFormation Resource:** `LambdaDisableSecurityHubControlsCISFoundations`  
**Deployment:** Inline ZipFile  
**Runtime:** Python 3.9 | Memory: 128 MB | Timeout: 300s

**Responsibility:**
- Disables 32 CIS Foundations Benchmark controls:
  - 17 global IAM controls in non-home regions (1.2–1.14, 1.16, 1.20, 1.22)
  - 1 Config control in non-home regions (2.5)
  - 1 CloudTrail encryption control for log archive account only (2.7)
  - 1 root account usage control (1.1) — all regions
  - 14 CloudWatch alarm controls (3.1–3.14) — all regions (GuardDuty used instead)

**Functions Defined:**
- `lambda_handler(event, context)` — lines 12-222
- `assume_role(aws_account_id, role_to_assume)` — lines 224-236

### 5. Lambda-Security-Hub-Disable-PCIDSS-Global-Controls

**Source:** `lambda/lambda-disable-pcidss-controls.py` (79 lines)  
**CloudFormation Resource:** `LambdaDisableSecurityHubControlsPCIDSS`  
**Deployment:** Inline ZipFile  
**Runtime:** Python 3.9 | Memory: 128 MB | Timeout: 300s

**Responsibility:**
- Disables 8 global PCI DSS controls in non-home regions
- Controls disabled: PCI.IAM.1–PCI.IAM.6, PCI.Config.1

**Functions Defined:**
- `lambda_handler(event, context)` — lines 12-66
- `assume_role(aws_account_id, role_to_assume)` — lines 68-79

---

## Step Functions State Machine

**CloudFormation Resource:** `StepFunctionSecurityHub`  
**Name:** `SecurityHubStateMachine`  
**Source:** `enable-securityhub.yaml` (DefinitionString block)

**States:**
1. **Enable Security Hub Standards** (Task) → invokes `LambdaEnableSecurityHubStandards`
2. **Wait** (Wait) → 15-second delay to allow standards to propagate
3. **Parallel** (Parallel) → three concurrent branches:
   - Disable AWS Foundations Global Controls
   - Disable CIS Foundations Global Controls
   - Disable PCIDSS Global Controls

**Retry Configuration:** Each Task state retries on `Lambda.ServiceException`, `Lambda.AWSLambdaException`, `Lambda.SdkClientException` with IntervalSeconds=2, MaxAttempts=6, BackoffRate=2.

---

## EventBridge Rule

**CloudFormation Resource:** `LifeCycleRuleSecurityHub`  
**Event Pattern:**
```json
{
  "source": ["aws.controltower"],
  "detail-type": ["AWS Service Event via CloudTrail"],
  "detail": { "eventName": ["CreateManagedAccount"] }
}
```
**Target:** `LambdaEnableOrganizationSecurityHub`

---

## Lambda Layers

| Layer | Resource | Version | Description |
|-------|----------|---------|-------------|
| boto3 | `LambdaLayerBoto3` | v1.20 | AWS SDK for Python |
| cfnresponse | `LambdaLayerCfnresponse` | v1.1.2 | CloudFormation custom resource response utility |

---

## IAM Roles and Policies

| Role | Resource | Used By | Key Permissions |
|------|----------|---------|-----------------|
| LambdaExecutionRole-EnableOrganizationSecurityHub | `IAMRoleEnableOrganizationSecurityHub` | Orchestrator Lambda | sts:AssumeRole, securityhub:*, organizations:*, cloudtrail:DescribeTrails, states:StartExecution, cloudformation:ListStackInstances |
| LambdaExecutionRole-EnableSecurityHubStandards | `IAMRoleEnableSecurityHubStandards` | Standards Lambda | sts:AssumeRole (org-scoped) |
| LambdaExecutionRole-DisableGlobalSecurityHubControls | `IAMRoleDisableGlobalSecurityHubControls` | 3 Disable Lambdas (shared) | sts:AssumeRole (org-scoped) |
| StepFunctionsExecutionRole-TriggerEnableSecurityHubStateMachine | `IAMRoleTriggerEnableSecurityHubStateMachine` | Step Functions | lambda:InvokeFunction (4 specific functions) |

---

## CloudFormation Custom Resource

**Resource:** `CustomResourceEnableOrganizationSecurityHub`  
**Type:** `Custom::EnableSecurityHub`  
**ServiceToken:** `LambdaEnableOrganizationSecurityHub.Arn`

Triggers the orchestrator Lambda on stack Create, Update, and Delete operations.

---

## Related Documentation

- [System Overview](system-overview.md) | [Dependencies](dependencies.md) | [Patterns](patterns.md)
- [Reference — Interfaces](../reference/interfaces.md)
- [← Back to README](../README.md)
