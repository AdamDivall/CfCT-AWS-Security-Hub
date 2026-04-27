# Modules

## Module Organization

The project is organized as a set of independently deployed Lambda functions orchestrated by AWS Step Functions and triggered by CloudFormation and EventBridge. There is no shared Python package or module system — each Lambda function is a self-contained module.

---

## Module 1: Orchestrator (`lambda-enable-organization-security-hub`)

**File:** `lambda/lambda-enable-organization-security-hub.py` (250 lines)  
**Deployment:** S3 zip (`securityhub.zip`)  
**Dependencies:** boto3, botocore, cfnresponse, os, json  
**Layers:** LambdaLayerBoto3, LambdaLayerCfnresponse

**Functions:** 7
- `lambda_handler` — Main entry point
- `get_control_tower_regions` — Region discovery
- `assume_role` — Cross-account authentication
- `get_all_accounts` — Organization account enumeration
- `enable_security_hub_master` — Delegated admin setup
- `enable_security_hub_member` — Member account enablement
- `disable_security_hub` — Full cleanup

**Role:** Central coordinator; only module that interacts with Organizations, CloudTrail, Config, and Step Functions.

---

## Module 2: Standards Manager (`lambda-enable-security-hub-standards`)

**File:** `lambda/lambda-enable-security-hub-standards.py` (107 lines)  
**Deployment:** Inline ZipFile in CloudFormation  
**Dependencies:** boto3, botocore, os  
**Layers:** None (inline deployment)

**Functions:** 2
- `lambda_handler` — Standard enable/disable logic
- `assume_role` — Cross-account authentication (duplicated)

**Role:** Manages security standard enablement per account. Acts as the first step in the Step Functions workflow.

---

## Module 3: AWS Foundations Control Disabler (`lambda-disable-aws-foundations-controls`)

**File:** `lambda/lambda-disable-aws-foundations-controls.py` (96 lines)  
**Deployment:** Inline ZipFile in CloudFormation  
**Dependencies:** boto3, botocore  
**Layers:** None (inline deployment)

**Functions:** 2
- `lambda_handler` — Disables 10 global controls
- `assume_role` — Cross-account authentication (duplicated)

**Role:** Disables duplicate global controls for AWS Foundational Best Practices in non-home regions.

---

## Module 4: CIS Foundations Control Disabler (`lambda-disable-cis-foundations-controls`)

**File:** `lambda/lambda-disable-cis-foundations-controls.py` (236 lines)  
**Deployment:** Inline ZipFile in CloudFormation  
**Dependencies:** boto3, botocore  
**Layers:** None (inline deployment)

**Functions:** 2
- `lambda_handler` — Disables 32 controls (region-specific and all-region)
- `assume_role` — Cross-account authentication (duplicated)

**Role:** Largest module by line count. Handles CIS-specific global controls and CloudWatch alarm controls.

---

## Module 5: PCI DSS Control Disabler (`lambda-disable-pcidss-controls`)

**File:** `lambda/lambda-disable-pcidss-controls.py` (79 lines)  
**Deployment:** Inline ZipFile in CloudFormation  
**Dependencies:** boto3, botocore  
**Layers:** None (inline deployment)

**Functions:** 2
- `lambda_handler` — Disables 8 global controls
- `assume_role` — Cross-account authentication (duplicated)

**Role:** Disables duplicate PCI DSS global controls in non-home regions.

---

## Module 6: Infrastructure Definition (`enable-securityhub.yaml`)

**File:** `enable-securityhub.yaml` (1007 lines)  
**Type:** CloudFormation Template (YAML)

**Defines:**
- 5 Lambda function configurations (1 S3-deployed, 4 inline ZipFile)
- 2 Lambda Layer definitions
- 4 IAM Roles and 4 IAM Managed Policies
- 1 Step Functions State Machine (ASL JSON)
- 1 EventBridge Rule
- 1 CloudFormation Custom Resource
- 1 Lambda Permission for EventBridge

**Role:** Single source of truth for infrastructure. Contains both deployment configuration and inline application code for 4 of 5 Lambda functions.

---

## Shared Patterns Across Modules

### `assume_role(aws_account_id, role_to_assume)`
Duplicated identically in all 5 Lambda modules. See [Technical Debt — Maintenance Burden](../technical-debt/maintenance-burden.md) for remediation plan.

### Botocore Adaptive Retry Configuration
```python
config = Config(retries={'max_attempts': 10, 'mode': 'adaptive'})
```
Present in all 5 Lambda modules at module level.

### Lambda Layer Dependencies
| Layer | Used By |
|-------|---------|
| `LambdaLayerBoto3` (boto3 v1.20) | Orchestrator only |
| `LambdaLayerCfnresponse` (v1.1.2) | Orchestrator only |

Note: The 4 inline ZipFile Lambdas do not reference Lambda Layers — they rely on the runtime's built-in boto3.

---

## Related Documentation

- [Program Structure](program-structure.md) | [Interfaces](interfaces.md) | [Data Models](data-models.md) | [API Reference](api-reference.md)
- [Architecture — Components](../architecture/components.md)
- [← Back to README](../README.md)
