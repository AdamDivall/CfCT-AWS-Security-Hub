# Infrastructure and Deployment Configuration

## CloudFormation Template Structure

**File:** `enable-securityhub.yaml` (1,007 lines)  
**Format Version:** 2010-09-09

### Template Sections

| Section | Lines (approx) | Content |
|---------|----------------|---------|
| Parameters | 1-55 | 9 input parameters with validation |
| Resources | 56-1000+ | 19 resources across 7 resource types |

### Resource Type Distribution

| Resource Type | Count | Resources |
|---------------|-------|-----------|
| `AWS::Lambda::Function` | 5 | Orchestrator (S3), Standards (ZipFile), 3× Disable (ZipFile) |
| `AWS::IAM::Role` | 4 | Lambda execution roles (3), Step Functions role (1) |
| `AWS::IAM::ManagedPolicy` | 4 | Custom policies for each role group |
| `AWS::Lambda::LayerVersion` | 2 | boto3 v1.20, cfnresponse v1.1.2 |
| `AWS::StepFunctions::StateMachine` | 1 | SecurityHubStateMachine |
| `AWS::Events::Rule` | 1 | LifeCycleRuleSecurityHub |
| `AWS::Lambda::Permission` | 1 | EventBridge → Lambda invoke permission |
| `Custom::EnableSecurityHub` | 1 | CloudFormation Custom Resource trigger |

### Parameter Configuration

Parameters are provided via `enable-securityhub.json` and the CfCT `manifest.yaml`. Key parameters:

| Parameter | Purpose | Validation |
|-----------|---------|-----------|
| `OrganizationId` | Scope IAM conditions to organization | Regex: `^[o][\-][a-z0-9]{10}$` |
| `SecurityHubMasterAccountId` | Delegated admin account | 12-digit numeric |
| `LogArchiveAccountId` | Special handling for CIS 2.7 | 12-digit numeric |
| `S3SourceBucket` / `S3Key` | Lambda deployment artifacts | Free-form strings |
| `RoleToAssume` | Cross-account role name | Default: `AWSControlTowerExecution` |
| `EnableAWSFoundations` / `EnableCISFoundations` / `EnablePCIDSS` | Standard toggles | `Yes` or `No` |

### Deployment Architecture

```
CfCT manifest.yaml
  └── StackSet deployment
        └── Control Tower Management Account
              └── CloudFormation Stack
                    ├── Lambda Functions (deployed to CT home region)
                    ├── Step Functions (CT home region)
                    ├── EventBridge Rule (CT home region)
                    └── Custom Resource → triggers orchestrator
```

### Lambda Deployment Patterns

| Lambda | Deployment Method | Source Location |
|--------|-------------------|----------------|
| Orchestrator | S3 (`S3Bucket`/`S3Key`) | `securityhub.zip` containing `lambda/lambda-enable-organization-security-hub.py` |
| Standards | Inline ZipFile in YAML | Embedded in `enable-securityhub.yaml` |
| AWS Foundations Disable | Inline ZipFile in YAML | Embedded in `enable-securityhub.yaml` |
| CIS Foundations Disable | Inline ZipFile in YAML | Embedded in `enable-securityhub.yaml` |
| PCI DSS Disable | Inline ZipFile in YAML | Embedded in `enable-securityhub.yaml` |

### Step Functions State Machine (ASL)

The state machine is defined inline using `Fn::Sub` for Lambda ARN interpolation:

| State | Type | Next | Notes |
|-------|------|------|-------|
| `Enable Security Hub Standards` | Task | Wait | Invokes Standards Lambda |
| `Wait` | Wait (15s) | Parallel | Propagation delay |
| `Parallel` | Parallel | End | 3 concurrent branches |
| `Disable AWS Foundations Global Controls` | Task | End | Branch 1 |
| `Disable CIS Foundations Global Controls` | Task | End | Branch 2 |
| `Disable PCIDSS Global Controls` | Task | End | Branch 3 |

### IAM Role Trust Relationships

| Role | Trusted Principal |
|------|-------------------|
| Lambda Execution Roles (3) | `lambda.amazonaws.com` |
| Step Functions Role | `states.amazonaws.com` |

---

## Related Documentation

- [Architecture — System Overview](../architecture/system-overview.md)
- [Architecture — Components](../architecture/components.md)
- [Reference — Data Models](../reference/data-models.md)
- [← Back to README](../README.md)
