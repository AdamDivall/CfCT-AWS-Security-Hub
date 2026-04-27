# Dependencies

## Internal Component Dependencies

### Execution Flow Dependencies
```
CloudFormation Custom Resource
  └── Lambda-Enable-Organization-Security-Hub (Orchestrator)
        ├── get_control_tower_regions() → CloudFormation API
        ├── get_all_accounts() → Organizations API
        ├── assume_role() → STS API
        ├── enable_security_hub_master() → Security Hub, Config, CloudTrail APIs
        ├── enable_security_hub_member() → Security Hub, Config APIs
        │     └── Step Functions: SecurityHubStateMachine
        │           ├── Lambda-Enable-Security-Hub-Standards
        │           │     └── assume_role() → STS API
        │           ├── [PARALLEL]
        │           │   ├── Lambda-Disable-AWS-Foundations-Global-Controls
        │           │   │     └── assume_role() → STS API
        │           │   ├── Lambda-Disable-CIS-Foundations-Global-Controls
        │           │   │     └── assume_role() → STS API
        │           │   └── Lambda-Disable-PCIDSS-Global-Controls
        │           │         └── assume_role() → STS API
        └── disable_security_hub() → Security Hub API

EventBridge Rule (LifeCycleRuleSecurityHub)
  └── Lambda-Enable-Organization-Security-Hub (same orchestrator, no RequestType)
```

### Data Flow Between Components
1. **Orchestrator → Step Functions:** Passes JSON with `SecurityHubMasterAccountId`, `LogArchiveAccountId`, `Region`, `ControlTowerHomeRegion`, `AccountId`, `RoleToAssume`
2. **Step Functions → Standards Lambda:** Passes the same JSON; Lambda adds `AWSFoundationEnabled`, `CISFoundationEnabled`, `PCIDSSEnabled`
3. **Standards Lambda → Disable Lambdas (3x):** Enriched event with enablement flags flows to all three parallel branches

---

## External Dependencies

### Python Libraries

| Library | Import | Version | Delivery | Used In |
|---------|--------|---------|----------|---------|
| boto3 | `import boto3` | v1.20 (Layer) | Lambda Layer `LambdaLayerBoto3` | All 5 Lambdas |
| botocore | `from botocore.config import Config` | Bundled with boto3 | Lambda Layer | All 5 Lambdas |
| cfnresponse | `import cfnresponse` | v1.1.2 (Layer) | Lambda Layer `LambdaLayerCfnresponse` | Orchestrator only |
| os | `import os` | stdlib | Python runtime | Orchestrator, Standards |
| json | `import json` | stdlib | Python runtime | Orchestrator |

### AWS Service Dependencies

| AWS Service | APIs Used | Lambda(s) |
|-------------|-----------|-----------|
| **Security Hub** | `enable_security_hub`, `enable_organization_admin_account`, `update_organization_configuration`, `list_organization_admin_accounts`, `get_findings`, `create_finding_aggregator`, `list_finding_aggregators`, `create_members`, `disable_security_hub`, `disable_organization_admin_account`, `disassociate_members`, `delete_members`, `batch_enable_standards`, `batch_disable_standards`, `update_standards_control` | All |
| **AWS Organizations** | `list_accounts` | Orchestrator |
| **AWS STS** | `assume_role` | All |
| **AWS CloudFormation** | `list_stack_instances` | Orchestrator |
| **AWS CloudTrail** | `describe_trails` | Orchestrator |
| **AWS Config** | `describe_configuration_recorders`, `put_configuration_recorder` | Orchestrator |
| **AWS Step Functions** | `start_execution` | Orchestrator |
| **Amazon EventBridge** | Event rule matching | (Declarative in CFN) |

---

## Declarative-to-Code Mappings

| CloudFormation Resource | Type | Corresponding Code |
|------------------------|------|-------------------|
| `LambdaEnableOrganizationSecurityHub` | `AWS::Lambda::Function` (S3) | `lambda/lambda-enable-organization-security-hub.py` |
| `LambdaEnableSecurityHubStandards` | `AWS::Lambda::Function` (ZipFile) | `lambda/lambda-enable-security-hub-standards.py` |
| `LambdaDisableSecurityHubControlsAWSFoundations` | `AWS::Lambda::Function` (ZipFile) | `lambda/lambda-disable-aws-foundations-controls.py` |
| `LambdaDisableSecurityHubControlsCISFoundations` | `AWS::Lambda::Function` (ZipFile) | `lambda/lambda-disable-cis-foundations-controls.py` |
| `LambdaDisableSecurityHubControlsPCIDSS` | `AWS::Lambda::Function` (ZipFile) | `lambda/lambda-disable-pcidss-controls.py` |
| `StepFunctionSecurityHub` | `AWS::StepFunctions::StateMachine` | ASL JSON inline in YAML |
| `LifeCycleRuleSecurityHub` | `AWS::Events::Rule` | EventBridge event pattern |
| `IAMRoleEnableOrganizationSecurityHub` | `AWS::IAM::Role` | Trust policy for Lambda service |
| `IAMPolicyEnableOrganisationSecurityHub` | `AWS::IAM::ManagedPolicy` | Permission grants for orchestrator |
| `IAMRoleEnableSecurityHubStandards` | `AWS::IAM::Role` | Trust policy for Lambda service |
| `IAMRoleDisableGlobalSecurityHubControls` | `AWS::IAM::Role` | Shared role for 3 disable Lambdas |
| `IAMRoleTriggerEnableSecurityHubStateMachine` | `AWS::IAM::Role` | Trust policy for Step Functions service |

---

## Build Tool Dependencies

| Tool | Usage |
|------|-------|
| AWS CloudFormation | Infrastructure deployment and lifecycle management |
| CfCT (Customizations for Control Tower) | Deployment orchestrator; manages StackSets |
| S3 | Artifact storage for Lambda zip and layers |

---

## Related Documentation

- [System Overview](system-overview.md) | [Components](components.md) | [Patterns](patterns.md)
- [Analysis — Dependency Analysis](../analysis/dependency-analysis.md)
- [Reference — API Reference](../reference/api-reference.md)
- [← Back to README](../README.md)
