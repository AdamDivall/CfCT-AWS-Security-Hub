# Dependency Analysis

## Python Standard Library Dependencies

| Module | Import Statement | Used In | Purpose |
|--------|-----------------|---------|---------|
| `os` | `import os` | Orchestrator, Standards | Environment variable access |
| `json` | `import json` | Orchestrator | JSON serialization for Step Functions input |

## AWS SDK Dependencies

| Library | Import | Version | Used In |
|---------|--------|---------|---------|
| `boto3` | `import boto3` | v1.20 (Layer) / runtime built-in | All 5 Lambdas |
| `botocore.config.Config` | `from botocore.config import Config` | Bundled with boto3 | All 5 Lambdas |
| `botocore.exceptions.ClientError` | `from botocore.exceptions import ClientError` | Bundled with boto3 | All 5 Lambdas (imported but only used in Orchestrator and Standards) |

## Custom Dependencies

| Library | Import | Version | Delivery | Used In |
|---------|--------|---------|----------|---------|
| `cfnresponse` | `import cfnresponse` | v1.1.2 | Lambda Layer | Orchestrator only |

## Lambda Layers as Dependency Delivery

| Layer | Contents | Used By | Source |
|-------|----------|---------|--------|
| `LambdaLayerBoto3` | boto3 v1.20 | Orchestrator Lambda | `lambda-layers/boto3.zip` → S3 |
| `LambdaLayerCfnresponse` | cfnresponse v1.1.2 | Orchestrator Lambda | `lambda-layers/cfnresponse.zip` → S3 |

**Note:** The 4 inline ZipFile Lambda functions do NOT use Lambda Layers. They rely on the Python 3.9 runtime's built-in boto3 version, which may differ from the Layer version used by the Orchestrator.

## AWS Service Dependencies

| AWS Service | Client Creation | Lambda | API Calls |
|-------------|----------------|--------|-----------|
| Security Hub | `boto3.client('securityhub', region_name=region, config=config)` | All | enable_security_hub, disable_security_hub, enable_organization_admin_account, update_organization_configuration, list_organization_admin_accounts, get_findings, create_finding_aggregator, list_finding_aggregators, create_members, disassociate_members, delete_members, batch_enable_standards, batch_disable_standards, update_standards_control, disable_organization_admin_account |
| Organizations | `boto3.client('organizations')` | Orchestrator | list_accounts |
| STS | `boto3.client('sts')` | All | assume_role |
| CloudFormation | `boto3.client('cloudformation')` | Orchestrator | list_stack_instances |
| CloudTrail | `boto3.client('cloudtrail')` | Orchestrator | describe_trails |
| Config | `session.client('config', region_name=region)` | Orchestrator | describe_configuration_recorders, put_configuration_recorder |
| Step Functions | `boto3.client('stepfunctions')` | Orchestrator | start_execution |

## CloudFormation Intrinsic Function Dependencies

| Function | Usage Count | Purpose |
|----------|-------------|---------|
| `!Ref` | ~20 | Parameter and resource references |
| `!GetAtt` | ~10 | Lambda ARNs, IAM Role ARNs |
| `!Sub` | ~15 | Dynamic ARN construction with `${AWS::AccountId}`, `${AWS::Region}` |
| `Fn::Sub` | 1 | Step Functions definition string with Lambda ARN interpolation |

## Dependency Graph (Text)

```
Orchestrator Lambda
├── boto3 (Layer v1.20)
├── botocore (Layer, bundled)
├── cfnresponse (Layer v1.1.2)
├── os (stdlib)
├── json (stdlib)
├── → AWS Organizations API
├── → AWS STS API
├── → AWS Security Hub API
├── → AWS CloudFormation API
├── → AWS CloudTrail API
├── → AWS Config API
└── → AWS Step Functions API
      └── SecurityHubStateMachine
            ├── Standards Lambda
            │   ├── boto3 (runtime built-in)
            │   ├── botocore (runtime built-in)
            │   ├── os (stdlib)
            │   ├── → AWS STS API
            │   └── → AWS Security Hub API
            ├── [PARALLEL]
            │   ├── AWS Foundations Disable Lambda
            │   │   ├── boto3 (runtime built-in)
            │   │   ├── botocore (runtime built-in)
            │   │   ├── → AWS STS API
            │   │   └── → AWS Security Hub API
            │   ├── CIS Foundations Disable Lambda
            │   │   ├── boto3 (runtime built-in)
            │   │   ├── botocore (runtime built-in)
            │   │   ├── → AWS STS API
            │   │   └── → AWS Security Hub API
            │   └── PCI DSS Disable Lambda
            │       ├── boto3 (runtime built-in)
            │       ├── botocore (runtime built-in)
            │       ├── → AWS STS API
            │       └── → AWS Security Hub API
```

---

## Related Documentation

- [Code Metrics](code-metrics.md) | [Complexity Analysis](complexity-analysis.md) | [Security Patterns](security-patterns.md) | [Tech Debt](tech-debt.md)
- [Architecture — Dependencies](../architecture/dependencies.md)
- [← Back to README](../README.md)
