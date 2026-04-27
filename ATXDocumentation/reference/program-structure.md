# Program Structure

## Project Root

```
CfCT-AWS-Security-Hub/
├── enable-securityhub.yaml          # CloudFormation template (1007 lines)
├── enable-securityhub.json          # CloudFormation parameters (37 lines)
├── readme.md                        # Project documentation (107 lines)
├── securityhub.zip                  # Packaged Lambda deployment artifact
├── lambda/                          # Lambda function source code
│   ├── lambda-enable-organization-security-hub.py    (250 lines)
│   ├── lambda-enable-security-hub-standards.py       (107 lines)
│   ├── lambda-disable-aws-foundations-controls.py    (96 lines)
│   ├── lambda-disable-cis-foundations-controls.py    (236 lines)
│   └── lambda-disable-pcidss-controls.py             (79 lines)
├── lambda-layers/                   # Lambda Layer packages
│   ├── boto3.zip                    # boto3 v1.20 SDK
│   └── cfnresponse.zip             # cfnresponse v1.1.2
├── diagrams/                        # Architecture diagrams
│   ├── aws-securityhub.png          # Architecture diagram (image)
│   └── aws-securityhub.vsdx        # Architecture diagram (Visio source)
└── ATXDocumentation/                # Generated documentation (this folder)
```

## Line Count Summary

| File | Lines | Type |
|------|-------|------|
| `enable-securityhub.yaml` | 1,007 | CloudFormation Template |
| `lambda/lambda-enable-organization-security-hub.py` | 250 | Python Lambda |
| `lambda/lambda-disable-cis-foundations-controls.py` | 236 | Python Lambda |
| `lambda/lambda-enable-security-hub-standards.py` | 107 | Python Lambda |
| `lambda/lambda-disable-aws-foundations-controls.py` | 96 | Python Lambda |
| `lambda/lambda-disable-pcidss-controls.py` | 79 | Python Lambda |
| `readme.md` | 107 | Documentation |
| `enable-securityhub.json` | 37 | JSON Parameters |
| **Total** | **1,919** | |

## CloudFormation Template Resource Inventory

The `enable-securityhub.yaml` template defines the following 16 resources:

| Resource Logical ID | Type |
|---------------------|------|
| `CustomResourceEnableOrganizationSecurityHub` | `Custom::EnableSecurityHub` |
| `LambdaEnableOrganizationSecurityHub` | `AWS::Lambda::Function` |
| `IAMRoleEnableOrganizationSecurityHub` | `AWS::IAM::Role` |
| `IAMPolicyEnableOrganisationSecurityHub` | `AWS::IAM::ManagedPolicy` |
| `LambdaEnableSecurityHubStandards` | `AWS::Lambda::Function` |
| `IAMRoleEnableSecurityHubStandards` | `AWS::IAM::Role` |
| `IAMPolicyEnableSecurityHubStandards` | `AWS::IAM::ManagedPolicy` |
| `LambdaDisableSecurityHubControlsAWSFoundations` | `AWS::Lambda::Function` |
| `LambdaDisableSecurityHubControlsCISFoundations` | `AWS::Lambda::Function` |
| `LambdaDisableSecurityHubControlsPCIDSS` | `AWS::Lambda::Function` |
| `IAMRoleDisableGlobalSecurityHubControls` | `AWS::IAM::Role` |
| `IAMPolicyDisableGlobalSecurityHubControls` | `AWS::IAM::ManagedPolicy` |
| `LambdaLayerCfnresponse` | `AWS::Lambda::LayerVersion` |
| `LambdaLayerBoto3` | `AWS::Lambda::LayerVersion` |
| `StepFunctionSecurityHub` | `AWS::StepFunctions::StateMachine` |
| `IAMRoleTriggerEnableSecurityHubStateMachine` | `AWS::IAM::Role` |
| `IAMPolicyTriggerEnableSecurityHubStateMachine` | `AWS::IAM::ManagedPolicy` |
| `LifeCycleRuleSecurityHub` | `AWS::Events::Rule` |
| `PermissionForCTEventToInvokeLambda` | `AWS::Lambda::Permission` |

---

## Related Documentation

- [Interfaces](interfaces.md) | [Data Models](data-models.md) | [API Reference](api-reference.md) | [Modules](modules.md)
- [Architecture — Components](../architecture/components.md)
- [← Back to README](../README.md)
