# API Reference

## Callable Service Endpoints

### 1. CloudFormation Custom Resource
**Resource:** `CustomResourceEnableOrganizationSecurityHub`  
**Type:** `Custom::EnableSecurityHub`  
**Invocation:** Automatic on stack Create/Update/Delete  
**Target:** `LambdaEnableOrganizationSecurityHub`

### 2. EventBridge Rule Trigger
**Resource:** `LifeCycleRuleSecurityHub`  
**Event Pattern:**
```json
{
  "source": ["aws.controltower"],
  "detail-type": ["AWS Service Event via CloudTrail"],
  "detail": { "eventName": ["CreateManagedAccount"] }
}
```
**Target:** `LambdaEnableOrganizationSecurityHub` (ID: `NewAccount`)

### 3. Step Functions State Machine
**Resource:** `StepFunctionSecurityHub`  
**Name:** `SecurityHubStateMachine`  
**Invocation:** `stepfunction_client.start_execution(stateMachineArn=..., input=json.dumps(...))`  
**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 200-206

### 4. Lambda Function Endpoints
| Function | Resource | Handler |
|----------|----------|---------|
| `Lambda-Enable-Organization-Security-Hub` | `LambdaEnableOrganizationSecurityHub` | `index.lambda_handler` |
| `Lambda-Enable-Security-Hub-Standards` | `LambdaEnableSecurityHubStandards` | `index.lambda_handler` |
| `Lambda-Security-Hub-Disable-AWS-Foundations-Global-Controls` | `LambdaDisableSecurityHubControlsAWSFoundations` | `index.lambda_handler` |
| `Lambda-Security-Hub-Disable-CIS-Foundations-Global-Controls` | `LambdaDisableSecurityHubControlsCISFoundations` | `index.lambda_handler` |
| `Lambda-Security-Hub-Disable-PCIDSS-Global-Controls` | `LambdaDisableSecurityHubControlsPCIDSS` | `index.lambda_handler` |

---

## boto3 API Calls

### AWS Security Hub (`securityhub`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `enable_security_hub(EnableDefaultStandards=False)` | Orchestrator, Member | Enable Security Hub in an account |
| `disable_security_hub()` | Orchestrator (delete) | Disable Security Hub |
| `enable_organization_admin_account(AdminAccountId=...)` | Orchestrator | Set delegated admin |
| `disable_organization_admin_account(AdminAccountId=...)` | Orchestrator (delete) | Remove delegated admin |
| `list_organization_admin_accounts()` | Orchestrator | Check existing delegated admin |
| `update_organization_configuration(AutoEnable=True)` | Orchestrator | Enable auto-enrollment |
| `get_findings()` | Orchestrator | Probe if Security Hub is enabled |
| `create_finding_aggregator(RegionLinkingMode='ALL_REGIONS')` | Orchestrator | Create cross-region aggregator |
| `list_finding_aggregators()` | Orchestrator | Check existing aggregators |
| `create_members(AccountDetails=[...])` | Orchestrator | Register member account |
| `disassociate_members(AccountIds=[...])` | Orchestrator (delete) | Disassociate members |
| `delete_members(AccountIds=[...])` | Orchestrator (delete) | Delete members |
| `batch_enable_standards(StandardsSubscriptionRequests=[...])` | Standards | Enable a security standard |
| `batch_disable_standards(StandardsSubscriptionArns=[...])` | Standards | Disable a security standard |
| `update_standards_control(StandardsControlArn=..., ControlStatus='DISABLED', DisabledReason=...)` | All 3 Disable Lambdas | Disable individual control |

### AWS Organizations (`organizations`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `list_accounts(**token_tracker)` | Orchestrator | Paginate all organization accounts |

### AWS STS (`sts`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `assume_role(RoleArn=..., RoleSessionName='EnableSecurityHub')` | All 5 | Cross-account credential acquisition |

### AWS CloudFormation (`cloudformation`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `list_stack_instances(StackSetName='AWSControlTowerBP-BASELINE-CONFIG')` | Orchestrator | Discover Control Tower regions |

### AWS CloudTrail (`cloudtrail`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `describe_trails(trailNameList=['aws-controltower-BaselineCloudTrail'])` | Orchestrator | Determine CT home region |

### AWS Config (`config`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `describe_configuration_recorders()` | Orchestrator | Get current Config recorder settings |
| `put_configuration_recorder(ConfigurationRecorder={...})` | Orchestrator | Disable global resource recording |

### AWS Step Functions (`stepfunctions`)

| API Call | Lambda | Purpose |
|----------|--------|---------|
| `start_execution(stateMachineArn=..., input=...)` | Orchestrator | Trigger per-account processing |

---

## CloudFormation Intrinsic Functions Used

| Function | Usage |
|----------|-------|
| `!Ref` | Parameter references throughout |
| `!GetAtt` | Lambda ARNs, Role ARNs |
| `!Sub` | ARN construction with account/region substitution |
| `Fn::Sub` | Step Functions definition string with Lambda ARN substitution |

---

## Related Documentation

- [Program Structure](program-structure.md) | [Interfaces](interfaces.md) | [Data Models](data-models.md) | [Modules](modules.md)
- [Architecture — Dependencies](../architecture/dependencies.md)
- [← Back to README](../README.md)
