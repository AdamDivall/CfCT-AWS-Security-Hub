# Architectural Patterns

## 1. Event-Driven Architecture

**Source:** `enable-securityhub.yaml` — `LifeCycleRuleSecurityHub` resource

The solution uses Amazon EventBridge to react to Control Tower lifecycle events. When a new managed account is created (`CreateManagedAccount`), an event is captured and routed to the orchestrator Lambda function. This enables automatic Security Hub configuration for new accounts without manual intervention.

**Pattern:** Event Source → Event Rule (filter) → Lambda Handler

---

## 2. CloudFormation Custom Resource Lifecycle

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 24-47

The orchestrator Lambda implements the CloudFormation Custom Resource lifecycle pattern:
- **Create/Update:** Enables Security Hub across all regions and accounts
- **Delete:** Disables Security Hub, disassociates members, removes delegated admin

The `cfnresponse` module is used to signal success/failure back to CloudFormation, ensuring stack operations complete or roll back correctly.

---

## 3. Delegated Administrator Pattern

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 98-153

Instead of managing Security Hub from the management account, the solution delegates administration to a specified account (typically the Audit/Security account). This follows the AWS recommended pattern of separating security management from the organization management account.

**Implementation:**
- `enable_organization_admin_account()` — registers delegated admin
- `update_organization_configuration(AutoEnable=True)` — enables auto-enrollment

---

## 4. Cross-Account Role Assumption via STS

**Source:** All 5 Lambda files — `assume_role()` function

Every Lambda function uses AWS STS `AssumeRole` to obtain temporary credentials for operations in other accounts. The role assumed (`AWSControlTowerExecution`) is pre-provisioned in all accounts by Control Tower.

**Pattern:**
1. Call `sts.assume_role()` with target account ID and role name
2. Create a new `boto3.Session` with temporary credentials
3. Use session-scoped clients for cross-account API calls

**Security:** Role assumption is scoped by organization ID condition in IAM policies (`aws:PrincipalOrgId`).

---

## 5. Parallel Execution with Step Functions

**Source:** `enable-securityhub.yaml` — `StepFunctionSecurityHub` DefinitionString

The Step Functions state machine uses a **Parallel** state to execute three control-disabling Lambdas concurrently. This reduces total execution time compared to sequential processing.

**Flow:**
```
Enable Standards → Wait (15s) → Parallel {
    Disable AWS Foundations Controls,
    Disable CIS Foundations Controls,
    Disable PCI DSS Controls
}
```

The 15-second wait ensures security standards are fully propagated before attempting to modify individual controls.

---

## 6. Adaptive Retry with Exponential Backoff

**Source:** All Lambda files — `botocore.config.Config` block

All Lambda functions configure botocore with adaptive retry mode:
```python
config = Config(retries={'max_attempts': 10, 'mode': 'adaptive'})
```

Additionally, Step Functions retry tasks on Lambda service errors:
- IntervalSeconds: 2
- MaxAttempts: 6
- BackoffRate: 2

This two-tier retry strategy handles both API-level throttling (botocore) and Lambda invocation failures (Step Functions).

---

## 7. Cross-Region Findings Aggregation

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 131-145

The solution creates a Security Hub Findings Aggregator in the Control Tower home region with `RegionLinkingMode='ALL_REGIONS'`. This consolidates findings from all governed regions into a single view, enabling centralized security monitoring.

---

## 8. Global Resource Deduplication

**Source:** All 3 disable Lambda files and `lambda/lambda-enable-organization-security-hub.py`

To avoid redundant findings for IAM and other global resources:
1. **AWS Config:** Global resource recording is disabled in non-home regions (`includeGlobalResourceTypes: False`)
2. **Security Hub Controls:** Global controls (IAM, Config) are disabled in non-home regions
3. **CIS-specific:** CloudWatch alarm-based controls (3.1–3.14) are disabled in all regions (GuardDuty replaces them)

This pattern follows the [AWS best practices for cross-region aggregation](https://aws.amazon.com/blogs/security/best-practices-for-cross-region-aggregation-of-security-findings/).

---

## Anti-Patterns Identified

| Anti-Pattern | Location | Description |
|-------------|----------|-------------|
| Code Duplication | All 5 Lambda files | `assume_role` duplicated identically in every function |
| Inline Code in IaC | `enable-securityhub.yaml` | Lambda code embedded in CloudFormation ZipFile blocks |
| Catch-All Exception Handling | All Lambda files | `except Exception` blocks mask specific errors |
| Hardcoded Fallback | `lambda-enable-organization-security-hub.py` line 65 | Fallback regions `{'us-east-1', 'eu-west-2'}` if StackSet lookup fails |

---

## Related Documentation

- [System Overview](system-overview.md) | [Components](components.md) | [Dependencies](dependencies.md)
- [Behavior — Workflows](../behavior/workflows.md)
- [Technical Debt Report](../technical-debt-report.md)
- [← Back to README](../README.md)
