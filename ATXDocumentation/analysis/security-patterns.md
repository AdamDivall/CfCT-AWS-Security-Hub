# Security Patterns

## 1. IAM Least-Privilege Policies with Organization Scope

**Source:** `enable-securityhub.yaml` — IAM policy resources

All IAM policies follow least-privilege principles:

### Orchestrator Lambda Role (`IAMPolicyEnableOrganisationSecurityHub`)
- `sts:AssumeRole` — Scoped to the specific cross-account role with **organization condition**: `"aws:PrincipalOrgId": !Ref OrganizationId`
- `securityhub:*Admin*` — Scoped to `arn:aws:securityhub:*:${AWS::AccountId}:hub/default`
- `organizations:*` — Limited to read operations (DescribeOrganization, EnableAWSServiceAccess, ListAccounts, ListAWSServiceAccessForOrganization)
- `cloudtrail:DescribeTrails` — Scoped to `*` (read-only)
- `states:StartExecution` — Scoped to the specific state machine ARN
- `organizations:RegisterDelegatedAdministrator` — Scoped to the specific delegated admin account ARN
- `cloudformation:ListStackInstances` — Scoped to the specific StackSet ARN pattern

### Standards Lambda Role (`IAMPolicyEnableSecurityHubStandards`)
- `sts:AssumeRole` — Organization-scoped to the cross-account role

### Disable Lambdas Role (`IAMPolicyDisableGlobalSecurityHubControls`)
- `sts:AssumeRole` — Organization-scoped to the cross-account role

### Step Functions Role (`IAMPolicyTriggerEnableSecurityHubStateMachine`)
- `lambda:InvokeFunction` — Scoped to exactly 4 Lambda function ARNs with `$LATEST` qualifier

---

## 2. STS Cross-Account Role Assumption

**Source:** All 5 Lambda files — `assume_role()` function

### Pattern:
```python
response = sts_client.assume_role(
    RoleArn=f'arn:aws:iam::{aws_account_id}:role/{role_to_assume}',
    RoleSessionName='EnableSecurityHub'
)
```

### Security Properties:
- **Fixed session name:** `EnableSecurityHub` — enables CloudTrail audit trail tracking
- **Scoped role:** `AWSControlTowerExecution` — pre-provisioned by Control Tower
- **Temporary credentials:** Session credentials used, never long-term access keys
- **No credential caching:** New credentials obtained per account/invocation

### Consideration:
- The session name is hardcoded and identical across all functions, making it harder to distinguish which specific Lambda performed an action in CloudTrail logs. Consider using unique session names per Lambda function.

---

## 3. Organization-Scoped IAM Conditions

**Source:** `enable-securityhub.yaml` — all `sts:AssumeRole` policy statements

```yaml
Condition:
  StringEquals:
    "aws:PrincipalOrgId": !Ref OrganizationId
```

This ensures that cross-account role assumption is restricted to accounts within the specified AWS Organization, preventing accidental or malicious access to accounts outside the organization.

---

## 4. Lambda Execution Roles — Separation of Duties

| Lambda | Role | Permissions |
|--------|------|------------|
| Orchestrator | `LambdaExecutionRole-EnableOrganizationSecurityHub` | Broadest — STS, Security Hub admin, Organizations, CloudTrail, Config, Step Functions, CloudFormation |
| Standards | `LambdaExecutionRole-EnableSecurityHubStandards` | Minimal — STS only (Security Hub actions performed via assumed role) |
| 3 Disable Lambdas | `LambdaExecutionRole-DisableGlobalSecurityHubControls` | Minimal — STS only (shared role for all 3) |
| Step Functions | `StepFunctionsExecutionRole-TriggerEnableSecurityHubStateMachine` | Lambda invoke only |

**Design Note:** The 3 Disable Lambdas share a single IAM role. This is acceptable since they all require identical permissions (STS AssumeRole only), and the actual Security Hub operations are performed using the assumed role's permissions.

---

## 5. No Hardcoded Credentials

All credentials are managed through:
- **Environment variables:** Account IDs, role names, state machine ARNs
- **IAM execution roles:** Lambda functions assume execution roles
- **STS temporary credentials:** Cross-account access via AssumeRole
- **CloudFormation parameters:** Sensitive configuration (Organization ID, Account IDs) injected at deployment time

No AWS access keys, secret keys, or tokens are present in the source code.

---

## 6. Managed Policy Attachment Pattern

**Source:** `enable-securityhub.yaml` — all IAM Role resources

All Lambda execution roles attach:
1. `AWSLambdaBasicExecutionRole` — AWS managed policy for CloudWatch Logs
2. A custom managed policy — project-specific permissions

This follows AWS best practice of layering a managed base policy with a custom policy scoped to the function's specific needs.

---

## 7. Security Considerations

| Consideration | Status | Notes |
|--------------|--------|-------|
| Least-privilege IAM | ✅ Implemented | Organization conditions, resource-scoped ARNs |
| No hardcoded credentials | ✅ Clean | All via IAM roles and STS |
| Cross-account access scoped | ✅ Implemented | Organization ID condition |
| Temporary credential usage | ✅ Implemented | STS AssumeRole |
| CloudTrail auditability | ⚠️ Partial | Fixed session name across all Lambdas |
| Input validation | ❌ Missing | No validation of event parameters |
| Encryption at rest | N/A | No data stored by the solution |
| Encryption in transit | ✅ Default | All AWS API calls use TLS |

---

## Related Documentation

- [Code Metrics](code-metrics.md) | [Complexity Analysis](complexity-analysis.md) | [Dependency Analysis](dependency-analysis.md) | [Tech Debt](tech-debt.md)
- [Architecture — Patterns](../architecture/patterns.md)
- [Technical Debt Report](../technical-debt-report.md)
- [← Back to README](../README.md)
