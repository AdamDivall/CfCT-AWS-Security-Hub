> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Workflows

> **Note:** Only application-level workflows are documented. Build, CI/CD, test, and publish workflows are excluded.

## Workflow 1: Initial Deployment (CloudFormation Create)

**Trigger:** CloudFormation stack creation deploys the `CustomResourceEnableOrganizationSecurityHub` resource  
**Entry Point:** `lambda/lambda-enable-organization-security-hub.py` → `lambda_handler(event, context)` where `event['RequestType'] == 'Create'`

### Flow:
1. Retrieve Security Hub available regions
2. Discover Control Tower governed regions via `get_control_tower_regions()`
3. Assume role into delegated admin account via `assume_role()`
4. Retrieve all active Organization accounts via `get_all_accounts()`
5. For each region (Control Tower ∩ Security Hub):
   a. `enable_security_hub_master()`:
      - Determine CT home region from CloudTrail
      - Enable Security Hub in delegated admin account
      - Configure delegated admin and auto-enable
      - Create findings aggregator (home region only)
      - Disable Config global recording (non-home regions)
   b. `enable_security_hub_member()` for each active account:
      - Assume role into member account
      - Enable Security Hub in member
      - Register member with admin
      - Disable Config global recording (non-home regions)
      - Start Step Functions state machine
6. Send `cfnresponse.SUCCESS` to CloudFormation

---

## Workflow 2: Per-Account Standards and Control Management (Step Functions)

**Trigger:** `stepfunction_client.start_execution()` called from the orchestrator  
**Entry Point:** `SecurityHubStateMachine` Step Functions state machine

### Flow:
1. **Enable Security Hub Standards** — Invoke `Lambda-Enable-Security-Hub-Standards`
   - Assume role into target account
   - Enable/disable AWS Foundations, CIS, PCI DSS based on environment variables
   - Return enriched event with enablement flags
2. **Wait** — 15-second pause for standards propagation
3. **Parallel Execution** (3 branches simultaneously):
   - **Branch A:** Invoke `Lambda-Disable-AWS-Foundations-Global-Controls`
     - Disable 10 IAM/Config controls in non-home regions
   - **Branch B:** Invoke `Lambda-Disable-CIS-Foundations-Global-Controls`
     - Disable 17 global controls in non-home regions
     - Disable 15 CloudWatch alarm controls in all regions
     - Handle Log Archive account special case (CIS 2.7)
   - **Branch C:** Invoke `Lambda-Disable-PCIDSS-Global-Controls`
     - Disable 8 IAM/Config controls in non-home regions

---

## Workflow 3: New Account Onboarding (EventBridge)

**Trigger:** Control Tower `CreateManagedAccount` lifecycle event  
**Entry Point:** `lambda/lambda-enable-organization-security-hub.py` → `lambda_handler(event, context)` where `'RequestType' not in event`

### Flow:
1. Event arrives from EventBridge (no `RequestType` field in event)
2. Same region discovery and account retrieval as Workflow 1
3. For each region (Control Tower ∩ Security Hub):
   a. `enable_security_hub_master()` — idempotent enablement
   b. `enable_security_hub_member()` — enables Security Hub for all accounts (including the new one)
4. No cfnresponse is sent (not a CloudFormation event)

---

## Workflow 4: Stack Deletion / Cleanup (CloudFormation Delete)

**Trigger:** CloudFormation stack deletion  
**Entry Point:** `lambda/lambda-enable-organization-security-hub.py` → `lambda_handler(event, context)` where `event['RequestType'] == 'Delete'`

### Flow:
1. Retrieve Security Hub available regions and Control Tower regions
2. Assume role into delegated admin account
3. Retrieve all active Organization accounts
4. For each region (Control Tower ∩ Security Hub):
   a. `disable_security_hub()`:
      - Disable delegated admin in management account
      - For each member account: assume role, disable Security Hub
      - Disassociate all member accounts from admin
      - Delete all member accounts from admin
      - Disable Security Hub in delegated admin account
5. Send `cfnresponse.SUCCESS` to CloudFormation

---

## Workflow 5: Region Iteration and Filtering

**Used By:** All workflows above  
**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 27-49

### Flow:
1. Fetch `security_hub_regions` from boto3 session
2. Fetch `control_tower_regions` from CloudFormation StackSet query
3. Iterate: `for region in control_tower_regions: if region in security_hub_regions:`
4. Only process regions present in both sets

---

## Related Documentation

- [Business Logic](business-logic.md) | [Decision Logic](decision-logic.md) | [Error Handling](error-handling.md)
- [Architecture — Patterns](../architecture/patterns.md)
- [Diagrams — Behavioral](../diagrams/behavioral/sequence-diagrams.md)
- [← Back to README](../README.md)
