> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Business Logic

## 1. Security Hub Organization Enablement — Orchestrator Lambda

**Source:** `lambda/lambda-enable-organization-security-hub.py`

### 1.1 Region Discovery and Filtering
**Lines 22-23:** The orchestrator fetches two region sets:
- `security_hub_regions`: All regions where Security Hub is available (`boto3.Session().get_available_regions('securityhub')`)
- `control_tower_regions`: Regions governed by Control Tower (via `get_control_tower_regions()`)

**Business Rule:** Only regions that appear in BOTH sets are processed. This prevents enabling Security Hub in regions not governed by Control Tower.

### 1.2 Control Tower Region Discovery
**Lines 52-65:** `get_control_tower_regions()` queries the `AWSControlTowerBP-BASELINE-CONFIG` StackSet to determine which regions Control Tower governs. If the StackSet is not found (e.g., running outside Control Tower management account), falls back to `{'us-east-1', 'eu-west-2'}`.

### 1.3 Active Account Filtering
**Lines 81-96:** `get_all_accounts()` retrieves all accounts from AWS Organizations using pagination (`NextToken`), then filters to only ACTIVE accounts. Suspended accounts pending deletion are excluded.

### 1.4 Delegated Admin Configuration
**Lines 98-130:** `enable_security_hub_master()`:
1. Retrieves the Control Tower home region from CloudTrail trail configuration
2. Creates a Security Hub client in the delegated admin account
3. Checks if Security Hub is already enabled; enables it with `EnableDefaultStandards=False` if not
4. Checks if delegated admin is already configured; configures it if not via `enable_organization_admin_account()`
5. Enables auto-enrollment for new accounts: `update_organization_configuration(AutoEnable=True)`

### 1.5 Findings Aggregator Creation
**Lines 131-145:** Only in the **Control Tower home region**, a findings aggregator is created with `RegionLinkingMode='ALL_REGIONS'` to consolidate findings. The aggregator is only created if one does not already exist.

### 1.6 AWS Config Global Resource Recording Exclusion
**Lines 146-153 (master) and Lines 175-190 (member):** In **non-home regions**, AWS Config global resource recording is disabled (`includeGlobalResourceTypes: False`) to avoid duplicate evaluations. This is applied to both the delegated admin account and all member accounts.

### 1.7 Member Account Enablement
**Lines 155-210:** `enable_security_hub_member()` iterates over all active accounts:
1. Assumes role into member account
2. Enables Security Hub in the member account (skips delegated admin account)
3. Registers the member with the delegated admin: `create_members()`
4. Disables Config global recording in non-home regions
5. Starts the Step Functions state machine with account/region/role details

### 1.8 Security Hub Disable (Stack Deletion)
**Lines 212-250:** `disable_security_hub()`:
1. Removes delegated admin configuration
2. Assumes role into each member account and disables Security Hub
3. Disassociates and deletes member accounts from the admin
4. Disables Security Hub in the delegated admin account

---

## 2. Security Standards Management — Standards Lambda

**Source:** `lambda/lambda-enable-security-hub-standards.py`

### 2.1 Standard Enablement/Disablement
**Lines 13-91:** For each of three standards, the Lambda checks an environment variable:
- `AWS_FOUNDATIONS` → AWS Foundational Security Best Practices v1.0.0
- `CIS_FOUNDATIONS` → CIS AWS Foundations Benchmark v1.2.0
- `PCIDSS` → PCI DSS v3.2.1

**Business Rule:** If the parameter is `'Yes'`, `batch_enable_standards()` is called. If `'No'`, `batch_disable_standards()` is called. This allows selective standard management per deployment.

### 2.2 Event Enrichment
**Lines 87-91:** After processing, the Lambda adds three keys to the event (`AWSFoundationEnabled`, `CISFoundationEnabled`, `PCIDSSEnabled`) to communicate enablement status to downstream Lambdas.

---

## 3. Global Control Disabling — AWS Foundations

**Source:** `lambda/lambda-disable-aws-foundations-controls.py`

### 3.1 Control Disable Logic
**Lines 12-83:** If `AWSFoundationEnabled == 'Yes'` and the current region is NOT the home region, the following controls are disabled:
- **IAM Controls (IAM.1-IAM.8, IAM.21):** Global resources already checked in home region
- **Config.1:** Requires global resource recording which is disabled in non-home regions

**Business Rule:** Controls are only disabled in non-home regions. The home region retains all controls active.

---

## 4. Global Control Disabling — CIS Foundations

**Source:** `lambda/lambda-disable-cis-foundations-controls.py`

### 4.1 Region-Specific Controls (Non-Home Only)
**Lines 22-174:** If `CISFoundationEnabled == 'Yes'` and region != home region:
- 16 IAM controls (1.2-1.14, 1.16, 1.20, 1.22) — global resource checks
- Config control (2.5) — requires global resource recording
- CloudTrail encryption (2.7) — **only for the Log Archive account**

### 4.2 All-Region Controls
**Lines 175-222:** Regardless of region, the following are always disabled:
- **1.1** (root account usage) — GuardDuty used instead
- **3.1-3.14** (14 CloudWatch alarm controls) — GuardDuty used for anomaly detection instead of CloudWatch alarms

### 4.3 Log Archive Account Special Handling
**Lines 162-169:** Control 2.7 (CloudTrail log encryption) is only disabled for the Log Archive account in non-home regions, as this account has a special relationship with CloudTrail.

---

## 5. Global Control Disabling — PCI DSS

**Source:** `lambda/lambda-disable-pcidss-controls.py`

### 5.1 Control Disable Logic
**Lines 12-66:** If `PCIDSSEnabled == 'Yes'` and region != home region:
- 6 IAM controls (PCI.IAM.1-PCI.IAM.6) — global resource checks
- Config control (PCI.Config.1) — requires global resource recording

---

## Related Documentation

- [Workflows](workflows.md) | [Decision Logic](decision-logic.md) | [Error Handling](error-handling.md)
- [Architecture — Components](../architecture/components.md)
- [Reference — Interfaces](../reference/interfaces.md)
- [← Back to README](../README.md)
