> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Decision Logic

## Decision Point 1: CloudFormation Request Type Routing

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 24-49  
**Condition:** Presence and value of `event['RequestType']`

```
IF 'RequestType' in event:
    IF RequestType == 'Create' OR RequestType == 'Update':
        → Execute enable flow (enable_security_hub_master + enable_security_hub_member)
    ELIF RequestType == 'Delete':
        → Execute disable flow (disable_security_hub)
    Send cfnresponse
ELSE:
    → Execute enable flow (EventBridge trigger — no cfnresponse)
```

---

## Decision Point 2: Region Filtering

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 27-28, 37-38, 47-48  
**Condition:** `region in security_hub_regions`

```
FOR region IN control_tower_regions:
    IF region IN security_hub_regions:
        → Process this region
    ELSE:
        → Skip (Security Hub not available)
```

**Rationale:** Prevents API errors from calling Security Hub in unsupported regions.

---

## Decision Point 3: Active Account Filtering

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 92-95  
**Condition:** `account['Status'] == 'ACTIVE'`

```
FOR account IN all_organization_accounts:
    IF account['Status'] == 'ACTIVE':
        → Include in processing list
    ELSE:
        → Exclude (suspended/closed accounts)
```

---

## Decision Point 4: Home Region vs Non-Home Region

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 131-153  
**Condition:** `region == ct_home_region`

```
IF region == ct_home_region:
    → Create findings aggregator (if not exists)
ELSE:
    → Disable Config global resource recording
```

**Applied in:** Both `enable_security_hub_master()` (lines 131-153) and `enable_security_hub_member()` (lines 175-190).

---

## Decision Point 5: Security Standard Enable/Disable

**Source:** `lambda/lambda-enable-security-hub-standards.py` lines 25-85  
**Condition:** Environment variables `AWS_FOUNDATIONS`, `CIS_FOUNDATIONS`, `PCIDSS`

```
FOR EACH standard IN [AWS_FOUNDATIONS, CIS_FOUNDATIONS, PCIDSS]:
    IF os.environ[standard] == 'Yes':
        → batch_enable_standards()
    ELSE:
        → batch_disable_standards()
```

---

## Decision Point 6: AWS Foundations Control Disabling

**Source:** `lambda/lambda-disable-aws-foundations-controls.py` lines 19-83  
**Condition:** `aws_foundations_enabled == 'Yes'` AND `region != ct_home_region`

```
IF aws_foundations_enabled == 'Yes':
    IF region != ct_home_region:
        → Disable IAM.1-IAM.8, IAM.21, Config.1
    ELSE:
        → No action (controls remain enabled in home region)
ELSE:
    → No action (standard not enabled)
```

---

## Decision Point 7: CIS Foundations Control Disabling (Multi-Level)

**Source:** `lambda/lambda-disable-cis-foundations-controls.py` lines 20-222  
**Condition:** Nested conditions with account-specific logic

```
IF cis_foundations_enabled == 'Yes':
    IF region != ct_home_region:
        → Disable 16 IAM controls (1.2-1.14, 1.16, 1.20, 1.22)
        → Disable Config control (2.5)
        IF account_id == log_archive_account_id:
            → Disable CloudTrail encryption control (2.7)
    → Disable root account control (1.1) — ALL regions
    → Disable 14 CloudWatch alarm controls (3.1-3.14) — ALL regions
ELSE:
    → No action (standard not enabled)
```

---

## Decision Point 8: Log Archive Account Special Handling

**Source:** `lambda/lambda-disable-cis-foundations-controls.py` lines 162-169  
**Condition:** `account_id == log_archive_account_id`

```
IF account_id == log_archive_account_id AND region != ct_home_region:
    → Disable CIS control 2.7 (CloudTrail log encryption)
ELSE:
    → Do not disable control 2.7
```

**Rationale:** The Log Archive account has a special relationship with CloudTrail where the encryption check may produce false positives in non-home regions.

---

## Decision Point 9: PCI DSS Control Disabling

**Source:** `lambda/lambda-disable-pcidss-controls.py` lines 19-66  
**Condition:** `pcidss_enabled == 'Yes'` AND `region != ct_home_region`

```
IF pcidss_enabled == 'Yes':
    IF region != ct_home_region:
        → Disable PCI.IAM.1-PCI.IAM.6, PCI.Config.1
    ELSE:
        → No action (controls remain in home region)
ELSE:
    → No action (standard not enabled)
```

---

## Decision Point 10: Delegated Admin Already Configured

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 119-128  
**Condition:** Checks if delegated admin is already set

```
TRY:
    IF delegated_admin_account['AdminAccounts'] == security_hub_master_account_id:
        → Already configured (log and skip)
    ELSE:
        → Configure delegated admin
EXCEPT:
    → Already configured (log and continue)
```

---

## Decision Point 11: Member Account Skip for Delegated Admin

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 161-162  
**Condition:** `account['Id'] != security_hub_master_account_id`

```
FOR account IN active_accounts:
    IF account['Id'] != security_hub_master_account_id:
        → Enable Security Hub as member
    ELSE:
        → Skip (already configured as admin)
    → Always start Step Functions (for all accounts including admin)
```

---

## Related Documentation

- [Business Logic](business-logic.md) | [Workflows](workflows.md) | [Error Handling](error-handling.md)
- [Architecture — Patterns](../architecture/patterns.md)
- [← Back to README](../README.md)
