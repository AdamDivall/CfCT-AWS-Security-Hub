> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Error Handling

## Overview

The codebase employs a combination of broad exception handling in Lambda functions and structured retry mechanisms in Step Functions and botocore. Error handling is primarily defensive — catching exceptions to prevent Lambda crashes — but lacks granularity in error classification.

---

## 1. CloudFormation Custom Resource Response Handling

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 30-44

### Pattern:
```python
try:
    # ... enable/disable operations
except ClientError as e:
    print(e.response['Error']['Message'])
    cfnresponse.send(event, context, cfnresponse.FAILED, e.response)

cfnresponse.send(event, context, cfnresponse.SUCCESS, {})
```

**Behavior:**
- On `ClientError`: Logs the error message and sends `FAILED` to CloudFormation
- On success: Sends `SUCCESS` to CloudFormation
- **Note:** The `cfnresponse.send(SUCCESS)` on line 44 executes even after a FAILED response has been sent in the except block. This is because `cfnresponse.send()` is called outside the try/except block. In practice, CloudFormation accepts the first response.

---

## 2. Broad Exception Handling in Security Hub Operations

**Source:** `lambda/lambda-enable-organization-security-hub.py` — multiple locations

### Pattern (Idempotency Checks):
```python
try:
    delegated_admin_client.enable_security_hub(EnableDefaultStandards=False)
except Exception:
    print(f"Security Hub is enabled in Account ID: ...")
```

**Locations:**
- Lines 110-112: Security Hub enablement check (`get_findings` as probe)
- Lines 113-116: Security Hub enable (idempotent)
- Lines 118-128: Delegated admin configuration check
- Lines 149-153: Config recorder update
- Lines 163-168: Member Security Hub enable
- Lines 170-172: Member registration

**Behavior:** All exceptions are caught with bare `except Exception`, logged via `print()`, and execution continues. This provides idempotency — operations that are already completed simply log and move on.

**Risk:** Genuine errors (permissions, throttling, network failures) are silently swallowed and may leave Security Hub in a partially configured state.

---

## 3. Standards Lambda Error Handling

**Source:** `lambda/lambda-enable-security-hub-standards.py` lines 26-85

### Pattern:
```python
try:
    member_client.batch_enable_standards(...)
    print(f"Enabled ... in Account ID: {account_id} in {region}.")
except Exception as e:
    print(f"Failed to enable ... Error: {e}.")
```

**Behavior:** Each standard enable/disable is wrapped in its own try/except. If one standard fails, the others are still attempted. The error variable `e` is included in the log message.

---

## 4. Control Disable Lambdas — No Error Handling

**Source:** All 3 disable Lambda files

**Critical Finding:** The three control-disabling Lambda functions (`lambda-disable-aws-foundations-controls.py`, `lambda-disable-cis-foundations-controls.py`, `lambda-disable-pcidss-controls.py`) have **no try/except blocks** around the `update_standards_control()` calls.

**Impact:** If any single control disable call fails (e.g., throttling, control not found), the entire Lambda invocation fails. Step Functions retry logic (max 6 attempts) provides some resilience.

---

## 5. Botocore Adaptive Retry Configuration

**Source:** All 5 Lambda files — module-level configuration

```python
config = Config(retries={'max_attempts': 10, 'mode': 'adaptive'})
```

**Behavior:**
- **Mode:** `adaptive` — automatically adjusts retry behavior based on error type and previous failures
- **Max Attempts:** 10 — significant retry budget for API throttling scenarios
- **Applied to:** All Security Hub API calls made through clients created with this config

**Note:** The `sts_client` in `assume_role()` and the `organizations` client are created WITHOUT the retry config, using default boto3 retry behavior.

---

## 6. Step Functions Retry Configuration

**Source:** `enable-securityhub.yaml` — State Machine DefinitionString

```json
"Retry": [
    {
        "ErrorEquals": [
            "Lambda.ServiceException",
            "Lambda.AWSLambdaException",
            "Lambda.SdkClientException"
        ],
        "IntervalSeconds": 2,
        "MaxAttempts": 6,
        "BackoffRate": 2
    }
]
```

**Behavior:**
- Retries on Lambda service errors (not application-level errors)
- Initial interval: 2 seconds, doubling each retry (2s, 4s, 8s, 16s, 32s, 64s)
- Maximum 6 retry attempts
- Applied to all 4 Lambda task states in the state machine

---

## 7. Pagination Error Handling

**Source:** `lambda/lambda-enable-organization-security-hub.py` lines 81-96

```python
while True:
    member_accounts = org_client.list_accounts(**token_tracker)
    all_accounts.extend(member_accounts['Accounts'])
    if 'NextToken' in member_accounts:
        token_tracker['NextToken'] = member_accounts['NextToken']
    else:
        break
```

**Behavior:** Uses a while/break pattern for pagination. No explicit error handling — if `list_accounts` fails, the exception propagates to the caller.

---

## Error Handling Summary

| Component | Pattern | Granularity | Risk |
|-----------|---------|-------------|------|
| Orchestrator (CFN response) | `ClientError` → `cfnresponse.FAILED` | Medium | Double response possible |
| Orchestrator (SH operations) | Broad `except Exception` | Low | Silent failures |
| Standards Lambda | `except Exception as e` with logging | Low | Errors logged but continues |
| Disable Lambdas | No error handling | None | Any failure crashes Lambda |
| Botocore | Adaptive retry (10 attempts) | High | Good throttle recovery |
| Step Functions | Service error retry (6 attempts, backoff) | Medium | Only catches Lambda service errors |

---

## Related Documentation

- [Business Logic](business-logic.md) | [Workflows](workflows.md) | [Decision Logic](decision-logic.md)
- [Architecture — Patterns](../architecture/patterns.md)
- [Technical Debt — Maintenance Burden](../technical-debt/maintenance-burden.md)
- [← Back to README](../README.md)
