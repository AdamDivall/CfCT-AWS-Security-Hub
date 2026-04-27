# Test Specifications

## Overview

This document defines test cases for validating the CfCT-AWS-Security-Hub solution during migration or upgrade. Tests are organized by component and testing level.

---

## Unit Tests

### UT-1: `assume_role()` Function

| ID | Test Case | Input | Expected Output |
|----|-----------|-------|-----------------|
| UT-1.1 | Successful role assumption | Valid account ID, valid role name | `boto3.Session` object with temporary credentials |
| UT-1.2 | Invalid account ID | Non-existent account ID | `ClientError` with AccessDenied |
| UT-1.3 | Invalid role name | Valid account, non-existent role | `ClientError` with AccessDenied |

**Mocking:** Use `moto` library to mock STS `assume_role` API.

### UT-2: `get_control_tower_regions()` Function

| ID | Test Case | Input | Expected Output |
|----|-----------|-------|-----------------|
| UT-2.1 | StackSet exists with multiple regions | Mocked `list_stack_instances` response | List of unique region codes |
| UT-2.2 | StackSet not found | Mocked `ClientError` | Fallback regions (currently `{'us-east-1', 'eu-west-2'}`) |
| UT-2.3 | Empty StackSet | Mocked response with empty Summaries | Empty list |

**Mocking:** Use `moto` or `unittest.mock` to mock CloudFormation `list_stack_instances`.

### UT-3: `get_all_accounts()` Function

| ID | Test Case | Input | Expected Output |
|----|-----------|-------|-----------------|
| UT-3.1 | Multiple active accounts | Mocked `list_accounts` with mixed statuses | Only ACTIVE accounts returned |
| UT-3.2 | Pagination required | Mocked responses with NextToken | Complete list across all pages |
| UT-3.3 | No active accounts | All accounts SUSPENDED | Empty list |
| UT-3.4 | Single account | One ACTIVE account | List with one account |

### UT-4: Standards Lambda `lambda_handler`

| ID | Test Case | Input | Expected Output |
|----|-----------|-------|-----------------|
| UT-4.1 | Enable all standards | All env vars = 'Yes' | Event enriched with `AWSFoundationEnabled=Yes`, etc. |
| UT-4.2 | Disable all standards | All env vars = 'No' | `batch_disable_standards` called for each |
| UT-4.3 | Mixed enable/disable | AWS=Yes, CIS=No, PCI=Yes | Appropriate calls for each |
| UT-4.4 | Standard already enabled | `batch_enable_standards` throws | Error logged, continues to next standard |

### UT-5: Control Disable Lambda Handlers

| ID | Test Case | Input | Expected Output |
|----|-----------|-------|-----------------|
| UT-5.1 | Standard enabled, non-home region | `AWSFoundationEnabled=Yes`, region ≠ home | All applicable controls disabled |
| UT-5.2 | Standard enabled, home region | `AWSFoundationEnabled=Yes`, region = home | No controls disabled |
| UT-5.3 | Standard not enabled | `AWSFoundationEnabled=No` | No action taken |
| UT-5.4 | CIS Log Archive special case | `account_id == log_archive`, non-home | Control 2.7 also disabled |

---

## Integration Tests

### IT-1: Security Hub API Operations

| ID | Test Case | Validation |
|----|-----------|-----------|
| IT-1.1 | Enable Security Hub in single account/region | Security Hub status = ENABLED |
| IT-1.2 | Configure delegated admin | `list_organization_admin_accounts` returns configured admin |
| IT-1.3 | Create findings aggregator | `list_finding_aggregators` returns aggregator |
| IT-1.4 | Disable specific control | `describe_standards_controls` shows DISABLED status |
| IT-1.5 | Enable security standard | `get_enabled_standards` includes the standard |

### IT-2: Step Functions Execution

| ID | Test Case | Validation |
|----|-----------|-----------|
| IT-2.1 | Successful full execution | State machine status = SUCCEEDED |
| IT-2.2 | Standards Lambda failure | Retry behavior observed, eventual success or failure |
| IT-2.3 | Parallel branch failure | Failed branch captured, other branches complete |
| IT-2.4 | Correct event propagation | Output of Standards Lambda contains enablement flags |

### IT-3: EventBridge Rule Trigger

| ID | Test Case | Validation |
|----|-----------|-----------|
| IT-3.1 | CreateManagedAccount event | Orchestrator Lambda invoked |
| IT-3.2 | Non-matching event | Orchestrator Lambda NOT invoked |

### IT-4: CloudFormation Custom Resource Lifecycle

| ID | Test Case | Validation |
|----|-----------|-----------|
| IT-4.1 | Stack creation | Custom resource sends SUCCESS; Security Hub enabled |
| IT-4.2 | Stack deletion | Custom resource sends SUCCESS; Security Hub disabled |
| IT-4.3 | Stack update | Custom resource sends SUCCESS; Configuration updated |
| IT-4.4 | Lambda failure on create | Custom resource sends FAILED; stack rolls back |

---

## End-to-End Tests

### E2E-1: Full Deployment Cycle

| Step | Action | Validation |
|------|--------|-----------|
| 1 | Deploy CloudFormation stack | Stack status = CREATE_COMPLETE |
| 2 | Verify Security Hub in all regions | SH enabled in all CT regions for all accounts |
| 3 | Verify delegated admin | Admin configured in all regions |
| 4 | Verify findings aggregator | Aggregator exists in home region |
| 5 | Verify controls disabled | Global controls disabled in non-home regions |
| 6 | Create new account via Control Tower | EventBridge triggers, SH enabled in new account |
| 7 | Delete CloudFormation stack | SH disabled in all accounts/regions |

---

## Related Documentation

- [Component Order](component-order.md) | [Validation Criteria](validation-criteria.md)
- [Behavior — Workflows](../behavior/workflows.md)
- [← Back to README](../README.md)
