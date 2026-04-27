# Validation Criteria

## Overview

This document defines the success criteria for validating a migration or upgrade of the CfCT-AWS-Security-Hub solution.

---

## Deployment Validation

| # | Criterion | Validation Method | Pass Condition |
|---|-----------|-------------------|----------------|
| D-1 | CloudFormation stack deploys successfully | Check stack status | `CREATE_COMPLETE` or `UPDATE_COMPLETE` |
| D-2 | All 5 Lambda functions created | List Lambda functions | All 5 functions exist with correct runtime |
| D-3 | Step Functions state machine created | Describe state machine | State machine exists and status = ACTIVE |
| D-4 | EventBridge rule active | Describe rule | Rule state = ENABLED |
| D-5 | Lambda Layers deployed | List layer versions | Both layers exist with correct versions |
| D-6 | IAM roles and policies created | List roles/policies | All 4 roles and 4 managed policies exist |

---

## Functional Validation

| # | Criterion | Validation Method | Pass Condition |
|---|-----------|-------------------|----------------|
| F-1 | Security Hub enabled in delegated admin account | `describe_hub()` in each CT region | Hub exists and not in a failed state |
| F-2 | Delegated admin configured | `list_organization_admin_accounts()` | Returns the specified master account ID |
| F-3 | Auto-enable configured | `describe_organization_configuration()` | `AutoEnable = True` |
| F-4 | Findings aggregator created | `list_finding_aggregators()` in home region | At least 1 aggregator with `ALL_REGIONS` |
| F-5 | Security Hub enabled in member accounts | `describe_hub()` per account per region | Hub exists in all active accounts |
| F-6 | Member accounts associated | `list_members()` in admin account | All active accounts listed as members |
| F-7 | AWS Foundations standard enabled/disabled per config | `get_enabled_standards()` per account | Standard state matches `EnableAWSFoundations` parameter |
| F-8 | CIS Foundations standard enabled/disabled per config | `get_enabled_standards()` per account | Standard state matches `EnableCISFoundations` parameter |
| F-9 | PCI DSS standard enabled/disabled per config | `get_enabled_standards()` per account | Standard state matches `EnablePCIDSS` parameter |

---

## Control Disabling Validation

| # | Criterion | Validation Method | Pass Condition |
|---|-----------|-------------------|----------------|
| C-1 | Global IAM controls disabled in non-home regions | `describe_standards_controls()` | IAM.1-IAM.8, IAM.21 status = DISABLED |
| C-2 | Config.1 disabled in non-home regions | `describe_standards_controls()` | Config.1 status = DISABLED |
| C-3 | CIS global controls disabled in non-home regions | `describe_standards_controls()` | CIS 1.2-1.22, 2.5 status = DISABLED |
| C-4 | CIS CloudWatch alarm controls disabled | `describe_standards_controls()` | CIS 3.1-3.14 status = DISABLED in all regions |
| C-5 | CIS 2.7 disabled for Log Archive account | `describe_standards_controls()` | Control 2.7 DISABLED only in non-home regions for Log Archive |
| C-6 | PCI DSS global controls disabled in non-home regions | `describe_standards_controls()` | PCI.IAM.1-6, PCI.Config.1 status = DISABLED |
| C-7 | All controls remain enabled in home region | `describe_standards_controls()` | Global controls ENABLED in home region |

---

## AWS Config Validation

| # | Criterion | Validation Method | Pass Condition |
|---|-----------|-------------------|----------------|
| CF-1 | Global resources recording disabled in non-home regions | `describe_configuration_recorders()` | `includeGlobalResourceTypes = False` |
| CF-2 | Global resources recording enabled in home region | `describe_configuration_recorders()` | `includeGlobalResourceTypes = True` (or unchanged) |

---

## Event-Driven Validation

| # | Criterion | Validation Method | Pass Condition |
|---|-----------|-------------------|----------------|
| E-1 | New account triggers enablement | Create managed account in Control Tower | Security Hub enabled in new account within expected timeframe |
| E-2 | Step Functions execution completes | `describe_execution()` | Execution status = SUCCEEDED |

---

## Cleanup Validation (Stack Deletion)

| # | Criterion | Validation Method | Pass Condition |
|---|-----------|-------------------|----------------|
| CL-1 | Delegated admin removed | `list_organization_admin_accounts()` | No admin accounts returned |
| CL-2 | Member accounts disassociated | `list_members()` | No members returned |
| CL-3 | Security Hub disabled in all accounts | `describe_hub()` | Returns error (hub does not exist) |
| CL-4 | CloudFormation stack deleted | Check stack status | `DELETE_COMPLETE` |

---

## Related Documentation

- [Component Order](component-order.md) | [Test Specifications](test-specifications.md)
- [Behavior — Workflows](../behavior/workflows.md)
- [← Back to README](../README.md)
