# Remediation Plan

## Overview

This document provides a prioritized, actionable remediation plan for all identified technical debt. Items are ordered by severity and impact.

---

## Priority 1: EOL/Deprecated Runtimes and Frameworks — **High Severity**

### 1.1 Upgrade Python Lambda Runtime from 3.9 to 3.12+

**Action:** Update all Lambda function definitions in `enable-securityhub.yaml` from `Runtime: python3.9` to `Runtime: python3.12` (or `python3.13`).

**Steps:**
1. Update all `Runtime:` fields in `enable-securityhub.yaml` (5 Lambda resources)
2. Update `CompatibleRuntimes` in both Lambda Layer resources
3. Test all Lambda functions with the new runtime
4. Update the boto3 Lambda Layer to a version compatible with the new runtime
5. Validate CloudFormation deployment in a test environment

**Effort:** Low complexity — Python 3.9 to 3.12 has minimal breaking changes for this codebase  
**Risk if not addressed:** Loss of security patches; AWS Lambda runtime deprecation will force migration

**Recommended Transformation:** Run `AWS/python-version-upgrade` to automate this upgrade.

### 1.2 Upgrade boto3 Lambda Layer from v1.20 to Latest

**Action:** Rebuild the `lambda-layers/boto3.zip` with the latest boto3 version (v1.35+).

**Steps:**
1. Create a new Python virtual environment with Python 3.12
2. Install the latest boto3: `pip install boto3 -t python/`
3. Package as zip: `zip -r boto3.zip python/`
4. Upload to the S3 source bucket under `lambda-layers/`
5. Update the layer description in `enable-securityhub.yaml`
6. Test all Lambda functions with the updated layer

**Effort:** Low complexity  
**Risk if not addressed:** Missing API features, bug fixes, and potential security vulnerabilities

---

## Priority 2: Outdated Dependencies — **Medium Severity**

### 2.1 Update Security Standard ARN References

**Action:** Update security standard ARNs to reference current versions.

**For CIS Foundations Benchmark:**
- Current: `cis-aws-foundations-benchmark/v/1.2.0`
- Target: Update to the latest CIS benchmark version supported by Security Hub (check AWS documentation for current ARN)
- Update ARNs in `lambda-enable-security-hub-standards.py` and `lambda-disable-cis-foundations-controls.py`
- Update the inline ZipFile versions in `enable-securityhub.yaml`
- Review and update the list of controls to disable based on the new version

**For PCI DSS:**
- Current: `pci-dss/v/3.2.1`
- Target: Update to PCI DSS v4.0 if supported by Security Hub
- Update ARNs in `lambda-enable-security-hub-standards.py` and `lambda-disable-pcidss-controls.py`
- Update the inline ZipFile versions in `enable-securityhub.yaml`
- Review the control list as new controls may have been added/removed

**Effort:** Medium complexity — requires reviewing new control sets and updating disable lists  
**Risk if not addressed:** Non-compliance with current industry standards

### 2.2 Update cfnresponse Layer

**Action:** Update `lambda-layers/cfnresponse.zip` to the latest version or switch to the built-in `cfn-response` module.

**Effort:** Low complexity  
**Risk if not addressed:** Minor; potential edge case bugs

---

## Priority 3: Code Quality and Architectural Issues — **Low Severity**

### 3.1 Extract Shared `assume_role` into a Common Lambda Layer

**Action:** Create a shared Python module (as a Lambda Layer) containing the `assume_role` function and import it in all 5 Lambda functions.

**Steps:**
1. Create a new directory `lambda-layers/common/python/`
2. Create `lambda-layers/common/python/shared_utils.py` with the `assume_role` function
3. Package as a Lambda Layer zip
4. Update all 5 Lambda functions to import from the shared layer
5. Add the new layer to each Lambda function configuration in `enable-securityhub.yaml`

**Effort:** Medium complexity  
**Impact:** Eliminates 5x code duplication; single point of maintenance for credential handling

### 3.2 Refactor Control-Disabling to Data-Driven Pattern

**Action:** Replace individual `update_standards_control()` calls with a loop over a data structure.

**Example:**
```python
controls_to_disable = [
    {"id": "IAM.1", "reason": "Global resource check..."},
    {"id": "IAM.2", "reason": "Global resource check..."},
    # ...
]
for control in controls_to_disable:
    member_client.update_standards_control(
        StandardsControlArn=f'arn:aws:securityhub:{region}:{account_id}:control/.../{control["id"]}',
        ControlStatus='DISABLED',
        DisabledReason=control['reason']
    )
```

**Effort:** Medium complexity  
**Impact:** Reduces CIS disable Lambda from ~236 lines to ~50 lines; easier to add/remove controls

### 3.3 Improve Exception Handling

**Action:** Replace broad `except Exception` with specific exception types and add structured logging.

**Steps:**
1. Identify specific boto3 exceptions for each API call (e.g., `ResourceConflictException`, `ResourceNotFoundException`)
2. Add appropriate error recovery or escalation for each exception type
3. Replace `print()` with structured logging using Python's `logging` module
4. Ensure the CloudFormation custom resource always sends a response (even on unexpected errors)

**Effort:** Medium complexity  
**Impact:** Improved debuggability and operational reliability

### 3.4 Add Type Hints and Input Validation

**Action:** Add Python type hints to all function signatures and validate Lambda event inputs.

**Effort:** Low complexity  
**Impact:** Improved code readability and early error detection

### 3.5 Add Unit Tests

**Action:** Create a test suite using `pytest` with `moto` for AWS service mocking.

**Effort:** High complexity (initial setup)  
**Impact:** Enables safe refactoring and regression detection

### 3.6 Remove Hardcoded Fallback Regions

**Action:** Replace the hardcoded fallback `{'us-east-1', 'eu-west-2'}` in `get_control_tower_regions()` with a configurable environment variable or fail explicitly.

**Source:** `lambda/lambda-enable-organization-security-hub.py` line 65

**Effort:** Low complexity  
**Impact:** Prevents silent misconfiguration in environments without the expected StackSet

### 3.7 Consolidate Standalone Files with Inline YAML

**Action:** Choose one deployment method — either all S3-based (like the orchestrator Lambda) or all inline. If using S3, package all 5 Lambdas into the zip and remove inline ZipFile blocks.

**Effort:** Medium complexity  
**Impact:** Eliminates dual-maintenance of code in two locations

---

## Related Documentation

- [← Technical Debt Summary](summary.md)
- [Outdated Components](outdated-components.md)
- [Maintenance Burden](maintenance-burden.md)
- [Technical Debt Report](../technical-debt-report.md)
