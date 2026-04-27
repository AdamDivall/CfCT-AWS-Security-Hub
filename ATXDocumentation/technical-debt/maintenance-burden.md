# Maintenance Burden

## Overview

This document identifies areas of the codebase that require disproportionate maintenance effort relative to their complexity, increasing the risk of introducing bugs during future modifications.

---

## 1. Duplicated `assume_role` Function — **Low Severity, High Maintenance Impact**

**Affected Files:**
- `lambda/lambda-enable-organization-security-hub.py` (lines 74-86)
- `lambda/lambda-enable-security-hub-standards.py` (lines 93-105)
- `lambda/lambda-disable-aws-foundations-controls.py` (lines 84-96)
- `lambda/lambda-disable-cis-foundations-controls.py` (lines 224-236)
- `lambda/lambda-disable-pcidss-controls.py` (lines 68-79)

**Issue:** The identical `assume_role` function is copy-pasted across all 5 Lambda files. Any change (e.g., adding error handling, session name parameterization, or credential caching) must be manually replicated in 5 places.

**Impact:** Risk of inconsistent behavior if one copy is updated but others are missed. Increases code review burden and testing surface.

---

## 2. Repetitive Control-Disabling Patterns — **Low Severity, High Maintenance Impact**

**Affected Files:**
- `lambda/lambda-disable-aws-foundations-controls.py` (96 lines) — 10 controls disabled
- `lambda/lambda-disable-cis-foundations-controls.py` (236 lines) — 32 controls disabled
- `lambda/lambda-disable-pcidss-controls.py` (79 lines) — 8 controls disabled

**Issue:** Each control is disabled via an individual `update_standards_control()` call with a unique ARN and descriptive message. The pattern is identical for each call (only ARN and log message differ), yet there is no loop, data structure, or abstraction to reduce repetition.

**Impact:** Adding or removing a control requires copy-pasting the entire block. The CIS file is 236 lines long primarily due to this repetition. The inline CloudFormation ZipFile versions double this maintenance burden since each Lambda exists both as a standalone file and inline in the YAML.

---

## 3. Dual Code Locations (Standalone Files + Inline YAML) — **Low Severity, Medium Maintenance Impact**

**Affected Files:**
- `lambda/lambda-enable-security-hub-standards.py` ↔ `enable-securityhub.yaml` (LambdaEnableSecurityHubStandards ZipFile)
- `lambda/lambda-disable-aws-foundations-controls.py` ↔ `enable-securityhub.yaml` (LambdaDisableSecurityHubControlsAWSFoundations ZipFile)
- `lambda/lambda-disable-cis-foundations-controls.py` ↔ `enable-securityhub.yaml` (LambdaDisableSecurityHubControlsCISFoundations ZipFile)
- `lambda/lambda-disable-pcidss-controls.py` ↔ `enable-securityhub.yaml` (LambdaDisableSecurityHubControlsPCIDSS ZipFile)

**Issue:** 4 of the 5 Lambda functions exist as both standalone Python files in `lambda/` AND as inline `ZipFile` code in the CloudFormation template. The main orchestrator Lambda (`lambda-enable-organization-security-hub.py`) is deployed from S3, not inline. Any code changes must be synchronized in both locations.

**Impact:** Code drift between standalone files and inline YAML is highly likely. The inline versions are the ones actually deployed, so the standalone files may become stale.

---

## 4. Broad Exception Handling — **Low Severity, Medium Maintenance Impact**

**Affected Files:** All 5 Lambda files

**Issue:** All error handling uses bare `except Exception` blocks that simply print the error and continue. There is no distinction between recoverable and non-recoverable errors, no structured logging, and no error classification.

**Examples:**
- `lambda-enable-organization-security-hub.py` lines 32-33: `except ClientError as e:` → sends FAILED response
- `lambda-enable-organization-security-hub.py` lines 111-112: `except Exception:` → prints generic message
- All disable functions: no try/except around individual control disabling calls

**Impact:** Debugging production issues requires manual log inspection. Silent failures may leave Security Hub in a partially configured state.

---

## 5. No Automated Tests — **Low Severity, Medium Maintenance Impact**

**Issue:** The project contains zero test files. No unit tests, integration tests, or mocking frameworks are present.

**Impact:** Any code change carries risk of undetected regressions. Refactoring efforts (e.g., extracting shared `assume_role`) cannot be validated automatically.

---

## Related Documentation

- [← Technical Debt Summary](summary.md)
- [Outdated Components](outdated-components.md)
- [Remediation Plan](remediation-plan.md)
- [Technical Debt Report](../technical-debt-report.md)
