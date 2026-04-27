# Technical Debt Summary

## Overview

The CfCT-AWS-Security-Hub codebase carries moderate-to-high technical debt across three primary dimensions: outdated runtimes/frameworks, outdated dependency references, and code quality/architectural issues. This document provides a consolidated view of all technical debt findings.

## Findings by Priority

### 🔴 High Severity — EOL/Deprecated Runtimes and Frameworks

| Component | Current Version | Issue | Impact |
|-----------|----------------|-------|--------|
| Python Lambda Runtime | 3.9 | Approaching AWS Lambda EOL | Loss of security patches and eventual forced migration |
| boto3 Lambda Layer | v1.20 | Significantly outdated (current stable is v1.35+) | Missing critical API features, bug fixes, and Security Hub API updates |

### 🟡 Medium Severity — Outdated Dependencies

| Component | Current Version | Latest Available | Impact |
|-----------|----------------|------------------|--------|
| CIS AWS Foundations Benchmark | v1.2.0 | v1.4.0+ (v3.0.0 available) | Outdated control set; missing newer security checks |
| PCI DSS Standard | v3.2.1 | v4.0 | Outdated compliance framework; PCI DSS v3.2.1 retired March 2024 |
| cfnresponse Lambda Layer | v1.1.2 | Latest available | Minor; functionality stable but should track latest |

### 🟢 Low Severity — Code Quality and Architectural Issues

| Issue | Location | Impact |
|-------|----------|--------|
| `assume_role` function duplicated 5 times | All Lambda files (lines 74-86 in each) | Maintenance burden; changes must be made in 5 places |
| Broad `except Exception` handling | All Lambda files | Masks specific errors; makes debugging difficult |
| No type hints | All Python files | Reduced code readability and IDE support |
| No input validation | All Lambda handlers | Potential runtime errors from malformed events |
| Repetitive control-disabling patterns | 3 disable Lambda files | High line count with no abstraction |
| Hardcoded fallback regions `{'us-east-1', 'eu-west-2'}` | `lambda-enable-organization-security-hub.py` (line 65) | Unreliable fallback if StackSet lookup fails |
| No unit tests | Project root | No automated regression testing |
| Tight coupling to Control Tower StackSet naming | `lambda-enable-organization-security-hub.py` (line 59) | Breaks if StackSet naming convention changes |

---

## Related Documentation

- [← Technical Debt Report](../technical-debt-report.md)
- [Outdated Components](outdated-components.md)
- [Maintenance Burden](maintenance-burden.md)
- [Remediation Plan](remediation-plan.md)
- [Analysis — Tech Debt](../analysis/tech-debt.md)
