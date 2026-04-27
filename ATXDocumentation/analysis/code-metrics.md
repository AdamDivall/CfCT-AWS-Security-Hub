# Code Metrics

## Lines of Code by File

| File | Lines | Functions | Avg Lines/Function |
|------|-------|-----------|-------------------|
| `lambda/lambda-enable-organization-security-hub.py` | 250 | 7 | 35.7 |
| `lambda/lambda-disable-cis-foundations-controls.py` | 236 | 2 | 118.0 |
| `lambda/lambda-enable-security-hub-standards.py` | 107 | 2 | 53.5 |
| `lambda/lambda-disable-aws-foundations-controls.py` | 96 | 2 | 48.0 |
| `lambda/lambda-disable-pcidss-controls.py` | 79 | 2 | 39.5 |
| **Python Total** | **768** | **15** | **51.2** |
| `enable-securityhub.yaml` | 1,007 | - | - |
| `enable-securityhub.json` | 37 | - | - |
| `readme.md` | 107 | - | - |
| **Grand Total** | **1,919** | - | - |

## Function Count by Module

| Module | lambda_handler | assume_role | Unique Functions | Total |
|--------|---------------|-------------|-----------------|-------|
| Orchestrator | 1 | 1 | 5 (get_control_tower_regions, get_all_accounts, enable_security_hub_master, enable_security_hub_member, disable_security_hub) | 7 |
| Standards | 1 | 1 | 0 | 2 |
| AWS Foundations Disable | 1 | 1 | 0 | 2 |
| CIS Foundations Disable | 1 | 1 | 0 | 2 |
| PCI DSS Disable | 1 | 1 | 0 | 2 |
| **Total** | **5** | **5** | **5** | **15** |

## Cyclomatic Complexity Estimates

| Function | Estimated CC | Rationale |
|----------|-------------|-----------|
| `enable_security_hub_master` | 8 | Multiple try/except blocks, if/else for home region, nested conditionals |
| `enable_security_hub_member` | 7 | For-each loop, if for admin skip, if for non-home region, try/except blocks |
| `lambda_handler` (Orchestrator) | 6 | RequestType branching (3 paths), for loops, if conditions |
| `lambda_handler` (CIS Disable) | 5 | Nested if for enabled, region check, account check |
| `lambda_handler` (Standards) | 4 | Three if/else blocks for standard parameters |
| `disable_security_hub` | 4 | For loop, try/except, if for admin skip |
| `lambda_handler` (AWS Foundations) | 3 | If enabled, if non-home region |
| `lambda_handler` (PCI DSS) | 3 | If enabled, if non-home region |
| `get_all_accounts` | 3 | While loop, if for pagination, if for active status |
| `get_control_tower_regions` | 2 | Try/except with fallback |
| `assume_role` (all copies) | 1 | Linear flow |

## Code Duplication Metrics

| Duplicated Pattern | Occurrences | Lines per Occurrence | Total Duplicated Lines |
|-------------------|-------------|---------------------|----------------------|
| `assume_role` function | 5 | 13 | 65 |
| `update_standards_control()` call block | 50 | 6 | 300 |
| `botocore Config` block | 5 | 5 | 25 |
| **Total Duplicated Lines** | | | **~390** |

**Duplication Rate:** ~390 / 768 Python lines = **~51%** of Python code is duplicated patterns.

## Inline CFN Code vs Standalone Files

| Metric | Value |
|--------|-------|
| Standalone Lambda files in `lambda/` | 5 |
| Lambda functions deployed from S3 | 1 (Orchestrator) |
| Lambda functions with inline ZipFile | 4 |
| Estimated inline Python code in YAML | ~520 lines |
| Ratio (inline:standalone) | 4:1 |

---

## Related Documentation

- [Complexity Analysis](complexity-analysis.md) | [Dependency Analysis](dependency-analysis.md) | [Security Patterns](security-patterns.md) | [Tech Debt](tech-debt.md)
- [Reference — Program Structure](../reference/program-structure.md)
- [← Back to README](../README.md)
