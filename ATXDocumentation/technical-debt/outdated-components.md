# Outdated Components

## 1. Python 3.9 Lambda Runtime — **High Severity**

**Current:** Python 3.9  
**Recommended:** Python 3.12 or 3.13  
**Source:** `enable-securityhub.yaml` — all 5 Lambda function definitions specify `Runtime: python3.9`

### Impact
- Python 3.9 is approaching end-of-life for AWS Lambda standard support
- No new security patches will be applied once EOL is reached
- AWS will eventually deprecate the runtime, forcing a migration under time pressure
- Missing performance improvements available in Python 3.11+ (10-60% faster for many workloads)

### Risk
- **Security Risk:** Unpatched vulnerabilities in the Python runtime
- **Operational Risk:** AWS Lambda will stop supporting the creation of new functions with deprecated runtimes
- **Feature Gap:** Missing modern Python features (e.g., `match` statements, `tomllib`, improved error messages)

---

## 2. boto3 Lambda Layer v1.20 — **High Severity**

**Current:** boto3 v1.20 (bundled in `lambda-layers/boto3.zip`)  
**Recommended:** boto3 v1.35+ (latest stable)  
**Source:** `enable-securityhub.yaml` line (LambdaLayerBoto3 resource, `Description: v1.20 of Boto3`)

### Impact
- boto3 v1.20 was released circa December 2021 — approximately 4+ years outdated
- Missing all Security Hub API additions since v1.20 (e.g., central configuration, automation rules)
- Missing botocore bug fixes and retry improvements
- Missing newer service models for Organizations, Config, and STS
- The Lambda runtime's built-in boto3 may be newer than the layer, creating version conflicts

### Risk
- **Functional Risk:** API calls may fail or behave unexpectedly with outdated service models
- **Security Risk:** Missing security patches in the boto3/botocore library
- **Compatibility Risk:** Layer may conflict with runtime-provided boto3

---

## 3. CIS AWS Foundations Benchmark v1.2.0 — **Medium Severity**

**Current:** v1.2.0  
**Latest:** v1.4.0 (in Security Hub), CIS Benchmark v3.0.0 externally  
**Source:** `lambda/lambda-enable-security-hub-standards.py` (line 22), `lambda/lambda-disable-cis-foundations-controls.py` (all control ARNs)

### Impact
- CIS v1.2.0 is an older benchmark version with fewer controls
- Newer versions include additional security checks for modern AWS services
- Organizations relying on this may not meet current CIS compliance requirements

---

## 4. PCI DSS v3.2.1 — **Medium Severity**

**Current:** v3.2.1  
**Latest:** v4.0 (PCI DSS v3.2.1 was retired in March 2024)  
**Source:** `lambda/lambda-enable-security-hub-standards.py` (line 24), `lambda/lambda-disable-pcidss-controls.py` (all control ARNs)

### Impact
- PCI DSS v3.2.1 was officially retired by the PCI Security Standards Council
- Organizations needing PCI compliance must use v4.0
- AWS Security Hub has added PCI DSS v4.0 support

---

## 5. cfnresponse Lambda Layer v1.1.2 — **Medium Severity**

**Current:** v1.1.2  
**Source:** `enable-securityhub.yaml` (LambdaLayerCfnresponse resource, `Description: v1.1.2 of cfnresponse`)

### Impact
- Minor impact — cfnresponse is a simple utility for CloudFormation custom resource responses
- Should be kept up-to-date for any bug fixes or compatibility improvements
- Consider using the built-in cfn-response module provided by the Lambda Python runtime

---

## Related Documentation

- [← Technical Debt Summary](summary.md)
- [Maintenance Burden](maintenance-burden.md)
- [Remediation Plan](remediation-plan.md)
- [Technical Debt Report](../technical-debt-report.md)
