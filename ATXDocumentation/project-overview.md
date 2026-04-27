# Project Overview — CfCT-AWS-Security-Hub

## Summary

**CfCT-AWS-Security-Hub** is a **Customizations for AWS Control Tower (CfCT)** solution that automates the enablement, configuration, and management of **AWS Security Hub** across all accounts in an AWS Organization. It provides:

- **Organization-wide Security Hub enablement** with delegated administrator configuration
- **Cross-region findings aggregation** to a single home region
- **Security standards management** (AWS Foundational Best Practices, CIS Foundations Benchmark, PCI DSS)
- **Global control deduplication** — disables redundant IAM/global controls in non-home regions to reduce costs and noise
- **Automatic onboarding** of new accounts via Control Tower lifecycle events
- **Full cleanup** on stack deletion (disables Security Hub, removes delegated admin)

The solution was adapted from the [AWS Security Hub Enabler sample](https://github.com/aws-samples/aws-control-tower-securityhub-enabler) with significant enhancements for region filtering, cost optimization, delegated admin configuration, and cross-region aggregation.

---

## Technology Stack

| Category | Technology | Version |
|----------|-----------|---------|
| **Language** | Python | 3.9 |
| **AWS SDK** | boto3 (Lambda Layer) | v1.20 |
| **Infrastructure** | AWS CloudFormation | YAML template |
| **Compute** | AWS Lambda | 5 functions, x86_64 |
| **Orchestration** | AWS Step Functions | 1 state machine (ASL) |
| **Events** | Amazon EventBridge | 1 rule |
| **Security** | AWS Security Hub, STS, IAM | Multiple APIs |
| **Management** | AWS Organizations, CloudTrail, Config | Read operations |
| **Deployment** | CfCT (Customizations for Control Tower) | StackSet-based |

---

## Key Features

1. **Region-Aware Deployment** — Only enables Security Hub in regions governed by Control Tower AND supported by Security Hub
2. **Delegated Admin** — Configures a delegated administrator account (typically the Audit/Security account) with auto-enrollment
3. **Findings Aggregation** — Creates a cross-region findings aggregator in the home region using `ALL_REGIONS` mode
4. **Cost Optimization** — Disables AWS Config global resource recording in non-home regions; disables duplicate global controls
5. **Standard Flexibility** — Parameterized enable/disable for each security standard
6. **Account Lifecycle Integration** — Automatically configures new accounts via EventBridge `CreateManagedAccount` events
7. **Clean Teardown** — Full deletion support: disassociates members, removes delegated admin, disables Security Hub

---

## Architecture Overview

The solution follows an **event-driven, serverless architecture**:

1. **CloudFormation Custom Resource** triggers the orchestrator Lambda on stack Create/Update/Delete
2. **EventBridge Rule** captures Control Tower `CreateManagedAccount` events for new account onboarding
3. **Orchestrator Lambda** iterates over regions and accounts, enabling Security Hub and starting Step Functions
4. **Step Functions State Machine** orchestrates per-account processing:
   - Enable/disable security standards
   - Wait for propagation (15 seconds)
   - Parallel execution of 3 control-disabling Lambdas

For detailed architecture documentation, see:
- [Architecture — System Overview](architecture/system-overview.md)
- [Architecture — Components](architecture/components.md)
- [Diagrams — Architecture](diagrams/architecture/system-context.md)

---

## Codebase Statistics

| Metric | Value |
|--------|-------|
| Total lines of code | 1,919 |
| Python source files | 5 |
| CloudFormation template | 1 (1,007 lines) |
| Lambda functions | 5 (768 lines Python) |
| Unique functions | 15 |
| AWS services used | 8 |
| CloudFormation resources | 19 |

---

## Related Documentation

- [← Back to README](README.md)
- [Technical Debt Report](technical-debt-report.md)
- [Architecture — System Overview](architecture/system-overview.md)
- [Reference — Program Structure](reference/program-structure.md)
