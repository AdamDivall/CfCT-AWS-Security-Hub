# System Overview

## Architecture Summary

CfCT-AWS-Security-Hub is a **Customizations for AWS Control Tower (CfCT)** solution that automates the enablement and management of **AWS Security Hub** across all accounts in an AWS Organization. It leverages an event-driven, serverless architecture combining CloudFormation, Lambda, Step Functions, and EventBridge to orchestrate cross-account, cross-region Security Hub configuration.

## High-Level Architecture

The system follows a **hub-and-spoke model** where the Control Tower management account hosts the orchestration infrastructure, and a delegated administrator account manages Security Hub centrally. The solution operates across all Control Tower-governed regions and all active accounts.

### Trigger Points
1. **Initial Deployment:** CloudFormation Custom Resource triggers the orchestrator Lambda on stack Create/Update/Delete
2. **New Account Onboarding:** EventBridge rule captures `CreateManagedAccount` Control Tower lifecycle events and triggers the orchestrator Lambda

### Execution Flow
1. **Orchestrator Lambda** (`Lambda-Enable-Organization-Security-Hub`) — Iterates over regions and accounts, enables Security Hub, configures delegated admin, starts Step Functions for each account/region
2. **Step Functions State Machine** (`SecurityHubStateMachine`) — Orchestrates per-account standard enablement and control disabling
3. **Standards Lambda** (`Lambda-Enable-Security-Hub-Standards`) — Enables/disables security standards per account
4. **Control Disable Lambdas** (3 parallel) — Disable duplicated global controls for each standard

## Technology Stack

| Layer | Technology | Version |
|-------|-----------|---------|
| Language | Python | 3.9 |
| AWS SDK | boto3 (Lambda Layer) | v1.20 |
| IaC | AWS CloudFormation | 2010-09-09 |
| Orchestration | AWS Step Functions | ASL (Amazon States Language) |
| Event Processing | Amazon EventBridge | - |
| Compute | AWS Lambda | x86_64 |
| Security | AWS Security Hub | API |
| Identity | AWS STS, IAM | - |
| Configuration | AWS Config | - |
| Monitoring | AWS CloudTrail | - |
| Organization | AWS Organizations | - |

## Deployment Model

- **Deployment Method:** CfCT (Customizations for Control Tower) via CloudFormation StackSets
- **Deployment Target:** Control Tower Management Account
- **Region:** Control Tower Home Region only (Lambda executes cross-region via API)
- **Artifact Storage:** S3 bucket for Lambda zip and Lambda layers

## Key Architectural Decisions

1. **Single orchestrator Lambda** handles all CRUD lifecycle operations and region/account iteration
2. **Step Functions for per-account processing** enables parallel execution and retry management
3. **Inline Lambda code (ZipFile)** for 4 of 5 functions, S3-deployed for the main orchestrator
4. **Lambda Layers** for boto3 and cfnresponse dependencies
5. **Cross-account role assumption** via `AWSControlTowerExecution` role pre-provisioned by Control Tower

---

## Related Documentation

- [Components](components.md) | [Dependencies](dependencies.md) | [Patterns](patterns.md)
- [← Back to README](../README.md)
- [Project Overview](../project-overview.md)
- [Technical Debt Report](../technical-debt-report.md)

**Source Files:**
- `enable-securityhub.yaml` — CloudFormation template (1007 lines)
- `lambda/lambda-enable-organization-security-hub.py` — Orchestrator (250 lines)
