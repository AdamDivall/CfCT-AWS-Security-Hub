# Component Migration Order

## Overview

This document defines the recommended order for migrating or upgrading components based on their dependency relationships. Components are ordered from foundational (no dependencies) to composite (depends on multiple components).

---

## Migration Order

### Phase 1: Foundation — Lambda Layers

| Order | Component | Rationale |
|-------|-----------|-----------|
| 1 | `LambdaLayerBoto3` (boto3.zip) | Foundation dependency; upgrade to latest boto3 first |
| 2 | `LambdaLayerCfnresponse` (cfnresponse.zip) | Foundation dependency; upgrade or remove if using runtime built-in |

**Why First:** Lambda Layers are the foundational dependency for the orchestrator Lambda. Upgrading boto3 first ensures all downstream functions have access to the latest API models.

---

### Phase 2: IAM Roles and Policies

| Order | Component | Rationale |
|-------|-----------|-----------|
| 3 | `IAMPolicyEnableOrganisationSecurityHub` | Orchestrator permissions |
| 4 | `IAMPolicyEnableSecurityHubStandards` | Standards Lambda permissions |
| 5 | `IAMPolicyDisableGlobalSecurityHubControls` | Shared disable Lambda permissions |
| 6 | `IAMPolicyTriggerEnableSecurityHubStateMachine` | Step Functions permissions |
| 7 | All IAM Roles | Role definitions reference policies |

**Why Second:** IAM roles and policies must be in place before Lambda functions can execute. Any permission changes (e.g., for new API calls in updated boto3) must be done at this phase.

---

### Phase 3: Lambda Functions

| Order | Component | Rationale |
|-------|-----------|-----------|
| 8 | Shared `assume_role` pattern (extract to Layer) | Refactor before individual functions |
| 9 | `LambdaEnableSecurityHubStandards` | Standards Lambda — first in Step Functions flow |
| 10 | `LambdaDisableSecurityHubControlsAWSFoundations` | Parallel branch 1 |
| 11 | `LambdaDisableSecurityHubControlsCISFoundations` | Parallel branch 2 |
| 12 | `LambdaDisableSecurityHubControlsPCIDSS` | Parallel branch 3 |
| 13 | `LambdaEnableOrganizationSecurityHub` | Orchestrator — depends on all others |

**Why This Order:** The orchestrator Lambda is migrated last because it depends on all other Lambda functions (via Step Functions invocation). The 3 disable Lambdas can be migrated in parallel since they are independent of each other.

---

### Phase 4: Orchestration Components

| Order | Component | Rationale |
|-------|-----------|-----------|
| 14 | `StepFunctionSecurityHub` | Depends on all 4 downstream Lambdas |
| 15 | `LifeCycleRuleSecurityHub` (EventBridge) | Depends on orchestrator Lambda |
| 16 | `PermissionForCTEventToInvokeLambda` | Depends on EventBridge rule |

---

### Phase 5: Trigger Components

| Order | Component | Rationale |
|-------|-----------|-----------|
| 17 | `CustomResourceEnableOrganizationSecurityHub` | Last — triggers the full execution; deploy only when all components are ready |

---

## Dependency-Based Migration Diagram

```
Phase 1: [Lambda Layers] ─────────────────────────────────────┐
Phase 2: [IAM Roles/Policies] ────────────────────────────────┤
Phase 3: [Standards Lambda] [AWS Disable] [CIS Disable] [PCI] │
          [Orchestrator Lambda] ──────────────────────────────┤
Phase 4: [Step Functions] [EventBridge Rule] [Permission] ────┤
Phase 5: [CloudFormation Custom Resource] ────────────────────┘
```

---

## Related Documentation

- [Test Specifications](test-specifications.md) | [Validation Criteria](validation-criteria.md)
- [Architecture — Dependencies](../architecture/dependencies.md)
- [Technical Debt — Remediation Plan](../technical-debt/remediation-plan.md)
- [← Back to README](../README.md)
