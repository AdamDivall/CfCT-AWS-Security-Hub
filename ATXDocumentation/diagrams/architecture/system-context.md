# Architecture Diagrams

## System Context Diagram

```mermaid
graph TB
    subgraph AWSOrg["AWS Organization"]
        subgraph MgmtAccount["Management Account"]
            CT[AWS Control Tower]
            CFN[CloudFormation Stack]
            EB[EventBridge]
            SF[Step Functions]
            Lambda[Lambda Functions x5]
            Layers[Lambda Layers]
        end
        
        subgraph SecurityAccount["Security/Audit Account<br/>(Delegated Admin)"]
            SH_Admin[Security Hub<br/>Delegated Admin]
            Aggregator[Findings Aggregator]
        end
        
        subgraph MemberAccounts["Member Accounts (N)"]
            SH_Member[Security Hub<br/>Member]
            ConfigRec[AWS Config<br/>Recorder]
        end
    end

    CT -->|Lifecycle Events| EB
    EB -->|CreateManagedAccount| Lambda
    CFN -->|Custom Resource| Lambda
    Lambda -->|assume_role| SecurityAccount
    Lambda -->|assume_role| MemberAccounts
    Lambda -->|start_execution| SF
    SF -->|invoke| Lambda
    SH_Admin -->|manages| SH_Member
    Aggregator -->|aggregates findings from| SH_Member
```

## Cross-Account Role Assumption Flow

```mermaid
sequenceDiagram
    participant Mgmt as Management Account<br/>Lambda Function
    participant STS as AWS STS
    participant Target as Target Account<br/>(Security or Member)

    Note over Mgmt: Lambda has execution role with<br/>sts:AssumeRole permission<br/>(org-scoped)
    
    Mgmt->>STS: assume_role(<br/>  RoleArn=arn:aws:iam::{target}:role/AWSControlTowerExecution,<br/>  RoleSessionName=EnableSecurityHub<br/>)
    
    Note over STS: Validates:<br/>1. Caller has sts:AssumeRole permission<br/>2. Target role trust policy allows caller<br/>3. Organization condition matches
    
    STS-->>Mgmt: Temporary Credentials<br/>(AccessKeyId, SecretAccessKey, SessionToken)
    
    Mgmt->>Mgmt: Create boto3.Session<br/>with temp credentials
    
    Mgmt->>Target: API calls using<br/>session-scoped client<br/>(e.g., securityhub.enable_security_hub)
```

## Service Map

```mermaid
graph LR
    subgraph Compute["Compute"]
        L[AWS Lambda<br/>5 functions]
        SF[Step Functions<br/>1 state machine]
    end
    
    subgraph Events["Events"]
        EB[EventBridge<br/>1 rule]
        CFN[CloudFormation<br/>Custom Resource]
    end
    
    subgraph Security["Security Services"]
        SH[Security Hub<br/>Enable/Disable/Configure]
        STS[STS<br/>Cross-account access]
        IAM[IAM<br/>4 roles, 4 policies]
    end
    
    subgraph Management["Management Services"]
        ORG[Organizations<br/>Account listing]
        CTR[CloudTrail<br/>Home region discovery]
        CFG[Config<br/>Recorder management]
        CFS[CloudFormation<br/>StackSet querying]
    end
    
    subgraph Storage["Storage"]
        S3[S3<br/>Lambda code + layers]
    end
    
    Events --> Compute
    Compute --> Security
    Compute --> Management
    S3 -.->|deployment artifacts| Compute
```

## Security Boundary Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                        AWS Organization                          │
│                     (OrganizationId: o-xxxxxxxxxx)               │
│                                                                   │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │              Management Account                              │ │
│  │                                                               │ │
│  │   Lambda Execution Roles ─────┐                              │ │
│  │   ┌─────────────────────┐     │                              │ │
│  │   │ Orchestrator Role    │     │ sts:AssumeRole              │ │
│  │   │ + SH Admin perms    │     │ (aws:PrincipalOrgId)        │ │
│  │   │ + Org read perms    │─────┤                              │ │
│  │   │ + CT read perms     │     │                              │ │
│  │   │ + SF start perms    │     │                              │ │
│  │   ├─────────────────────┤     │                              │ │
│  │   │ Standards Role       │─────┤                              │ │
│  │   │ + STS only          │     │                              │ │
│  │   ├─────────────────────┤     │                              │ │
│  │   │ Disable Role (shared)│─────┘                              │ │
│  │   │ + STS only          │                                     │ │
│  │   └─────────────────────┘                                     │ │
│  └──────────────────────────┼────────────────────────────────────┘ │
│                              │                                     │
│                    sts:AssumeRole                                  │
│                    (AWSControlTowerExecution)                      │
│                              │                                     │
│  ┌───────────────────────────▼──────────────────────────────────┐ │
│  │            Security Account (Delegated Admin)                 │ │
│  │                                                               │ │
│  │   AWSControlTowerExecution role                               │ │
│  │   ├── Trust: Management Account                               │ │
│  │   └── Permissions: Security Hub admin operations              │ │
│  └──────────────────────────────────────────────────────────────┘ │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────────┐ │
│  │            Member Accounts (N accounts)                       │ │
│  │                                                               │ │
│  │   AWSControlTowerExecution role                               │ │
│  │   ├── Trust: Management Account                               │ │
│  │   └── Permissions: Security Hub + Config operations           │ │
│  └──────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
```

---

## Related Documentation

- [Structural Diagrams](../structural/component-diagrams.md)
- [Behavioral Diagrams](../behavioral/sequence-diagrams.md)
- [Architecture — System Overview](../../architecture/system-overview.md)
- [Analysis — Security Patterns](../../analysis/security-patterns.md)
- [← Back to README](../../README.md)
