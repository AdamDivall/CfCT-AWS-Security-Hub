# Structural Diagrams

## Component Diagram

```mermaid
graph TB
    subgraph CloudFormation["CloudFormation Stack"]
        CR[Custom::EnableSecurityHub]
    end

    subgraph EventBridge["Amazon EventBridge"]
        EB[LifeCycleRuleSecurityHub<br/>CreateManagedAccount]
    end

    subgraph Lambda["AWS Lambda Functions"]
        L1[Lambda-Enable-Organization-<br/>Security-Hub<br/><i>Orchestrator</i>]
        L2[Lambda-Enable-Security-<br/>Hub-Standards]
        L3[Lambda-Disable-AWS-<br/>Foundations-Controls]
        L4[Lambda-Disable-CIS-<br/>Foundations-Controls]
        L5[Lambda-Disable-PCIDSS-<br/>Controls]
    end

    subgraph StepFunctions["AWS Step Functions"]
        SF[SecurityHubStateMachine]
    end

    subgraph Layers["Lambda Layers"]
        LY1[boto3 v1.20]
        LY2[cfnresponse v1.1.2]
    end

    CR -->|ServiceToken| L1
    EB -->|Target| L1
    L1 -->|start_execution| SF
    SF -->|invoke| L2
    SF -->|invoke parallel| L3
    SF -->|invoke parallel| L4
    SF -->|invoke parallel| L5
    LY1 -.->|used by| L1
    LY2 -.->|used by| L1
```

## Module Dependency Graph

```mermaid
graph LR
    subgraph Orchestrator["Orchestrator Lambda"]
        OL[lambda-enable-organization-<br/>security-hub.py]
    end

    subgraph StdLib["Python Standard Library"]
        OS[os]
        JSON[json]
    end

    subgraph AWSSDK["AWS SDK"]
        B3[boto3]
        BC[botocore]
    end

    subgraph CustomLib["Custom Libraries"]
        CFN[cfnresponse]
    end

    subgraph LambdaLayers["Lambda Layers"]
        LB[boto3.zip<br/>v1.20]
        LC[cfnresponse.zip<br/>v1.1.2]
    end

    OL --> OS
    OL --> JSON
    OL --> B3
    OL --> BC
    OL --> CFN
    LB -.->|provides| B3
    LB -.->|provides| BC
    LC -.->|provides| CFN
```

## IAM Role/Policy Relationships

```mermaid
graph TD
    subgraph Roles["IAM Roles"]
        R1[LambdaExecutionRole-<br/>EnableOrganizationSecurityHub]
        R2[LambdaExecutionRole-<br/>EnableSecurityHubStandards]
        R3[LambdaExecutionRole-<br/>DisableGlobalSecurityHubControls]
        R4[StepFunctionsExecutionRole-<br/>TriggerEnableSecurityHubStateMachine]
    end

    subgraph ManagedPolicies["Custom Managed Policies"]
        P1[Custom-Enable-Organisation-<br/>Security-Hub]
        P2[Custom-Enable-Global-<br/>Security-Hub-Standards]
        P3[Custom-Disable-Global-<br/>Security-Hub-Controls]
        P4[Custom-Trigger-Security-<br/>Hub-State-Machine]
    end

    subgraph AWSPolicies["AWS Managed Policies"]
        AP[AWSLambdaBasicExecutionRole]
    end

    R1 --> P1
    R1 --> AP
    R2 --> P2
    R2 --> AP
    R3 --> P3
    R3 --> AP
    R4 --> P4

    subgraph Lambdas["Lambda Functions"]
        L1[Orchestrator]
        L2[Standards]
        L3[AWS Foundations Disable]
        L4[CIS Disable]
        L5[PCI DSS Disable]
        SF[Step Functions]
    end

    R1 -.->|assumed by| L1
    R2 -.->|assumed by| L2
    R3 -.->|assumed by| L3
    R3 -.->|assumed by| L4
    R3 -.->|assumed by| L5
    R4 -.->|assumed by| SF
```

---

## Related Documentation

- [Behavioral Diagrams](../behavioral/sequence-diagrams.md)
- [Architecture Diagrams](../architecture/system-context.md)
- [Architecture — Components](../../architecture/components.md)
- [← Back to README](../../README.md)
