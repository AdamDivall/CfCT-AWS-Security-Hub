# Behavioral Diagrams

## Sequence Diagram: Security Hub Enablement Flow

```mermaid
sequenceDiagram
    participant CFN as CloudFormation
    participant Orchestrator as Lambda Orchestrator
    participant STS as AWS STS
    participant Org as AWS Organizations
    participant CT as CloudTrail
    participant CFNAPI as CloudFormation API
    participant SH as Security Hub
    participant Config as AWS Config
    participant SF as Step Functions
    participant Standards as Standards Lambda
    participant Disable as Disable Lambdas (3x)

    CFN->>Orchestrator: Custom Resource (Create)
    Orchestrator->>Org: list_accounts()
    Org-->>Orchestrator: Active accounts list
    Orchestrator->>CFNAPI: list_stack_instances(AWSControlTowerBP-BASELINE-CONFIG)
    CFNAPI-->>Orchestrator: Control Tower regions
    Orchestrator->>STS: assume_role(delegated_admin)
    STS-->>Orchestrator: Temp credentials

    loop For each region
        Orchestrator->>CT: describe_trails()
        CT-->>Orchestrator: Home region
        Orchestrator->>SH: enable_security_hub()
        Orchestrator->>SH: enable_organization_admin_account()
        Orchestrator->>SH: update_organization_configuration(AutoEnable=True)
        
        alt Home Region
            Orchestrator->>SH: create_finding_aggregator(ALL_REGIONS)
        else Non-Home Region
            Orchestrator->>Config: put_configuration_recorder(globalResources=False)
        end

        loop For each account
            Orchestrator->>STS: assume_role(member_account)
            Orchestrator->>SH: enable_security_hub() [member]
            Orchestrator->>SH: create_members()
            Orchestrator->>SF: start_execution()
            
            SF->>Standards: Invoke
            Standards->>STS: assume_role()
            Standards->>SH: batch_enable_standards()
            Standards-->>SF: Enriched event
            
            Note over SF: Wait 15 seconds
            
            par Parallel Execution
                SF->>Disable: AWS Foundations
                SF->>Disable: CIS Foundations
                SF->>Disable: PCI DSS
            end
            Disable->>STS: assume_role()
            Disable->>SH: update_standards_control(DISABLED)
        end
    end

    Orchestrator->>CFN: cfnresponse.SUCCESS
```

## Activity Diagram: Deployment Lifecycle

```mermaid
flowchart TD
    Start([Lambda Invoked]) --> CheckType{RequestType<br/>in event?}
    
    CheckType -->|Yes| CheckAction{RequestType?}
    CheckType -->|No - EventBridge| EnableFlow
    
    CheckAction -->|Create/Update| EnableFlow[Enable Flow]
    CheckAction -->|Delete| DisableFlow[Disable Flow]
    
    subgraph EnableFlow[Enable Security Hub]
        E1[Get SH regions] --> E2[Get CT regions]
        E2 --> E3[Assume role - admin account]
        E3 --> E4[Get all active accounts]
        E4 --> E5{For each region}
        E5 --> E6{Region in SH regions?}
        E6 -->|Yes| E7[enable_security_hub_master]
        E6 -->|No| E5
        E7 --> E8[enable_security_hub_member]
        E8 --> E5
    end
    
    subgraph DisableFlow[Disable Security Hub]
        D1[Get SH regions] --> D2[Get CT regions]
        D2 --> D3[Assume role - admin account]
        D3 --> D4[Get all active accounts]
        D4 --> D5{For each region}
        D5 --> D6{Region in SH regions?}
        D6 -->|Yes| D7[disable_security_hub]
        D6 -->|No| D5
        D7 --> D5
    end
    
    EnableFlow --> SendResponse[cfnresponse.SUCCESS]
    DisableFlow --> SendResponse
    
    SendResponse --> End([End])
```

## Data Flow Diagram

```mermaid
flowchart LR
    subgraph Triggers["Event Sources"]
        CFN[CloudFormation<br/>Custom Resource]
        EB[EventBridge<br/>CreateManagedAccount]
    end

    subgraph Processing["Processing Layer"]
        L1[Orchestrator Lambda<br/>Event routing,<br/>Region/Account iteration]
        SF[Step Functions<br/>Per-account orchestration]
        L2[Standards Lambda<br/>Enable/Disable standards]
        L3[Disable Lambdas x3<br/>Global control removal]
    end

    subgraph APIs["AWS Service APIs"]
        SH[Security Hub API<br/>Enable, configure,<br/>disable controls]
        ORG[Organizations API<br/>List accounts]
        STS[STS API<br/>Cross-account access]
        CFG[Config API<br/>Recorder management]
    end

    CFN -->|event| L1
    EB -->|event| L1
    L1 -->|start_execution| SF
    SF -->|invoke| L2
    SF -->|invoke parallel| L3
    L1 --> SH
    L1 --> ORG
    L1 --> STS
    L1 --> CFG
    L2 --> SH
    L2 --> STS
    L3 --> SH
    L3 --> STS
```

---

## Related Documentation

- [Structural Diagrams](../structural/component-diagrams.md)
- [Architecture Diagrams](../architecture/system-context.md)
- [Behavior — Workflows](../../behavior/workflows.md)
- [← Back to README](../../README.md)
