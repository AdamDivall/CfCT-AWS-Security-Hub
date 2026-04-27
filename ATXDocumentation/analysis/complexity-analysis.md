# Complexity Analysis

## Complexity Hotspots

### Hotspot 1: `lambda-enable-organization-security-hub.py` — Highest Overall Complexity

**Lines:** 250  
**Cyclomatic Complexity (aggregate):** ~31 (sum of all functions)

This file is the most complex module because it:
1. Handles three distinct execution paths (Create, Update, Delete, and EventBridge trigger)
2. Iterates across multiple regions and multiple accounts (O(regions × accounts) operations)
3. Interacts with 7 different AWS services (Security Hub, Organizations, STS, CloudFormation, CloudTrail, Config, Step Functions)
4. Contains CRUD lifecycle management for CloudFormation custom resources
5. Has the deepest nesting depth (for region → if region valid → for account → if not admin → try/except)

**Maximum Nesting Depth:** 4 levels
```
for region in control_tower_regions:        # Level 1
    if region in security_hub_regions:      # Level 2
        for account in accounts:            # Level 3 (in enable_security_hub_member)
            if account['Id'] != master:     # Level 4
```

### Hotspot 2: `lambda-disable-cis-foundations-controls.py` — Highest Line Count

**Lines:** 236  
**Cyclomatic Complexity:** ~5

Despite having the most lines, this file has relatively low cyclomatic complexity. The high line count is entirely due to repetitive `update_standards_control()` calls (32 controls disabled individually). The actual decision logic is simple:
- If CIS enabled AND non-home region → disable 17 global controls + 1 conditional (Log Archive)
- If CIS enabled (any region) → disable 15 CloudWatch alarm controls
- Else → no action

**Improvement Opportunity:** A data-driven approach could reduce this file from 236 lines to ~50 lines.

### Hotspot 3: `enable_security_hub_master()` — Most Complex Single Function

**Lines:** 98-153 (55 lines)  
**Cyclomatic Complexity:** ~8

This function:
1. Calls CloudTrail API for home region discovery
2. Creates 3 different boto3 clients (Security Hub ×2, Config)
3. Has 5 try/except blocks for idempotent operations
4. Branches on home region vs non-home region
5. Has conditional aggregator creation logic

### Hotspot 4: `enable_security_hub_member()` — Most Side Effects

**Lines:** 155-210 (55 lines)  
**Cyclomatic Complexity:** ~7

This function has the most side effects per invocation:
- Assumes role into each member account
- Enables Security Hub in each member
- Registers members with admin
- Modifies Config recorders
- Starts Step Functions executions

Each iteration has at least 4 API calls with separate try/except handling.

---

## Nesting Depth Analysis

| File | Max Nesting | Context |
|------|-------------|---------|
| `lambda-enable-organization-security-hub.py` | 4 | region → SH check → account loop → admin check |
| `lambda-disable-cis-foundations-controls.py` | 3 | enabled check → region check → account check (Log Archive) |
| `lambda-enable-security-hub-standards.py` | 2 | standard check → try/except |
| `lambda-disable-aws-foundations-controls.py` | 2 | enabled check → region check |
| `lambda-disable-pcidss-controls.py` | 2 | enabled check → region check |

---

## Conditional Logic Patterns

### Standard Pattern (repeated 3× in Standards Lambda):
```
IF os.environ['STANDARD'] == 'Yes':
    TRY: batch_enable_standards()
    EXCEPT: log error
ELSE:
    TRY: batch_disable_standards()
    EXCEPT: log error
```

### Control Disable Pattern (repeated 50× across 3 Lambdas):
```
member_client.update_standards_control(
    StandardsControlArn=f'arn:.../{control_id}',
    ControlStatus='DISABLED',
    DisabledReason='...'
)
print(f"Disabled ... '{control_id}' in Region {region}.")
```

---

## Related Documentation

- [Code Metrics](code-metrics.md) | [Dependency Analysis](dependency-analysis.md) | [Security Patterns](security-patterns.md) | [Tech Debt](tech-debt.md)
- [Architecture — Components](../architecture/components.md)
- [← Back to README](../README.md)
