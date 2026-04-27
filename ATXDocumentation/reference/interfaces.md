# Interfaces

## Function Signatures

### Orchestrator Lambda (`lambda/lambda-enable-organization-security-hub.py`)

#### `lambda_handler(event, context)` — Line 21
- **Parameters:**
  - `event` (dict): CloudFormation Custom Resource event OR EventBridge event
  - `context` (LambdaContext): Lambda execution context
- **Returns:** None (sends response via cfnresponse for CloudFormation events)
- **Side Effects:** Enables/disables Security Hub across all regions and accounts; starts Step Functions

#### `get_control_tower_regions()` — Line 52
- **Parameters:** None
- **Returns:** `list[str]` — List of AWS region codes governed by Control Tower
- **Side Effects:** Queries CloudFormation StackSet `AWSControlTowerBP-BASELINE-CONFIG`; falls back to `['us-east-1', 'eu-west-2']` on error

#### `assume_role(aws_account_id, role_to_assume)` — Line 67
- **Parameters:**
  - `aws_account_id` (str): Target AWS Account ID
  - `role_to_assume` (str): IAM role name to assume
- **Returns:** `boto3.Session` — Authenticated session for the target account
- **Side Effects:** Calls STS AssumeRole; prints confirmation message

#### `get_all_accounts()` — Line 81
- **Parameters:** None
- **Returns:** `list[dict]` — List of active account objects with keys `Id`, `Email`, `Status`, etc.
- **Side Effects:** Paginates through AWS Organizations list_accounts API

#### `enable_security_hub_master(security_hub_master_account_session, region)` — Line 98
- **Parameters:**
  - `security_hub_master_account_session` (boto3.Session): Session for delegated admin account
  - `region` (str): AWS region code
- **Returns:** `str` — Control Tower home region code
- **Side Effects:** Enables Security Hub, configures delegated admin, creates findings aggregator, modifies Config recorder

#### `enable_security_hub_member(security_hub_master_account_session, region, accounts, ct_home_region)` — Line 155
- **Parameters:**
  - `security_hub_master_account_session` (boto3.Session): Session for delegated admin account
  - `region` (str): AWS region code
  - `accounts` (list[dict]): List of active account objects
  - `ct_home_region` (str): Control Tower home region
- **Returns:** None
- **Side Effects:** Enables Security Hub in member accounts, registers members, starts Step Functions

#### `disable_security_hub(security_hub_master_account_session, region, accounts)` — Line 212
- **Parameters:**
  - `security_hub_master_account_session` (boto3.Session): Session for delegated admin account
  - `region` (str): AWS region code
  - `accounts` (list[dict]): List of active account objects
- **Returns:** None
- **Side Effects:** Disables delegated admin, disables Security Hub in all accounts

---

### Standards Lambda (`lambda/lambda-enable-security-hub-standards.py`)

#### `lambda_handler(event, context)` — Line 13
- **Parameters:**
  - `event` (dict): Step Functions input with keys `Region`, `AccountId`, `RoleToAssume`
  - `context` (LambdaContext): Lambda execution context
- **Returns:** `dict` — Enriched event with added keys `AWSFoundationEnabled`, `CISFoundationEnabled`, `PCIDSSEnabled`

#### `assume_role(aws_account_id, role_to_assume)` — Line 93
- Same signature as orchestrator (duplicated)

---

### Disable AWS Foundations Lambda (`lambda/lambda-disable-aws-foundations-controls.py`)

#### `lambda_handler(event, context)` — Line 12
- **Parameters:**
  - `event` (dict): Step Functions input with keys `Region`, `AccountId`, `ControlTowerHomeRegion`, `RoleToAssume`, `AWSFoundationEnabled`
  - `context` (LambdaContext): Lambda execution context
- **Returns:** None

#### `assume_role(aws_account_id, role_to_assume)` — Line 85
- Same signature as orchestrator (duplicated)

---

### Disable CIS Foundations Lambda (`lambda/lambda-disable-cis-foundations-controls.py`)

#### `lambda_handler(event, context)` — Line 12
- **Parameters:**
  - `event` (dict): Step Functions input with keys `LogArchiveAccountId`, `Region`, `AccountId`, `ControlTowerHomeRegion`, `RoleToAssume`, `CISFoundationEnabled`
  - `context` (LambdaContext): Lambda execution context
- **Returns:** None

#### `assume_role(aws_account_id, role_to_assume)` — Line 224
- Same signature as orchestrator (duplicated)

---

### Disable PCI DSS Lambda (`lambda/lambda-disable-pcidss-controls.py`)

#### `lambda_handler(event, context)` — Line 12
- **Parameters:**
  - `event` (dict): Step Functions input with keys `Region`, `AccountId`, `ControlTowerHomeRegion`, `RoleToAssume`, `PCIDSSEnabled`
  - `context` (LambdaContext): Lambda execution context
- **Returns:** None

#### `assume_role(aws_account_id, role_to_assume)` — Line 68
- Same signature as orchestrator (duplicated)

---

## Event Schemas

### CloudFormation Custom Resource Event (Orchestrator)
```json
{
  "RequestType": "Create|Update|Delete",
  "ServiceToken": "arn:aws:lambda:...",
  "ResponseURL": "https://...",
  "StackId": "arn:aws:cloudformation:...",
  "RequestId": "...",
  "ResourceType": "Custom::EnableSecurityHub",
  "LogicalResourceId": "CustomResourceEnableOrganizationSecurityHub"
}
```

### EventBridge Lifecycle Event (Orchestrator)
```json
{
  "source": "aws.controltower",
  "detail-type": "AWS Service Event via CloudTrail",
  "detail": {
    "eventName": "CreateManagedAccount",
    "serviceEventDetails": { ... }
  }
}
```

### Step Functions Input (Standards and Disable Lambdas)
```json
{
  "SecurityHubMasterAccountId": "123456789012",
  "LogArchiveAccountId": "987654321098",
  "Region": "us-east-1",
  "ControlTowerHomeRegion": "us-east-1",
  "AccountId": "111222333444",
  "RoleToAssume": "AWSControlTowerExecution"
}
```

---

## Related Documentation

- [Program Structure](program-structure.md) | [Data Models](data-models.md) | [API Reference](api-reference.md) | [Modules](modules.md)
- [Behavior — Business Logic](../behavior/business-logic.md)
- [← Back to README](../README.md)
