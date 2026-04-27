"""Lambda function to enable Security Hub across an AWS Organization.

Orchestrates Security Hub enablement by delegating admin, enabling members,
configuring findings aggregation, and triggering Step Functions for per-account
standards configuration.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any

import boto3
import cfnresponse
from botocore.exceptions import ClientError

from shared_utils import BOTO_CONFIG, assume_role

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

security_hub_master_account_id: str = os.environ['SECURITY_HUB_MASTER_ACCOUNT_ID']
security_hub_state_machine_arn: str = os.environ['SECURITY_HUB_STATE_MACHINE_ARN']
log_archive_account_id: str = os.environ['LOG_ARCHIVE_ACCOUNT_ID']
role_to_assume: str = os.environ['ROLE_TO_ASSUME']

stepfunction_client = boto3.client('stepfunctions')


def lambda_handler(event: dict[str, Any], context: Any) -> None:
    """Entry point for the Lambda function.

    Handles CloudFormation Custom Resource Create/Update/Delete events and
    direct invocations (e.g. from EventBridge for new account enrollment).
    """
    security_hub_regions = boto3.Session().get_available_regions('securityhub')
    control_tower_regions = get_control_tower_regions()
    security_hub_master_session = assume_role(security_hub_master_account_id, role_to_assume)
    accounts = get_all_accounts()

    if 'RequestType' in event:
        request_type = event['RequestType']
        if request_type in ('Create', 'Update'):
            try:
                for region in control_tower_regions:
                    if region in security_hub_regions:
                        ct_home_region = enable_security_hub_master(security_hub_master_session, region)
                        enable_security_hub_member(security_hub_master_session, region, accounts, ct_home_region)
            except ClientError as exc:
                logger.error("Failed during Security Hub enablement: %s", exc)
                cfnresponse.send(event, context, cfnresponse.FAILED, exc.response)
                return

        elif request_type == 'Delete':
            try:
                for region in control_tower_regions:
                    if region in security_hub_regions:
                        disable_security_hub(security_hub_master_session, region, accounts)
            except ClientError as exc:
                logger.error("Failed during Security Hub disablement: %s", exc)
                cfnresponse.send(event, context, cfnresponse.FAILED, exc.response)
                return

        cfnresponse.send(event, context, cfnresponse.SUCCESS, {})
    else:
        for region in control_tower_regions:
            if region in security_hub_regions:
                ct_home_region = enable_security_hub_master(security_hub_master_session, region)
                enable_security_hub_member(security_hub_master_session, region, accounts, ct_home_region)


def get_control_tower_regions() -> list[str]:
    """Discover AWS regions governed by Control Tower via the baseline StackSet."""
    cloudformation_client = boto3.client('cloudformation')
    control_tower_regions: set[str] = set()
    try:
        stack_instances = cloudformation_client.list_stack_instances(
            StackSetName="AWSControlTowerBP-BASELINE-CONFIG"
        )
        for stack in stack_instances['Summaries']:
            control_tower_regions.add(stack['Region'])
    except ClientError as exc:
        logger.warning(
            "Control Tower StackSet not found, falling back to default regions: %s", exc
        )
        control_tower_regions = {'us-east-1', 'eu-west-2'}
    logger.info("Control Tower Regions: %s", list(control_tower_regions))
    return list(control_tower_regions)


def get_all_accounts() -> list[dict[str, Any]]:
    """List all active accounts in the AWS Organization."""
    org_client = boto3.client('organizations')
    all_accounts: list[dict[str, Any]] = []
    token_tracker: dict[str, str] = {}
    while True:
        member_accounts = org_client.list_accounts(**token_tracker)
        all_accounts.extend(member_accounts['Accounts'])
        if 'NextToken' in member_accounts:
            token_tracker['NextToken'] = member_accounts['NextToken']
        else:
            break
    return [acct for acct in all_accounts if acct['Status'] == 'ACTIVE']


def enable_security_hub_master(
    security_hub_master_session: boto3.Session, region: str
) -> str:
    """Enable Security Hub in the delegated admin account for a given region.

    Configures the delegated admin, enables auto-enrollment, sets up the
    findings aggregator in the home region, and adjusts AWS Config recording
    in non-home regions.

    Returns:
        The Control Tower home region string.
    """
    cloudtrail_client = boto3.client('cloudtrail')
    ct_home_region: str = cloudtrail_client.describe_trails(
        trailNameList=['aws-controltower-BaselineCloudTrail']
    )['trailList'][0]['HomeRegion']

    sh_client = boto3.client('securityhub', region_name=region, config=BOTO_CONFIG)
    delegated_admin_client = security_hub_master_session.client(
        'securityhub', region_name=region, config=BOTO_CONFIG
    )

    # Ensure Security Hub is enabled in the delegated admin account
    try:
        delegated_admin_client.get_findings()
    except ClientError:
        logger.info(
            "Security Hub is not enabled in Account ID: %s in region %s.",
            security_hub_master_account_id, region,
        )

    try:
        delegated_admin_client.enable_security_hub(EnableDefaultStandards=False)
    except ClientError:
        logger.info(
            "Security Hub is already enabled in Account ID: %s in region %s.",
            security_hub_master_account_id, region,
        )

    # Configure delegated admin
    try:
        delegated_admin_account = sh_client.list_organization_admin_accounts()
        if delegated_admin_account['AdminAccounts'] == security_hub_master_account_id:
            logger.info(
                "Account ID: %s is the Delegated Admin for Security Hub.",
                security_hub_master_account_id,
            )
        else:
            logger.info(
                "Delegating Admin for Security Hub to Account ID: %s.",
                security_hub_master_account_id,
            )
            sh_client.enable_organization_admin_account(
                AdminAccountId=security_hub_master_account_id
            )
    except ClientError:
        logger.info(
            "Delegated Admin has already been configured for Security Hub in region %s.",
            region,
        )

    delegated_admin_client.update_organization_configuration(AutoEnable=True)

    # Findings aggregator in home region only
    if region == ct_home_region:
        finding_aggregators = delegated_admin_client.list_finding_aggregators()['FindingAggregators']
        if len(finding_aggregators) > 0:
            logger.info(
                "Security Hub already has a Findings Aggregator in Account ID: %s.",
                security_hub_master_account_id,
            )
        else:
            delegated_admin_client.create_finding_aggregator(RegionLinkingMode='ALL_REGIONS')
            logger.info(
                "Security Hub Findings Aggregator created in Account ID: %s.",
                security_hub_master_account_id,
            )
    else:
        # Exclude global resources from Config recording in non-home regions
        config_client = security_hub_master_session.client('config', region_name=region)
        try:
            config_recorder = config_client.describe_configuration_recorders()
            config_client.put_configuration_recorder(
                ConfigurationRecorder={
                    'name': config_recorder['ConfigurationRecorders'][0]['name'],
                    'roleARN': config_recorder['ConfigurationRecorders'][0]['roleARN'],
                    'recordingGroup': {
                        'allSupported': True,
                        'includeGlobalResourceTypes': False
                    }
                }
            )
            logger.info(
                "Excluded Global Resources from AWS Config in Region %s in Account ID: %s.",
                region, security_hub_master_account_id,
            )
        except (ClientError, IndexError, KeyError) as exc:
            logger.warning(
                "AWS Config is not enabled in Account ID: %s in Region: %s. Error: %s",
                security_hub_master_account_id, region, exc,
            )
    return ct_home_region


def enable_security_hub_member(
    security_hub_master_session: boto3.Session,
    region: str,
    accounts: list[dict[str, Any]],
    ct_home_region: str,
) -> None:
    """Enable Security Hub in each member account and trigger standards configuration."""
    delegated_admin_client = security_hub_master_session.client(
        'securityhub', region_name=region, config=BOTO_CONFIG
    )
    for account in accounts:
        account_id = account['Id']
        if account_id == security_hub_master_account_id:
            # Still trigger Step Functions for the admin account
            _trigger_state_machine(account_id, region, ct_home_region)
            continue

        member_session = assume_role(account_id, role_to_assume)
        member_client = member_session.client('securityhub', region_name=region, config=BOTO_CONFIG)

        try:
            member_client.enable_security_hub(EnableDefaultStandards=False)
            logger.info("Enabled Security Hub in Account ID: %s in Region %s.", account_id, region)
        except ClientError:
            logger.info("Security Hub is already enabled in Account ID: %s in Region %s.", account_id, region)

        try:
            delegated_admin_client.create_members(
                AccountDetails=[{'AccountId': account_id, 'Email': account['Email']}]
            )
        except ClientError:
            logger.info("Account ID: %s is already associated with Security Hub Admin Account.", account_id)

        if region != ct_home_region:
            _exclude_global_resources_from_config(member_session, region, account_id)

        _trigger_state_machine(account_id, region, ct_home_region)


def _exclude_global_resources_from_config(
    session: boto3.Session, region: str, account_id: str
) -> None:
    """Exclude global resource types from AWS Config recording in non-home regions."""
    try:
        config_client = session.client('config', region_name=region)
        config_recorder = config_client.describe_configuration_recorders()
        config_client.put_configuration_recorder(
            ConfigurationRecorder={
                'name': config_recorder['ConfigurationRecorders'][0]['name'],
                'roleARN': config_recorder['ConfigurationRecorders'][0]['roleARN'],
                'recordingGroup': {
                    'allSupported': True,
                    'includeGlobalResourceTypes': False
                }
            }
        )
        logger.info("Excluded Global Resources from AWS Config in Region %s in Account ID: %s.", region, account_id)
    except (ClientError, IndexError, KeyError) as exc:
        logger.warning("AWS Config is not enabled in Account ID: %s in Region: %s. Error: %s", account_id, region, exc)


def _trigger_state_machine(account_id: str, region: str, ct_home_region: str) -> None:
    """Start the Step Functions state machine for per-account standards configuration."""
    state_machine_input = {
        "SecurityHubMasterAccountId": security_hub_master_account_id,
        "LogArchiveAccountId": log_archive_account_id,
        "Region": region,
        "ControlTowerHomeRegion": ct_home_region,
        "AccountId": account_id,
        "RoleToAssume": role_to_assume,
    }
    try:
        stepfunction_client.start_execution(
            stateMachineArn=security_hub_state_machine_arn,
            input=json.dumps(state_machine_input),
        )
    except ClientError as exc:
        logger.error(
            "Unable to trigger Security Hub enablement in Account ID: %s in Region %s. Error: %s",
            account_id, region, exc,
        )


def disable_security_hub(
    security_hub_master_session: boto3.Session,
    region: str,
    accounts: list[dict[str, Any]],
) -> None:
    """Disable Security Hub across all member accounts and the delegated admin."""
    sh_client = boto3.client('securityhub', region_name=region, config=BOTO_CONFIG)
    try:
        sh_client.disable_organization_admin_account(AdminAccountId=security_hub_master_account_id)
        logger.info("Disabled Delegated Admin for Security Hub in Account ID: %s.", security_hub_master_account_id)
    except ClientError:
        logger.info("Delegated Admin is not configured.")

    delegated_admin_client = security_hub_master_session.client(
        'securityhub', region_name=region, config=BOTO_CONFIG
    )
    member_account_ids: list[str] = []
    for account in accounts:
        if account['Id'] != security_hub_master_account_id:
            member_session = assume_role(account['Id'], role_to_assume)
            member_client = member_session.client('securityhub', region_name=region, config=BOTO_CONFIG)
            member_account_ids.append(account['Id'])
            try:
                member_client.disable_security_hub()
                logger.info("Disabled Security Hub in Account ID: %s in Region %s.", account['Id'], region)
            except ClientError:
                logger.warning("Failed to disable Security Hub in Account ID: %s in region %s.", account['Id'], region)

    if member_account_ids:
        delegated_admin_client.disassociate_members(AccountIds=member_account_ids)
        logger.info("Disassociated Member Accounts from the Security Hub Admin Account in %s.", region)
        delegated_admin_client.delete_members(AccountIds=member_account_ids)
        logger.info("Deleted Member Accounts from the Security Hub Admin Account in %s.", region)

    try:
        delegated_admin_client.disable_security_hub()
        logger.info("Disabled Security Hub in the Security Hub Admin Account in %s.", region)
    except ClientError:
        logger.info("Security Hub is already Disabled in the Security Hub Admin Account in %s.", region)
