"""Lambda function to disable global-resource CIS AWS Foundations Benchmark controls.

Disables IAM, Config, and CloudWatch alarm controls in non-home regions and
disables monitoring controls that overlap with GuardDuty in all regions.

Updated to CIS AWS Foundations Benchmark v1.4.0.
"""
from __future__ import annotations

import logging
from typing import Any

from botocore.exceptions import ClientError

from shared_utils import BOTO_CONFIG, assume_role, disable_standards_controls

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

STANDARD_PREFIX = 'cis-aws-foundations-benchmark/v/1.4.0'
STANDARD_NAME = 'CIS AWS Foundations Benchmark'

# Controls for global resources — disabled in non-home regions
GLOBAL_RESOURCE_CONTROLS: list[dict[str, str]] = [
    {'id': '1.4', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.5', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.6', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.7', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.8', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.9', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.10', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.11', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.12', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.13', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.14', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.16', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.17', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': '1.19', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {
        'id': '3.5',
        'reason': 'Global resource recording disabled in non-home regions per {home_region} policy.',
    },
]

# Log archive specific controls — disabled in non-home regions for the log archive account
LOG_ARCHIVE_CONTROLS: list[dict[str, str]] = [
    {
        'id': '3.7',
        'reason': 'Global resource recording disabled in non-home regions per {home_region} policy.',
    },
]

# Controls replaced by GuardDuty — disabled in all regions
GUARDDUTY_REPLACEMENT_CONTROLS: list[dict[str, str]] = [
    {'id': '1.1', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.1', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.2', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.3', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.4', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.5', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.6', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.7', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.8', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.9', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.10', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.11', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.12', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.13', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
    {'id': '4.14', 'reason': 'Amazon GuardDuty is used for anomaly detection instead of CloudWatch alarms.'},
]


def lambda_handler(event: dict[str, Any], context: Any) -> None:
    """Disable CIS controls that are redundant in non-home regions or replaced by GuardDuty."""
    log_archive_account_id: str = event['LogArchiveAccountId']
    region: str = event['Region']
    account_id: str = event['AccountId']
    ct_home_region: str = event['ControlTowerHomeRegion']
    role_to_assume: str = event['RoleToAssume']
    cis_foundations_enabled: str = event['CISFoundationEnabled']

    if cis_foundations_enabled != 'Yes':
        logger.info(
            "CIS AWS Foundations Benchmark is not enabled in Account ID: %s in Region %s.",
            account_id, region,
        )
        return

    member_session = assume_role(account_id, role_to_assume)
    member_client = member_session.client('securityhub', region_name=region, config=BOTO_CONFIG)

    # Disable global-resource controls in non-home regions
    if region != ct_home_region:
        controls = [
            {'id': c['id'], 'reason': c['reason'].format(home_region=ct_home_region)}
            for c in GLOBAL_RESOURCE_CONTROLS
        ]
        disable_standards_controls(
            client=member_client,
            region=region,
            account_id=account_id,
            standard_prefix=STANDARD_PREFIX,
            controls=controls,
            standard_name=STANDARD_NAME,
        )

        # Additional controls for the log archive account
        if account_id == log_archive_account_id:
            log_controls = [
                {'id': c['id'], 'reason': c['reason'].format(home_region=ct_home_region)}
                for c in LOG_ARCHIVE_CONTROLS
            ]
            disable_standards_controls(
                client=member_client,
                region=region,
                account_id=account_id,
                standard_prefix=STANDARD_PREFIX,
                controls=log_controls,
                standard_name=STANDARD_NAME,
            )

    # Disable GuardDuty-replaced controls in all regions
    disable_standards_controls(
        client=member_client,
        region=region,
        account_id=account_id,
        standard_prefix=STANDARD_PREFIX,
        controls=GUARDDUTY_REPLACEMENT_CONTROLS,
        standard_name=STANDARD_NAME,
    )
