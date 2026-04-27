"""Lambda function to disable global-resource PCI DSS controls.

Disables IAM and Config controls that check global resources in non-home regions
to avoid duplicate findings.

Updated to PCI DSS v4.0.1.
"""
from __future__ import annotations

import logging
from typing import Any

from botocore.exceptions import ClientError

from shared_utils import BOTO_CONFIG, assume_role, disable_standards_controls

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

STANDARD_PREFIX = 'pci-dss/v/4.0.1'
STANDARD_NAME = 'PCI DSS'

# Controls for global resources — disabled in non-home regions
GLOBAL_RESOURCE_CONTROLS: list[dict[str, str]] = [
    {'id': 'PCI.IAM.1', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': 'PCI.IAM.2', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': 'PCI.IAM.3', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': 'PCI.IAM.4', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': 'PCI.IAM.5', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {'id': 'PCI.IAM.6', 'reason': 'Global resource — already evaluated in {home_region}.'},
    {
        'id': 'PCI.Config.1',
        'reason': 'Global resource recording disabled in non-home regions per {home_region} policy.',
    },
]


def lambda_handler(event: dict[str, Any], context: Any) -> None:
    """Disable global-resource PCI DSS controls in non-home regions."""
    region: str = event['Region']
    account_id: str = event['AccountId']
    ct_home_region: str = event['ControlTowerHomeRegion']
    role_to_assume: str = event['RoleToAssume']
    pcidss_enabled: str = event['PCIDSSEnabled']

    if pcidss_enabled != 'Yes':
        logger.info(
            "PCI DSS is not enabled in Account ID: %s in Region %s.",
            account_id, region,
        )
        return

    member_session = assume_role(account_id, role_to_assume)
    member_client = member_session.client('securityhub', region_name=region, config=BOTO_CONFIG)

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
    else:
        logger.info(
            "Region %s is the home region — no global-resource controls to disable for Account ID: %s.",
            region, account_id,
        )
