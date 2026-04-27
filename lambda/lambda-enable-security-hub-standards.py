"""Lambda function to enable or disable Security Hub security standards.

Enables/disables AWS Foundational Security Best Practices v1.0.0,
CIS AWS Foundations Benchmark v1.4.0, and PCI DSS v4.0.1 per account/region
based on environment variable configuration.
"""
from __future__ import annotations

import logging
import os
from typing import Any

import boto3
from botocore.exceptions import ClientError

from shared_utils import BOTO_CONFIG, assume_role

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Enable or disable security standards based on environment variables.

    Returns the enriched event with standard enablement status for downstream Lambdas.
    """
    region: str = event['Region']
    account_id: str = event['AccountId']
    role_to_assume: str = event['RoleToAssume']

    member_session = assume_role(account_id, role_to_assume)
    member_client = member_session.client('securityhub', region_name=region, config=BOTO_CONFIG)

    # Standard ARN definitions — updated to current versions
    standards: list[dict[str, str]] = [
        {
            'env_var': 'AWS_FOUNDATIONS',
            'standards_arn': f'arn:aws:securityhub:{region}::standards/aws-foundational-security-best-practices/v/1.0.0',
            'subscription_arn': f'arn:aws:securityhub:{region}:{account_id}:subscription/aws-foundational-security-best-practices/v/1.0.0',
            'name': 'AWS Foundational Security Best Practices v1.0.0',
        },
        {
            'env_var': 'CIS_FOUNDATIONS',
            'standards_arn': f'arn:aws:securityhub:{region}::standards/cis-aws-foundations-benchmark/v/1.4.0',
            'subscription_arn': f'arn:aws:securityhub:{region}:{account_id}:subscription/cis-aws-foundations-benchmark/v/1.4.0',
            'name': 'CIS AWS Foundations Benchmark v1.4.0',
        },
        {
            'env_var': 'PCIDSS',
            'standards_arn': f'arn:aws:securityhub:{region}::standards/pci-dss/v/4.0.1',
            'subscription_arn': f'arn:aws:securityhub:{region}:{account_id}:subscription/pci-dss/v/4.0.1',
            'name': 'PCI DSS v4.0.1',
        },
    ]

    for standard in standards:
        enabled = os.environ.get(standard['env_var'], 'No') == 'Yes'
        _toggle_standard(member_client, standard, enabled, account_id, region)

    event["AWSFoundationEnabled"] = os.environ.get('AWS_FOUNDATIONS', 'No')
    event["CISFoundationEnabled"] = os.environ.get('CIS_FOUNDATIONS', 'No')
    event["PCIDSSEnabled"] = os.environ.get('PCIDSS', 'No')
    return event


def _toggle_standard(
    client: Any,
    standard: dict[str, str],
    enable: bool,
    account_id: str,
    region: str,
) -> None:
    """Enable or disable a single security standard."""
    name = standard['name']
    if enable:
        try:
            client.batch_enable_standards(
                StandardsSubscriptionRequests=[{'StandardsArn': standard['standards_arn']}]
            )
            logger.info("Enabled %s in Account ID: %s in %s.", name, account_id, region)
        except ClientError as exc:
            logger.error("Failed to enable %s in Account ID: %s in %s. Error: %s", name, account_id, region, exc)
    else:
        try:
            client.batch_disable_standards(
                StandardsSubscriptionArns=[standard['subscription_arn']]
            )
            logger.info("Disabled %s in Account ID: %s in %s.", name, account_id, region)
        except ClientError as exc:
            logger.error("Failed to disable %s in Account ID: %s in %s. Error: %s", name, account_id, region, exc)
