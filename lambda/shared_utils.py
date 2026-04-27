"""Shared utilities for CfCT-AWS-Security-Hub Lambda functions."""
from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

BOTO_CONFIG = Config(
    retries={
        'max_attempts': 10,
        'mode': 'adaptive'
    }
)


def assume_role(aws_account_id: str, role_to_assume: str) -> boto3.Session:
    """Assume an IAM role in the target account and return a boto3 Session.

    Args:
        aws_account_id: The 12-digit AWS account ID to assume into.
        role_to_assume: The IAM role name to assume.

    Returns:
        A boto3 Session authenticated with the assumed role credentials.

    Raises:
        ClientError: If the STS AssumeRole call fails.
    """
    sts_client = boto3.client('sts')
    response = sts_client.assume_role(
        RoleArn=f'arn:aws:iam::{aws_account_id}:role/{role_to_assume}',
        RoleSessionName='EnableSecurityHub'
    )
    sts_session = boto3.Session(
        aws_access_key_id=response['Credentials']['AccessKeyId'],
        aws_secret_access_key=response['Credentials']['SecretAccessKey'],
        aws_session_token=response['Credentials']['SessionToken']
    )
    logger.info("Assumed session for Account ID: %s.", aws_account_id)
    return sts_session


def disable_standards_controls(
    client: Any,
    region: str,
    account_id: str,
    standard_prefix: str,
    controls: list[dict[str, str]],
    standard_name: str,
) -> None:
    """Disable a list of Security Hub standards controls.

    Args:
        client: A boto3 Security Hub client for the target account/region.
        region: The AWS region.
        account_id: The 12-digit AWS account ID.
        standard_prefix: The ARN path prefix for the standard
            (e.g. 'aws-foundational-security-best-practices/v/1.0.0').
        controls: A list of dicts with 'id' (control ID) and 'reason' keys.
        standard_name: Human-readable standard name for log messages.
    """
    for control in controls:
        control_id = control['id']
        reason = control['reason']
        arn = f'arn:aws:securityhub:{region}:{account_id}:control/{standard_prefix}/{control_id}'
        try:
            client.update_standards_control(
                StandardsControlArn=arn,
                ControlStatus='DISABLED',
                DisabledReason=reason,
            )
            logger.info(
                "Disabled %s Control: '%s' in Region %s.",
                standard_name, control_id, region,
            )
        except ClientError as exc:
            logger.error(
                "Failed to disable %s Control '%s' in Region %s: %s",
                standard_name, control_id, region, exc,
            )
