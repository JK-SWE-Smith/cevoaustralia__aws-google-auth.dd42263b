#!/usr/bin/env python

import base64
import boto3
import os
import re

from datetime import datetime
from threading import Thread

from botocore.exceptions import ClientError, ProfileNotFound
from lxml import etree

from aws_google_auth.google import ExpectedGoogleException


class Amazon:

    def __init__(self, config, saml_xml):
        """Initialize Amazon class with config and SAML XML."""
        self._config = config
        self._saml_xml = saml_xml
        self._sts_client = None
        self._roles = None
        self._access_key_id = None
        self._secret_access_key = None
        self._session_token = None
        self._expiration = None

    @property
    def sts_client(self):
        """Return STS client for AWS."""
        if self._sts_client is None:
            region = self._config.get('region', 'us-east-1')
            self._sts_client = boto3.client('sts', region_name=region)
        return self._sts_client

    @property
    def base64_encoded_saml(self):
        """Return base64 encoded SAML assertion."""
        return base64.b64encode(self._saml_xml.encode('utf-8')).decode('utf-8')

    @property
    def token(self):
        """Return the SAML token."""
        return self._saml_xml

    @property
    def access_key_id(self):
        """Return AWS access key ID."""
        return self._access_key_id

    @property
    def secret_access_key(self):
        """Return AWS secret access key."""
        return self._secret_access_key

    @property
    def session_token(self):
        """Return AWS session token."""
        return self._session_token

    @property
    def expiration(self):
        """Return token expiration time."""
        return self._expiration

    def print_export_line(self):
        """Print export commands for AWS credentials."""
        print("export AWS_ACCESS_KEY_ID={}".format(self.access_key_id))
        print("export AWS_SECRET_ACCESS_KEY={}".format(self.secret_access_key))
        print("export AWS_SESSION_TOKEN={}".format(self.session_token))
        print("export AWS_SESSION_EXPIRATION={}".format(self.expiration))

    @property
    def roles(self):
        """Parse and return roles from SAML assertion."""
        if self._roles is None:
            self._roles = []
            try:
                root = etree.fromstring(self._saml_xml.encode('utf-8'))
                # Find all Role attributes in the SAML response
                # The namespace for SAML is typically urn:oasis:names:tc:SAML:2.0:assertion
                ns = {'saml': 'urn:oasis:names:tc:SAML:2.0:assertion'}
                
                # Find AttributeStatement elements
                for attr_statement in root.findall('.//saml:AttributeStatement', ns):
                    for attr in attr_statement.findall('saml:Attribute', ns):
                        if attr.get('Name') == 'https://aws.amazon.com/SAML/Attributes/Role':
                            for attr_value in attr.findall('saml:AttributeValue', ns):
                                # Role format: arn:aws:iam::account:role/role-name,arn:aws:iam::account:saml-provider/name
                                role_value = attr_value.text
                                if ',' in role_value:
                                    parts = role_value.split(',')
                                    if len(parts) == 2:
                                        role_arn = parts[0]
                                        principal_arn = parts[1]
                                        self._roles.append((role_arn, principal_arn))
            except etree.XMLSyntaxError:
                pass
        return self._roles

    def assume_role(self, role, principal, saml_assertion, duration=None,
        auto_duration=True):
        """Assume an IAM role using SAML assertion."""
        # Parse role and principal ARNs
        # role format: arn:aws:iam::123456789012:role/RoleName
        # principal format: arn:aws:iam::123456789012:saml-provider/ProviderName
        
        # Determine session duration
        if duration is None and auto_duration:
            # Default to maximum allowed duration (12 hours for SAML)
            duration = 43200
        
        # Assume role with SAML
        response = self.sts_client.assume_role_with_saml(
            RoleArn=role,
            PrincipalArn=principal,
            SAMLAssertion=saml_assertion,
            DurationSeconds=duration
        )
        
        # Store the credentials
        credentials = response['Credentials']
        self._access_key_id = credentials['AccessKeyId']
        self._secret_access_key = credentials['SecretAccessKey']
        self._session_token = credentials['SessionToken']
        self._expiration = credentials['Expiration']
        
        return response

    def resolve_aws_aliases(self, roles):
        """Resolve AWS account aliases from role ARNs."""
        alias_map = {}
        
        for role_arn, principal_arn in roles:
            # Extract account ID from ARN
            # arn:aws:iam::123456789012:role/RoleName
            match = re.match(r'arn:aws:iam::(\d+):.*', role_arn)
            if match:
                account_id = match.group(1)
                if account_id not in alias_map:
                    # Try to get account alias using STS
                    try:
                        # Use get_caller_identity to get account info
                        response = self.sts_client.get_caller_identity()
                        # The alias would need to be fetched via IAM list_account_aliases
                        # but that requires additional permissions
                        alias_map[account_id] = account_id
                    except ClientError:
                        alias_map[account_id] = account_id
        
        return alias_map

    @staticmethod
    def is_valid_saml_assertion(saml_xml):
        """Validate SAML assertion XML."""
        if not saml_xml or not isinstance(saml_xml, str):
            return False
        
        try:
            root = etree.fromstring(saml_xml.encode('utf-8'))
            
            # Check that it's a SAML Response
            if root.tag != '{urn:oasis:names:tc:SAML:2.0:protocol}Response':
                return False
                
            # Check for Status
            status = root.find('.//{urn:oasis:names:tc:SAML:2.0:protocol}Status')
            if status is None:
                return False
                
            status_code = status.find('.//{urn:oasis:names:tc:SAML:2.0:protocol}StatusCode')
            if status_code is not None:
                # Check for success status
                if 'Success' not in status_code.get('Value', ''):
                    return False
            
            # Check for Assertion element
            assertion = root.find('.//{urn:oasis:names:tc:SAML:2.0:assertion}Assertion')
            if assertion is None:
                return False
                
            return True
            
        except etree.XMLSyntaxError:
            return False
        except Exception:
            return False
