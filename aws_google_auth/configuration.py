#!/usr/bin/env python

import os

import botocore.session
import filelock

try:
    from backports import configparser
except ImportError:
    import configparser

from aws_google_auth import util
from aws_google_auth import amazon


class Configuration(object):

    def __init__(self, **kwargs):
        """Initialize Configuration with optional parameters.
        
        Kwargs:
            profile (str): AWS profile name
            max_duration (int): Maximum session duration in seconds
            credentials_file (str): Path to AWS credentials file
            config_file (str): Path to AWS config file
            saml_cache_file (str): Path to SAML cache file
            saml_cache (str): SAML cache data
        """
        self._profile = kwargs.get('profile')
        self._max_duration = kwargs.get('max_duration')
        self._credentials_file = kwargs.get('credentials_file')
        self._config_file = kwargs.get('config_file')
        self._saml_cache_file = kwargs.get('saml_cache_file')
        self._saml_cache = kwargs.get('saml_cache')

    @staticmethod
    def config_profile(profile):
        """Return the profile name.
        
        Args:
            profile (str): AWS profile name
            
        Returns:
            str: The profile name
        """
        return profile

    @property
    def max_duration(self):
        """Get the maximum session duration.
        
        Returns:
            int: Maximum session duration in seconds
        """
        return self._max_duration

    @property
    def credentials_file(self):
        """Get the path to the AWS credentials file.
        
        Returns:
            str: Path to AWS credentials file
        """
        return self._credentials_file

    @property
    def config_file(self):
        """Get the path to the AWS config file.
        
        Returns:
            str: Path to AWS config file
        """
        return self._config_file

    @property
    def saml_cache_file(self):
        """Get the path to the SAML cache file.
        
        Returns:
            str: Path to SAML cache file
        """
        return self._saml_cache_file

    def ensure_config_files_exist(self):
        """Ensure that the AWS credentials and config files exist."""
        if self._credentials_file:
            credentials_dir = os.path.dirname(self._credentials_file)
            if credentials_dir and not os.path.exists(credentials_dir):
                os.makedirs(credentials_dir, exist_ok=True)
            if not os.path.exists(self._credentials_file):
                open(self._credentials_file, 'a').close()
        
        if self._config_file:
            config_dir = os.path.dirname(self._config_file)
            if config_dir and not os.path.exists(config_dir):
                os.makedirs(config_dir, exist_ok=True)
            if not os.path.exists(self._config_file):
                open(self._config_file, 'a').close()

    @property
    def saml_cache(self):
        """Get the SAML cache data.
        
        Returns:
            str: SAML cache data
        """
        return self._saml_cache

    @saml_cache.setter
    def saml_cache(self, value):
        """Set the SAML cache data.
        
        Args:
            value (str): SAML cache data
        """
        self._saml_cache = value

    def raise_if_invalid(self):
        """Raise an exception if the configuration is invalid."""
        if self._max_duration is not None and self._max_duration <= 0:
            raise ValueError("max_duration must be a positive integer")
        
        if self._credentials_file is None:
            session = botocore.session.get_session()
            self._credentials_file = session.get_config_variable('credentials_file')
        
        if self._config_file is None:
            session = botocore.session.get_session()
            self._config_file = session.get_config_variable('config_file')

    def write(self, amazon_object):
        """Write the configuration to the AWS credentials file.
        
        Args:
            amazon_object: Amazon object containing credentials
        """
        if not self._credentials_file:
            return
        
        lock = filelock.FileLock(self._credentials_file + ".lock")
        with lock:
            config = configparser.ConfigParser()
            if os.path.exists(self._credentials_file):
                config.read(self._credentials_file)
            
            if not config.has_section(self._profile):
                config.add_section(self._profile)
            
            config.set(self._profile, 'aws_access_key_id', amazon_object.credentials['AccessKeyId'])
            config.set(self._profile, 'aws_secret_access_key', amazon_object.credentials['SecretAccessKey'])
            config.set(self._profile, 'aws_session_token', amazon_object.credentials['SessionToken'])
            
            if 'Expiration' in amazon_object.credentials:
                config.set(self._profile, 'aws_expiration', amazon_object.credentials['Expiration'])
            
            with open(self._credentials_file, 'w') as f:
                config.write(f)

    def read(self, profile):
        """Read the configuration from the AWS credentials file.
        
        Args:
            profile (str): AWS profile name
        """
        if not self._credentials_file or not os.path.exists(self._credentials_file):
            return
        
        config = configparser.ConfigParser()
        config.read(self._credentials_file)
        
        if config.has_section(profile):
            self._profile = profile
