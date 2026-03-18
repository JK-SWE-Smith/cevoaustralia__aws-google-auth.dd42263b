#!/usr/bin/env python
# -*- coding: utf-8 -*-
from __future__ import print_function

import base64
import io
import json
import logging
import os
import re
import sys

import requests
from PIL import Image
from datetime import datetime
from distutils.spawn import find_executable
from bs4 import BeautifulSoup
from requests import HTTPError
from six import print_ as print
from six.moves import urllib_parse, input

from aws_google_auth import _version

# The U2F USB Library is optional, if it's there, include it.
try:
    from aws_google_auth import u2f
except ImportError:
    logging.info("Failed to import U2F libraries, U2F login unavailable. "
                 "Other methods can still continue.")


class ExpectedGoogleException(Exception):
    def __init__(self, *args):
        super(ExpectedGoogleException, self).__init__(*args)


class Google:

    def __init__(self, config, save_failure, save_flow=False):
        """The Google object holds authentication state
        for a given session. You need to supply:

        username: FQDN Google username, eg first.last@example.com
        password: obvious
        idp_id: Google's assigned IdP identifier for your G-suite account
        sp_id: Google's assigned SP identifier for your AWS SAML app

        Optionally, you can supply:
        duration_seconds: number of seconds for the session to be active (max 43200)
        """
        self.config = config
        self.save_failure = save_failure
        self.save_flow = save_flow
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'aws-google-auth: {}'.format(_version.__version__)
        })
        self.saml_response = None
        self.google_session_state = None
        self.google_id_token = None
        self.key_handle = None
        self.app_id = None
        self.u2f_device = None

    @property
    def login_url(self):
        """Return the Google login URL"""
        base = 'https://accounts.google.com/ServiceLogin'
        query = urllib_parse.urlencode({
            'continue': 'https://www.google.com/aas/{idp_id}/{sp_id}/saml/launch'.format(
                idp_id=self.config.idp_id,
                sp_id=self.config.sp_id
            ),
            'hl': 'en'
        })
        return '{base}?{query}'.format(base=base, query=query)

    def check_for_failure(self, sess):
        """Check if the response contains a failure message"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Check for various failure indicators
        error_div = soup.find('div', {'class': 'error'})
        if error_div:
            return error_div.text.strip()

        # Check for specific error messages
        failure_elements = soup.find_all(['div', 'p'], string=re.compile(r'(error|failed|invalid)', re.I))
        for elem in failure_elements:
            if elem.parent.get('role') == 'alert':
                return elem.text.strip()

        # Check for redirect to error page
        if 'ServiceLogin/Auth' not in sess.url and 'signin/error' in sess.url:
            return self.parse_error_message(sess)

        return None

    def _save_file_name(self, url):
        """Generate a filename for saving debug information"""
        parsed = urllib_parse.urlparse(url)
        path = parsed.path.replace('/', '_').strip('_')
        if not path:
            path = 'index'
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        return '{timestamp}_{path}.html'.format(timestamp=timestamp, path=path)

    def _save_request(self, url, method='GET', data=None, json_data=None):
        """Save request details for debugging"""
        if not self.save_flow:
            return

        filename = self._save_file_name(url)
        filepath = os.path.join(self.save_failure, filename)

        content = "URL: {url}\n".format(url=url)
        content += "METHOD: {method}\n".format(method=method)
        if data:
            content += "DATA: {data}\n".format(data=data)
        if json_data:
            content += "JSON: {json_data}\n".format(json_data=json_data)

        with io.open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)

    def _save_response(self, url, response):
        """Save response content for debugging"""
        if not self.save_flow:
            return

        filename = self._save_file_name(url)
        filepath = os.path.join(self.save_failure, filename)

        with io.open(filepath, 'w', encoding='utf-8') as f:
            f.write(response.text)

    def post(self, url, data=None, json_data=None):
        """Make a POST request and handle the response"""
        self._save_request(url, method='POST', data=data, json_data=json_data)

        if json_data:
            response = self.session.post(url, json=json_data)
        else:
            response = self.session.post(url, data=data)

        self._save_response(url, response)

        # Check for failure
        failure = self.check_for_failure(response)
        if failure:
            raise ExpectedGoogleException(failure)

        return response

    def get(self, url):
        """Make a GET request and handle the response"""
        self._save_request(url, method='GET')

        response = self.session.get(url)

        self._save_response(url, response)

        # Check for failure
        failure = self.check_for_failure(response)
        if failure:
            raise ExpectedGoogleException(failure)

        return response

    @staticmethod
    def parse_error_message(sess):
        """Parse error message from the session response"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Try to find error message in various locations
        error_msg = soup.find('div', {'class': 'error-msg'})
        if error_msg:
            return error_msg.text.strip()

        # Try to find in alert role elements
        alert = soup.find(role='alert')
        if alert:
            return alert.text.strip()

        # Try to find in specific error containers
        for cls in ['error', 'errormsg', 'error-message']:
            elem = soup.find(class_=re.compile(cls, re.I))
            if elem:
                return elem.text.strip()

        return "Unknown error"

    @staticmethod
    def find_key_handles(input, challengeTxt):
        """Find U2F key handles from the challenge text"""
        key_handles = []

        # Parse the challenge text to find key handles
        try:
            challenge_data = json.loads(challengeTxt)
            if isinstance(challenge_data, list):
                for item in challenge_data:
                    if 'keyHandle' in item:
                        key_handles.append(item['keyHandle'])
            elif isinstance(challenge_data, dict) and 'keyHandle' in challenge_data:
                key_handles.append(challenge_data['keyHandle'])
        except (json.JSONDecodeError, ValueError):
            # Try to find key handles using regex
            pattern = r'"keyHandle"\s*:\s*"([^"]+)"'
            matches = re.findall(pattern, challengeTxt)
            key_handles.extend(matches)

        return key_handles

    @staticmethod
    def find_app_id(inputString):
        """Find the app ID from the input string"""
        # Try to parse as JSON
        try:
            data = json.loads(inputString)
            if isinstance(data, dict):
                return data.get('appId')
        except (json.JSONDecodeError, ValueError):
            pass

        # Try to find appId using regex
        pattern = r'"appId"\s*:\s*"([^"]+)"'
        match = re.search(pattern, inputString)
        if match:
            return match.group(1)

        # Try to find from a URL pattern
        pattern = r'https://[^/"]+'
        match = re.search(pattern, inputString)
        if match:
            return match.group(0)

        return None

    def do_login(self):
        """Perform the Google login"""
        # Get the login page
        response = self.get(self.login_url)

        # Parse the login form
        soup = BeautifulSoup(response.text, 'html.parser')

        # Find the form and its action
        form = soup.find('form', {'id': 'gaia_loginform'})
        if not form:
            form = soup.find('form', {'name': 'gaia_loginform'})

        if not form:
            raise ExpectedGoogleException("Could not find login form")

        # Get the form action URL
        action = form.get('action')
        if not action:
            action = self.login_url

        # Find all input fields
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Add username
        data['Email'] = self.config.username

        # Submit the form
        response = self.post(action, data=data)

        # Check if we need to enter password
        soup = BeautifulSoup(response.text, 'html.parser')
        form = soup.find('form', {'id': 'gaia_loginform'})

        if form:
            # Get the form action URL
            action = form.get('action', response.url)

            # Find all input fields
            data = {}
            for input_elem in form.find_all('input'):
                name = input_elem.get('name')
                value = input_elem.get('value', '')
                if name:
                    data[name] = value

            # Add password
            data['Passwd'] = self.config.password

            # Submit the form
            response = self.post(action, data=data)

        # Store session state
        self.google_session_state = response.cookies.get('GAPS')

        # Check for additional verification steps
        return self.check_extra_step(response)

    @staticmethod
    def check_extra_step(response):
        """Check if there's an additional verification step required"""
        soup = BeautifulSoup(response.text, 'html.parser')

        # Check for various verification types
        verification_types = []

        # Check for CAPTCHA
        captcha = soup.find('img', {'id': 'captchaimg'})
        if captcha:
            verification_types.append('captcha')

        # Check for SMS verification
        sms = soup.find(string=re.compile(r'phone number|text message|sms', re.I))
        if sms:
            verification_types.append('sms')

        # Check for TOTP
        totp = soup.find(string=re.compile(r'authenticator|verification code|google authenticator', re.I))
        if totp:
            verification_types.append('totp')

        # Check for security key
        sk = soup.find(string=re.compile(r'security key|usb device|u2f', re.I))
        if sk:
            verification_types.append('sk')

        # Check for prompt
        prompt = soup.find(string=re.compile(r'google prompt|no challenge', re.I))
        if prompt:
            verification_types.append('prompt')

        # Check for device provisioning
        dp = soup.find(string=re.compile(r'device|android|ios', re.I))
        if dp:
            verification_types.append('dp')

        # Check for IAP
        iap = soup.find(string=re.compile(r'identity aware proxy|iap', re.I))
        if iap:
            verification_types.append('iap')

        # Check for challenge selection
        select = soup.find('select', {'name': 'challenge'})
        if select:
            verification_types.append('selectchallenge')

        return verification_types

    def parse_saml(self):
        """Parse the SAML response from Google"""
        # The SAML response should be in the session
        soup = BeautifulSoup(self.session.text, 'html.parser')

        # Find the SAML response in a form field
        saml_response = None

        # Look for SAMLResponse in input fields
        inputs = soup.find_all('input', {'name': 'SAMLResponse'})
        if inputs:
            saml_response = inputs[0].get('value')

        if not saml_response:
            # Try to find in a form
            form = soup.find('form', {'action': re.compile('saml', re.I)})
            if form:
                saml_input = form.find('input', {'name': 'SAMLResponse'})
                if saml_input:
                    saml_response = saml_input.get('value')

        if not saml_response:
            raise ExpectedGoogleException("Could not find SAML response")

        # Decode the SAML response
        try:
            decoded = base64.b64decode(saml_response)
        except Exception as e:
            raise ExpectedGoogleException("Failed to decode SAML response: {}".format(e))

        self.saml_response = saml_response
        return decoded

    def handle_captcha(self, sess, payload):
        """Handle CAPTCHA challenge"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the CAPTCHA image
        captcha_img = soup.find('img', {'id': 'captchaimg'})
        if not captcha_img:
            captcha_img = soup.find('img', {'alt': 'captcha'})

        if not captcha_img:
            raise ExpectedGoogleException("Could not find CAPTCHA image")

        captcha_url = captcha_img.get('src')
        if not captcha_url.startswith('http'):
            captcha_url = 'https://accounts.google.com' + captcha_url

        # Download the CAPTCHA image
        captcha_response = self.session.get(captcha_url)
        img = Image.open(io.BytesIO(captcha_response.content))

        # Save the CAPTCHA image for manual solving
        if self.save_failure:
            captcha_path = os.path.join(self.save_failure, 'captcha.png')
            img.save(captcha_path)

        # Ask user for CAPTCHA solution
        print("CAPTCHA image saved to: {}".format(captcha_path if self.save_failure else 'memory'))
        captcha_solution = input("Enter CAPTCHA solution: ")

        # Find the form
        form = soup.find('form', {'id': 'gaia_loginform'})
        if not form:
            form = soup.find('form')

        # Get form action
        action = form.get('action')
        if not action:
            action = sess.url

        # Build form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Add CAPTCHA solution
        data['captcha'] = captcha_solution
        data['captchaResponse'] = captcha_solution

        # Submit the form
        response = self.post(action, data=data)

        return response

    def handle_sk(self, sess):
        """Handle security key (U2F) authentication"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the challenge data
        challenge_script = soup.find('script', string=re.compile('challenge', re.I))
        if not challenge_script:
            raise ExpectedGoogleException("Could not find U2F challenge")

        # Extract challenge data
        challenge_text = challenge_script.string
        challenge_data = json.loads(challenge_text)

        # Find key handles
        key_handles = self.find_key_handles(None, json.dumps(challenge_data.get('challenge', [])))

        # Find app ID
        app_id = self.find_app_id(challenge_text)

        if not app_id:
            raise ExpectedGoogleException("Could not find app ID")

        # Check if U2F is available
        if 'u2f' not in dir():
            raise ExpectedGoogleException("U2F libraries not available")

        # Get the security key
        u2f_device = u2f.U2F(app_id)
        self.u2f_device = u2f_device

        # Sign with the first available key handle
        for key_handle in key_handles:
            try:
                self.key_handle = key_handle
                sign_response = u2f_device.sign(challenge_data.get('challenge', []), key_handle)
                break
            except Exception as e:
                logging.info("Failed to sign with key handle {}: {}".format(key_handle, e))
                continue
        else:
            raise ExpectedGoogleException("No valid key handle found")

        # Find the form and submit the response
        form = soup.find('form')
        action = form.get('action', sess.url)

        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Add the U2F response
        data['securityKeyResponse'] = json.dumps(sign_response)

        response = self.post(action, data=data)

        return response

    def handle_sms(self, sess):
        """Handle SMS verification"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the form
        form = soup.find('form')
        if not form:
            raise ExpectedGoogleException("Could not find SMS verification form")

        action = form.get('action', sess.url)

        # Get existing form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Ask for the SMS code
        sms_code = input("Enter the SMS code sent to your phone: ")
        data['smsCode'] = sms_code
        data['code'] = sms_code

        response = self.post(action, data=data)

        return response

    def handle_prompt(self, sess):
        """Handle Google prompt (notification on phone)"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Check for prompt code
        prompt_code = self.check_prompt_code(sess.text)
        if prompt_code:
            print("Prompt code: {}".format(prompt_code))

        # Find the form
        form = soup.find('form')
        if not form:
            raise ExpectedGoogleException("Could not find prompt form")

        action = form.get('action', sess.url)

        # Get existing form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # The user needs to approve on their phone
        print("Please approve the sign-in on your phone...")

        # Wait and poll for approval
        import time
        max_attempts = 30
        for attempt in range(max_attempts):
            time.sleep(2)
            response = self.session.get(sess.url)

            # Check if we're past the prompt
            if 'saml' in response.url.lower() or 'saml' in response.text.lower():
                return response

            # Check for additional steps
            extra_steps = self.check_extra_step(response)
            if not extra_steps or 'prompt' not in extra_steps:
                return response

        raise ExpectedGoogleException("Prompt approval timed out")

    @staticmethod
    def check_prompt_code(response):
        """
        Sometimes there is an additional numerical code on the response page that needs to be selected
        on the prompt from a list of multiple choice. Print it if it's there.
        """
        soup = BeautifulSoup(response, 'html.parser') if isinstance(response, str) else BeautifulSoup(response.text, 'html.parser')

        # Look for a numerical code in the page
        code_pattern = re.compile(r'(\d{6}|\d{8})')
        text = soup.get_text()

        match = code_pattern.search(text)
        if match:
            return match.group(1)

        # Look for specific elements that might contain the code
        code_elem = soup.find(class_=re.compile('prompt-code|verification-code|challenge-code', re.I))
        if code_elem:
            return code_elem.text.strip()

        return None

    def handle_totp(self, sess):
        """Handle TOTP (Google Authenticator) verification"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the form
        form = soup.find('form')
        if not form:
            raise ExpectedGoogleException("Could not find TOTP form")

        action = form.get('action', sess.url)

        # Get existing form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Ask for the TOTP code
        totp_code = input("Enter the Google Authenticator code: ")
        data['totpCode'] = totp_code
        data['code'] = totp_code

        response = self.post(action, data=data)

        return response

    def handle_dp(self, sess):
        """Handle device provisioning (Android/iOS)"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the form
        form = soup.find('form')
        if not form:
            raise ExpectedGoogleException("Could not find device provisioning form")

        action = form.get('action', sess.url)

        # Get existing form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Device provisioning typically just needs confirmation
        print("Setting up device verification...")

        response = self.post(action, data=data)

        return response

    def handle_iap(self, sess):
        """Handle Identity Aware Proxy (IAP)"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the form
        form = soup.find('form')
        if not form:
            raise ExpectedGoogleException("Could not find IAP form")

        action = form.get('action', sess.url)

        # Get existing form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        response = self.post(action, data=data)

        return response

    def handle_selectchallenge(self, sess):
        """Handle challenge selection when there are multiple auth methods"""
        soup = BeautifulSoup(sess.text, 'html.parser')

        # Find the select element
        select = soup.find('select', {'name': 'challenge'})
        if not select:
            select = soup.find('select', {'id': 'challenge'})

        if not select:
            raise ExpectedGoogleException("Could not find challenge selection")

        # Get available options
        options = select.find_all('option')
        print("Available authentication methods:")
        for i, option in enumerate(options):
            print("  {} - {}".format(i + 1, option.text.strip()))

        # Ask user to select
        choice = input("Select authentication method (number): ")
        try:
            choice_idx = int(choice) - 1
            if 0 <= choice_idx < len(options):
                selected_value = options[choice_idx].get('value')
            else:
                raise ValueError("Invalid choice")
        except ValueError:
            raise ExpectedGoogleException("Invalid selection")

        # Find the form
        form = soup.find('form')
        action = form.get('action', sess.url)

        # Get existing form data
        data = {}
        for input_elem in form.find_all('input'):
            name = input_elem.get('name')
            value = input_elem.get('value', '')
            if name:
                data[name] = value

        # Set the selected challenge
        data['challenge'] = selected_value

        response = self.post(action, data=data)

        return response
