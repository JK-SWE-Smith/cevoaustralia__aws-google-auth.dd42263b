#!/usr/bin/env python

from __future__ import print_function

import getpass
import os
import sys
from collections import OrderedDict

from six.moves import input
from tabulate import tabulate


class Util:

    @staticmethod
    def get_input(prompt):
        """TODO: Implement this function"""
        return input(prompt)

    @staticmethod
    def pick_a_role(roles, aliases=None, account=None):
        """TODO: Implement this function"""
        if not roles:
            return None
        
        # Build the table data
        table_data = []
        role_list = []
        
        if isinstance(roles, dict):
            role_list = list(roles.keys())
        else:
            role_list = list(roles)
        
        for idx, role in enumerate(role_list, 1):
            row = [idx]
            if aliases and role in aliases:
                row.append(aliases[role])
            else:
                row.append(role)
            table_data.append(row)
        
        headers = ["#", "Role"]
        print(tabulate(table_data, headers=headers, tablefmt="grid"))
        
        # Get user selection
        while True:
            try:
                selection = input("Select a role number: ")
                selection_idx = int(selection) - 1
                if 0 <= selection_idx < len(role_list):
                    selected_role = role_list[selection_idx]
                    if isinstance(roles, dict):
                        return roles[selected_role]
                    return selected_role
            except (ValueError, IndexError):
                pass
            print("Invalid selection. Please try again.")

    @staticmethod
    def touch(file_name, mode=384):
        """TODO: Implement this function"""
        with open(file_name, 'a'):
            os.utime(file_name, None)
        os.chmod(file_name, mode)

    @staticmethod
    def coalesce(*args):
        """TODO: Implement this function"""
        for arg in args:
            if arg is not None:
                return arg
        return None

    @staticmethod
    def unicode_to_string_if_needed(object):
        """TODO: Implement this function"""
        if sys.version_info[0] >= 3:
            # Python 3: strings are unicode by default
            if isinstance(object, str):
                return object
            return str(object)
        else:
            # Python 2: convert unicode to string
            if isinstance(object, unicode):
                return object.encode('utf-8')
            return object

    @staticmethod
    def get_password(prompt):
        """TODO: Implement this function"""
        return getpass.getpass(prompt)
