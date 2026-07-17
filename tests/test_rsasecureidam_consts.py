# File: test_rsasecureidam_consts.py
#
# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

import unittest

from rsasecureidam_consts import RSA_RUN_COMMAND, validate_token_serial


class ValidateTokenSerialTest(unittest.TestCase):
    def test_admin_password_is_not_a_command_argument(self):
        self.assertNotIn("-P", RSA_RUN_COMMAND)
        self.assertNotIn("{password}", RSA_RUN_COMMAND)

    def test_accepts_ascii_digits(self):
        self.assertEqual(validate_token_serial("000123456789"), "000123456789")

    def test_rejects_non_decimal_values(self):
        for value in ("", "123,1\nCTS,999,0", "１２３", 123):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "ASCII decimal digits"):
                validate_token_serial(value)
