# coding=utf-8

import unittest
from unittest.mock import patch

from whois.whois import NICClient


class TestNICClient(unittest.TestCase):
    def setUp(self):
        self.client = NICClient()

    def test_choose_server(self):
        domain = "рнидс.срб"
        chosen = self.client.choose_server(domain)
        correct = "whois.rnids.rs"
        self.assertEqual(chosen, correct)

    def test_choose_server_id_and_hr(self):
        self.assertEqual(self.client.choose_server("example.id"), NICClient.PANDIHOST)
        self.assertEqual(self.client.choose_server("example.co.id"), NICClient.PANDIHOST)
        self.assertEqual(self.client.choose_server("example.hr"), NICClient.HR_HOST)

    def test_choose_server_tlds_ending_in_id_or_hr(self):
        """TLDs such as .madrid must not be sent to the .id or .hr registry"""
        for tld in ("bid", "madrid", "ruhr"):
            with patch.object(
                self.client, "findwhois_iana", return_value="whois.nic." + tld
            ) as iana:
                self.assertEqual(
                    self.client.choose_server("example." + tld), "whois.nic." + tld
                )
                iana.assert_called_once()
