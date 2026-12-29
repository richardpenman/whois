# coding=utf-8

import unittest

from whois import extract_domain


class TestExtractDomain(unittest.TestCase):
    def test_simple_ascii_domain(self):
        url = "google.com"
        domain = url
        self.assertEqual(domain, extract_domain(url))

    def test_ascii_with_schema_path_and_query(self):
        url = "https://www.google.com/search?q=why+is+domain+whois+such+a+mess"
        domain = "google.com"
        self.assertEqual(domain, extract_domain(url))

    def test_simple_unicode_domain(self):
        url = "http://нарояци.com/"
        domain = "нарояци.com"
        self.assertEqual(domain, extract_domain(url))

    def test_unicode_domain_and_tld(self):
        url = "http://россия.рф/"
        domain = "россия.рф"
        self.assertEqual(domain, extract_domain(url))

    def test_port_query_fragment_and_trailing_dot(self):
        self.assertEqual("google.com", extract_domain("http://www.google.com:8080/path"))
        self.assertEqual("google.co.uk", extract_domain("http://www.google.co.uk:443/"))
        self.assertEqual("google.com", extract_domain("google.com?x=1"))
        self.assertEqual("google.com", extract_domain("google.com#frag"))
        self.assertEqual("google.com", extract_domain("www.google.com."))
        self.assertEqual("google.com", extract_domain("https://user:pass@www.google.com/"))

    def test_ipv6(self):
        """Verify that ipv6 addresses work"""
        url = "2607:f8b0:4006:802::200e"
        domain = "1e100.net"
        # double extract_domain() so we avoid possibly changing hostnames like lga34s12-in-x0e.1e100.net
        self.assertEqual(domain, extract_domain(extract_domain(url)))

    def test_ipv4(self):
        """Verify that ipv4 addresses work"""
        url = "172.217.3.110"
        domain = "1e100.net"
        # double extract_domain() so we avoid possibly changing hostnames like lga34s18-in-f14.1e100.net
        self.assertEqual(domain, extract_domain(extract_domain(url)))

    def test_second_level_domain(self):
        """Verify that TLDs which only have second-level domains parse correctly"""
        url = "google.co.za"
        domain = url
        self.assertEqual(domain, extract_domain(url))

    def test_wildcard_suffixes(self):
        """Verify that rules such as *.np and !www.ck in the suffix list are used"""
        self.assertEqual("example.com.np", extract_domain("https://www.example.com.np/"))
        self.assertEqual("example.com.bd", extract_domain("example.com.bd"))
        self.assertEqual("www.ck", extract_domain("www.ck"))
        self.assertEqual("example.x.kawasaki.jp", extract_domain("www.example.x.kawasaki.jp"))
        self.assertEqual("city.kawasaki.jp", extract_domain("www.city.kawasaki.jp"))

    def test_protocol_relative_and_whitespace(self):
        self.assertEqual("google.com", extract_domain("//www.google.com/path"))
        self.assertEqual("google.com", extract_domain("  www.google.com  "))

    def test_bytes_input(self):
        self.assertEqual("google.com", extract_domain(b"www.google.com"))
        self.assertEqual("google.com", extract_domain(b"http://www.google.com/path"))

    def test_url_in_query_does_not_replace_host(self):
        self.assertEqual("google.com", extract_domain("https://www.google.com/redirect?url=https://example.com"))

    def test_url_in_path_or_fragment_does_not_replace_host(self):
        self.assertEqual("archive.org", extract_domain("https://web.archive.org/web/https://example.com/"))
        self.assertEqual("google.com", extract_domain("https://google.com/#https://example.com"))

    def test_nested_schemes(self):
        self.assertEqual("google.com", extract_domain("view-source:https://www.google.com/"))
        self.assertEqual("google.com", extract_domain("jdbc:postgresql://db.google.com:5432/x"))
        self.assertEqual("google.com", extract_domain("http://http://google.com"))
