import unittest
from cidrtool import parse_prefixes, matching_prefixes


class PrefixTests(unittest.TestCase):
    def test_normalize(self):
        result = parse_prefixes('2001:db8::/32\n192.0.2.0/24\n192.0.2.0/24\n# comment\n')
        self.assertEqual(list(map(str, result)), ['192.0.2.0/24', '2001:db8::/32'])

    def test_host_bits(self):
        with self.assertRaisesRegex(ValueError, 'line 1'):
            parse_prefixes('192.0.2.1/24')

    def test_missing_prefix(self):
        with self.assertRaisesRegex(ValueError, 'CIDR prefix length'):
            parse_prefixes('192.0.2.1')

    def test_lookup(self):
        data = parse_prefixes('192.0.2.0/24\n2001:db8::/32')
        self.assertEqual(list(map(str, matching_prefixes(data, '192.0.2.42'))), ['192.0.2.0/24'])
        self.assertEqual(list(map(str, matching_prefixes(data, '2001:db8::1'))), ['2001:db8::/32'])
        self.assertEqual(matching_prefixes(data, '198.51.100.1'), [])

    def test_inline_comments(self):
        self.assertEqual(list(map(str, parse_prefixes('192.0.2.0/24 # sample'))), ['192.0.2.0/24'])
