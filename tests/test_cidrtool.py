import unittest
from cidrtool import parse_prefixes, matching_prefixes, compare_prefixes, main
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import json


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

    def test_reject_scoped_networks(self):
        for prefix in ('fe80::%eth0/64', 'fe80::1%eth0/128', 'fe80::%eth1/64'):
            with self.subTest(prefix=prefix):
                with self.assertRaisesRegex(ValueError, 'line 2: IPv6 zone identifiers'):
                    parse_prefixes('# comment\n' + prefix)

    def test_unscoped_ipv6_network(self):
        self.assertEqual(list(map(str, parse_prefixes('fe80::/64\nfe80::1/128'))),
                         ['fe80::/64', 'fe80::1/128'])

    def test_lookup(self):
        data = parse_prefixes('192.0.2.0/24\n2001:db8::/32')
        self.assertEqual(list(map(str, matching_prefixes(data, '192.0.2.42'))), ['192.0.2.0/24'])
        self.assertEqual(list(map(str, matching_prefixes(data, '2001:db8::1'))), ['2001:db8::/32'])
        self.assertEqual(matching_prefixes(data, '198.51.100.1'), [])

    def test_inline_comments(self):
        self.assertEqual(list(map(str, parse_prefixes('192.0.2.0/24 # sample'))), ['192.0.2.0/24'])

class CompareTests(unittest.TestCase):
    def test_compare_dual_stack(self):
        before = parse_prefixes('192.0.2.0/24\n198.51.100.0/24\n2001:db8::/32')
        after = parse_prefixes('203.0.113.0/24\n192.0.2.0/24\n2001:db8:1::/48')
        self.assertEqual(compare_prefixes(before, after), {
            'added': ['203.0.113.0/24', '2001:db8:1::/48'],
            'removed': ['198.51.100.0/24', '2001:db8::/32'],
            'unchanged_count': 1})
    def test_no_changes(self):
        before = parse_prefixes('2001:db8::/32\n192.0.2.0/24')
        after = parse_prefixes('192.0.2.0/24\n2001:db8::/32\n192.0.2.0/24')
        self.assertEqual(compare_prefixes(before, after), {'added': [], 'removed': [], 'unchanged_count': 2})
    def test_cli_and_invalid_file(self):
        with TemporaryDirectory() as d:
            before, after = Path(d)/'before', Path(d)/'after'
            before.write_text('192.0.2.0/24')
            after.write_text('203.0.113.0/24')
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(main(['compare', str(before), str(after)]), 0)
            self.assertEqual(json.loads(out.getvalue())['added'], ['203.0.113.0/24'])
            after.write_text('invalid')
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(main(['compare', str(before), str(after)]), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertIn('line 1', err.getvalue())


class FileEncodingTests(unittest.TestCase):
    def test_normalize_utf8_bom(self):
        with TemporaryDirectory() as d:
            path = Path(d) / 'prefixes.cidr'
            for first_line in ('', '# Windows export\n'):
                with self.subTest(first_line=first_line):
                    path.write_text(first_line + '192.0.2.0/24\n2001:db8::/32\n',
                                    encoding='utf-8-sig')
                    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(['normalize', str(path)]), 0)
                    self.assertEqual(out.getvalue(), '192.0.2.0/24\n2001:db8::/32\n')
                    self.assertEqual(err.getvalue(), '')

    def test_compare_bom_and_plain_utf8(self):
        with TemporaryDirectory() as d:
            before, after = Path(d) / 'before', Path(d) / 'after'
            before.write_text('192.0.2.0/24\n2001:db8::/32\n', encoding='utf-8')
            after.write_text('192.0.2.0/24\n2001:db8::/32\n', encoding='utf-8-sig')
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(main(['compare', str(before), str(after)]), 0)
            self.assertEqual(json.loads(out.getvalue()),
                             {'added': [], 'removed': [], 'unchanged_count': 2})
            self.assertEqual(err.getvalue(), '')

    def test_bom_does_not_hide_invalid_prefix(self):
        with TemporaryDirectory() as d:
            path = Path(d) / 'prefixes.cidr'
            path.write_text('# comment\n192.0.2.1/24\n', encoding='utf-8-sig')
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(main(['normalize', str(path)]), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertIn('line 2:', err.getvalue())

class ContainsCLITests(unittest.TestCase):
    def test_overlapping_prefixes_and_address_family_boundaries(self):
        with TemporaryDirectory() as d:
            path = Path(d) / 'prefixes.cidr'
            path.write_text(
                '0.0.0.0/0\n192.0.2.0/24\n192.0.2.255/32\n'
                '::/0\n2001:db8::/32\n2001:db8::1/128\n',
                encoding='utf-8')
            cases = (
                ('192.0.2.255', '0.0.0.0/0\n192.0.2.0/24\n192.0.2.255/32\n'),
                ('2001:db8::1', '::/0\n2001:db8::/32\n2001:db8::1/128\n'),
                ('::ffff:192.0.2.255', '::/0\n'),
            )
            for address, expected in cases:
                with self.subTest(address=address):
                    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(['contains', str(path), address]), 0)
                    self.assertEqual(out.getvalue(), expected)
                    self.assertEqual(err.getvalue(), '')

    def test_no_match_is_success_with_empty_output(self):
        with TemporaryDirectory() as d:
            path = Path(d) / 'prefixes.cidr'
            path.write_text('192.0.2.0/24\n2001:db8::/32\n', encoding='utf-8')
            for address in ('198.51.100.1', '2001:db9::1'):
                with self.subTest(address=address):
                    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(['contains', str(path), address]), 0)
                    self.assertEqual(out.getvalue(), '')
                    self.assertEqual(err.getvalue(), '')

    def test_invalid_address_and_missing_file_are_errors(self):
        with TemporaryDirectory() as d:
            path = Path(d) / 'prefixes.cidr'
            path.write_text('192.0.2.0/24\n', encoding='utf-8')
            cases = ((path, 'not-an-ip'), (Path(d) / 'missing.cidr', '192.0.2.1'))
            for source, address in cases:
                with self.subTest(address=address, source=source):
                    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(['contains', str(source), address]), 2)
                    self.assertEqual(out.getvalue(), '')
                    self.assertIn('Error:', err.getvalue())
