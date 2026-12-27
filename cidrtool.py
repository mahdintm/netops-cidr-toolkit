#!/usr/bin/env python3
"""Offline IPv4/IPv6 CIDR validation and lookup."""
from argparse import ArgumentParser
from ipaddress import ip_address, ip_network
from pathlib import Path
import sys
import json


def parse_prefixes(text):
    """Parse strict network prefixes, ignoring blanks and # comments."""
    prefixes = set()
    for number, line in enumerate(text.splitlines(), 1):
        value = line.split('#', 1)[0].strip()
        if not value:
            continue
        try:
            if '/' not in value:
                raise ValueError('CIDR prefix length required')
            if '%' in value:
                raise ValueError('IPv6 zone identifiers are not allowed in CIDR prefixes')
            prefixes.add(ip_network(value, strict=True))
        except ValueError as exc:
            raise ValueError(f'line {number}: {exc}') from exc
    return sorted(prefixes, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def matching_prefixes(prefixes, address):
    ip = ip_address(address)
    return [net for net in prefixes if net.version == ip.version and ip in net]


def compare_prefixes(before, after):
    """Compare exact network prefixes, not equivalent address coverage."""
    before, after = set(before), set(after)
    key = lambda n: (n.version, int(n.network_address), n.prefixlen)
    return {
        'added': [str(n) for n in sorted(after - before, key=key)],
        'removed': [str(n) for n in sorted(before - after, key=key)],
        'unchanged_count': len(before & after),
    }


def read(path):
    return parse_prefixes(Path(path).read_text(encoding='utf-8-sig'))


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    normalize = sub.add_parser('normalize', help='Validate, sort and deduplicate prefixes')
    normalize.add_argument('file')
    contains = sub.add_parser('contains', help='Find prefixes containing an IP address')
    contains.add_argument('file')
    contains.add_argument('address')
    compare = sub.add_parser('compare', help='Compare two normalized CIDR lists')
    compare.add_argument('before')
    compare.add_argument('after')
    args = parser.parse_args(argv)
    try:
        if args.command == 'compare':
            print(json.dumps(compare_prefixes(read(args.before), read(args.after)), indent=2))
            return 0
        nets = read(args.file)
        if args.command == 'contains':
            nets = matching_prefixes(nets, args.address)
        for net in nets:
            print(net)
    except (OSError, ValueError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
