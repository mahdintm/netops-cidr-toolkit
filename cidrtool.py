#!/usr/bin/env python3
"""Offline IPv4/IPv6 CIDR validation and lookup."""
from argparse import ArgumentParser
from ipaddress import ip_address, ip_network
from pathlib import Path
import sys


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
            prefixes.add(ip_network(value, strict=True))
        except ValueError as exc:
            raise ValueError(f'line {number}: {exc}') from exc
    return sorted(prefixes, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def matching_prefixes(prefixes, address):
    ip = ip_address(address)
    return [net for net in prefixes if net.version == ip.version and ip in net]


def read(path):
    return parse_prefixes(Path(path).read_text(encoding='utf-8'))


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    normalize = sub.add_parser('normalize', help='Validate, sort and deduplicate prefixes')
    normalize.add_argument('file')
    contains = sub.add_parser('contains', help='Find prefixes containing an IP address')
    contains.add_argument('file')
    contains.add_argument('address')
    args = parser.parse_args(argv)
    try:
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
