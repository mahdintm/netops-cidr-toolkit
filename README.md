# NetOps CIDR Toolkit

[![Tests](https://github.com/mahdintm/netops-cidr-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/mahdintm/netops-cidr-toolkit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python)
![IPv4 and IPv6](https://img.shields.io/badge/IPv4%20%2F%20IPv6-CIDR-089f94)

A small, offline network engineering lab for validating country IP datasets and practicing a real issue, branch, CI and pull request workflow. No dependencies, network scanning or production configuration changes.

## Usage

Requires Python 3.10+.

```bash
python3 cidrtool.py normalize examples/sample.cidr
python3 cidrtool.py contains examples/sample.cidr 192.0.2.42
python3 -m unittest discover -s tests -v
```

The parser accepts UTF-8 files with or without a leading byte order mark (BOM), one strict IPv4 or IPv6 CIDR per line. It ignores comments and blank lines, deduplicates entries and sorts them deterministically. Invalid entries produce a line-numbered error and exit code 2. IPv6 zone identifiers such as `%eth0` are rejected in CIDR files because they are local to an interface or host, not portable network prefixes.

The `contains` command prints all matching prefixes (including overlapping networks) in sorted order. A valid IP address with no matching prefix produces no output and still exits with code 0; exit code 2 indicates invalid input or a file error. In scripts, check both command success and whether its output is nonempty before treating an address as a match. IPv4 and IPv6 are matched only against prefixes of the same address family.

Use the commands on downloaded CIDR files from [NetAtlas](https://netatlas.negincloud.com/downloads) or [NetAtlas Country IP Lists](https://github.com/mahdintm/netatlas-country-ip-lists). Examples use documentation-only address ranges.

## Compare daily snapshots

```bash
python3 cidrtool.py compare old.cidr new.cidr
```

The result is JSON with added prefixes, removed prefixes and an unchanged count. Comparison is of exact CIDR sets: a /24 replaced by two /25s is reported as a removal and additions even though coverage is equivalent. This is a review aid, not a firewall deployment tool.

## Contributing

Create a feature branch for a concrete improvement, include tests and a clear PR description, then review the CI result before merging. Do not include production IPs, credentials or other sensitive information in issues or test fixtures.
