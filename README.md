# Recon Pilot 🔍

[![CI](https://github.com/joshuajamerson12-cyber/recon-pilot/actions/workflows/ci.yml/badge.svg)](https://github.com/joshuajamerson12-cyber/recon-pilot/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Automated reconnaissance toolkit for security professionals.**

Port scanning, subdomain enumeration, and HTTP header analysis from a single CLI.

## Install

```bash
pip install recon-pilot
```

## Usage

```bash
# Scan ports on a host
recon-pilot scan example.com

# Analyze HTTP headers
recon-pilot headers example.com

# Enumerate subdomains
recon-pilot subdomains example.com
```

## Features

- **Port Scanner** — concurrent scanning of 24 common ports with service detection
- **Header Analysis** — detect server tech, missing security headers
- **Subdomain Enumeration** — wordlist-based DNS brute-forcing
- **Rich output** — colored tables and formatted reports
- **Fast** — threaded scanning with configurable concurrency

## For Authorized Testing Only

This tool is designed for **authorized security testing** and educational purposes. Always obtain written permission before scanning systems you do not own.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). PRs welcome!

## License

MIT
