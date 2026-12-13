# Security Policy

We take security very seriously and continuously review security vulnerabilities within the code, aiming to provide fixes in a timely manner.

## Supported Versions

Security fixes are applied to the current `master` branch of `NTSServer` and tested against the pinned stack in [NTSServerCLI](https://github.com/OpenChargingCloud/NTSServerCLI).

## Reporting Security Vulnerabilities

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using one of the following channels:

- **GitHub Private Vulnerability Reporting:** [Report a vulnerability](https://github.com/OpenChargingCloud/NTSServer/security/advisories/new)
- **Email:** github@graphdefined.com

Please include a clear description of the issue, steps to reproduce (or a proof of concept), and the affected component or protocol (e.g. NTS-KE over TLS 1.3 or SSH, NTPv4/NTPv5, NTP over TLS or SSH, cookie master keys, response signing keys, upstream clock discipline, SSH client confinement, JSON API, or web interface) so we can investigate and coordinate a fix before public disclosure.
