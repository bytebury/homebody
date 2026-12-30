# Security Policy

Security is a core priority for Homebody. If you discover a security vulnerability in `homebody-server`, `homebody` CLI, official plugins, or `homebody.cloud`, please report it privately so we can investigate and ship a fix before public disclosure.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities using one of these private channels:

1. **GitHub Private Vulnerability Reporting** (preferred): Go to the **Security** tab of `bytebury/homebody` and click **Report a vulnerability**.
2. **Email**: Send details to `support@homebody.cloud` with the subject line `[Security] <short summary>`.

Include as much of the following as you can:

- Affected component (`homebody-server`, `homebody` CLI, plugin, or `homebody.cloud`) and version or commit SHA
- Step-by-step reproduction instructions or a minimal proof of concept
- Potential impact (for example: auth bypass, IDOR, SSRF, command injection, or data exposure)

## Response Expectations

- We aim to acknowledge reports within **48 hours**.
- Confirmed vulnerabilities are prioritized for a fix and coordinated release.
- Please give us reasonable time to release a patch before disclosing details publicly.

## Supported Versions

Security fixes are released for the latest minor version of Homebody. Self-hosted users should keep their instance updated via **Node & Security** or the latest `ghcr.io/bytebury/homebody:latest` image.
