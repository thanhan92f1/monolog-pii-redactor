# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/monolog-pii-redactor/security/advisories/new)
("Security" tab, then "Report a vulnerability"). Include the library version, PHP/Monolog/Laravel versions,
a description of the impact and a minimal reproduction (with fake data only, please).

In scope, among others:

1. input that makes a built-in rule leak data it is documented to redact,
2. input that makes redaction pathologically slow (regular expression backtracking),
3. configurations where the Laravel integration silently does not attach.

Missed formats that a rule never claimed to support (for example national phone formats) are feature
requests, not vulnerabilities; please open a normal issue for them.
