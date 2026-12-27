# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `RedactProcessor` for Monolog 3: redacts the message, and recursively `context` and `extra`.
- Built-in rules: credentials in URLs, JWTs, bearer/basic tokens, well-known API key formats,
  `password=...` style assignments, payment cards (issuer prefix, grouping and Luhn check), IBANs (country
  length and mod-97 check), international phone numbers, emails, and opt-in IP addresses.
- Key-based redaction (password, token, authorization, cookie, secret, ...), case- and separator-insensitive,
  plus key patterns.
- Masks: fixed replacement with `{rule}` placeholder, keep last N characters, partial email, truncated
  HMAC-SHA256 for correlation.
- Depth, item count and string length limits; data beyond a limit is replaced, never passed through.
- Fail-closed behaviour when a rule cannot scan a string.
- `RedactorFactory::fromArray()` configuration format.
- Laravel 11/12 integration: auto-discovered service provider, publishable config, `RedactPii` logging tap,
  optional automatic attachment to all or selected channels, HMAC key derived from `APP_KEY`.

[Unreleased]: https://github.com/thanhan92f1/monolog-pii-redactor/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/monolog-pii-redactor/releases/tag/v0.1.0
