# monolog-pii-redactor

A [Monolog 3](https://github.com/Seldaek/monolog) processor that redacts personal data and secrets from log
records before they are written: emails, phone numbers, credit card numbers (Luhn-validated), IBANs, JWTs,
bearer tokens, API keys and passwords, in the message and recursively in `context` and `extra`. Works with
plain Monolog and ships an optional, auto-discovered Laravel integration.

> Status: under active development, not released yet.

## Why

Logs are copied, shipped and retained far longer than the data they mention, so personal data and
credentials that end up in them become a liability under GDPR-style rules and PCI DSS. The
[OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) lists
passwords, session IDs, access tokens, payment card data and other personal data as things that should be
removed, masked or hashed before logging. In practice they still leak in through request dumps, exception
context and third-party payloads.

## License

MIT. See [LICENSE](LICENSE).
