# Contributing

Thanks for helping out!

1. Open an issue before large changes so the approach can be agreed on.
2. Every new rule needs tests for what it must redact **and** for look-alikes it must leave alone
   (order numbers, timestamps, version strings, ...). False positives make logs useless.
3. Use obviously fake data in tests and docs. Build token-shaped fixtures at runtime (for example
   `'ghp_' . str_repeat('a', 36)`) so secret scanners and push protection do not flag them.

## Development

```bash
composer install
composer lint      # PHP_CodeSniffer, PSR-12
composer analyse   # PHPStan level 8
composer test      # PHPUnit (unit + Laravel tests via Orchestra Testbench)
```

CI runs the test suite on PHP 8.2, 8.3 and 8.4 against Laravel 11 and 12, plus a lowest-dependencies job.

## Commit messages

Imperative mood ("Add IBAN rule"), with the reasoning in the body when it is not obvious.
