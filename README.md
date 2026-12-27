# monolog-pii-redactor

[![CI](https://github.com/thanhan92f1/monolog-pii-redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/monolog-pii-redactor/actions/workflows/ci.yml)

A [Monolog 3](https://github.com/Seldaek/monolog) processor that redacts personal data and secrets from log
records before they are written: emails, phone numbers, credit card numbers (Luhn-validated), IBANs, JWTs,
bearer tokens, API keys and passwords, in the message and recursively in `context` and `extra`. Works with
plain Monolog and ships an optional, auto-discovered Laravel 11/12 integration.

```php
$logger->warning('Card 4111 1111 1111 1111 declined for jane@example.com', [
    'request' => ['password' => 'hunter2', 'iban' => 'DE89 3704 0044 0532 0130 00'],
]);
// message: "Card [REDACTED] declined for [REDACTED]"
// context: ['request' => ['password' => '[REDACTED]', 'iban' => '[REDACTED]']]
```

## Why

Logs are copied, shipped to third parties and kept far longer than the data they mention, so personal data
and credentials that end up in them become a liability under GDPR-style rules and PCI DSS. The
[OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) lists
passwords, session IDs, access tokens, payment card data and other personal data as things to remove, mask
or hash before logging. In practice they still leak in through request dumps, exception context and
third-party payloads:

1. Laravel security write-ups keep warning about request data and tokens in log files
   ([example](https://larasec.substack.com/p/security-tip-dont-log-sensitive-data)), and
   "how do I stop passwords appearing in my logs" is a long-standing community question
   ([example](https://laracasts.com/discuss/replies/513676)).
2. Real products have shipped this bug: CVE-2024-29291 is a report of database credentials ending up in a
   Laravel log file ([advisory](https://dbugs.ptsecurity.com/vulnerability/PT-2024-3495)).

Existing packages such as [laravel-scrubber](https://packagist.org/packages/yorcreative/laravel-scrubber)
cover Laravel only. This library is a plain Monolog processor first, so the same rules work in Symfony,
Slim or any other Monolog 3 setup, and it validates candidates (Luhn, IBAN mod-97, issuer prefixes) to keep
false positives such as order numbers and timestamps out of the redaction.

## Requirements

PHP 8.2+ and Monolog 3. Laravel 11 or 12 for the optional integration.

## Installation

The package is not published on Packagist. Install it from GitHub with a VCS repository:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/thanhan92f1/monolog-pii-redactor" }
    ],
    "require": {
        "thanhan92f1/monolog-pii-redactor": "^0.1"
    }
}
```

Each [release](https://github.com/thanhan92f1/monolog-pii-redactor/releases) also has a dist zip built with
`composer archive` and a `SHA256SUMS` file.

## Usage with Monolog

```php
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use MonologPiiRedactor\RedactProcessor;

$handler = new StreamHandler('php://stderr');
$handler->pushProcessor(RedactProcessor::withDefaults());

$logger = new Logger('app', [$handler]);
```

Attach the processor to the **handler** rather than the logger. Logger processors run before handler
processors, so this way the redaction also covers data added by other processors (request IDs, user
context, web processor fields). If you attach it to the logger, push it first: Monolog runs the most
recently pushed logger processor first.

### Configuration

`RedactorFactory::fromArray()` takes the same array as the Laravel config file:

```php
use MonologPiiRedactor\RedactorFactory;
use MonologPiiRedactor\RedactProcessor;
use MonologPiiRedactor\Rule\BuiltinRules;

$redactor = RedactorFactory::fromArray([
    'rules' => [...BuiltinRules::DEFAULTS, BuiltinRules::IP_ADDRESS],
    'custom_patterns' => ['order_reference' => '/\bORD-\d{8}\b/'],
    'keys' => ['password', 'token', 'national_id'],
    'mask' => '[{rule}]',
    'rule_masks' => [
        'credit_card' => ['type' => 'keep_last', 'keep' => 4],
        'email' => ['type' => 'hmac', 'length' => 16, 'case_sensitive' => false],
    ],
    'hmac_key' => getenv('LOG_HMAC_KEY'),
    'limits' => ['max_depth' => 8, 'max_string_length' => 65536, 'max_items' => 1000],
]);

$processor = new RedactProcessor($redactor, redactMessage: true, redactContext: true, redactExtra: true);
```

A custom pattern replaces its whole match, or only the named group `secret` when the pattern has one
(for example `/\bpin=(?<secret>\d+)/`). Implement `MonologPiiRedactor\Rule\Rule` for anything a regex
cannot express and pass the instance in `rules`.

## Usage with Laravel

The service provider is auto-discovered. By default it adds the `RedactPii` tap to **every** channel in
`config/logging.php`, so after `composer require` all channels are redacted. Publish the config to change
that:

```sh
php artisan vendor:publish --tag=pii-redactor-config
```

```php
// config/pii-redactor.php
'channels' => ['*'],            // every channel (default)
'channels' => ['daily', 'slack'], // only these
'channels' => [],               // none: add the tap yourself
```

To be explicit, set `channels` to `[]` and add the tap per channel:

```php
// config/logging.php
'daily' => [
    'driver' => 'daily',
    'path' => storage_path('logs/laravel.log'),
    'tap' => [MonologPiiRedactor\Laravel\RedactPii::class],
],
```

The tap attaches the processor to each handler of the channel (falling back to the logger for handlers that
cannot take processors), and attaches it only once to handlers shared through a `stack` channel.
`PII_REDACTOR_ENABLED=false` turns it off. The `hmac` mask uses `PII_REDACTOR_HMAC_KEY`, or a key derived
from `APP_KEY` when that is not set.

## Rules

Value rules run in order on every string (and on integers of 8 digits or more, which can be card or phone
numbers):

| Name | Default | Matches |
| --- | --- | --- |
| `url_credentials` | yes | The password in `scheme://user:password@host` (scheme, user and host kept) |
| `jwt` | yes | JSON Web Tokens (`eyJ...` header and payload) |
| `bearer_token` | yes | Credentials after `Bearer`, `Basic` or `Token` (scheme kept) |
| `api_key` | yes | Self-identifying key formats: AWS access key IDs, GitHub, GitLab, Stripe, Slack, Google, `sk-` style, SendGrid, npm |
| `secret_assignment` | yes | Values in `password=...`, `?token=...`, `"client_secret": "..."` (name kept) |
| `credit_card` | yes | 13 to 19 digits, plain or grouped, with a known issuer prefix and a valid Luhn checksum |
| `iban` | yes | IBANs, compact or grouped, checked against the country length and the mod-97 checksum |
| `phone` | yes | International numbers with a leading `+` (8 to 15 digits, separators allowed) |
| `email` | yes | Email addresses |
| `ip_address` | no | IPv4 and IPv6 addresses (opt-in: `BuiltinRules::IP_ADDRESS`) |

Values under sensitive keys are masked whatever they contain. The default list
(`KeyMatcher::DEFAULT_KEYS`) includes `password`, `secret`, `token`, `api_key`, `authorization`, `cookie`,
`session`, `otp`, `cvv`, `card_number` and similar names. Keys are compared case-insensitively and ignoring
`-` and `_`, so `X-Api-Key`, `x_api_key` and `XApiKey` all match. Key patterns also catch suffixes such as
`db_password` or `stripe_secret`. Array keys are scanned too: an email used as an array key is redacted.

## Masks

| Mask | Spec | Example output |
| --- | --- | --- |
| Replace (default) | `'[REDACTED]'` or `['type' => 'replace', 'replacement' => '[{rule}]']` | `[REDACTED]`, `[email]` |
| Keep last N | `['type' => 'keep_last', 'keep' => 4]` | `**** **** **** 1111` |
| Partial email | `['type' => 'partial_email']` | `j***@example.com` |
| HMAC | `['type' => 'hmac', 'length' => 16]` | `[email:3f2a9c0d1b7e4a65]` |

The HMAC mask replaces a value with a truncated HMAC-SHA256, so the same customer can be followed across log
lines without the value being readable. It needs a secret key of at least 16 bytes. Keep that key out of the
logs and out of version control; anyone holding it can confirm guesses.

## Limits and failure behaviour

1. Strings longer than `max_string_length` bytes are truncated before scanning, with a
   `...[truncated N bytes]` suffix.
2. Arrays nested deeper than `max_depth` are replaced by `[REDACTED: maximum depth reached]`.
3. Items beyond `max_items` in one array are dropped; a `...` key says how many were removed.
4. If a rule cannot scan a string (for example a PCRE backtracking limit on hostile input), the whole string
   is replaced. The processor fails closed: nothing is logged unscanned.
5. Objects in context are converted to `[ClassName => data]` (via `JsonSerializable`, `__toString` or public
   properties) and redacted. Dates and enums are kept as they are.

## Limitations

1. Pattern-based redaction is a safety net, not a guarantee. Do not log secrets on purpose and rely on this to
   remove them. Free text such as names and street addresses is not detected.
2. Exceptions (`Throwable` objects in context) are passed through unchanged so Monolog's formatter can still
   render them. Their messages and stack trace arguments are not redacted.
3. Phone numbers are only detected in international format (leading `+`). National formats are too ambiguous;
   add a custom pattern for your country.
4. IP addresses are not redacted unless you enable the `ip_address` rule.
5. Redaction costs CPU on every record. The limits bound the worst case, but very chatty debug logging with
   large payloads will be slower.
6. Only Monolog 3 is supported (`LogRecord` objects), not Monolog 1 or 2.
7. The package is not published on Packagist; see Installation.

## Development

All checks run in GitHub Actions: PHPUnit on PHP 8.2 to 8.4 with Laravel 11 and 12, a lowest-dependencies
job, PHPStan level 8, PHP_CodeSniffer (PSR-12) and a gitleaks secret scan. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
