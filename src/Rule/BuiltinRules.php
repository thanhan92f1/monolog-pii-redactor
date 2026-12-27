<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Rule;

use Closure;
use InvalidArgumentException;

/**
 * Factory for the built-in rules.
 *
 * The default set is applied in this order: credentials in URLs, JWTs, bearer/basic tokens, well-known API
 * keys, "password=..." style assignments, payment cards, IBANs, international phone numbers, emails.
 * IP addresses are available but not enabled by default because version strings look like IPv4 addresses.
 */
final class BuiltinRules
{
    public const URL_CREDENTIALS = 'url_credentials';
    public const JWT = 'jwt';
    public const BEARER_TOKEN = 'bearer_token';
    public const API_KEY = 'api_key';
    public const SECRET_ASSIGNMENT = 'secret_assignment';
    public const CREDIT_CARD = 'credit_card';
    public const IBAN = 'iban';
    public const PHONE = 'phone';
    public const EMAIL = 'email';
    public const IP_ADDRESS = 'ip_address';

    /**
     * Rules enabled when no explicit list is configured, in application order.
     */
    public const DEFAULTS = [
        self::URL_CREDENTIALS,
        self::JWT,
        self::BEARER_TOKEN,
        self::API_KEY,
        self::SECRET_ASSIGNMENT,
        self::CREDIT_CARD,
        self::IBAN,
        self::PHONE,
        self::EMAIL,
    ];

    /**
     * Every built-in rule name.
     */
    public const ALL = [...self::DEFAULTS, self::IP_ADDRESS];

    /**
     * Build the default rule set.
     *
     * @return list<Rule>
     */
    public static function defaults(): array
    {
        return array_map(self::byName(...), self::DEFAULTS);
    }

    /**
     * Build a built-in rule by name.
     *
     * @throws InvalidArgumentException For unknown names.
     */
    public static function byName(string $name): Rule
    {
        return match ($name) {
            self::URL_CREDENTIALS => self::urlCredentials(),
            self::JWT => self::jwt(),
            self::BEARER_TOKEN => self::bearerToken(),
            self::API_KEY => self::apiKey(),
            self::SECRET_ASSIGNMENT => self::secretAssignment(),
            self::CREDIT_CARD => self::creditCard(),
            self::IBAN => self::iban(),
            self::PHONE => self::phone(),
            self::EMAIL => self::email(),
            self::IP_ADDRESS => self::ipAddress(),
            default => throw new InvalidArgumentException(sprintf(
                'Unknown built-in rule "%s". Known rules: %s.',
                $name,
                implode(', ', self::ALL),
            )),
        };
    }

    /**
     * Email addresses.
     */
    public static function email(): Rule
    {
        return new PatternRule(
            self::EMAIL,
            '/(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+'
            . '[A-Za-z]{2,24}(?![A-Za-z0-9\-])/',
            null,
            '@',
        );
    }

    /**
     * Payment card numbers (13 to 19 digits, optionally grouped with spaces or dashes), accepted only with
     * a known issuer prefix and a valid Luhn checksum.
     */
    public static function creditCard(): Rule
    {
        return new PatternRule(
            self::CREDIT_CARD,
            '/(?<![0-9A-Za-z])\d(?:[ \-]?\d){12,18}(?![0-9A-Za-z])/',
            Closure::fromCallable([Validators::class, 'creditCard']),
        );
    }

    /**
     * IBANs, compact or printed in groups of four, verified by country length and mod-97 checksum.
     */
    public static function iban(): Rule
    {
        return new PatternRule(
            self::IBAN,
            '/(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])/',
            Closure::fromCallable([Validators::class, 'iban']),
        );
    }

    /**
     * JSON Web Tokens (header and payload are base64url JSON, so both start with "eyJ").
     */
    public static function jwt(): Rule
    {
        return new PatternRule(
            self::JWT,
            '/(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*/',
            null,
            'eyJ',
        );
    }

    /**
     * Credentials after an HTTP authentication scheme: "Bearer xyz", "Basic dXNlcjpwYXNz", "Token xyz".
     * The scheme is kept.
     */
    public static function bearerToken(): Rule
    {
        return new PatternRule(
            self::BEARER_TOKEN,
            '/\b(?:Bearer|Basic|Token)\s+(?<secret>[A-Za-z0-9\-._~+\/]{8,}=*)/i',
        );
    }

    /**
     * Well-known, self-identifying API key formats: AWS access key IDs, GitHub and GitLab tokens, Stripe
     * keys, Slack tokens, Google API keys, OpenAI/Anthropic style "sk-" keys, SendGrid and npm tokens.
     */
    public static function apiKey(): Rule
    {
        $formats = [
            '(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}',
            'gh[pousr]_[A-Za-z0-9]{36,255}',
            'github_pat_[A-Za-z0-9_]{22,255}',
            'glpat-[A-Za-z0-9_\-]{20,}',
            '(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}',
            'xox[abposr]-[A-Za-z0-9\-]{10,}',
            'AIza[0-9A-Za-z_\-]{35}',
            'sk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_\-]{20,}',
            'sk-[A-Za-z0-9]{32,}',
            'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}',
            'npm_[A-Za-z0-9]{36}',
        ];

        return new PatternRule(
            self::API_KEY,
            '/(?<![A-Za-z0-9_\-])(?:' . implode('|', $formats) . ')(?![A-Za-z0-9_\-])/',
        );
    }

    /**
     * Values assigned to secret-looking names in free text, query strings and JSON:
     * "password=hunter2", "?token=abc&x=1", '"client_secret": "abc"'. The name is kept.
     */
    public static function secretAssignment(): Rule
    {
        return new PatternRule(
            self::SECRET_ASSIGNMENT,
            '/\b(?:password|passwd|pwd|secret|client[_\-]?secret|token|access[_\-]?token|refresh[_\-]?token'
            . '|api[_\-]?key|private[_\-]?key)\b["\']?\s*[:=]\s*["\']?(?<secret>[^\s"\'&,;}]+)/i',
        );
    }

    /**
     * Passwords embedded in URLs: "mysql://user:secret@db.example.com". Scheme, user and host are kept.
     */
    public static function urlCredentials(): Rule
    {
        return new PatternRule(
            self::URL_CREDENTIALS,
            '#\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:(?<secret>[^\s@/]+)@#i',
            null,
            '://',
        );
    }

    /**
     * International phone numbers written with a leading "+" (E.164 style, separators allowed).
     * National formats are too ambiguous to detect reliably; add a custom pattern for your country.
     */
    public static function phone(): Rule
    {
        return new PatternRule(
            self::PHONE,
            '/(?<![\w+])\+\(?\d(?:[ .\-]?\(?\d\)?){7,14}(?![\w])/',
            Closure::fromCallable([Validators::class, 'phone']),
            '+',
        );
    }

    /**
     * IPv4 and IPv6 addresses (opt-in).
     */
    public static function ipAddress(): Rule
    {
        $octet = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)';
        $ipv4 = '(?<![\d.])(?:' . $octet . '\.){3}' . $octet . '(?![\d.])';
        $ipv6 = '(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])';

        return new PatternRule(
            self::IP_ADDRESS,
            '/' . $ipv4 . '|' . $ipv6 . '/',
            static function (string $candidate): bool {
                return str_contains($candidate, ':') ? Validators::ipv6($candidate) : true;
            },
        );
    }
}
