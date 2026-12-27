<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\BuiltinRules;
use PHPUnit\Framework\TestCase;

/**
 * JWT, bearer token, API key, URL credential and secret assignment rules.
 *
 * Token-shaped fixtures are assembled at runtime so that secret scanners do not flag this file.
 */
final class TokenRulesTest extends TestCase
{
    private static function apply(string $rule, string $text): string
    {
        return BuiltinRules::byName($rule)->redact($text, static fn (string $match): string => '[X]');
    }

    private static function jwt(): string
    {
        $header = rtrim(strtr(base64_encode('{"alg":"HS256","typ":"JWT"}'), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"1234567890","name":"Jane"}'), '+/', '-_'), '=');

        return $header . '.' . $payload . '.' . str_repeat('s', 43);
    }

    public function testJwtIsRedacted(): void
    {
        $token = self::jwt();

        self::assertSame('token [X] received', self::apply(BuiltinRules::JWT, 'token ' . $token . ' received'));
        self::assertSame('{"jwt":"[X]"}', self::apply(BuiltinRules::JWT, '{"jwt":"' . $token . '"}'));
    }

    public function testUnsignedJwtIsRedacted(): void
    {
        $parts = explode('.', self::jwt());

        self::assertSame('[X]', self::apply(BuiltinRules::JWT, $parts[0] . '.' . $parts[1] . '.'));
    }

    public function testDottedWordsAreNotJwts(): void
    {
        foreach (['eyJ.eyJ.x', 'app.config.cache', 'eyJhbGciOi is a prefix'] as $text) {
            self::assertSame($text, self::apply(BuiltinRules::JWT, $text));
        }
    }

    public function testBearerAndBasicCredentialsKeepTheScheme(): void
    {
        $secret = str_repeat('Ab3', 10);

        self::assertSame('Authorization: Bearer [X]', self::apply(BuiltinRules::BEARER_TOKEN, 'Authorization: Bearer ' . $secret));
        $basic = base64_encode('user:pw-' . $secret);
        self::assertSame('authorization: basic [X]', self::apply(BuiltinRules::BEARER_TOKEN, 'authorization: basic ' . $basic));
        self::assertSame('Token [X]', self::apply(BuiltinRules::BEARER_TOKEN, 'Token ' . $secret));
    }

    public function testBearerProseIsLeftAlone(): void
    {
        foreach (['the bearer of bad news', 'Bearer token missing', 'Basic auth'] as $text) {
            self::assertSame($text, self::apply(BuiltinRules::BEARER_TOKEN, $text));
        }
    }

    public function testWellKnownApiKeysAreRedacted(): void
    {
        $keys = [
            'AK' . 'IA' . str_repeat('Q', 16),
            'gh' . 'p_' . str_repeat('a1', 18),
            'github' . '_pat_' . str_repeat('B', 30),
            'gl' . 'pat-' . str_repeat('c', 20),
            'sk' . '_live_' . str_repeat('d', 24),
            'xo' . 'xb-' . str_repeat('1', 12),
            'AI' . 'za' . str_repeat('e', 35),
            'sk' . '-proj-' . str_repeat('f', 40),
            'np' . 'm_' . str_repeat('g', 36),
        ];

        foreach ($keys as $key) {
            self::assertSame('key=<[X]>', self::apply(BuiltinRules::API_KEY, 'key=<' . $key . '>'), $key);
        }
    }

    public function testApiKeyLookAlikesAreLeftAlone(): void
    {
        $texts = [
            'sk-learn is a library',
            'AKIA' . 'short',
            'skip_live_events',
            'ghp_' . str_repeat('a', 10),
            'my_ghp_' . str_repeat('a', 36) . '_suffix',
        ];

        foreach ($texts as $text) {
            self::assertSame($text, self::apply(BuiltinRules::API_KEY, $text));
        }
    }

    public function testUrlCredentialsKeepUserAndHost(): void
    {
        self::assertSame(
            'connecting to mysql://app:[X]@db.example.com:3306/shop',
            self::apply(BuiltinRules::URL_CREDENTIALS, 'connecting to mysql://app:s3cr3t!@db.example.com:3306/shop'),
        );
        self::assertSame(
            'https://user:[X]@example.com/',
            self::apply(BuiltinRules::URL_CREDENTIALS, 'https://user:pa:ss@example.com/'),
        );
    }

    public function testUrlsWithoutCredentialsAreLeftAlone(): void
    {
        foreach (['https://example.com:8443/a@b', 'https://jane@example.com/', 'http://[2001:db8::1]:80/'] as $url) {
            self::assertSame($url, self::apply(BuiltinRules::URL_CREDENTIALS, $url));
        }
    }

    public function testSecretAssignmentsKeepTheName(): void
    {
        $cases = [
            'login failed password=hunter2 for user' => 'login failed password=[X] for user',
            'GET /cb?code=1&token=abc123&state=x' => 'GET /cb?code=1&token=[X]&state=x',
            '{"client_secret": "abc123", "id": 1}' => '{"client_secret": "[X]", "id": 1}',
            "api_key: 'xyz789'" => "api_key: '[X]'",
            'PASSWD = topsecret;' => 'PASSWD = [X];',
            'refresh-token=r1' => 'refresh-token=[X]',
        ];

        foreach ($cases as $input => $expected) {
            self::assertSame($expected, self::apply(BuiltinRules::SECRET_ASSIGNMENT, $input));
        }
    }

    public function testSecretWordsWithoutAssignmentAreLeftAlone(): void
    {
        $texts = [
            'Password reset email sent',
            'token expired',
            'the secret ingredient',
            'passwordless login enabled',
            'tokens=5',
        ];

        foreach ($texts as $text) {
            self::assertSame($text, self::apply(BuiltinRules::SECRET_ASSIGNMENT, $text));
        }
    }
}
