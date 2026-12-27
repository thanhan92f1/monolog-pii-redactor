<?php

declare(strict_types=1);

namespace MonologPiiRedactor;

use InvalidArgumentException;

/**
 * Decides whether an array key names a sensitive value (password, token, authorization header, ...).
 *
 * Keys are compared after normalisation (lower case, only letters and digits), so "Api-Key", "api_key" and
 * "apiKey" all match "apikey". Patterns are matched against the original key.
 */
final class KeyMatcher
{
    /**
     * Keys redacted by default.
     */
    public const DEFAULT_KEYS = [
        'password', 'passwd', 'pwd', 'pass', 'passphrase', 'password_confirmation', 'current_password',
        'new_password', 'secret', 'client_secret', 'token', 'access_token', 'refresh_token', 'id_token',
        'auth_token', 'api_key', 'apikey', 'x_api_key', 'authorization', 'proxy_authorization', 'cookie',
        'set_cookie', 'private_key', 'session', 'session_id', 'sessid', 'phpsessid', 'csrf_token', 'xsrf_token',
        'otp', 'pin', 'cvv', 'cvc', 'card_number', 'credit_card', 'ssn',
    ];

    /**
     * Patterns redacted by default: anything ending in password, secret, token or key-like suffixes.
     */
    public const DEFAULT_PATTERNS = [
        '/(?:password|passwd|secret|token|api[_\-]?key|private[_\-]?key|credentials?)$/i',
    ];

    private const CACHE_LIMIT = 1024;

    /** @var array<string, true> */
    private readonly array $keys;

    /** @var array<string, bool> */
    private array $cache = [];

    /**
     * @param list<string> $keys     Exact key names (normalised before comparison).
     * @param list<string> $patterns PCRE patterns matched against the original key.
     *
     * @throws InvalidArgumentException When a pattern does not compile.
     */
    public function __construct(array $keys = self::DEFAULT_KEYS, private readonly array $patterns = self::DEFAULT_PATTERNS)
    {
        $normalised = [];
        foreach ($keys as $key) {
            $normalised[self::normalise($key)] = true;
        }
        unset($normalised['']);
        $this->keys = $normalised;

        foreach ($patterns as $pattern) {
            set_error_handler(static fn (): bool => true);
            try {
                $valid = preg_match($pattern, '') !== false;
            } finally {
                restore_error_handler();
            }
            if (!$valid) {
                throw new InvalidArgumentException(sprintf('Invalid key pattern: %s', $pattern));
            }
        }
    }

    /**
     * A matcher that never matches.
     */
    public static function none(): self
    {
        return new self([], []);
    }

    public static function normalise(string $key): string
    {
        return strtolower((string) preg_replace('/[^A-Za-z0-9]/', '', $key));
    }

    public function matches(string $key): bool
    {
        if (isset($this->cache[$key])) {
            return $this->cache[$key];
        }

        $result = isset($this->keys[self::normalise($key)]);
        if (!$result) {
            foreach ($this->patterns as $pattern) {
                if (preg_match($pattern, $key) === 1) {
                    $result = true;
                    break;
                }
            }
        }

        if (count($this->cache) >= self::CACHE_LIMIT) {
            $this->cache = [];
        }

        return $this->cache[$key] = $result;
    }
}
