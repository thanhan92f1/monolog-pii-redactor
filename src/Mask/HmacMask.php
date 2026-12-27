<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Mask;

use InvalidArgumentException;

/**
 * Replaces the value with a truncated keyed hash so that the same value can be correlated across log lines
 * without being readable: "jane@example.com" becomes "[email:3f9a1c0b7d2e4a61]".
 *
 * Use a dedicated secret of at least 16 bytes and keep it out of the logs. Plain (unkeyed) hashes of
 * emails or phone numbers are trivially reversible by brute force, which is why only HMAC is offered.
 */
final class HmacMask implements Masker
{
    /**
     * @param string $key           Secret key, at least 16 bytes.
     * @param int    $length        Number of hex characters to keep (8 to 64).
     * @param string $format        Output format; "{rule}" and "{hash}" are substituted.
     * @param bool   $caseSensitive When false, values are lower-cased before hashing (useful for emails).
     */
    public function __construct(
        #[\SensitiveParameter]
        private readonly string $key,
        private readonly int $length = 16,
        private readonly string $format = '[{rule}:{hash}]',
        private readonly bool $caseSensitive = true,
    ) {
        if (strlen($key) < 16) {
            throw new InvalidArgumentException('The HMAC key must be at least 16 bytes long.');
        }
        if ($length < 8 || $length > 64) {
            throw new InvalidArgumentException('The HMAC output length must be between 8 and 64.');
        }
    }

    public function mask(string $value, string $rule): string
    {
        $input = $this->caseSensitive ? $value : strtolower($value);
        $hash = substr(hash_hmac('sha256', $input, $this->key), 0, $this->length);

        return str_replace(['{rule}', '{hash}'], [$rule, $hash], $this->format);
    }

    /**
     * @return array<string, int|string>
     */
    public function __debugInfo(): array
    {
        return ['length' => $this->length, 'format' => $this->format, 'key' => '[hidden]'];
    }
}
