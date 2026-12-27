<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Rule;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * Regular-expression based rule.
 *
 * If the pattern has a named group "secret", only that group is masked and the rest of the match (for
 * example "Bearer " or "password=") is kept. An optional validator can reject candidate matches, which is
 * how card numbers are Luhn-checked and IBANs are checksum-verified.
 */
final class PatternRule implements Rule
{
    /**
     * @param non-empty-string            $name      Rule name.
     * @param non-empty-string            $pattern   PCRE pattern including delimiters.
     * @param (Closure(string): bool)|null $validator Receives the fragment that would be masked.
     * @param string|null                 $hint      Case-insensitive substring that must occur in the text for
     *                                               the pattern to run at all (cheap pre-filter).
     *
     * @throws InvalidArgumentException When the pattern does not compile.
     */
    public function __construct(
        private readonly string $name,
        private readonly string $pattern,
        private readonly ?Closure $validator = null,
        private readonly ?string $hint = null,
    ) {
        set_error_handler(static fn (): bool => true);
        try {
            $valid = preg_match($pattern, '') !== false;
        } finally {
            restore_error_handler();
        }

        if (!$valid) {
            throw new InvalidArgumentException(sprintf('Rule "%s" has an invalid pattern: %s', $name, $pattern));
        }
    }

    public function name(): string
    {
        return $this->name;
    }

    public function pattern(): string
    {
        return $this->pattern;
    }

    public function redact(string $text, callable $mask): string
    {
        if ($text === '' || ($this->hint !== null && stripos($text, $this->hint) === false)) {
            return $text;
        }

        $result = preg_replace_callback(
            $this->pattern,
            function (array $match) use ($mask): string {
                // PHPStan does not model PREG_OFFSET_CAPTURE for callbacks: each group is [text, offset].
                /** @var array<int|string, array{0: string, 1: int}> $match */
                [$full, $fullOffset] = $match[0]; // @phpstan-ignore varTag.nativeType|string, array{0: string, 1: int}> $match */
                [$full, $fullOffset] = $match[0];

                if (isset($match['secret']) && $match['secret'][1] >= 0 && $match['secret'][0] !== '') {
                    [$secret, $secretOffset] = $match['secret'];
                    $start = $secretOffset - $fullOffset;

                    if ($this->validator !== null && !($this->validator)($secret)) {
                        return $full;
                    }

                    return substr($full, 0, $start) . $mask($secret) . substr($full, $start + strlen($secret));
                }

                if ($this->validator !== null && !($this->validator)($full)) {
                    return $full;
                }

                return $mask($full);
            },
            $text,
            -1,
            $count,
            PREG_OFFSET_CAPTURE,
        );

        if ($result === null) {
            throw new RuntimeException(sprintf(
                'Rule "%s" failed to scan the text: %s',
                $this->name,
                preg_last_error_msg(),
            ));
        }

        return $result;
    }
}
