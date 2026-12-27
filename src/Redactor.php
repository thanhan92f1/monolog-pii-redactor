<?php

declare(strict_types=1);

namespace MonologPiiRedactor;

use DateTimeInterface;
use InvalidArgumentException;
use JsonSerializable;
use MonologPiiRedactor\Mask\Masker;
use MonologPiiRedactor\Mask\ReplaceMask;
use MonologPiiRedactor\Rule\BuiltinRules;
use MonologPiiRedactor\Rule\Rule;
use RuntimeException;
use Stringable;
use Throwable;
use UnitEnum;

/**
 * Applies value rules to strings and key-based redaction to (nested) arrays.
 *
 * Limits keep the cost bounded for huge or deeply nested payloads. Data beyond a limit is dropped and
 * replaced with a marker rather than passed through unscanned.
 */
final class Redactor
{
    /**
     * Mask name used for values under sensitive keys.
     */
    public const KEY_RULE = 'key';

    public const DEPTH_MARKER = '[REDACTED: maximum depth reached]';

    public const OVERFLOW_KEY = '...';

    private readonly Masker $defaultMask;

    /** @var array<string, Masker> */
    private readonly array $masks;

    /**
     * @param list<Rule>            $rules           Value rules, applied in order.
     * @param KeyMatcher            $keys            Sensitive key names.
     * @param Masker|null           $defaultMask     Mask used when no per-rule mask is configured.
     * @param array<string, Masker> $masks           Per-rule masks, keyed by rule name (or "key").
     * @param int                   $maxDepth        Nesting depth below which arrays are replaced by a marker.
     * @param int                   $maxStringLength Strings are truncated to this many bytes before scanning.
     * @param int                   $maxItems        Array items beyond this count are dropped.
     *
     * @throws InvalidArgumentException When a limit is not positive.
     */
    public function __construct(
        private readonly array $rules,
        private readonly KeyMatcher $keys,
        ?Masker $defaultMask = null,
        array $masks = [],
        private readonly int $maxDepth = 8,
        private readonly int $maxStringLength = 65536,
        private readonly int $maxItems = 1000,
    ) {
        if ($maxDepth < 1 || $maxStringLength < 1 || $maxItems < 1) {
            throw new InvalidArgumentException('Redaction limits must be positive integers.');
        }

        $this->defaultMask = $defaultMask ?? new ReplaceMask();
        $this->masks = $masks;
    }

    /**
     * Redactor with the default rules, default sensitive keys and "[REDACTED]" as mask.
     */
    public static function withDefaults(): self
    {
        return new self(BuiltinRules::defaults(), new KeyMatcher());
    }

    /**
     * Redact sensitive fragments in a string.
     */
    public function redactString(string $value): string
    {
        if ($value === '') {
            return $value;
        }

        $suffix = '';
        $length = strlen($value);
        if ($length > $this->maxStringLength) {
            $value = function_exists('mb_strcut')
                ? mb_strcut($value, 0, $this->maxStringLength, 'UTF-8')
                : substr($value, 0, $this->maxStringLength);
            $suffix = sprintf('...[truncated %d bytes]', $length - strlen($value));
        }

        foreach ($this->rules as $rule) {
            $name = $rule->name();
            $mask = $this->maskFor($name);

            try {
                $value = $rule->redact($value, static fn (string $match): string => $mask->mask($match, $name));
            } catch (RuntimeException) {
                // Fail closed: a string that cannot be scanned is not logged at all.
                return $this->defaultMask->mask($value, 'unscannable');
            }
        }

        return $value . $suffix;
    }

    /**
     * Redact an array recursively (keys, values and nested structures).
     *
     * @param array<array-key, mixed> $values
     *
     * @return array<array-key, mixed>
     */
    public function redactArray(array $values): array
    {
        $result = $this->walkArray($values, 0);

        return is_array($result) ? $result : [self::OVERFLOW_KEY => $result];
    }

    /**
     * Redact any value: strings, large integers, arrays and objects.
     */
    public function redact(mixed $value): mixed
    {
        return $this->walk($value, 0);
    }

    private function walk(mixed $value, int $depth): mixed
    {
        return match (true) {
            is_string($value) => $this->redactString($value),
            is_int($value) => $this->redactInt($value),
            is_array($value) => $this->walkArray($value, $depth),
            is_object($value) => $this->walkObject($value, $depth),
            default => $value,
        };
    }

    /**
     * Integers long enough to be card or phone numbers are scanned as strings; if a rule matches, the
     * masked string replaces the integer.
     */
    private function redactInt(int $value): int|string
    {
        if ($value > -10_000_000 && $value < 10_000_000) {
            return $value;
        }

        $string = (string) $value;
        $redacted = $this->redactString($string);

        return $redacted === $string ? $value : $redacted;
    }

    /**
     * @param array<array-key, mixed> $values
     *
     * @return array<array-key, mixed>|string
     */
    private function walkArray(array $values, int $depth): array|string
    {
        if ($depth >= $this->maxDepth) {
            return self::DEPTH_MARKER;
        }

        $result = [];
        $index = 0;
        $total = count($values);

        foreach ($values as $key => $value) {
            if ($index >= $this->maxItems) {
                $result[self::OVERFLOW_KEY] = sprintf('[%d more items removed]', $total - $this->maxItems);
                break;
            }
            $index++;

            if (is_string($key) && $this->keys->matches($key)) {
                $result[$key] = $this->maskKeyed($value);
                continue;
            }

            if (is_string($key)) {
                $redactedKey = $this->redactString($key);
                if ($redactedKey !== $key) {
                    $key = array_key_exists($redactedKey, $result) ? $redactedKey . '#' . $index : $redactedKey;
                }
            }

            $result[$key] = $this->walk($value, $depth + 1);
        }

        return $result;
    }

    private function walkObject(object $value, int $depth): mixed
    {
        if ($value instanceof DateTimeInterface || $value instanceof UnitEnum || $value instanceof Throwable) {
            return $value;
        }

        if ($depth >= $this->maxDepth) {
            return self::DEPTH_MARKER;
        }

        $class = $value::class;

        if ($value instanceof JsonSerializable) {
            return [$class => $this->walk($value->jsonSerialize(), $depth + 1)];
        }

        if ($value instanceof Stringable) {
            return [$class => $this->redactString((string) $value)];
        }

        return [$class => $this->walkArray(get_object_vars($value), $depth + 1)];
    }

    private function maskKeyed(mixed $value): mixed
    {
        if ($value === null || is_bool($value)) {
            return $value;
        }

        if (is_scalar($value)) {
            return $this->maskFor(self::KEY_RULE)->mask((string) $value, self::KEY_RULE);
        }

        if ($value instanceof Stringable) {
            return $this->maskFor(self::KEY_RULE)->mask((string) $value, self::KEY_RULE);
        }

        $mask = $this->maskFor(self::KEY_RULE);

        return $mask instanceof ReplaceMask ? $mask->mask('', self::KEY_RULE) : ReplaceMask::DEFAULT;
    }

    private function maskFor(string $rule): Masker
    {
        return $this->masks[$rule] ?? $this->defaultMask;
    }
}
