<?php

declare(strict_types=1);

namespace MonologPiiRedactor;

use InvalidArgumentException;
use MonologPiiRedactor\Mask\HmacMask;
use MonologPiiRedactor\Mask\KeepLastMask;
use MonologPiiRedactor\Mask\Masker;
use MonologPiiRedactor\Mask\PartialEmailMask;
use MonologPiiRedactor\Mask\ReplaceMask;
use MonologPiiRedactor\Rule\BuiltinRules;
use MonologPiiRedactor\Rule\PatternRule;
use MonologPiiRedactor\Rule\Rule;

/**
 * Builds a Redactor from a plain configuration array (the format of the Laravel config file).
 *
 * Recognised keys, all optional:
 *
 *   rules            list of built-in rule names and/or Rule instances (default: BuiltinRules::DEFAULTS)
 *   custom_patterns  array of name => PCRE pattern, applied after the built-in rules
 *   keys             list of sensitive key names (default: KeyMatcher::DEFAULT_KEYS)
 *   key_patterns     list of PCRE patterns for key names (default: KeyMatcher::DEFAULT_PATTERNS)
 *   mask             default mask: string replacement, mask spec array or Masker (default: "[REDACTED]")
 *   rule_masks       array of rule name (or "key") => mask
 *   hmac_key         secret used by "hmac" mask specs
 *   limits           ['max_depth' => 8, 'max_string_length' => 65536, 'max_items' => 1000]
 *
 * A mask spec is an array with a "type": "replace" (replacement), "keep_last" (keep, character),
 * "partial_email", or "hmac" (length, format, case_sensitive, key).
 */
final class RedactorFactory
{
    /**
     * @param array<string, mixed> $config
     *
     * @throws InvalidArgumentException On invalid configuration.
     */
    public static function fromArray(array $config): Redactor
    {
        $hmacKey = $config['hmac_key'] ?? null;
        if ($hmacKey !== null && !is_string($hmacKey)) {
            throw new InvalidArgumentException('"hmac_key" must be a string.');
        }

        $rules = self::rules($config['rules'] ?? BuiltinRules::DEFAULTS, $config['custom_patterns'] ?? []);

        $keys = new KeyMatcher(
            self::stringList($config['keys'] ?? KeyMatcher::DEFAULT_KEYS, 'keys'),
            self::stringList($config['key_patterns'] ?? KeyMatcher::DEFAULT_PATTERNS, 'key_patterns'),
        );

        $defaultMask = self::mask($config['mask'] ?? ReplaceMask::DEFAULT, $hmacKey);

        $ruleMasks = [];
        $configuredMasks = $config['rule_masks'] ?? [];
        if (!is_array($configuredMasks)) {
            throw new InvalidArgumentException('"rule_masks" must be an array of rule name => mask.');
        }
        foreach ($configuredMasks as $rule => $spec) {
            if (!is_string($rule)) {
                throw new InvalidArgumentException('"rule_masks" keys must be rule names.');
            }
            $ruleMasks[$rule] = self::mask($spec, $hmacKey);
        }

        $limits = $config['limits'] ?? [];
        if (!is_array($limits)) {
            throw new InvalidArgumentException('"limits" must be an array.');
        }

        return new Redactor(
            $rules,
            $keys,
            $defaultMask,
            $ruleMasks,
            self::int($limits['max_depth'] ?? 8, 'limits.max_depth'),
            self::int($limits['max_string_length'] ?? 65536, 'limits.max_string_length'),
            self::int($limits['max_items'] ?? 1000, 'limits.max_items'),
        );
    }

    /**
     * Build a mask from a string, spec array or Masker instance.
     *
     * @throws InvalidArgumentException On invalid specs.
     */
    public static function mask(mixed $spec, ?string $hmacKey = null): Masker
    {
        if ($spec instanceof Masker) {
            return $spec;
        }

        if (is_string($spec)) {
            return new ReplaceMask($spec);
        }

        if (!is_array($spec) || !isset($spec['type']) || !is_string($spec['type'])) {
            throw new InvalidArgumentException('A mask must be a string, a Masker or an array with a "type".');
        }

        return match ($spec['type']) {
            'replace' => new ReplaceMask(self::string($spec['replacement'] ?? ReplaceMask::DEFAULT, 'replacement')),
            'keep_last' => new KeepLastMask(
                self::int($spec['keep'] ?? 4, 'keep', 0),
                self::string($spec['character'] ?? '*', 'character'),
            ),
            'partial_email' => new PartialEmailMask(),
            'hmac' => new HmacMask(
                self::hmacKey($spec['key'] ?? $hmacKey),
                self::int($spec['length'] ?? 16, 'length'),
                self::string($spec['format'] ?? '[{rule}:{hash}]', 'format'),
                (bool) ($spec['case_sensitive'] ?? true),
            ),
            default => throw new InvalidArgumentException(sprintf(
                'Unknown mask type "%s". Use replace, keep_last, partial_email or hmac.',
                $spec['type'],
            )),
        };
    }

    /**
     * @return list<Rule>
     */
    private static function rules(mixed $configured, mixed $customPatterns): array
    {
        if (!is_array($configured)) {
            throw new InvalidArgumentException('"rules" must be a list of rule names or Rule instances.');
        }

        $rules = [];
        foreach ($configured as $rule) {
            if ($rule instanceof Rule) {
                $rules[] = $rule;
            } elseif (is_string($rule)) {
                $rules[] = BuiltinRules::byName($rule);
            } else {
                throw new InvalidArgumentException('"rules" must contain rule names or Rule instances.');
            }
        }

        if (!is_array($customPatterns)) {
            throw new InvalidArgumentException('"custom_patterns" must be an array of name => pattern.');
        }
        foreach ($customPatterns as $name => $pattern) {
            if (!is_string($name) || $name === '' || !is_string($pattern) || $pattern === '') {
                throw new InvalidArgumentException('"custom_patterns" must map non-empty names to patterns.');
            }
            $rules[] = new PatternRule($name, $pattern);
        }

        return $rules;
    }

    /**
     * @return list<string>
     */
    private static function stringList(mixed $value, string $name): array
    {
        if (!is_array($value)) {
            throw new InvalidArgumentException(sprintf('"%s" must be a list of strings.', $name));
        }

        $result = [];
        foreach ($value as $item) {
            if (!is_string($item)) {
                throw new InvalidArgumentException(sprintf('"%s" must be a list of strings.', $name));
            }
            $result[] = $item;
        }

        return $result;
    }

    private static function int(mixed $value, string $name, int $min = 1): int
    {
        if (is_string($value) && preg_match('/^\d+$/', $value) === 1) {
            $value = (int) $value;
        }
        if (!is_int($value) || $value < $min) {
            throw new InvalidArgumentException(sprintf('"%s" must be an integer >= %d.', $name, $min));
        }

        return $value;
    }

    private static function string(mixed $value, string $name): string
    {
        if (!is_string($value)) {
            throw new InvalidArgumentException(sprintf('"%s" must be a string.', $name));
        }

        return $value;
    }

    private static function hmacKey(mixed $key): string
    {
        if (!is_string($key) || $key === '') {
            throw new InvalidArgumentException('The "hmac" mask needs a key: set "hmac_key" or the spec\'s "key".');
        }

        return $key;
    }
}
