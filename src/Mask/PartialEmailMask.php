<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Mask;

/**
 * Keeps the first character of the local part and the domain: "jane.doe@example.com" becomes
 * "j***@example.com". Values that are not email addresses fall back to the given mask.
 */
final class PartialEmailMask implements Masker
{
    private readonly Masker $fallback;

    public function __construct(?Masker $fallback = null)
    {
        $this->fallback = $fallback ?? new ReplaceMask();
    }

    public function mask(string $value, string $rule): string
    {
        $at = strrpos($value, '@');
        if ($at === false || $at === 0 || $at === strlen($value) - 1) {
            return $this->fallback->mask($value, $rule);
        }

        return $value[0] . '***' . substr($value, $at);
    }
}
