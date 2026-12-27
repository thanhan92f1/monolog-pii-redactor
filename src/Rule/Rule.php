<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Rule;

/**
 * A rule finds sensitive fragments in a string and replaces them using the given mask callback.
 */
interface Rule
{
    /**
     * Stable identifier, used to pick a mask per rule and available to masks as "{rule}".
     */
    public function name(): string;

    /**
     * Return $text with every sensitive fragment replaced by $mask($fragment).
     *
     * @param callable(string): string $mask
     *
     * @throws \RuntimeException When the text could not be scanned (for example a PCRE backtrack limit);
     *                           the redactor then masks the whole string instead of leaking it.
     */
    public function redact(string $text, callable $mask): string;
}
