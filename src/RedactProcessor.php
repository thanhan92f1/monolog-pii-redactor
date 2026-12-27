<?php

declare(strict_types=1);

namespace MonologPiiRedactor;

use Monolog\LogRecord;
use Monolog\Processor\ProcessorInterface;

/**
 * Monolog processor that redacts the message, context and extra of every record.
 *
 * Monolog runs logger processors in the reverse order they were pushed, and handler processors after all
 * logger processors. To redact data added by other processors, push this one first (or on the handler).
 */
final class RedactProcessor implements ProcessorInterface
{
    public function __construct(
        private readonly Redactor $redactor,
        private readonly bool $redactMessage = true,
        private readonly bool $redactContext = true,
        private readonly bool $redactExtra = true,
    ) {
    }

    public static function withDefaults(): self
    {
        return new self(Redactor::withDefaults());
    }

    public function redactor(): Redactor
    {
        return $this->redactor;
    }

    public function __invoke(LogRecord $record): LogRecord
    {
        return $record->with(
            message: $this->redactMessage ? $this->redactor->redactString($record->message) : $record->message,
            context: $this->redactContext ? $this->redactor->redactArray($record->context) : $record->context,
            extra: $this->redactExtra ? $this->redactor->redactArray($record->extra) : $record->extra,
        );
    }
}
