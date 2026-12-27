<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Laravel;

use MonologPiiRedactor\Laravel\RedactPii;

final class AutoAttachTest extends TestCase
{
    public function testEveryChannelGetsTheTapByDefault(): void
    {
        self::assertContains(RedactPii::class, config('logging.channels.memory.tap'));
        self::assertContains(RedactPii::class, config('logging.channels.other.tap'));
    }

    public function testDefaultChannelIsRedactedWithoutAnyLoggingConfigChange(): void
    {
        logger()->error('Payment failed', ['iban' => 'DE89370400440532013000', 'token' => 'abc']);

        $record = $this->handler('memory')->getRecords()[0];
        self::assertSame(['iban' => '[REDACTED]', 'token' => '[REDACTED]'], $record->context);
    }

    public function testTapIsNotAddedTwice(): void
    {
        $taps = config('logging.channels.memory.tap');

        self::assertCount(1, array_keys($taps, RedactPii::class, true));
    }
}
