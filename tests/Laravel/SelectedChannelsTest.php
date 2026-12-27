<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Laravel;

use MonologPiiRedactor\Laravel\RedactPii;

final class SelectedChannelsTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('pii-redactor.channels', ['memory']);
        $app['config']->set('logging.channels.other.tap', ['App\\Logging\\CustomTap']);
    }

    public function testOnlySelectedChannelsGetTheTap(): void
    {
        self::assertContains(RedactPii::class, config('logging.channels.memory.tap'));
        self::assertSame(['App\\Logging\\CustomTap'], config('logging.channels.other.tap'));
    }

    public function testSelectedChannelIsRedacted(): void
    {
        $this->logs()->channel('memory')->info('mail jane@example.com');

        self::assertSame('mail [REDACTED]', $this->handler('memory')->getRecords()[0]->message);
    }
}
