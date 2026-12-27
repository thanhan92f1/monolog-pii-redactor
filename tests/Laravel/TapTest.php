<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Laravel;

use Monolog\Handler\NullHandler;
use Monolog\LogRecord;
use MonologPiiRedactor\Laravel\RedactPii;
use MonologPiiRedactor\RedactProcessor;

/**
 * Explicit "tap" configuration (automatic attachment disabled).
 */
final class TapTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('pii-redactor.channels', []);
        $app['config']->set('logging.channels.memory.tap', [RedactPii::class]);
        $app['config']->set('logging.channels.void', [
            'driver' => 'monolog',
            'handler' => NullHandler::class,
            'tap' => [RedactPii::class],
        ]);
        $app['config']->set('logging.channels.both', [
            'driver' => 'stack',
            'channels' => ['memory', 'other'],
            'tap' => [RedactPii::class],
        ]);
    }

    public function testTappedChannelIsRedacted(): void
    {
        $this->logs()->channel('memory')->warning('Card 4111 1111 1111 1111 declined for jane@example.com', [
            'request' => ['password' => 'hunter2', 'email' => 'jane@example.com'],
            'headers' => ['authorization' => 'Bearer abcdefghijklmnop'],
        ]);

        $record = $this->handler('memory')->getRecords()[0];
        self::assertSame('Card [REDACTED] declined for [REDACTED]', $record->message);
        self::assertSame(
            [
                'request' => ['password' => '[REDACTED]', 'email' => '[REDACTED]'],
                'headers' => ['authorization' => '[REDACTED]'],
            ],
            $record->context,
        );
    }

    public function testUntappedChannelIsLeftAlone(): void
    {
        $this->logs()->channel('other')->info('mail jane@example.com');

        self::assertSame('mail jane@example.com', $this->handler('other')->getRecords()[0]->message);
    }

    public function testDisabledTapDoesNothing(): void
    {
        config(['pii-redactor.enabled' => false]);

        $this->logs()->channel('memory')->info('mail jane@example.com');

        self::assertSame('mail jane@example.com', $this->handler('memory')->getRecords()[0]->message);
    }

    public function testDataAddedByLoggerProcessorsIsRedacted(): void
    {
        $this->monolog('memory')->pushProcessor(
            static fn (LogRecord $record): LogRecord => $record->with(extra: ['customer' => 'jane@example.com']),
        );

        $this->logs()->channel('memory')->info('hello');

        self::assertSame(['customer' => '[REDACTED]'], $this->handler('memory')->getRecords()[0]->extra);
    }

    public function testHandlersWithoutProcessorSupportFallBackToTheLogger(): void
    {
        $processors = $this->monolog('void')->getProcessors();

        self::assertCount(1, array_filter($processors, static fn ($p): bool => $p instanceof RedactProcessor));
    }

    public function testSharedHandlersInAStackAreProcessedOnce(): void
    {
        config(['pii-redactor.rules' => [new CountingRule()], 'pii-redactor.keys' => []]);
        CountingRule::$calls = 0;

        // Resolve the tapped member first, then the stack that reuses its handler.
        $this->logs()->channel('memory');
        $this->logs()->channel('both')->info('hello');

        $memory = $this->handler('memory')->getRecords();
        self::assertCount(1, $memory);
        self::assertSame('hello', $memory[0]->message);
        // One run for the "memory" handler and one for the "other" handler, never two for the same handler.
        self::assertSame(2, CountingRule::$calls);
    }
}
