<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit;

use Monolog\Handler\TestHandler;
use Monolog\Logger;
use Monolog\Processor\PsrLogMessageProcessor;
use MonologPiiRedactor\Redactor;
use MonologPiiRedactor\RedactProcessor;
use PHPUnit\Framework\TestCase;

final class RedactProcessorTest extends TestCase
{
    private function logger(RedactProcessor $processor): array
    {
        $handler = new TestHandler();
        $logger = new Logger('test', [$handler]);
        $logger->pushProcessor($processor);

        return [$logger, $handler];
    }

    public function testRedactsMessageContextAndExtra(): void
    {
        [$logger, $handler] = $this->logger(RedactProcessor::withDefaults());
        $logger->pushProcessor(static function ($record) {
            return $record->with(extra: ['ip_owner' => 'ops@example.com']);
        });

        $logger->warning('Login failed for jane@example.com', [
            'password' => 'hunter2',
            'attempt' => ['card' => '4111111111111111', 'count' => 3],
        ]);

        $record = $handler->getRecords()[0];
        self::assertSame('Login failed for [REDACTED]', $record->message);
        self::assertSame(['password' => '[REDACTED]', 'attempt' => ['card' => '[REDACTED]', 'count' => 3]], $record->context);
        self::assertSame(['ip_owner' => '[REDACTED]'], $record->extra);
    }

    public function testPartsCanBeSkipped(): void
    {
        [$logger, $handler] = $this->logger(new RedactProcessor(Redactor::withDefaults(), false, true, false));

        $logger->info('mail jane@example.com', ['email' => 'jane@example.com']);

        $record = $handler->getRecords()[0];
        self::assertSame('mail jane@example.com', $record->message);
        self::assertSame(['email' => '[REDACTED]'], $record->context);
    }

    public function testRedactorPushedFirstRunsAfterPlaceholderInterpolation(): void
    {
        $handler = new TestHandler();
        $logger = new Logger('test', [$handler]);
        // Processors run in reverse push order: push the redactor first so it runs last.
        $logger->pushProcessor(RedactProcessor::withDefaults());
        $logger->pushProcessor(new PsrLogMessageProcessor());

        $logger->info('Password changed for {user}', ['user' => 'jane@example.com', 'password' => 'x']);

        $record = $handler->getRecords()[0];
        self::assertSame('Password changed for [REDACTED]', $record->message);
        self::assertSame('[REDACTED]', $record->context['password']);
    }

    public function testRecordIsOtherwiseUnchanged(): void
    {
        [$logger, $handler] = $this->logger(RedactProcessor::withDefaults());

        $logger->error('plain message', ['id' => 7]);

        $record = $handler->getRecords()[0];
        self::assertSame('plain message', $record->message);
        self::assertSame(['id' => 7], $record->context);
        self::assertSame('test', $record->channel);
        self::assertSame('ERROR', $record->level->getName());
    }

    public function testExposesTheRedactor(): void
    {
        $redactor = Redactor::withDefaults();

        self::assertSame($redactor, (new RedactProcessor($redactor))->redactor());
    }
}
