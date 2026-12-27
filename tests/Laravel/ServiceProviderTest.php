<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Laravel;

use Illuminate\Support\ServiceProvider;
use MonologPiiRedactor\Laravel\PiiRedactorServiceProvider;
use MonologPiiRedactor\Redactor;
use MonologPiiRedactor\RedactProcessor;

final class ServiceProviderTest extends TestCase
{
    public function testConfigIsMerged(): void
    {
        self::assertSame('[REDACTED]', config('pii-redactor.mask'));
        self::assertTrue(config('pii-redactor.enabled'));
        self::assertSame(8, config('pii-redactor.limits.max_depth'));
    }

    public function testRedactorIsASingletonBuiltFromConfig(): void
    {
        $redactor = $this->app->make(Redactor::class);

        self::assertSame($redactor, $this->app->make(Redactor::class));
        self::assertSame('mail [REDACTED]', $redactor->redactString('mail jane@example.com'));
    }

    public function testConfigChangesAreHonoured(): void
    {
        config([
            'pii-redactor.mask' => '<{rule}>',
            'pii-redactor.rule_masks' => ['credit_card' => ['type' => 'keep_last', 'keep' => 4]],
        ]);

        $redactor = $this->app->make(Redactor::class);

        self::assertSame('<email> ************1111', $redactor->redactString('jane@example.com 4111111111111111'));
    }

    public function testHmacKeyFallsBackToAppKey(): void
    {
        config([
            'app.key' => 'base64:' . base64_encode(str_repeat('a', 32)),
            'pii-redactor.hmac_key' => null,
            'pii-redactor.rule_masks' => ['email' => ['type' => 'hmac']],
        ]);

        $masked = $this->app->make(Redactor::class)->redactString('jane@example.com');

        self::assertMatchesRegularExpression('/^\[email:[0-9a-f]{16}\]$/', $masked);
    }

    public function testProcessorFollowsRedactSettings(): void
    {
        config(['pii-redactor.redact.message' => false]);

        $processor = $this->app->make(RedactProcessor::class);
        $handler = $this->handler('memory');
        $this->monolog('memory')->info('mail jane@example.com', ['email' => 'jane@example.com']);

        self::assertInstanceOf(RedactProcessor::class, $processor);
        self::assertSame('mail jane@example.com', $handler->getRecords()[0]->message);
        self::assertSame(['email' => '[REDACTED]'], $handler->getRecords()[0]->context);
    }

    public function testConfigCanBePublished(): void
    {
        $paths = ServiceProvider::pathsToPublish(PiiRedactorServiceProvider::class, 'pii-redactor-config');

        self::assertCount(1, $paths);
        self::assertStringEndsWith('pii-redactor.php', (string) array_values($paths)[0]);
    }

    public function testProviderIsRegisteredForPackageDiscovery(): void
    {
        $composer = json_decode((string) file_get_contents(__DIR__ . '/../../composer.json'), true);

        self::assertIsArray($composer);
        self::assertContains(PiiRedactorServiceProvider::class, $composer['extra']['laravel']['providers'] ?? []);
    }
}
