<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Laravel;

use Illuminate\Log\LogManager;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use MonologPiiRedactor\Laravel\PiiRedactorServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    /**
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [PiiRedactorServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('logging.default', 'memory');
        $app['config']->set('logging.channels.memory', [
            'driver' => 'monolog',
            'handler' => TestHandler::class,
        ]);
        $app['config']->set('logging.channels.other', [
            'driver' => 'monolog',
            'handler' => TestHandler::class,
        ]);
    }

    protected function logs(): LogManager
    {
        /** @var LogManager $manager */
        $manager = $this->app->make('log');

        return $manager;
    }

    protected function monolog(string $channel): Logger
    {
        $logger = $this->logs()->channel($channel)->getLogger();
        self::assertInstanceOf(Logger::class, $logger);

        return $logger;
    }

    protected function handler(string $channel): TestHandler
    {
        $handler = $this->monolog($channel)->getHandlers()[0];
        self::assertInstanceOf(TestHandler::class, $handler);

        return $handler;
    }
}
