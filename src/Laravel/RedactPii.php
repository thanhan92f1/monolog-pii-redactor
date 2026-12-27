<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Log\Logger as IlluminateLogger;
use Monolog\Handler\HandlerInterface;
use Monolog\Handler\ProcessableHandlerInterface;
use Monolog\Logger;
use MonologPiiRedactor\RedactProcessor;
use WeakMap;

/**
 * Logging tap: add RedactPii::class to a channel's "tap" array in config/logging.php.
 *
 * The processor is attached to every handler, so it runs after all logger-level processors (including
 * the ones Laravel adds for shared context) and sees their data too. If a handler cannot take processors,
 * it is attached to the logger instead. Handlers shared between channels (for example through a "stack")
 * are only processed once.
 */
final class RedactPii
{
    /** @var WeakMap<object, true>|null */
    private static ?WeakMap $attached = null;

    public function __construct(private readonly Container $container)
    {
    }

    public function __invoke(IlluminateLogger $logger): void
    {
        /** @var Repository $config */
        $config = $this->container->make('config');
        if (!(bool) $config->get('pii-redactor.enabled', true)) {
            return;
        }

        $monolog = $logger->getLogger();
        if (!$monolog instanceof Logger) {
            return;
        }

        $processor = $this->container->make(RedactProcessor::class);
        $handlers = $monolog->getHandlers();
        $attached = self::$attached ??= new WeakMap();

        $allProcessable = $handlers !== [] && array_reduce(
            $handlers,
            static fn (bool $carry, HandlerInterface $handler): bool => $carry && $handler instanceof ProcessableHandlerInterface,
            true,
        );

        if (!$allProcessable) {
            if (!isset($attached[$monolog])) {
                $monolog->pushProcessor($processor);
                $attached[$monolog] = true;
            }

            return;
        }

        foreach ($handlers as $handler) {
            if ($handler instanceof ProcessableHandlerInterface && !isset($attached[$handler])) {
                $handler->pushProcessor($processor);
                $attached[$handler] = true;
            }
        }
    }
}
