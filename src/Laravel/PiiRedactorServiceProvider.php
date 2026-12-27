<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use MonologPiiRedactor\Redactor;
use MonologPiiRedactor\RedactorFactory;
use MonologPiiRedactor\RedactProcessor;

/**
 * Registers the redactor, publishes the config and attaches the RedactPii tap to the configured channels.
 */
final class PiiRedactorServiceProvider extends ServiceProvider
{
    private const CONFIG = __DIR__ . '/../../config/pii-redactor.php';

    public function register(): void
    {
        $this->mergeConfigFrom(self::CONFIG, 'pii-redactor');

        $this->app->singleton(Redactor::class, static function (Application $app): Redactor {
            /** @var Repository $config */
            $config = $app->make('config');

            /** @var array<string, mixed> $options */
            $options = (array) $config->get('pii-redactor', []);
            $options['hmac_key'] = self::hmacKey($options['hmac_key'] ?? null, $config->get('app.key'));

            return RedactorFactory::fromArray($options);
        });

        $this->app->singleton(RedactProcessor::class, static function (Application $app): RedactProcessor {
            /** @var Repository $config */
            $config = $app->make('config');

            return new RedactProcessor(
                $app->make(Redactor::class),
                (bool) $config->get('pii-redactor.redact.message', true),
                (bool) $config->get('pii-redactor.redact.context', true),
                (bool) $config->get('pii-redactor.redact.extra', true),
            );
        });

        // Run before any provider boots (so channels created during boot are covered) but after the
        // application configuration is final.
        if (method_exists($this->app, 'isBooted') && $this->app->isBooted()) {
            $this->attachToChannels();
        } else {
            $this->app->booting(fn () => $this->attachToChannels());
        }
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([self::CONFIG => $this->app->configPath('pii-redactor.php')], 'pii-redactor-config');
        }
    }

    /**
     * Add the RedactPii tap to the channels listed in "pii-redactor.channels".
     *
     * Channels that were already resolved before this runs keep their existing configuration.
     */
    private function attachToChannels(): void
    {
        /** @var Repository $config */
        $config = $this->app->make('config');

        $wanted = (array) $config->get('pii-redactor.channels', []);
        if ($wanted === []) {
            return;
        }

        $all = in_array('*', $wanted, true);
        $channels = (array) $config->get('logging.channels', []);
        $changed = false;

        foreach ($channels as $name => $channel) {
            if (!is_array($channel) || (!$all && !in_array($name, $wanted, true))) {
                continue;
            }

            $taps = (array) ($channel['tap'] ?? []);
            if (!in_array(RedactPii::class, $taps, true)) {
                $taps[] = RedactPii::class;
                $channels[$name]['tap'] = $taps;
                $changed = true;
            }
        }

        if ($changed) {
            $config->set('logging.channels', $channels);
        }
    }

    /**
     * Explicit key, or one derived from APP_KEY so that the hmac mask works out of the box.
     */
    private static function hmacKey(mixed $configured, mixed $appKey): ?string
    {
        if (is_string($configured) && $configured !== '') {
            return $configured;
        }

        if (is_string($appKey) && $appKey !== '') {
            return hash_hmac('sha256', 'monolog-pii-redactor', $appKey);
        }

        return null;
    }
}
