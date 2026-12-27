<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit;

use InvalidArgumentException;
use MonologPiiRedactor\Mask\HmacMask;
use MonologPiiRedactor\Mask\KeepLastMask;
use MonologPiiRedactor\Mask\PartialEmailMask;
use MonologPiiRedactor\Mask\ReplaceMask;
use MonologPiiRedactor\RedactorFactory;
use MonologPiiRedactor\Rule\BuiltinRules;
use MonologPiiRedactor\Rule\PatternRule;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RedactorFactoryTest extends TestCase
{
    private const KEY = 'bbbbbbbbbbbbbbbbbbbbbbbb';

    public function testEmptyConfigUsesDefaults(): void
    {
        $redactor = RedactorFactory::fromArray([]);

        self::assertSame('[REDACTED] [REDACTED]', $redactor->redactString('jane@example.com 4111111111111111'));
        self::assertSame(['password' => '[REDACTED]'], $redactor->redactArray(['password' => 'x']));
    }

    public function testRulesCanBeRestricted(): void
    {
        $redactor = RedactorFactory::fromArray(['rules' => [BuiltinRules::EMAIL]]);

        self::assertSame('[REDACTED] 4111111111111111', $redactor->redactString('jane@example.com 4111111111111111'));
    }

    public function testRuleInstancesAndCustomPatterns(): void
    {
        $redactor = RedactorFactory::fromArray([
            'rules' => [new PatternRule('ticket', '/TICKET-\d+/')],
            'custom_patterns' => ['employee' => '/EMP\d{5}/'],
            'mask' => '<{rule}>',
        ]);

        self::assertSame('<ticket> by <employee>', $redactor->redactString('TICKET-991 by EMP12345'));
    }

    public function testKeysCanBeReplaced(): void
    {
        $redactor = RedactorFactory::fromArray(['keys' => ['national_id'], 'key_patterns' => []]);

        self::assertSame(
            ['national_id' => '[REDACTED]', 'password' => 'visible'],
            $redactor->redactArray(['national_id' => '123', 'password' => 'visible']),
        );
    }

    public function testRuleMasksAndHmacKey(): void
    {
        $redactor = RedactorFactory::fromArray([
            'hmac_key' => self::KEY,
            'rule_masks' => [
                'email' => ['type' => 'hmac', 'length' => 8, 'case_sensitive' => false],
                'credit_card' => ['type' => 'keep_last', 'keep' => 4],
                'key' => ['type' => 'replace', 'replacement' => '***'],
            ],
        ]);

        $line = $redactor->redactString('Jane@Example.com paid 4111111111111111');
        self::assertMatchesRegularExpression('/^\[email:[0-9a-f]{8}\] paid \*{12}1111$/', $line);
        self::assertSame(['token' => '***'], $redactor->redactArray(['token' => 'abc']));
    }

    public function testLimits(): void
    {
        $redactor = RedactorFactory::fromArray(['limits' => ['max_depth' => '1', 'max_items' => 2]]);

        self::assertSame(['a' => '[REDACTED: maximum depth reached]', 'b' => 1], $redactor->redactArray(['a' => [1], 'b' => 1]));
    }

    public function testMaskSpecs(): void
    {
        self::assertInstanceOf(ReplaceMask::class, RedactorFactory::mask('x'));
        self::assertInstanceOf(KeepLastMask::class, RedactorFactory::mask(['type' => 'keep_last']));
        self::assertInstanceOf(PartialEmailMask::class, RedactorFactory::mask(['type' => 'partial_email']));
        self::assertInstanceOf(HmacMask::class, RedactorFactory::mask(['type' => 'hmac', 'key' => self::KEY]));
        $mask = new ReplaceMask();
        self::assertSame($mask, RedactorFactory::mask($mask));
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidConfigs(): iterable
    {
        yield 'unknown rule' => [['rules' => ['nope']]];
        yield 'rules not a list' => [['rules' => 'email']];
        yield 'bad rule entry' => [['rules' => [42]]];
        yield 'bad custom pattern' => [['custom_patterns' => ['x' => '/(/']]];
        yield 'unnamed custom pattern' => [['custom_patterns' => ['/x/']]];
        yield 'keys not strings' => [['keys' => [1]]];
        yield 'bad key pattern' => [['key_patterns' => ['/(/']]];
        yield 'unknown mask type' => [['mask' => ['type' => 'rot13']]];
        yield 'mask without type' => [['mask' => ['replacement' => 'x']]];
        yield 'hmac without key' => [['mask' => ['type' => 'hmac']]];
        yield 'hmac short key' => [['hmac_key' => 'short', 'mask' => ['type' => 'hmac']]];
        yield 'hmac key not string' => [['hmac_key' => 123]];
        yield 'rule masks not array' => [['rule_masks' => 'x']];
        yield 'zero depth' => [['limits' => ['max_depth' => 0]]];
        yield 'limits not array' => [['limits' => 5]];
        yield 'negative keep' => [['mask' => ['type' => 'keep_last', 'keep' => -1]]];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('invalidConfigs')]
    public function testInvalidConfigurationIsRejected(array $config): void
    {
        $this->expectException(InvalidArgumentException::class);
        RedactorFactory::fromArray($config);
    }
}
