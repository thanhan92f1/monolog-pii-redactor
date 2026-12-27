<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\BuiltinRules;
use PHPUnit\Framework\Attributes\DataProvider;

final class IbanRuleTest extends RuleTestCase
{
    protected function ruleName(): string
    {
        return BuiltinRules::IBAN;
    }

    /**
     * Example IBANs from national banking documentation (valid checksums, not real accounts).
     *
     * @return iterable<string, array{string}>
     */
    public static function ibans(): iterable
    {
        yield 'germany' => ['DE89370400440532013000'];
        yield 'united kingdom' => ['GB82WEST12345698765432'];
        yield 'france' => ['FR1420041010050500013M02606'];
        yield 'netherlands' => ['NL91ABNA0417164300'];
        yield 'belgium' => ['BE68539007547034'];
        yield 'switzerland' => ['CH9300762011623852957'];
        yield 'germany printed' => ['DE89 3704 0044 0532 0130 00'];
        yield 'uk printed' => ['GB82 WEST 1234 5698 7654 32'];
    }

    #[DataProvider('ibans')]
    public function testRedactsValidIbans(string $iban): void
    {
        $this->assertRedacted('IBAN: ' . $iban . '.', 'IBAN: [X].');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function lookAlikes(): iterable
    {
        yield 'bad checksum' => ['DE89370400440532013001'];
        yield 'wrong length for country' => ['DE8937040044053201300'];
        yield 'unknown country' => ['XX89370400440532013000'];
        yield 'product code' => ['AB12CDEF3456'];
        yield 'lowercase prose' => ['de89370400440532013000'];
        yield 'glued to letters' => ['ACCTDE89370400440532013000'];
        yield 'sku' => ['SKU-AB12-3456-7890'];
    }

    #[DataProvider('lookAlikes')]
    public function testLeavesLookAlikes(string $input): void
    {
        $this->assertUntouched($input);
    }
}
