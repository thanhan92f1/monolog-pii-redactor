<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Rule;

/**
 * Checksum and structure validators used by the built-in rules to avoid false positives.
 */
final class Validators
{
    /**
     * IBAN length per country (ISO 13616 registry).
     *
     * @var array<string, int>
     */
    private const IBAN_LENGTHS = [
        'AD' => 24, 'AE' => 23, 'AL' => 28, 'AT' => 20, 'AZ' => 28, 'BA' => 20, 'BE' => 16, 'BG' => 22,
        'BH' => 22, 'BR' => 29, 'BY' => 28, 'CH' => 21, 'CR' => 22, 'CY' => 28, 'CZ' => 24, 'DE' => 22,
        'DK' => 18, 'DO' => 28, 'EE' => 20, 'EG' => 29, 'ES' => 24, 'FI' => 18, 'FO' => 18, 'FR' => 27,
        'GB' => 22, 'GE' => 22, 'GI' => 23, 'GL' => 18, 'GR' => 27, 'GT' => 28, 'HR' => 21, 'HU' => 28,
        'IE' => 22, 'IL' => 23, 'IQ' => 23, 'IS' => 26, 'IT' => 27, 'JO' => 30, 'KW' => 30, 'KZ' => 20,
        'LB' => 28, 'LC' => 32, 'LI' => 21, 'LT' => 20, 'LU' => 20, 'LV' => 21, 'MC' => 27, 'MD' => 24,
        'ME' => 22, 'MK' => 19, 'MR' => 27, 'MT' => 31, 'MU' => 30, 'NL' => 18, 'NO' => 15, 'PK' => 24,
        'PL' => 28, 'PS' => 29, 'PT' => 25, 'QA' => 29, 'RO' => 24, 'RS' => 22, 'SA' => 24, 'SC' => 31,
        'SE' => 24, 'SI' => 19, 'SK' => 24, 'SM' => 27, 'ST' => 25, 'SV' => 28, 'TL' => 23, 'TN' => 24,
        'TR' => 26, 'UA' => 29, 'VA' => 22, 'VG' => 24, 'XK' => 20,
    ];

    /**
     * Issuer prefixes and lengths of the major card networks (Visa, Mastercard incl. 2-series, American
     * Express, Discover, JCB, Diners Club, UnionPay, Maestro).
     */
    private const CARD_PATTERN = '/^(?:'
        . '4\d{12}(?:\d{3}){0,2}'
        . '|5[1-5]\d{14}'
        . '|2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}'
        . '|3[47]\d{13}'
        . '|3(?:0[0-5]|095|[689]\d)\d{10,16}'
        . '|6(?:011|5\d\d|4[4-9]\d|22\d)\d{12,15}'
        . '|35(?:2[89]|[3-8]\d)\d{12,15}'
        . '|62\d{14,17}'
        . '|(?:5[06-9]|6\d)\d{11,17}'
        . ')$/';

    /**
     * Luhn (mod 10) checksum over a string of digits.
     */
    public static function luhn(string $digits): bool
    {
        if ($digits === '' || !ctype_digit($digits)) {
            return false;
        }

        $sum = 0;
        $double = false;
        for ($i = strlen($digits) - 1; $i >= 0; $i--) {
            $digit = (int) $digits[$i];
            if ($double) {
                $digit *= 2;
                if ($digit > 9) {
                    $digit -= 9;
                }
            }
            $sum += $digit;
            $double = !$double;
        }

        return $sum % 10 === 0;
    }

    /**
     * Whether a candidate (digits with optional spaces or dashes) looks like a real payment card number:
     * consistent grouping, a known issuer prefix and length, and a valid Luhn checksum.
     */
    public static function creditCard(string $candidate): bool
    {
        $digits = preg_replace('/[ \-]/', '', $candidate) ?? '';

        if (!ctype_digit($digits)) {
            return false;
        }

        if ($digits !== $candidate) {
            // Separators must form the usual groupings: 4-4-4-4(-3), 4-6-5 (Amex) or 4-6-4 (Diners).
            $grouped = preg_match('/^\d{4}([ \-])\d{4}\1\d{4}\1\d{4}(?:\1\d{1,3})?$/', $candidate) === 1
                || preg_match('/^\d{4}([ \-])\d{6}\1\d{4,5}$/', $candidate) === 1;
            if (!$grouped) {
                return false;
            }
        }

        // A single repeated digit passes Luhn for some lengths but is never a real card.
        if (count(count_chars($digits, 1)) === 1) {
            return false;
        }

        return preg_match(self::CARD_PATTERN, $digits) === 1 && self::luhn($digits);
    }

    /**
     * IBAN check: known country, exact length for that country, ISO 7064 mod 97-10 checksum.
     */
    public static function iban(string $candidate): bool
    {
        $iban = strtoupper(str_replace(' ', '', $candidate));

        if (preg_match('/^[A-Z]{2}\d{2}[A-Z0-9]+$/', $iban) !== 1) {
            return false;
        }

        $country = substr($iban, 0, 2);
        if (!isset(self::IBAN_LENGTHS[$country]) || strlen($iban) !== self::IBAN_LENGTHS[$country]) {
            return false;
        }

        $rearranged = substr($iban, 4) . substr($iban, 0, 4);
        $remainder = 0;
        $length = strlen($rearranged);
        for ($i = 0; $i < $length; $i++) {
            $char = $rearranged[$i];
            $value = ctype_digit($char) ? $char : (string) (ord($char) - 55);
            foreach (str_split($value) as $digit) {
                $remainder = ($remainder * 10 + (int) $digit) % 97;
            }
        }

        return $remainder === 1;
    }

    /**
     * International phone number: 8 to 15 digits in total (E.164 allows at most 15).
     */
    public static function phone(string $candidate): bool
    {
        $digits = preg_replace('/\D/', '', $candidate) ?? '';
        $length = strlen($digits);

        return $length >= 8 && $length <= 15 && $digits[0] !== '0';
    }

    /**
     * Valid IPv6 address (filters out things like "12:30:45").
     */
    public static function ipv6(string $candidate): bool
    {
        return filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }
}
