<?php

declare(strict_types=1);

use MonologPiiRedactor\KeyMatcher;
use MonologPiiRedactor\Rule\BuiltinRules;

return [

    /*
    |--------------------------------------------------------------------------
    | Enable redaction
    |--------------------------------------------------------------------------
    |
    | When false, the RedactPii tap does nothing.
    |
    */

    'enabled' => (bool) env('PII_REDACTOR_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Channels to attach to automatically
    |--------------------------------------------------------------------------
    |
    | Channel names from config/logging.php that get the RedactPii tap added
    | automatically, or ['*'] for every channel. Leave empty and add
    | \MonologPiiRedactor\Laravel\RedactPii::class to a channel's "tap" array
    | yourself if you prefer to be explicit.
    |
    */

    'channels' => ['*'],

    /*
    |--------------------------------------------------------------------------
    | Which parts of a record to redact
    |--------------------------------------------------------------------------
    */

    'redact' => [
        'message' => true,
        'context' => true,
        'extra' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Value rules
    |--------------------------------------------------------------------------
    |
    | Built-in rules, applied in order: url_credentials, jwt, bearer_token,
    | api_key, secret_assignment, credit_card, iban, phone, email and the
    | opt-in ip_address. Add your own patterns as name => regex.
    |
    */

    'rules' => BuiltinRules::DEFAULTS,

    'custom_patterns' => [
        // 'order_reference' => '/\bORD-\d{8}\b/',
    ],

    /*
    |--------------------------------------------------------------------------
    | Sensitive keys
    |--------------------------------------------------------------------------
    |
    | Values under these array keys are always masked, whatever they contain.
    | Keys are compared case-insensitively, ignoring "-" and "_" ("Api-Key"
    | matches "api_key"). Patterns are matched against the original key.
    |
    */

    'keys' => KeyMatcher::DEFAULT_KEYS,

    'key_patterns' => KeyMatcher::DEFAULT_PATTERNS,

    /*
    |--------------------------------------------------------------------------
    | Masks
    |--------------------------------------------------------------------------
    |
    | "mask" is the default replacement ("{rule}" is replaced by the rule
    | name). "rule_masks" overrides it per rule ("key" is used for sensitive
    | keys). Mask types: replace, keep_last, partial_email, hmac.
    |
    | The hmac mask needs a secret. When "hmac_key" is empty, a key derived
    | from APP_KEY is used.
    |
    */

    'mask' => '[REDACTED]',

    'rule_masks' => [
        // 'credit_card' => ['type' => 'keep_last', 'keep' => 4],
        // 'email' => ['type' => 'hmac', 'length' => 16, 'case_sensitive' => false],
    ],

    'hmac_key' => env('PII_REDACTOR_HMAC_KEY'),

    /*
    |--------------------------------------------------------------------------
    | Limits
    |--------------------------------------------------------------------------
    |
    | Data beyond these limits is replaced by a marker, never logged unscanned.
    |
    */

    'limits' => [
        'max_depth' => 8,
        'max_string_length' => 65536,
        'max_items' => 1000,
    ],

];
