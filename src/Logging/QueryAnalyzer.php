<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Samples suspicious SQL patterns (Enterprise / explicit opt-in via constant).
 */
final class QueryAnalyzer
{
    private const PATTERNS = [
        '/\bUNION\b\s+\bSELECT\b/i',
        '/information_schema/i',
        '/\bINTO\s+OUTFILE\b/i',
        '/\bLOAD_FILE\s*\(/i',
    ];

    private const EXTENDED_PATTERNS = [
        '/\bDROP\b\s+(TABLE|DATABASE)\b/i',
        '/\bSLEEP\s*\(/i',
        '/\bBENCHMARK\s*\(/i',
        '/\bWAITFOR\s+DELAY\b/i',
        '/;\s*(DROP|DELETE|TRUNCATE)\b/i',
    ];

    public static function register(): void
    {
        if (! self::enabled()) {
            return;
        }
        add_filter('query', [self::class, 'inspect'], 9999, 1);
    }

    public static function enabled(): bool
    {
        if (defined('ARIASECU_QUERY_ANALYSIS') && constant('ARIASECU_QUERY_ANALYSIS')) {
            return true;
        }

        return \AriaSecuritySuite\Settings\Options::sqlMonitorExtendedEnabled();
    }

    public static function extendedPatternsEnabled(): bool
    {
        return \AriaSecuritySuite\Settings\Options::sqlMonitorExtendedEnabled()
            || (defined('ARIASECU_QUERY_ANALYSIS') && constant('ARIASECU_QUERY_ANALYSIS'));
    }

    /**
     * @param string $query
     * @return string
     */
    public static function inspect($query)
    {
        if (! is_string($query) || strlen($query) < 20) {
            return $query;
        }
        $patterns = self::PATTERNS;
        if (self::extendedPatternsEnabled()) {
            $patterns = array_merge($patterns, self::EXTENDED_PATTERNS);
        }
        foreach ($patterns as $p) {
            if (preg_match($p, $query)) {
                RemoteLogger::log('sql_suspicious', 'warning', 'Suspicious SQL pattern detected', [
                    'length' => strlen($query),
                    'fingerprint' => hash('sha256', $query),
                ]);
                self::notifyApiIfConfigured($query);
                break;
            }
        }

        return $query;
    }

    private static function notifyApiIfConfigured(string $query): void
    {
        if (! \AriaSecuritySuite\Settings\Options::isConfigured()) {
            return;
        }
        $client = new \AriaSecuritySuite\Api\Client();
        $client->postJson('/v1/security/sql-alert', [
            'fingerprint' => hash('sha256', $query),
            'length' => strlen($query),
        ]);
    }
}
