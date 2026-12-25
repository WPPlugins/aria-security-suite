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

    private static bool $inInspect = false;

    /** @var list<string>|null */
    private static ?array $compiledPatterns = null;

    /**
     * @param string $query
     * @return string
     */
    public static function inspect($query)
    {
        if (self::$inInspect || ! is_string($query)) {
            return $query;
        }
        $len = strlen($query);
        if ($len < 20 || $len > 65536) {
            return $query;
        }
        // Never flag Aria's own security event inserts (which may contain blocked SQLi payloads in message/context).
        if (strpos($query, 'ariasesu_events') !== false) {
            return $query;
        }
        if (self::$compiledPatterns === null) {
            self::$compiledPatterns = self::extendedPatternsEnabled()
                ? array_merge(self::PATTERNS, self::EXTENDED_PATTERNS)
                : self::PATTERNS;
        }
        self::$inInspect = true;
        try {
            foreach (self::$compiledPatterns as $p) {
                if (preg_match($p, $query)) {
                    // Log locally for background sync; never block SQL execution with synchronous HTTP calls.
                    RemoteLogger::log('sql_suspicious', 'warning', 'Suspicious SQL pattern detected', [
                        'length' => $len,
                        'pattern' => $p,
                        'fingerprint' => hash('sha256', $query),
                    ]);
                    break;
                }
            }
        } finally {
            self::$inInspect = false;
        }

        return $query;
    }
}
