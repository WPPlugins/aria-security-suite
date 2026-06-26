<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Database;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Plugin table names (suffix constants + prefixed helpers).
 *
 * Prepared queries use the %i identifier placeholder (WordPress 6.2+).
 */
final class Tables
{
    public const EVENTS = 'ariasesu_events';

    public const RATE = 'ariasesu_rate';

    public const INTEGRITY = 'ariasesu_integrity';

    public const LEGACY_EVENTS = 'wpsec_events';

    public const LEGACY_RATE = 'wpsec_rate';

    public const LEGACY_INTEGRITY = 'wpsec_integrity';

    public static function events(): string
    {
        global $wpdb;

        return $wpdb->prefix . self::EVENTS;
    }

    public static function rate(): string
    {
        global $wpdb;

        return $wpdb->prefix . self::RATE;
    }

    public static function integrity(): string
    {
        global $wpdb;

        return $wpdb->prefix . self::INTEGRITY;
    }

    /**
     * @return array<string, string> legacy suffix => new suffix
     */
    public static function legacyMigrationPairs(): array
    {
        return [
            self::LEGACY_EVENTS => self::EVENTS,
            self::LEGACY_RATE => self::RATE,
            self::LEGACY_INTEGRITY => self::INTEGRITY,
        ];
    }

    public static function prefixed(string $suffix): string
    {
        self::assertAllowedSuffix($suffix);
        global $wpdb;

        return $wpdb->prefix . $suffix;
    }

    private static function assertAllowedSuffix(string $suffix): void
    {
        static $allowed = [
            self::EVENTS,
            self::RATE,
            self::INTEGRITY,
            self::LEGACY_EVENTS,
            self::LEGACY_RATE,
            self::LEGACY_INTEGRITY,
        ];

        if (! in_array($suffix, $allowed, true)) {
            throw new \InvalidArgumentException('Invalid table suffix.');
        }
    }
}
