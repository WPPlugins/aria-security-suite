<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

use AriaSecuritySuite\Database\Tables;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Adaptive rate limiting using local buckets + optional intel score.
 */
final class RateLimiter
{
    private const WINDOW = 300;

    public static function hit(string $bucket, int $riskScore = 0): int
    {
        $hits = self::hitRaw($bucket, $riskScore);

        return min($hits, self::maxHitsForRisk($riskScore));
    }

    public static function hitRaw(string $bucket, int $riskScore = 0): int
    {
        global $wpdb;
        $windowStart = (int) floor(time() / self::WINDOW) * self::WINDOW;
        $riskScore = max(0, min(100, $riskScore));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query(
            $wpdb->prepare(
                'INSERT INTO %i (bucket, window_start, hits, risk_score) VALUES (%s, %d, 1, %d)
                 ON DUPLICATE KEY UPDATE hits = hits + 1, risk_score = GREATEST(risk_score, VALUES(risk_score))',
                Tables::rate(),
                $bucket,
                $windowStart,
                $riskScore
            )
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return (int) $wpdb->get_var(
            $wpdb->prepare(
                'SELECT hits FROM %i WHERE bucket = %s AND window_start = %d',
                Tables::rate(),
                $bucket,
                $windowStart
            )
        );
    }

    public static function clearBucket(string $bucket): void
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query(
            $wpdb->prepare(
                'DELETE FROM %i WHERE bucket = %s',
                Tables::rate(),
                $bucket
            )
        );
    }

    public static function pruneOld(int $maxAgeSeconds = 86400): int
    {
        global $wpdb;
        $cutoff = time() - max(self::WINDOW, $maxAgeSeconds);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return (int) $wpdb->query(
            $wpdb->prepare(
                'DELETE FROM %i WHERE window_start < %d',
                Tables::rate(),
                $cutoff
            )
        );
    }

    public static function isLimited(string $bucket, int $riskScore = 0): bool
    {
        global $wpdb;
        $windowStart = (int) floor(time() / self::WINDOW) * self::WINDOW;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $hits = (int) $wpdb->get_var(
            $wpdb->prepare(
                'SELECT hits FROM %i WHERE bucket = %s AND window_start = %d',
                Tables::rate(),
                $bucket,
                $windowStart
            )
        );
        $maxHits = self::maxHitsForRisk($riskScore);

        return $hits >= $maxHits;
    }

    private static function maxHitsForRisk(int $riskScore): int
    {
        $base = 40;
        if ($riskScore >= 70) {
            return 5;
        }
        if ($riskScore >= 40) {
            return 15;
        }

        return $base;
    }
}
