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
        global $wpdb;
        $table = Tables::rate();
        $windowStart = (int) floor(time() / self::WINDOW) * self::WINDOW;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $row = $wpdb->get_row(
            $wpdb->prepare(
                'SELECT id, hits FROM %i WHERE bucket = %s AND window_start = %d',
                Tables::rate(),
                $bucket,
                $windowStart
            ),
            ARRAY_A
        );
        $maxHits = self::maxHitsForRisk($riskScore);
        if (! $row) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->insert(
                $table,
                [
                    'bucket' => $bucket,
                    'window_start' => $windowStart,
                    'hits' => 1,
                    'risk_score' => $riskScore,
                ],
                ['%s', '%d', '%d', '%d']
            );

            return 1;
        }
        $hits = (int) $row['hits'] + 1;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->update(
            $table,
            ['hits' => $hits, 'risk_score' => $riskScore],
            ['id' => (int) $row['id']],
            ['%d', '%d'],
            ['%d']
        );

        return min($hits, $maxHits);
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
