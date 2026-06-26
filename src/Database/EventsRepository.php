<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Database;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Local security events before remote sync.
 */
final class EventsRepository
{
    public static function insert(string $type, string $level, ?string $ip, string $message, ?array $context = null, bool $synced = false): int
    {
        global $wpdb;
        $table = Tables::events();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $wpdb->insert(
            $table,
            [
                'created_at' => current_time('mysql'),
                'event_type' => $type,
                'level' => $level,
                'ip' => $ip,
                'message' => $message,
                'context' => $context !== null ? wp_json_encode($context) : null,
                'synced' => $synced ? 1 : 0,
            ],
            ['%s', '%s', '%s', '%s', '%s', '%d']
        );

        return (int) $wpdb->insert_id;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function getUnsynced(int $limit = 50): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT * FROM %i WHERE synced = 0 ORDER BY id ASC LIMIT %d',
                Tables::events(),
                $limit
            ),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }

    public static function markSynced(array $ids): void
    {
        $ids = array_values(array_filter(array_map('intval', $ids)));
        if ($ids === []) {
            return;
        }
        global $wpdb;
        $table = Tables::events();
        foreach ($ids as $id) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->update(
                $table,
                ['synced' => 1],
                ['id' => $id],
                ['%d'],
                ['%d']
            );
        }
    }

    public static function deleteOlderThanDays(int $days): int
    {
        global $wpdb;
        $days = max(1, $days);
        $cutoff = gmdate('Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return (int) $wpdb->query(
            $wpdb->prepare(
                'DELETE FROM %i WHERE created_at < %s',
                Tables::events(),
                $cutoff
            )
        );
    }
}
