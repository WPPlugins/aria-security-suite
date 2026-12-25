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
                'created_at' => current_time('mysql', true),
                'event_type' => $type,
                'level' => $level,
                'ip' => $ip,
                'message' => $message,
                'context' => $context !== null ? wp_json_encode($context) : null,
                'synced' => $synced ? 1 : 0,
            ],
            ['%s', '%s', '%s', '%s', '%s', '%s', '%d']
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
        $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
        if ($ids === []) {
            return;
        }
        global $wpdb;
        $table = Tables::events();
        foreach (array_chunk($ids, 200) as $chunk) {
            $placeholders = implode(',', array_fill(0, count($chunk), '%d'));
            $params = array_merge([$table], $chunk);
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
            $wpdb->query($wpdb->prepare("UPDATE %i SET synced = 1 WHERE id IN ({$placeholders})", ...$params));
        }
    }

    public static function deleteOlderThanDays(int $days): int
    {
        global $wpdb;
        $days = max(1, $days);
        $cutoff = gmdate('Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS);
        $total = 0;

        for ($i = 0; $i < 10; $i++) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $deleted = (int) $wpdb->query(
                $wpdb->prepare(
                    'DELETE FROM %i WHERE created_at < %s LIMIT 5000',
                    Tables::events(),
                    $cutoff
                )
            );
            $total += $deleted;
            if ($deleted < 5000) {
                break;
            }
        }

        return $total;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function recent(int $limit = 50, ?string $type = null): array
    {
        global $wpdb;
        $limit = max(1, min(500, $limit));
        if ($type === null || $type === '') {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    'SELECT * FROM %i ORDER BY id DESC LIMIT %d',
                    Tables::events(),
                    $limit
                ),
                ARRAY_A
            );
        } else {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    'SELECT * FROM %i WHERE event_type = %s ORDER BY id DESC LIMIT %d',
                    Tables::events(),
                    $type,
                    $limit
                ),
                ARRAY_A
            );
        }

        return is_array($rows) ? $rows : [];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function recentExcluding(int $limit = 50, string $excludedType = 'traffic'): array
    {
        global $wpdb;
        $limit = max(1, min(500, $limit));
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT * FROM %i WHERE event_type != %s ORDER BY id DESC LIMIT %d',
                Tables::events(),
                $excludedType,
                $limit
            ),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }

    /**
     * @param list<string> $types
     * @return list<array<string, mixed>>
     */
    public static function recentByTypes(array $types, int $limit = 80): array
    {
        $clean = array_values(array_filter(array_map('strval', $types)));
        if ($clean === []) {
            return [];
        }
        global $wpdb;
        $limit = max(1, min(500, $limit));
        $placeholders = implode(',', array_fill(0, count($clean), '%s'));
        $params = array_merge([Tables::events()], $clean, [$limit]);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
        $rows = $wpdb->get_results(
            $wpdb->prepare("SELECT * FROM %i WHERE event_type IN ({$placeholders}) ORDER BY id DESC LIMIT %d", ...$params),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }

    public static function countSince(int $timestamp, ?string $type = null): int
    {
        global $wpdb;
        $since = gmdate('Y-m-d H:i:s', max(0, $timestamp));
        if ($type === null || $type === '') {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            return (int) $wpdb->get_var(
                $wpdb->prepare(
                    'SELECT COUNT(*) FROM %i WHERE created_at >= %s',
                    Tables::events(),
                    $since
                )
            );
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return (int) $wpdb->get_var(
            $wpdb->prepare(
                'SELECT COUNT(*) FROM %i WHERE created_at >= %s AND event_type = %s',
                Tables::events(),
                $since,
                $type
            )
        );
    }

    /**
     * @return array<string, int>
     */
    public static function countsByTypeSince(int $timestamp): array
    {
        global $wpdb;
        $since = gmdate('Y-m-d H:i:s', max(0, $timestamp));
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT event_type, COUNT(*) AS total FROM %i WHERE created_at >= %s GROUP BY event_type',
                Tables::events(),
                $since
            ),
            ARRAY_A
        );
        $out = [];
        if (is_array($rows)) {
            foreach ($rows as $row) {
                $out[(string) $row['event_type']] = (int) $row['total'];
            }
        }

        return $out;
    }

    /**
     * Paginated, filterable security event search for the Admin Event Explorer.
     *
     * @param array{type?: string, level?: string, ip?: string, q?: string, page?: int, per_page?: int} $filters
     * @return array{rows: list<array<string, mixed>>, total: int, page: int, pages: int, types: list<string>}
     */
    public static function search(array $filters = []): array
    {
        global $wpdb;
        $table = Tables::events();

        $type = sanitize_key((string) ($filters['type'] ?? ''));
        $level = sanitize_key((string) ($filters['level'] ?? ''));
        $ip = sanitize_text_field((string) ($filters['ip'] ?? ''));
        $q = sanitize_text_field((string) ($filters['q'] ?? ''));
        $page = max(1, (int) ($filters['page'] ?? 1));
        $perPage = max(10, min(100, (int) ($filters['per_page'] ?? 25)));
        $offset = ($page - 1) * $perPage;

        $where = ['1=1'];
        $params = [$table];

        if ($type !== '') {
            $where[] = 'event_type = %s';
            $params[] = $type;
        } else {
            $where[] = "event_type <> 'traffic'";
        }
        if ($level !== '') {
            $where[] = 'level = %s';
            $params[] = $level;
        }
        if ($ip !== '') {
            $where[] = 'ip LIKE %s';
            $params[] = '%' . $wpdb->esc_like($ip) . '%';
        }
        if ($q !== '') {
            $like = '%' . $wpdb->esc_like($q) . '%';
            $where[] = '(message LIKE %s OR context LIKE %s)';
            $params[] = $like;
            $params[] = $like;
        }

        $whereSql = implode(' AND ', $where);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $total = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i WHERE {$whereSql}", ...$params));

        $rowParams = array_merge($params, [$perPage, $offset]);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results(
            $wpdb->prepare("SELECT id, created_at, event_type, level, ip, message, context FROM %i WHERE {$whereSql} ORDER BY id DESC LIMIT %d OFFSET %d", ...$rowParams),
            ARRAY_A
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $types = $wpdb->get_col(
            $wpdb->prepare('SELECT DISTINCT event_type FROM %i ORDER BY event_type ASC LIMIT 50', $table)
        );

        return [
            'rows' => is_array($rows) ? $rows : [],
            'total' => $total,
            'page' => $page,
            'pages' => max(1, (int) ceil($total / $perPage)),
            'types' => is_array($types) ? array_values(array_map('strval', $types)) : [],
        ];
    }

    /**
     * Daily security event counts (excluding routine traffic) for the last $days days.
     *
     * @return list<array{day: string, count: int}>
     */
    public static function dailyTrends(int $days = 14): array
    {
        global $wpdb;
        $days = max(3, min(60, $days));
        $since = gmdate('Y-m-d 00:00:00', time() - ($days - 1) * DAY_IN_SECONDS);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT DATE(created_at) AS day, COUNT(*) AS total FROM %i WHERE created_at >= %s AND event_type <> 'traffic' GROUP BY DATE(created_at) ORDER BY day ASC",
                Tables::events(),
                $since
            ),
            ARRAY_A
        );

        $map = [];
        if (is_array($rows)) {
            foreach ($rows as $row) {
                $map[(string) $row['day']] = (int) $row['total'];
            }
        }

        $out = [];
        for ($i = $days - 1; $i >= 0; $i--) {
            $d = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
            $out[] = ['day' => $d, 'count' => $map[$d] ?? 0];
        }

        return $out;
    }

    /**
     * Top IPs by security events (excluding routine traffic) in the last $days days.
     *
     * @return list<array{ip: string, hits: int}>
     */
    public static function topAttackers(int $days = 7, int $limit = 8): array
    {
        global $wpdb;
        $days = max(1, min(90, $days));
        $limit = max(1, min(50, $limit));
        $since = gmdate('Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT ip, COUNT(*) AS hits FROM %i WHERE created_at >= %s AND event_type <> 'traffic' AND ip IS NOT NULL AND ip <> '' GROUP BY ip ORDER BY hits DESC LIMIT %d",
                Tables::events(),
                $since,
                $limit
            ),
            ARRAY_A
        );

        $out = [];
        if (is_array($rows)) {
            foreach ($rows as $row) {
                $out[] = ['ip' => (string) $row['ip'], 'hits' => (int) $row['hits']];
            }
        }

        return $out;
    }
}
