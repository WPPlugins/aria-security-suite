<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Database;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Custom tables: events, rate bursts, integrity snapshots.
 */
final class Schema
{
    public static function maybeUpgrade(): void
    {
        $current = (int) get_option('ariasesu_schema_version', 0);
        if ($current >= 140) {
            return;
        }
        self::createTables();
        update_option('ariasesu_schema_version', 140, true);
    }

    public static function createTables(): void
    {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset = $wpdb->get_charset_collate();
        $events = $wpdb->prefix . 'ariasesu_events';
        $rate = $wpdb->prefix . 'ariasesu_rate';
        $integrity = $wpdb->prefix . 'ariasesu_integrity';

        $sql = "CREATE TABLE {$events} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            created_at DATETIME NOT NULL,
            event_type VARCHAR(64) NOT NULL,
            level VARCHAR(16) NOT NULL DEFAULT 'info',
            ip VARCHAR(45) NULL,
            message TEXT NULL,
            context LONGTEXT NULL,
            synced TINYINT(1) NOT NULL DEFAULT 0,
            PRIMARY KEY (id),
            KEY idx_created (created_at),
            KEY idx_synced (synced),
            KEY idx_type (event_type),
            KEY idx_type_id (event_type, id),
            KEY idx_created_type (created_at, event_type)
        ) {$charset};";

        dbDelta($sql);

        $sql2 = "CREATE TABLE {$rate} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            bucket VARCHAR(128) NOT NULL,
            window_start INT UNSIGNED NOT NULL,
            hits INT UNSIGNED NOT NULL DEFAULT 0,
            risk_score SMALLINT UNSIGNED NOT NULL DEFAULT 0,
            PRIMARY KEY (id),
            UNIQUE KEY uq_bucket_window (bucket, window_start),
            KEY idx_window_start (window_start)
        ) {$charset};";

        dbDelta($sql2);

        $sql3 = "CREATE TABLE {$integrity} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            path_hash CHAR(64) NOT NULL,
            path_text TEXT NOT NULL,
            mtime INT UNSIGNED NOT NULL,
            sha256 CHAR(64) NOT NULL,
            component VARCHAR(16) NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uq_path_hash (path_hash)
        ) {$charset};";

        dbDelta($sql3);
    }

    public static function dropTables(): void
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
        $wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}ariasesu_integrity");
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
        $wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}ariasesu_rate");
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
        $wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}ariasesu_events");
    }
}
