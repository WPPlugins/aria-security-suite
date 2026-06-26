<?php

declare(strict_types=1);

if (! defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

$ariasesu_opts = [
    'ariasesu_credentials_enc',
    'ariasesu_vault_key',
    'ariasesu_fail_mode',
    'ariasesu_trusted_proxy_headers',
    'ariasesu_waf_cache_ttl',
    'ariasesu_webhook_slack',
    'ariasesu_webhook_telegram',
    'ariasesu_webhook_generic',
    'ariasesu_sandbox_consent',
    'ariasesu_last_heartbeat',
    'ariasesu_last_heartbeat_ok',
    'ariasesu_bans_cursor',
    'ariasesu_global_bans',
    'ariasesu_log_queue',
    'ariasesu_honeypot_login',
    'ariasesu_login_secret',
    'ariasesu_form_honeypot',
    'ariasesu_sql_monitor_extended',
    'ariasesu_csp_header',
    'ariasesu_x_frame_options',
    'ariasesu_x_content_type_nosniff',
    'ariasesu_behavioral_analysis',
    'ariasesu_rapid_nav_threshold',
    'ariasesu_log_retention_days',
    'ariasesu_ua_filter_enabled',
    'ariasesu_login_intel_fail',
    'ariasesu_xmlrpc_disabled',
    'ariasesu_device_fingerprint',
    'ariasesu_use_action_scheduler',
    'ariasesu_vuln_scanner_enabled',
    'ariasesu_vulnerable_plugins',
    'ariasesu_bulk_plugin_report',
    'ariasesu_bulk_plugin_report_ts',
];

foreach ($ariasesu_opts as $ariasesu_opt) {
    delete_option($ariasesu_opt);
}

$ariasesu_legacy_opts = [
    'wp_security_credentials_enc',
    'wp_security_vault_key',
    'wp_security_fail_mode',
    'wp_security_vuln_scanner_enabled',
    'wp_security_bulk_plugin_report',
    'wp_security_bulk_plugin_report_ts',
    'ariasesu_legacy_migrated_v125',
];

foreach ($ariasesu_legacy_opts as $ariasesu_legacy_opt) {
    delete_option($ariasesu_legacy_opt);
}

delete_transient('ariasesu_quota_cache');
delete_transient('ariasesu_ua_bad_rules');

global $wpdb;
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}ariasesu_integrity");
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}ariasesu_rate");
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}ariasesu_events");
