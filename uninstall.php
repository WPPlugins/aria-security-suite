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
    'ariasesu_local_waf_enabled',
    'ariasesu_ip_allowlist',
    'ariasesu_ip_blocklist',
    'ariasesu_custom_waf_rules',
    'ariasesu_waf_challenge_enabled',
    'ariasesu_geo_mode',
    'ariasesu_geo_countries',
    'ariasesu_geo_blocking_enabled',
    'ariasesu_geo_blocked_countries',
    'ariasesu_hardening_file_editor',
    'ariasesu_hardening_user_enum',
    'ariasesu_hardening_rest_lock',
    'ariasesu_hardening_app_passwords',
    'ariasesu_hardening_force_ssl',
    'ariasesu_hardening_secure_cookies',
    'ariasesu_xmlrpc_mode',
    'ariasesu_password_policy',
    'ariasesu_password_min_length',
    'ariasesu_hibp_enabled',
    'ariasesu_totp_force_roles',
    'ariasesu_login_alerts',
    'ariasesu_admin_ip_allowlist',
    'ariasesu_audit_log',
    'ariasesu_email_digest',
    'ariasesu_auto_quarantine',
    'ariasesu_checksum_enabled',
    'ariasesu_checksum_mismatches',
    'ariasesu_checksum_last_run',
    'ariasesu_hsts_enabled',
    'ariasesu_hsts_max_age',
    'ariasesu_referrer_policy',
    'ariasesu_permissions_policy',
    'ariasesu_hide_login_enabled',
    'ariasesu_hide_login_slug',
    'ariasesu_endpoint_rate_limit',
    'ariasesu_woo_protection',
    'ariasesu_virtual_patch',
    'ariasesu_virtual_patches',
    'ariasesu_schema_version',
    'ariasesu_infected_files',
    'ariasesu_db_infections',
    'ariasesu_last_malware_scan',
    'ariasesu_quarantine',
    'ariasesu_last_digest',
    'ariasesu_onboarding_done',
    'ariasesu_2fa_enabled',
    'ariasesu_scanner_enabled',
    'ariasesu_live_traffic_enabled',
    'ariasesu_block_php_uploads',
    'ariasesu_cf_integration_enabled',
    'ariasesu_cf_zone_id',
    'ariasesu_cf_api_token',
    'ariasesu_magic_link_enabled',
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
