<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Services;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

/**
 * Cross-site plugin / update intelligence from the central API.
 */
final class CentralReporting
{
    public static function register(): void
    {
        add_action('ariasesu_cron_sync', [self::class, 'refreshPluginReport'], 20);
    }

    public static function refreshPluginReport(): void
    {
        if (! Options::isConfigured() || ! Options::vulnerabilityScannerEnabled()) {
            return;
        }
        // Throttle to at most once every 6 hours instead of every 15-minute sync tick.
        if (get_transient('ariasesu_plugin_report_cd')) {
            return;
        }
        set_transient('ariasesu_plugin_report_cd', '1', 6 * HOUR_IN_SECONDS);
        if (! function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugins = get_plugins();
        $slugs = [];
        foreach ($plugins as $file => $data) {
            if (is_array($data) && isset($data['Name'])) {
                $slugs[] = [
                    'file' => $file,
                    'name' => (string) $data['Name'],
                    'version' => (string) ($data['Version'] ?? ''),
                ];
            }
        }
        $client = new Client();
        $res = $client->postJson('/v1/reports/plugins-outdated', [
            'site_url' => home_url(),
            'plugins' => $slugs,
        ]);
        if ($res['ok'] && is_array($res['body'])) {
            update_option('ariasesu_bulk_plugin_report', $res['body'], false);
            update_option('ariasesu_bulk_plugin_report_ts', time(), false);
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function getCachedReport(): ?array
    {
        $r = get_option('ariasesu_bulk_plugin_report', null);
        if (! is_array($r)) {
            return null;
        }

        return $r;
    }

    public static function getCachedReportTime(): int
    {
        return (int) get_option('ariasesu_bulk_plugin_report_ts', 0);
    }
}
