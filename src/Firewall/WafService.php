<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

final class WafService
{
    public static function register(): void
    {
        add_action('init', [self::class, 'maybeCheck'], -5);
    }

    public static function maybeCheck(): void
    {
        if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $scriptFile = isset($_SERVER['SCRIPT_FILENAME']) ? strtolower(basename((string) $_SERVER['SCRIPT_FILENAME'])) : '';
        if ($scriptFile === 'wp-cron.php') {
            return;
        }
        // Only bypass WAF for authenticated administrators on standard wp-admin screens;
        // always inspect unauthenticated admin-ajax.php and admin-post.php endpoints.
        if (
            is_admin()
            && ! wp_doing_ajax()
            && $scriptFile !== 'admin-post.php'
            && function_exists('is_user_logged_in')
            && is_user_logged_in()
            && current_user_can('manage_options')
        ) {
            return;
        }
        if (IpAccessList::isAllowlisted()) {
            return;
        }

        $local = LocalWaf::inspect();
        if ($local !== null) {
            LocalWaf::enforce($local);
        }

        if (! Options::isConfigured()) {
            return;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $ip = ClientIp::get();
        $ua = RequestSanitizer::userAgent($server);
        $method = RequestSanitizer::requestMethod($server);
        $path = RequestSanitizer::requestPath($server);
        $queryKeys = RequestSanitizer::queryKeys($server);
        $bodyLen = RequestSanitizer::contentLength($server);

        $cacheable = in_array($method, ['GET', 'HEAD'], true) && $bodyLen === 0;
        $sortedKeys = $queryKeys;
        sort($sortedKeys);
        $bucket = hash('sha256', $ip . '|' . substr($ua, 0, 120) . '|' . $method . '|' . $path . '|' . implode(',', $sortedKeys));
        $cacheKey = 'ariasesu_waf_' . $bucket;
        if ($cacheable) {
            $cached = get_transient($cacheKey);
            if (is_array($cached) && isset($cached['action'])) {
                self::enforce((string) $cached['action']);

                return;
            }
        }

        $payload = [
            'method' => $method,
            'path' => $path,
            'query_keys' => $queryKeys,
            'body_length' => $bodyLen,
            'user_agent' => $ua,
            'ip' => $ip,
            'country' => RequestSanitizer::countryCode($server),
        ];

        $client = new Client();
        $res = $client->postJson('/v1/waf/check', $payload, 2, 0);
        if (! $res['ok'] || ! is_array($res['body'])) {
            if (Options::getFailMode() === 'closed') {
                self::blockSilently();
            }

            return;
        }

        $action = (string) ($res['body']['action'] ?? 'allow');
        if ($cacheable) {
            $out = ['action' => $action];
            set_transient($cacheKey, $out, Options::getWafCacheTtl());
        }
        self::enforce($action);
    }

    private static function enforce(string $action): void
    {
        if ($action !== 'block' && $action !== 'challenge') {
            return;
        }
        if (Options::getWafMode() === 'monitor') {
            \AriaSecuritySuite\Logging\RemoteLogger::log('waf_monitor', 'info', 'Cloud WAF monitor match (not blocked)', [
                'ip' => ClientIp::get(),
                'action' => $action,
            ]);

            return;
        }
        if ($action === 'block') {
            self::blockSilently();
        }
        if ($action === 'challenge') {
            if (Options::wafChallengeEnabled()) {
                if (ChallengePage::hasPassed()) {
                    return;
                }
                ChallengePage::renderAndExit();
            }
            status_header(429);
            nocache_headers();
            echo esc_html__('Too many suspicious requests.', 'aria-security-suite');
            exit;
        }
    }

    private static function blockSilently(): void
    {
        status_header(403);
        nocache_headers();
        echo esc_html__('Forbidden.', 'aria-security-suite');
        exit;
    }
}
