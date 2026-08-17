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
        add_action('plugins_loaded', [self::class, 'maybeCheck'], 2);
    }

    public static function maybeCheck(): void
    {
        if (is_admin() || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $pathEarly = RequestSanitizer::requestPath($_SERVER);
        if (strpos($pathEarly, 'wp-cron.php') !== false) {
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

        $bucket = hash('sha256', $ip . '|' . substr($ua, 0, 120));
        $cacheKey = 'ariasesu_waf_' . $bucket;
        $cached = get_transient($cacheKey);
        if (is_array($cached) && isset($cached['action'])) {
            self::enforce((string) $cached['action']);

            return;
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
        $res = $client->postJson('/v1/waf/check', $payload);
        if (! $res['ok'] || ! is_array($res['body'])) {
            if (Options::getFailMode() === 'closed') {
                self::blockSilently();
            }

            return;
        }

        $action = (string) ($res['body']['action'] ?? 'allow');
        $out = ['action' => $action];
        set_transient($cacheKey, $out, Options::getWafCacheTtl());
        self::enforce($action);
    }

    private static function enforce(string $action): void
    {
        if ($action === 'block') {
            self::blockSilently();
        }
        if ($action === 'challenge') {
            if (Options::wafChallengeEnabled() && ! ChallengePage::hasPassed()) {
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
