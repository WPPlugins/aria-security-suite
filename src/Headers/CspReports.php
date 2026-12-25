<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Headers;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ids\RateLimiter;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;

/**
 * Local Content-Security-Policy violation report collector.
 */
final class CspReports
{
    private const OPTION = 'ariasesu_csp_violations';

    public static function register(): void
    {
        add_action('rest_api_init', [self::class, 'registerRoutes']);
    }

    public static function registerRoutes(): void
    {
        register_rest_route(
            'aria-security-suite/v1',
            '/csp-report',
            [
                'methods' => 'POST',
                'permission_callback' => '__return_true',
                'callback' => [self::class, 'ingest'],
            ]
        );
    }

    public static function endpointUrl(): string
    {
        return rest_url('aria-security-suite/v1/csp-report');
    }

    public static function ingest(\WP_REST_Request $request): \WP_REST_Response
    {
        if (Options::getCspHeader() === '') {
            return new \WP_REST_Response(null, 204);
        }
        $ip = ClientIp::get();
        $bucket = 'csp_' . hash('sha256', $ip);
        if (RateLimiter::isLimited($bucket, 40)) {
            return new \WP_REST_Response(null, 429);
        }
        RateLimiter::hit($bucket, 40);

        $raw = (string) $request->get_body();
        if ($raw === '' || strlen($raw) > 16384) {
            return new \WP_REST_Response(null, 204);
        }

        $decoded = json_decode($raw, true);
        if (! is_array($decoded)) {
            return new \WP_REST_Response(null, 204);
        }

        $reports = [];
        if (isset($decoded['csp-report']) && is_array($decoded['csp-report'])) {
            $reports[] = $decoded['csp-report'];
        } elseif (isset($decoded[0]) && is_array($decoded[0])) {
            foreach (array_slice($decoded, 0, 5) as $item) {
                if (is_array($item) && isset($item['body']) && is_array($item['body'])) {
                    $reports[] = $item['body'];
                }
            }
        }

        if ($reports === []) {
            return new \WP_REST_Response(null, 204);
        }

        $stored = self::all();
        foreach ($reports as $r) {
            $stored[] = [
                'ts' => time(),
                'document_uri' => substr(sanitize_text_field((string) ($r['document-uri'] ?? $r['documentURL'] ?? '')), 0, 300),
                'directive' => substr(sanitize_text_field((string) ($r['violated-directive'] ?? $r['effective-directive'] ?? $r['effectiveDirective'] ?? '')), 0, 120),
                'blocked_uri' => substr(sanitize_text_field((string) ($r['blocked-uri'] ?? $r['blockedURL'] ?? '')), 0, 300),
                'source_file' => substr(sanitize_text_field((string) ($r['source-file'] ?? $r['sourceFile'] ?? '')), 0, 200),
                'line' => (int) ($r['line-number'] ?? $r['lineNumber'] ?? 0),
            ];
        }
        if (count($stored) > 100) {
            $stored = array_slice($stored, -100);
        }
        update_option(self::OPTION, $stored, false);

        return new \WP_REST_Response(null, 204);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function all(): array
    {
        $raw = get_option(self::OPTION, []);

        return is_array($raw) ? array_values($raw) : [];
    }

    public static function clear(): void
    {
        delete_option(self::OPTION);
    }
}
