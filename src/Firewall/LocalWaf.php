<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Standalone request inspection. Does not require the Enterprise API.
 */
final class LocalWaf
{
    /**
     * @return array{action: string, reason: string}|null
     */
    public static function inspect(): ?array
    {
        if (! Options::localWafEnabled()) {
            return null;
        }
        if (IpAccessList::isAllowlisted()) {
            return null;
        }
        if (function_exists('is_user_logged_in') && is_user_logged_in() && current_user_can('manage_options')) {
            return null;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $rawUri = isset($server['REQUEST_URI']) ? (string) wp_unslash($server['REQUEST_URI']) : '';
        $rawQuery = isset($server['QUERY_STRING']) ? (string) wp_unslash($server['QUERY_STRING']) : '';
        $decodedPath = self::decodeForInspection((string) (wp_parse_url($rawUri, PHP_URL_PATH) ?: '/'), false);
        $decodedQuery = self::decodeForInspection($rawQuery, true);
        $path = strtolower($decodedPath);
        $query = strtolower($decodedQuery);
        $ua = strtolower(RequestSanitizer::userAgent($server));

        // Do not run XSS/SQLi body signatures against Aria's own CSP violation report collector.
        $isCspReport = strpos($path, '/aria-security-suite/v1/csp-report') !== false
            || strpos($query, 'aria-security-suite/v1/csp-report') !== false;
        if (! $isCspReport) {
            $hay = $query . "\n" . $path . "\n" . self::safePostHaystack();

            foreach (self::signatures() as $reason => $pattern) {
                if (preg_match($pattern, $hay) === 1) {
                    return ['action' => 'block', 'reason' => $reason];
                }
            }
        }

        foreach (Options::getCustomWafRules() as $rule) {
            $hit = self::matchCustomRule($rule, $path, $query, $ua);
            if ($hit !== null) {
                return $hit;
            }
        }

        if (Options::virtualPatchEnabled()) {
            foreach (Options::getVirtualPatches() as $rule) {
                $hit = self::matchCustomRule($rule, $path, $query, $ua);
                if ($hit !== null) {
                    return $hit;
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $rule
     * @return array{action: string, reason: string}|null
     */
    private static function matchCustomRule(array $rule, string $path, string $query, string $ua): ?array
    {
        $type = isset($rule['type']) ? (string) $rule['type'] : '';
        $value = isset($rule['value']) ? strtolower((string) $rule['value']) : '';
        if ($value === '') {
            return null;
        }
        $action = isset($rule['action']) && $rule['action'] === 'challenge' ? 'challenge' : 'block';
        $id = isset($rule['id']) ? (string) $rule['id'] : 'custom';
        $matched = false;
        if ($type === 'path_contains' && strpos($path, $value) !== false) {
            $matched = true;
        } elseif ($type === 'query_contains' && strpos($query, $value) !== false) {
            $matched = true;
        } elseif ($type === 'ua_contains' && strpos($ua, $value) !== false) {
            $matched = true;
        }
        if (! $matched) {
            return null;
        }

        return ['action' => $action, 'reason' => 'rule:' . $id];
    }

    /**
     * @return array<string, string>
     */
    private static function signatures(): array
    {
        return [
            'sqli_union' => '/union(?:\s+all|\s*\/\*.*?\*\/)*\s+select/is',
            'sqli_schema' => '/information_schema/i',
            'sqli_outfile' => '/into\s+(out|dump)file/i',
            'sqli_sleep' => '/\b(sleep|benchmark)\s*\(/i',
            'xss_script' => '/<\s*script\b/i',
            'xss_js_uri' => '/javascript\s*:/i',
            'traversal' => '/\.\.(\/|\\\\)/',
            'wrapper_php' => '/php:\/\//i',
            'wrapper_expect' => '/expect:\/\//i',
            'wrapper_data' => '/data:\/\/text/i',
            'wp_config' => '/wp-config\.php/i',
            'passwd' => '/\/etc\/passwd/i',
        ];
    }

    private static function decodeForInspection(string $value, bool $plusAsSpace = false): string
    {
        $decoded = $value;
        for ($i = 0; $i < 2; $i++) {
            $next = $plusAsSpace ? urldecode($decoded) : rawurldecode($decoded);
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }

        return str_replace("\0", '', $decoded);
    }

    private static function safePostHaystack(): string
    {
        $parts = [];
        $budget = 16384;
        if (! empty($_POST) && is_array($_POST)) {
            self::flattenPost($_POST, '', $parts, $budget, 0);
        }

        // Inspect raw JSON/XML request bodies when $_POST is empty.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $contentType = strtolower(RequestSanitizer::serverString($_SERVER, 'CONTENT_TYPE'));
        if ($budget > 0 && ($contentType !== '' && (strpos($contentType, 'json') !== false || strpos($contentType, 'xml') !== false))) {
            $rawBody = @file_get_contents('php://input', false, null, 0, $budget);
            if (is_string($rawBody) && $rawBody !== '') {
                $parts[] = self::decodeForInspection($rawBody);
            }
        }

        return strtolower(implode('&', $parts));
    }

    /**
     * @param array<mixed> $data
     * @param list<string> $parts
     */
    private static function flattenPost(array $data, string $prefix, array &$parts, int &$budget, int $depth): void
    {
        if ($depth > 5 || $budget <= 0) {
            return;
        }
        foreach ($data as $key => $value) {
            if ($budget <= 0) {
                return;
            }
            $fullKey = $prefix === '' ? (string) $key : $prefix . '[' . (string) $key . ']';
            if (is_array($value)) {
                self::flattenPost($value, $fullKey, $parts, $budget, $depth + 1);
                continue;
            }
            if (is_scalar($value)) {
                $unslashed = (string) wp_unslash((string) $value);
                $chunk = substr(self::decodeForInspection($unslashed, true), 0, min(2048, $budget));
                $entry = $fullKey . '=' . $chunk;
                $parts[] = $entry;
                $budget -= strlen($entry);
            }
        }
    }

    /**
     * @param array{action: string, reason: string} $decision
     */
    public static function enforce(array $decision): void
    {
        if ($decision['action'] === 'challenge' && Options::wafChallengeEnabled() && ChallengePage::hasPassed()) {
            return;
        }

        $ip = ClientIp::get();
        if (Options::getWafMode() === 'monitor') {
            RemoteLogger::log('waf_monitor', 'info', 'Local WAF monitor match (not blocked)', [
                'ip' => $ip,
                'reason' => $decision['reason'],
                'action' => $decision['action'],
            ]);

            return;
        }

        RemoteLogger::log('waf_block', 'warning', 'Local WAF matched', [
            'ip' => $ip,
            'reason' => $decision['reason'],
            'action' => $decision['action'],
        ]);
        WebhookNotifier::maybeAlert('high', 'Local WAF block', [
            'ip' => $ip,
            'reason' => $decision['reason'],
        ]);

        if ($decision['action'] === 'challenge' && Options::wafChallengeEnabled()) {
            ChallengePage::renderAndExit();
        }
        do_action('ariasesu_waf_blocked', $ip, $decision['reason']);
        IpAccessList::deny();
    }
}
