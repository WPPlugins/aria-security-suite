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
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return null;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $path = strtolower(RequestSanitizer::requestPath($server));
        $query = strtolower(RequestSanitizer::serverString($server, 'QUERY_STRING'));
        $ua = strtolower(RequestSanitizer::userAgent($server));
        $hay = $query . "\n" . $path . "\n" . self::safePostHaystack();

        foreach (self::signatures() as $reason => $pattern) {
            if (preg_match($pattern, $hay) === 1) {
                return ['action' => 'block', 'reason' => $reason];
            }
        }

        foreach (Options::getCustomWafRules() as $rule) {
            $hit = self::matchCustomRule($rule, $path, $query, $ua);
            if ($hit !== null) {
                return $hit;
            }
        }

        foreach (Options::getVirtualPatches() as $rule) {
            $hit = self::matchCustomRule($rule, $path, $query, $ua);
            if ($hit !== null) {
                return $hit;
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
            'sqli_union' => '/union\s+select/i',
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

    private static function safePostHaystack(): string
    {
        if (empty($_POST) || ! is_array($_POST)) {
            return '';
        }
        $parts = [];
        foreach ($_POST as $key => $value) {
            $key = (string) $key;
            if (preg_match('/pass|card|cvv|secret|token|auth/i', $key)) {
                continue;
            }
            if (is_string($value)) {
                $parts[] = $key . '=' . substr($value, 0, 512);
            }
        }

        return strtolower(implode('&', $parts));
    }

    /**
     * @param array{action: string, reason: string} $decision
     */
    public static function enforce(array $decision): void
    {
        $ip = ClientIp::get();
        RemoteLogger::log('waf_block', 'warning', 'Local WAF matched', [
            'ip' => $ip,
            'reason' => $decision['reason'],
            'action' => $decision['action'],
        ]);
        WebhookNotifier::maybeAlert('high', 'Local WAF block', [
            'ip' => $ip,
            'reason' => $decision['reason'],
        ]);

        if ($decision['action'] === 'challenge' && Options::wafChallengeEnabled() && ! ChallengePage::hasPassed()) {
            ChallengePage::renderAndExit();
        }
        IpAccessList::deny();
    }
}
