<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Reporting;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

final class WebhookNotifier
{
    public static function register(): void
    {
        // Hooks registered from other modules calling maybeAlert.
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function maybeAlert(string $severity, string $title, array $payload): void
    {
        if ($severity !== 'high') {
            return;
        }

        // Alert throttling / cooldown to prevent webhook flooding during attacks.
        $cooldown = Options::getAlertCooldown();
        if ($cooldown > 0) {
            $cdKey = 'ariasesu_alert_cd_' . substr(hash('sha256', $severity . '|' . $title), 0, 20);
            $state = get_transient($cdKey);
            $now = time();
            if (is_array($state) && isset($state['until']) && (int) $state['until'] > $now) {
                $state['suppressed'] = (int) ($state['suppressed'] ?? 0) + 1;
                set_transient($cdKey, $state, max(60, ((int) $state['until'] - $now) + 60));

                return;
            }
            $suppressed = is_array($state) ? (int) ($state['suppressed'] ?? 0) : 0;
            if ($suppressed > 0) {
                $payload['suppressed_count'] = $suppressed;
            }
            set_transient($cdKey, ['until' => $now + $cooldown, 'suppressed' => 0], $cooldown + 60);
        }

        $slack = Options::getWebhookUrl('slack');
        if (self::isAllowedWebhookUrl($slack)) {
            wp_safe_remote_post($slack, [
                'timeout' => 2,
                'blocking' => false,
                'redirection' => 0,
                'headers' => ['Content-Type' => 'application/json'],
                'body' => wp_json_encode(['text' => $title . ' ' . wp_json_encode($payload)]),
            ]);
        }
        $tg = Options::getWebhookUrl('telegram');
        if (self::isAllowedWebhookUrl($tg)) {
            wp_safe_remote_post($tg, [
                'timeout' => 2,
                'blocking' => false,
                'redirection' => 0,
                'body' => ['text' => $title . ' ' . wp_json_encode($payload)],
            ]);
        }
        $generic = Options::getGenericWebhookUrl();
        if (self::isAllowedWebhookUrl($generic)) {
            wp_safe_remote_post($generic, [
                'timeout' => 2,
                'blocking' => false,
                'redirection' => 0,
                'headers' => ['Content-Type' => 'application/json'],
                'body' => wp_json_encode([
                    'severity' => $severity,
                    'title' => $title,
                    'payload' => $payload,
                    'site' => home_url(),
                    'ts' => time(),
                ]),
            ]);
        }
    }

    private static function isAllowedWebhookUrl(string $url): bool
    {
        if ($url === '') {
            return false;
        }
        $scheme = strtolower((string) wp_parse_url($url, PHP_URL_SCHEME));

        return $scheme === 'https';
    }
}
