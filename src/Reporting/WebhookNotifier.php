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
        $slack = Options::getWebhookUrl('slack');
        if ($slack !== '') {
            wp_remote_post($slack, [
                'timeout' => 5,
                'headers' => ['Content-Type' => 'application/json'],
                'body' => wp_json_encode(['text' => $title . ' ' . wp_json_encode($payload)]),
            ]);
        }
        $tg = Options::getWebhookUrl('telegram');
        if ($tg !== '') {
            wp_remote_post($tg, [
                'timeout' => 5,
                'body' => ['text' => $title . ' ' . wp_json_encode($payload)],
            ]);
        }
        $generic = Options::getGenericWebhookUrl();
        if ($generic !== '') {
            wp_remote_post($generic, [
                'timeout' => 8,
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
}
