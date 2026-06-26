<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

final class HideLogin
{
    public static function register(): void
    {
        if (! self::isEnabled()) {
            return;
        }

        add_action('init', [self::class, 'interceptLoginRequest'], 1);
        add_filter('site_url', [self::class, 'filterSiteUrl'], 10, 4);
        add_filter('network_site_url', [self::class, 'filterSiteUrl'], 10, 3);
        add_filter('wp_redirect', [self::class, 'filterRedirect'], 10, 2);
    }

    private static function isEnabled(): bool
    {
        return (bool) get_option('ariasesu_hide_login_enabled', false);
    }

    private static function getSlug(): string
    {
        $slug = get_option('ariasesu_hide_login_slug', 'wps-login');
        return is_string($slug) && $slug !== '' ? $slug : 'wps-login';
    }

    public static function interceptLoginRequest(): void
    {
        $requestUri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        $path = wp_parse_url($requestUri, PHP_URL_PATH) ?: '';
        $path = trim($path, '/');
        $slug = self::getSlug();

        // If trying to access wp-login.php directly without the correct query arg or action
        if (strpos($requestUri, 'wp-login.php') !== false) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $action = isset($_GET['action']) ? sanitize_text_field(wp_unslash($_GET['action'])) : '';
            // Allow postpass or logout
            if (in_array($action, ['postpass', 'logout', 'lostpassword', 'resetpass'], true)) {
                return;
            }
            // Block access
            wp_die(
                esc_html__('Unauthorized access.', 'aria-security-suite'),
                esc_html__('Error', 'aria-security-suite'),
                ['response' => 403]
            );
        }

        // If accessing the custom slug
        $parts = explode('/', $path);
        $lastPart = end($parts);
        if ($lastPart === $slug) {
            global $error, $interim_login, $action, $user_login;
            $_SERVER['REQUEST_URI'] = str_replace($slug, 'wp-login.php', $requestUri);
            @require_once ABSPATH . 'wp-login.php';
            exit;
        }
    }

    /**
     * @param string $url
     * @param string $path
     * @param string|null $scheme
     * @param int|null $blog_id
     * @return string
     */
    public static function filterSiteUrl(string $url, string $path, ?string $scheme = null, ?int $blog_id = null): string
    {
        if (strpos($url, 'wp-login.php') !== false) {
            $slug = self::getSlug();
            return str_replace('wp-login.php', $slug, $url);
        }
        return $url;
    }

    public static function filterRedirect(string $location, int $status): string
    {
        if (strpos($location, 'wp-login.php') !== false) {
            $slug = self::getSlug();
            return str_replace('wp-login.php', $slug, $location);
        }
        return $location;
    }
}
