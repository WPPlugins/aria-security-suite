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

        add_action('init', [self::class, 'interceptDirectAccess'], 1);
        add_action('wp_loaded', [self::class, 'serveCustomLoginSlug'], 1);
        add_action('plugins_loaded', static function (): void {
            remove_action('template_redirect', 'wp_redirect_admin_locations', 1000);
        }, 20);
        add_action('init', static function (): void {
            remove_action('template_redirect', 'wp_redirect_admin_locations', 1000);
        }, 20);
        add_filter('site_url', [self::class, 'filterSiteUrl'], 10, 4);
        add_filter('network_site_url', [self::class, 'filterSiteUrl'], 10, 3);
        add_filter('wp_redirect', [self::class, 'filterRedirect'], 10, 2);
    }

    public static function blockUnauthenticatedAdmin(): void
    {
        if (! is_admin() || is_user_logged_in() || wp_doing_ajax() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }
        $script = isset($_SERVER['SCRIPT_NAME']) ? strtolower(basename((string) $_SERVER['SCRIPT_NAME'])) : '';
        if (in_array($script, ['admin-post.php', 'admin-ajax.php', 'async-upload.php', 'options.php'], true)) {
            return;
        }
        wp_die(
            esc_html__('Unauthorized access.', 'aria-security-suite'),
            esc_html__('Error', 'aria-security-suite'),
            ['response' => 403]
        );
    }

    private static function isEnabled(): bool
    {
        return Options::hideLoginEnabled();
    }

    private static function getSlug(): string
    {
        return Options::getHideLoginSlug();
    }

    private static function relativeRequestPath(): string
    {
        $requestUri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
        $path = (string) (wp_parse_url($requestUri, PHP_URL_PATH) ?: '');
        $trimmedPath = trim($path, '/');
        foreach ([site_url('/'), home_url('/')] as $baseUrl) {
            $basePath = trim((string) (wp_parse_url($baseUrl, PHP_URL_PATH) ?: ''), '/');
            if ($basePath !== '' && stripos($trimmedPath, $basePath) === 0) {
                $rest = substr($trimmedPath, strlen($basePath));
                if ($rest === '' || $rest[0] === '/') {
                    return ltrim($rest, '/');
                }
            }
        }

        return $trimmedPath;
    }

    public static function interceptDirectAccess(): void
    {
        if ((defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }

        // Block unauthenticated wp-admin requests before wp-admin/admin.php runs auth_redirect() and leaks the hidden slug.
        self::blockUnauthenticatedAdmin();

        $relativePath = self::relativeRequestPath();
        $relLower = strtolower($relativePath);

        // Block direct requests to wp-login.php (case-insensitive for Windows/macOS).
        $scriptName = isset($_SERVER['SCRIPT_NAME']) ? strtolower(basename((string) $_SERVER['SCRIPT_NAME'])) : '';
        $isDirectWpLogin = $relLower === 'wp-login.php' || strtolower(basename($relativePath)) === 'wp-login.php' || $scriptName === 'wp-login.php';
        if ($isDirectWpLogin) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $action = isset($_REQUEST['action']) ? sanitize_text_field(wp_unslash((string) $_REQUEST['action'])) : '';
            if ($action === 'postpass') {
                return;
            }
            if ($action === 'logout' && is_user_logged_in()) {
                return;
            }
            wp_die(
                esc_html__('Unauthorized access.', 'aria-security-suite'),
                esc_html__('Error', 'aria-security-suite'),
                ['response' => 403]
            );
        }
    }

    public static function serveCustomLoginSlug(): void
    {
        if ((defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }
        $relativePath = self::relativeRequestPath();
        $slug = self::getSlug();
        if (strtolower($relativePath) !== strtolower($slug)) {
            return;
        }

        global $pagenow, $error, $errors, $interim_login, $action, $user_login, $redirect_to, $reauth, $http_post, $user_id;
        $pagenow = 'wp-login.php';
        $requestUri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
        $query = (string) (wp_parse_url($requestUri, PHP_URL_QUERY) ?: '');
        $sitePath = trim((string) (wp_parse_url(site_url('/'), PHP_URL_PATH) ?: ''), '/');
        $newPath = ($sitePath !== '' ? '/' . $sitePath : '') . '/wp-login.php';
        $_SERVER['REQUEST_URI'] = $query !== '' ? $newPath . '?' . $query : $newPath;
        require_once ABSPATH . 'wp-login.php';
        exit;
    }

    /**
     * WordPress may pass a null path or scheme into these URL filters.
     *
     * @param mixed $url
     * @param mixed $path
     * @param mixed $scheme
     * @param mixed $blog_id
     */
    public static function filterSiteUrl($url, $path = '', $scheme = null, $blog_id = null): string
    {
        unset($path, $scheme, $blog_id);
        if (! is_string($url) || strpos($url, 'wp-login.php') === false) {
            return is_string($url) ? $url : '';
        }
        if (strpos($url, 'action=postpass') !== false) {
            return $url;
        }
        $slug = self::getSlug();

        return str_replace('wp-login.php', $slug, $url);
    }

    /**
     * @param mixed $location
     * @param mixed $status
     */
    public static function filterRedirect($location, $status = 302): string
    {
        unset($status);
        if (! is_string($location) || strpos($location, 'wp-login.php') === false) {
            return is_string($location) ? $location : '';
        }
        if (strpos($location, 'action=postpass') !== false) {
            return $location;
        }
        $slug = self::getSlug();

        return str_replace('wp-login.php', $slug, $location);
    }
}
