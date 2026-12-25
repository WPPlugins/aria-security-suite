<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Hardening;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

/**
 * WordPress hardening switches that work without the Enterprise API.
 */
final class HardeningService
{
    public static function bootEarly(): void
    {
        if (Options::hardeningFileEditorEnabled() && ! defined('DISALLOW_FILE_EDIT')) {
            define('DISALLOW_FILE_EDIT', true);
        }
        if (Options::hardeningForceSslEnabled() && function_exists('force_ssl_admin')) {
            force_ssl_admin(true);
        }
    }

    public static function register(): void
    {
        if (Options::hardeningUserEnumEnabled()) {
            add_action('template_redirect', [self::class, 'blockAuthorArchives'], 1);
            add_filter('redirect_canonical', [self::class, 'blockAuthorQuery'], 10, 2);
            add_filter('rest_endpoints', [self::class, 'lockUsersRest']);
            add_filter('oembed_response_data', [self::class, 'stripOembedAuthor'], 10, 1);
            add_filter('wp_sitemaps_add_provider', [self::class, 'disableUsersSitemap'], 10, 2);
        }
        if (Options::hardeningRestLockEnabled()) {
            add_filter('rest_authentication_errors', [self::class, 'restrictAnonymousRest']);
        }
        if (Options::hardeningAppPasswordsDisabled()) {
            add_filter('wp_is_application_passwords_available', '__return_false');
        }
        if (Options::hardeningSecureCookiesEnabled() && is_ssl()) {
            add_filter('secure_auth_cookie', '__return_true');
            add_filter('secure_logged_in_cookie', '__return_true');
        }
        add_filter('the_generator', '__return_empty_string');
        add_action('init', [self::class, 'removeExtraHead'], 20);
    }

    public static function removeExtraHead(): void
    {
        remove_action('wp_head', 'wp_generator');
        if (Options::hardeningUserEnumEnabled()) {
            remove_action('wp_head', 'wlwmanifest_link');
            remove_action('wp_head', 'rsd_link');
        }
    }

    public static function blockAuthorArchives(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $hasAuthorParam = ! is_admin() && (isset($_REQUEST['author']) || isset($_REQUEST['author_name']));
        if (is_author() || $hasAuthorParam) {
            status_header(404);
            nocache_headers();
            wp_die(
                esc_html__('Not found.', 'aria-security-suite'),
                esc_html__('Not Found', 'aria-security-suite'),
                ['response' => 404]
            );
        }
    }

    /**
     * @param mixed  $provider
     * @param string $name
     * @return mixed
     */
    public static function disableUsersSitemap($provider, $name = '')
    {
        if ($name === 'users') {
            return false;
        }

        return $provider;
    }

    /**
     * @param mixed $redirect
     * @param mixed $requested
     * @return mixed
     */
    public static function blockAuthorQuery($redirect, $requested = '')
    {
        unset($requested);
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (isset($_REQUEST['author']) && ! is_admin()) {
            return false;
        }

        return $redirect;
    }

    /**
     * @param array<string, mixed> $endpoints
     * @return array<string, mixed>
     */
    public static function lockUsersRest(array $endpoints): array
    {
        if (is_user_logged_in() && current_user_can('list_users')) {
            return $endpoints;
        }
        foreach ($endpoints as $route => $_data) {
            if (strpos((string) $route, '/wp/v2/users') === 0) {
                unset($endpoints[$route]);
            }
        }

        return $endpoints;
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public static function stripOembedAuthor(array $data): array
    {
        unset($data['author_name'], $data['author_url']);

        return $data;
    }

    /**
     * @param \WP_Error|null|true $result
     * @return \WP_Error|null|true
     */
    public static function restrictAnonymousRest($result)
    {
        if ($result !== true && is_wp_error($result)) {
            return $result;
        }
        if (is_user_logged_in()) {
            return $result;
        }
        $route = '';
        if (isset($GLOBALS['wp']) && $GLOBALS['wp'] instanceof \WP && ! empty($GLOBALS['wp']->query_vars['rest_route'])) {
            $route = (string) $GLOBALS['wp']->query_vars['rest_route'];
        }
        if ($route === '' && isset($_SERVER['REQUEST_URI'])) {
            $uri = sanitize_text_field((string) wp_unslash($_SERVER['REQUEST_URI']));
            $pathOnly = wp_parse_url($uri, PHP_URL_PATH);
            $pathOnly = is_string($pathOnly) ? $pathOnly : '';
            $prefix = '/' . rest_get_url_prefix() . '/';
            $pos = strpos($pathOnly, $prefix);
            if ($pos !== false) {
                $route = substr($pathOnly, $pos + strlen($prefix) - 1);
            }
        }
        $route = '/' . ltrim($route, '/');
        $allowed = apply_filters('ariasesu_anonymous_rest_prefixes', [
            '/oembed/',
            '/contact-form-7/',
            '/wpforms/',
            '/elementor/',
            '/wc/',
            '/wc-auth/',
            '/wc-store/',
            '/aria-security-suite/v1/webauthn/login/',
            '/aria-security-suite/v1/csp-report',
        ]);
        foreach ($allowed as $prefix) {
            $prefix = (string) $prefix;
            if ($prefix !== '' && strpos($route, $prefix) === 0) {
                return $result;
            }
        }

        return new \WP_Error(
            'ariasesu_rest_locked',
            __('REST API is restricted for anonymous users.', 'aria-security-suite'),
            ['status' => 401]
        );
    }
}
