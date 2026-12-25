<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Honeypot;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Fake login trap at default wp-login.php URL + invisible form fields for bots.
 */
final class HoneypotService
{
    private const HP_FIELD = 'ariasesu_hp';

    public static function register(): void
    {
        add_filter('login_url', [self::class, 'appendLoginToken'], 10, 3);
        add_action('login_init', [self::class, 'onLoginInit'], 0);
        add_action('login_form', [self::class, 'renderLoginTokenField']);
        add_action('login_enqueue_scripts', [self::class, 'enqueueLoginStyles']);
        add_filter('comment_form_default_fields', [self::class, 'commentHoneypotField']);
        add_filter('preprocess_comment', [self::class, 'validateCommentHoneypot'], 5);
        add_action('register_form', [self::class, 'printRegisterHoneypotField']);
        add_filter('registration_errors', [self::class, 'validateRegisterHoneypot'], 5, 3);
    }

    public static function enqueueLoginStyles(): void
    {
        wp_enqueue_style(
            'aria-security-suite-frontend',
            plugins_url('assets/frontend.css', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION
        );
    }

    /**
     * @param mixed $loginUrl
     * @param mixed $redirect
     * @param mixed $forceReauth
     */
    public static function appendLoginToken($loginUrl, $redirect = '', $forceReauth = false): string
    {
        unset($redirect, $forceReauth);
        if (! is_string($loginUrl)) {
            return '';
        }
        if (! Options::honeypotLoginEnabled() || ! is_user_logged_in()) {
            return $loginUrl;
        }

        return add_query_arg('wsec_token', Options::getLoginSecret(), $loginUrl);
    }

    public static function renderLoginTokenField(): void
    {
        if (! Options::honeypotLoginEnabled()) {
            return;
        }
        $secret = Options::getLoginSecret();
        $token = self::submittedToken();
        if (($token !== '' && hash_equals($secret, $token)) || IpAccessList::isAllowlisted()) {
            echo '<input type="hidden" name="wsec_token" value="' . esc_attr($secret) . '" />';
        }
    }

    private static function submittedToken(): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
        if (isset($_POST['wsec_token']) && is_string($_POST['wsec_token'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            return sanitize_text_field(wp_unslash($_POST['wsec_token']));
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (isset($_GET['wsec_token']) && is_string($_GET['wsec_token'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            return sanitize_text_field(wp_unslash($_GET['wsec_token']));
        }

        return '';
    }

    public static function onLoginInit(): void
    {
        if (! Options::honeypotLoginEnabled()) {
            return;
        }
        if (is_user_logged_in() || IpAccessList::isAllowlisted()) {
            return;
        }
        if (self::isWhitelistedLoginFlow()) {
            return;
        }
        $secret = Options::getLoginSecret();
        $token = self::submittedToken();
        if ($token !== '' && hash_equals($secret, $token)) {
            return;
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $method = RequestSanitizer::requestMethod($_SERVER);
        if ($method === 'POST') {
            self::reportTrapHit('honeypot_login_post');
            status_header(403);
            nocache_headers();
            wp_die(
                esc_html__('Invalid credentials.', 'aria-security-suite'),
                esc_html__('Login', 'aria-security-suite'),
                ['response' => 403]
            );
        }
        self::renderFakeLoginAndExit();
    }

    private static function isWhitelistedLoginFlow(): bool
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $action = isset($_REQUEST['action']) ? sanitize_text_field(wp_unslash((string) $_REQUEST['action'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ($action === 'logout' && isset($_REQUEST['_wpnonce'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $n = sanitize_text_field(wp_unslash((string) $_REQUEST['_wpnonce']));

            return wp_verify_nonce($n, 'log-out') !== false;
        }
        if (in_array($action, ['rp', 'resetpass', 'lostpassword', 'register', 'confirmaction', 'postpass', 'passwordless', 'passwordless_verify', 'ariasesu_temp_login'], true)) {
            return true;
        }

        return false;
    }

    private static function reportTrapHit(string $reason): void
    {
        $ip = ClientIp::get();
        RemoteLogger::log('honeypot_trigger', 'warning', 'Honeypot login trap', [
            'ip' => $ip,
            'reason' => $reason,
        ]);
        if (Options::isConfigured()) {
            $client = new Client();
            $client->postJson('/v1/bans/report', [
                'ip' => $ip,
                'reason' => $reason,
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
                'context' => ['uri' => RequestSanitizer::serverString($_SERVER, 'REQUEST_URI')],
            ], 2, 0);
        }
        WebhookNotifier::maybeAlert('high', 'Honeypot: blocked IP reported to API', ['ip' => $ip, 'reason' => $reason]);
        do_action('ariasesu_ip_banned', $ip, $reason);
    }

    private static function renderFakeLoginAndExit(): void
    {
        wp_enqueue_style(
            'aria-security-suite-honeypot-login',
            plugins_url('assets/honeypot-login.css', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION
        );

        nocache_headers();
        status_header(200);
        header('Content-Type: text/html; charset=' . get_bloginfo('charset'));
        $action = esc_url(site_url('wp-login.php', 'login_post'));
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">';
        wp_print_styles(['aria-security-suite-honeypot-login']);
        echo '<title>' . esc_html__('Log In', 'aria-security-suite') . '</title>';
        echo '</head><body><div class="ariasesu-hp-login-card"><h1>' . esc_html__('Log In', 'aria-security-suite') . '</h1>';
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        echo '<form method="post" action="' . $action . '">';
        echo '<p><label>' . esc_html__('Username or Email Address', 'aria-security-suite') . '<br />';
        echo '<input type="text" name="log" autocomplete="username" /></label></p>';
        echo '<p><label>' . esc_html__('Password', 'aria-security-suite') . '<br />';
        echo '<input type="password" name="pwd" autocomplete="current-password" /></label></p>';
        echo '<p><button type="submit">' . esc_html__('Log In', 'aria-security-suite') . '</button></p></form>';
        echo '<p class="ariasesu-hp-login-footer">' . esc_html__('Protected by Aria.', 'aria-security-suite') . '</p>';
        echo '</div></body></html>';
        exit;
    }

    /**
     * @param array<string, string> $fields
     * @return array<string, string>
     */
    public static function commentHoneypotField(array $fields): array
    {
        if (! Options::formHoneypotEnabled()) {
            return $fields;
        }
        $fields[self::HP_FIELD] = '<p class="ariasesu-hp" aria-hidden="true">'
            . '<label for="ariasesu_hp">' . esc_html__('Leave blank', 'aria-security-suite') . '</label>'
            . '<input type="text" name="' . esc_attr(self::HP_FIELD) . '" id="ariasesu_hp" value="" tabindex="-1" autocomplete="off" /></p>';

        return $fields;
    }

    /**
     * @param array<string, mixed> $commentdata
     * @return array<string, mixed>
     */
    public static function validateCommentHoneypot($commentdata)
    {
        if (! Options::formHoneypotEnabled()) {
            return $commentdata;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (! empty($_POST[self::HP_FIELD])) {
            self::onBotField('comment');
            wp_die(
                esc_html__('Comment blocked.', 'aria-security-suite'),
                esc_html__('Forbidden', 'aria-security-suite'),
                ['response' => 403]
            );
        }

        return $commentdata;
    }

    public static function printRegisterHoneypotField(): void
    {
        if (! Options::formHoneypotEnabled()) {
            return;
        }
        echo '<p class="ariasesu-hp" aria-hidden="true">';
        echo '<label for="ariasesu_hp_reg">' . esc_html__('Leave blank', 'aria-security-suite') . '</label>';
        echo '<input type="text" name="' . esc_attr(self::HP_FIELD) . '" id="ariasesu_hp_reg" value="" tabindex="-1" autocomplete="off" /></p>';
    }

    /**
     * @param \WP_Error $errors
     * @param string $sanitizedUserLogin
     * @param string $userEmail
     * @return \WP_Error
     */
    public static function validateRegisterHoneypot($errors, $sanitizedUserLogin, $userEmail)
    {
        unset($sanitizedUserLogin, $userEmail);
        if (! Options::formHoneypotEnabled()) {
            return $errors;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (! empty($_POST[self::HP_FIELD])) {
            self::onBotField('register');
            $errors->add('bot', esc_html__('Registration blocked.', 'aria-security-suite'));
        }

        return $errors;
    }

    public static function onBotField(string $context): void
    {
        $ip = ClientIp::get();
        RemoteLogger::log('form_honeypot', 'notice', 'Bot filled honeypot field', ['ip' => $ip, 'context' => $context]);
        if (Options::isConfigured()) {
            $client = new Client();
            $client->postJson('/v1/bans/report', [
                'ip' => $ip,
                'reason' => 'form_honeypot_' . $context,
                'context' => [],
            ], 2, 0);
        }
    }
}
