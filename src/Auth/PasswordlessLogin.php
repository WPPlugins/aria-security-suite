<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ids\BruteForceProtection;
use AriaSecuritySuite\Ids\RateLimiter;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;
use WP_User;

final class PasswordlessLogin
{
    public static function register(): void
    {
        add_action('login_form', [self::class, 'renderButton']);
        add_action('login_form_passwordless', [self::class, 'handleRequest']);
        add_action('login_form_passwordless_verify', [self::class, 'handleVerify']);
    }

    public static function renderButton(): void
    {
        if (! Options::magicLinkEnabled()) {
            return;
        }

        echo '<p class="ariasesu-magic-link-wrap">';
        echo '<a href="' . esc_url(site_url('wp-login.php?action=passwordless', 'login')) . '" class="button button-secondary ariasesu-magic-btn">';
        echo esc_html__('Login with Email (Magic Link)', 'aria-security-suite');
        echo '</a>';
        echo '</p>';
    }

    public static function handleRequest(): void
    {
        if (! Options::magicLinkEnabled()) {
            wp_die(
                esc_html__('Passwordless login is disabled.', 'aria-security-suite'),
                esc_html__('Forbidden', 'aria-security-suite'),
                ['response' => 403]
            );
        }

        $requestMethod = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : '';
        if ($requestMethod === 'POST') {
            $nonce = isset($_POST['ariasesu_ml_nonce']) ? sanitize_text_field(wp_unslash((string) $_POST['ariasesu_ml_nonce'])) : '';
            if (wp_verify_nonce($nonce, 'ariasesu_magic_link_req') === false) {
                wp_die(
                    esc_html__('Invalid security token. Please try again.', 'aria-security-suite'),
                    esc_html__('Error', 'aria-security-suite'),
                    ['response' => 403]
                );
            }

            $ip = ClientIp::get();
            $bucket = 'magic_link_' . hash('sha256', $ip);
            if (RateLimiter::isLimited($bucket, 70)) {
                wp_die(
                    esc_html__('Too many login link requests. Please wait a few minutes and try again.', 'aria-security-suite'),
                    esc_html__('Too Many Requests', 'aria-security-suite'),
                    ['response' => 429]
                );
            }
            RateLimiter::hit($bucket, 70);

            $rawLogin = isset($_POST['user_login']) ? trim(sanitize_text_field(wp_unslash((string) $_POST['user_login']))) : '';
            if ($rawLogin === '') {
                wp_die(esc_html__('Please enter your username or email address.', 'aria-security-suite'));
            }

            $user = is_email($rawLogin)
                ? get_user_by('email', sanitize_email($rawLogin))
                : get_user_by('login', sanitize_user($rawLogin));
            if ($user instanceof WP_User) {
                $cooldownKey = 'ariasesu_ml_cd_' . $user->ID;
                if (! get_transient($cooldownKey)) {
                    set_transient($cooldownKey, 1, 60);
                    self::sendMagicLink($user);
                }
            }

            // Always show success to prevent user enumeration
            wp_die(
                esc_html__('If an account exists, a login link has been sent to your email.', 'aria-security-suite'),
                esc_html__('Link Sent', 'aria-security-suite'),
                ['response' => 200]
            );
        }

        // Show form
        login_header(__('Passwordless Login', 'aria-security-suite'), '<p class="message">' . esc_html__('Enter your email or username.', 'aria-security-suite') . '</p>');
        ?>
        <form name="loginform" id="loginform" action="<?php echo esc_url(site_url('wp-login.php?action=passwordless', 'login_post')); ?>" method="post">
            <?php wp_nonce_field('ariasesu_magic_link_req', 'ariasesu_ml_nonce'); ?>
            <p>
                <label for="user_login"><?php esc_html_e('Username or Email Address', 'aria-security-suite'); ?></label>
                <input type="text" name="user_login" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" />
            </p>
            <p class="submit">
                <input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e('Send Link', 'aria-security-suite'); ?>" />
            </p>
        </form>
        <?php
        login_footer();
        exit;
    }

    private static function sendMagicLink(WP_User $user): void
    {
        $token = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        set_transient('ariasesu_ml_' . $tokenHash, $user->ID, 15 * MINUTE_IN_SECONDS);

        $link = add_query_arg([
            'action' => 'passwordless_verify',
            'token' => $token,
        ], site_url('wp-login.php', 'login'));

        // translators: %s is the site name
        $subject = sprintf(__('[%s] Website Login Link', 'aria-security-suite'), wp_specialchars_decode((string) get_option('blogname'), ENT_QUOTES));
        // translators: %s is the login link
        $message = sprintf(
            __("Click the link below to securely log into your account:\n\n%s\n\nThis link expires in 15 minutes.", 'aria-security-suite'),
            $link
        );

        wp_mail($user->user_email, $subject, $message);
    }

    public static function handleVerify(): void
    {
        if (! Options::magicLinkEnabled()) {
            wp_die(
                esc_html__('Passwordless login is disabled.', 'aria-security-suite'),
                esc_html__('Forbidden', 'aria-security-suite'),
                ['response' => 403]
            );
        }

        $requestMethod = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : '';

        if ($requestMethod !== 'POST') {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $token = isset($_GET['token']) ? sanitize_text_field(wp_unslash((string) $_GET['token'])) : '';
            if ($token === '' || ! preg_match('/^[a-f0-9]{64}$/', $token)) {
                wp_die(esc_html__('Invalid token.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 400]);
            }
            $tokenHash = hash('sha256', $token);
            if (! get_transient('ariasesu_ml_' . $tokenHash)) {
                wp_die(esc_html__('Token has expired or is invalid.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
            }

            // Require explicit POST confirmation so email scanners/prefetchers do not consume the token.
            login_header(__('Confirm Sign-In', 'aria-security-suite'), '<p class="message">' . esc_html__('Click the button below to complete your sign-in.', 'aria-security-suite') . '</p>');
            ?>
            <form name="loginform" id="loginform" action="<?php echo esc_url(site_url('wp-login.php?action=passwordless_verify', 'login_post')); ?>" method="post">
                <?php wp_nonce_field('ariasesu_magic_link_verify', 'ariasesu_ml_verify_nonce'); ?>
                <input type="hidden" name="token" value="<?php echo esc_attr($token); ?>" />
                <p class="submit">
                    <input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e('Complete Sign-In', 'aria-security-suite'); ?>" />
                </p>
            </form>
            <?php
            login_footer();
            exit;
        }

        $nonce = isset($_POST['ariasesu_ml_verify_nonce']) ? sanitize_text_field(wp_unslash((string) $_POST['ariasesu_ml_verify_nonce'])) : '';
        if (wp_verify_nonce($nonce, 'ariasesu_magic_link_verify') === false) {
            wp_die(esc_html__('Invalid security token.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
        }

        $token = isset($_POST['token']) ? sanitize_text_field(wp_unslash((string) $_POST['token'])) : '';
        if ($token === '' || ! preg_match('/^[a-f0-9]{64}$/', $token)) {
            wp_die(esc_html__('Invalid token.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 400]);
        }

        $tokenHash = hash('sha256', $token);
        $userId = get_transient('ariasesu_ml_' . $tokenHash);
        if (! $userId) {
            wp_die(esc_html__('Token has expired or is invalid.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
        }

        delete_transient('ariasesu_ml_' . $tokenHash);

        $user = get_user_by('id', (int) $userId);
        if (! ($user instanceof WP_User)) {
            wp_die(esc_html__('User not found.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 404]);
        }

        // Enforce global IP ban and administrator IP allowlist.
        $banCheck = BruteForceProtection::checkGlobalBan(null, $user->user_login, '');
        if ($banCheck instanceof \WP_Error) {
            wp_die(esc_html($banCheck->get_error_message()), esc_html__('Forbidden', 'aria-security-suite'), ['response' => 403]);
        }
        $ipCheck = TwoFactor::restrictAdminIp($user, $user->user_login, '');
        if ($ipCheck instanceof \WP_Error) {
            wp_die(esc_html($ipCheck->get_error_message()), esc_html__('Forbidden', 'aria-security-suite'), ['response' => 403]);
        }

        // Do not allow magic links to bypass enabled 2FA.
        $hasApi2fa = Options::isConfigured()
            && user_can($user, 'manage_options')
            && (bool) get_user_meta($user->ID, 'ariasesu_2fa_enabled', true);
        if (TwoFactor::userHasTotp($user) || $hasApi2fa) {
            wp_die(
                esc_html__('Two-factor authentication is enabled on this account. Please sign in using your password and 2FA code.', 'aria-security-suite'),
                esc_html__('Two-Factor Required', 'aria-security-suite'),
                ['response' => 403]
            );
        }

        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, false);
        do_action('wp_login', $user->user_login, $user);
        wp_safe_redirect(admin_url());
        exit;
    }
}
