<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use WP_User;

final class PasswordlessLogin
{
    public static function register(): void
    {
        add_action('login_form', [self::class, 'renderButton']);
        add_action('login_enqueue_scripts', [self::class, 'enqueueStyles']);
        add_action('login_form_passwordless', [self::class, 'handleRequest']);
        add_action('login_form_passwordless_verify', [self::class, 'handleVerify']);
    }

    public static function renderButton(): void
    {
        if (! (bool) get_option('ariasesu_magic_link_enabled', false)) {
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
        $requestMethod = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '';
        if ($requestMethod === 'POST') {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $user_login = isset($_POST['user_login']) ? sanitize_user(wp_unslash($_POST['user_login'])) : '';
            if ($user_login === '') {
                wp_die(esc_html__('Please enter your username or email address.', 'aria-security-suite'));
            }

            $user = get_user_by('login', $user_login) ?: get_user_by('email', $user_login);
            if ($user instanceof WP_User) {
                self::sendMagicLink($user);
            }
            
            // Always show success to prevent user enumeration
            wp_die(
                esc_html__('If an account exists, a login link has been sent to your email.', 'aria-security-suite'),
                esc_html__('Link Sent', 'aria-security-suite'),
                ['response' => 200]
            );
        }

        // Show form
        login_header(__('Passwordless Login', 'aria-security-suite'), '<p class="message">' . __('Enter your email or username.', 'aria-security-suite') . '</p>');
        ?>
        <form name="loginform" id="loginform" action="<?php echo esc_url(site_url('wp-login.php?action=passwordless', 'login_post')); ?>" method="post">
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
        $token = wp_generate_password(32, false, false);
        set_transient('ariasesu_ml_' . $token, $user->ID, 15 * MINUTE_IN_SECONDS);

        $link = add_query_arg([
            'action' => 'passwordless_verify',
            'token' => $token,
        ], site_url('wp-login.php', 'login'));

        // translators: %s is the site name
        $subject = sprintf(__('[%s] Website Login Link', 'aria-security-suite'), wp_specialchars_decode(get_option('blogname'), ENT_QUOTES));
        // translators: %s is the login link
        $message = sprintf(__('Click the link below to securely log into your account:\n\n%s\n\nThis link expires in 15 minutes.', 'aria-security-suite'), $link);

        wp_mail($user->user_email, $subject, $message);
    }

    public static function handleVerify(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $token = isset($_GET['token']) ? sanitize_text_field(wp_unslash($_GET['token'])) : '';
        if ($token === '') {
            wp_die(esc_html__('Invalid token.', 'aria-security-suite'));
        }

        $userId = get_transient('ariasesu_ml_' . $token);
        if (! $userId) {
            wp_die(esc_html__('Token has expired or is invalid.', 'aria-security-suite'));
        }

        delete_transient('ariasesu_ml_' . $token);

        $user = get_user_by('id', (int) $userId);
        if ($user instanceof WP_User) {
            wp_set_auth_cookie($user->ID, true);
            wp_safe_redirect(admin_url());
            exit;
        }

        wp_die(esc_html__('User not found.', 'aria-security-suite'));
    }
}
