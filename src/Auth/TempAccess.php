<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;

/**
 * Time-limited temporary WordPress accounts with one-click login links and automatic deletion on expiry.
 */
final class TempAccess
{
    private const OPTION = 'ariasesu_temp_access';
    private const META_EXPIRES = '_ariasesu_temp_expires';
    private const META_CREATOR = '_ariasesu_temp_creator';

    public static function register(): void
    {
        add_action('login_form_ariasesu_temp_login', [self::class, 'handleLogin']);
        add_action('init', [self::class, 'enforceCurrentUserExpiry'], 2);
        add_filter('authenticate', [self::class, 'blockExpiredTempUser'], 3, 3);
        add_action('ariasesu_cron_heartbeat', [self::class, 'cleanupExpired'], 20);
        add_action('ariasesu_cron_log_rotate', [self::class, 'cleanupExpired'], 20);
    }

    /**
     * @return array{ok: bool, id?: string, url?: string, user_login?: string, expires_at?: int, error?: string}
     */
    public static function create(string $role, int $hours, string $note = '', int $creatorId = 0): array
    {
        $allowedRoles = ['administrator', 'editor', 'author', 'contributor', 'shop_manager'];
        if (! in_array($role, $allowedRoles, true) || ! get_role($role)) {
            $role = 'editor';
        }
        $hours = max(1, min(168, $hours));
        $expiresAt = time() + $hours * HOUR_IN_SECONDS;
        $shortId = bin2hex(random_bytes(4));
        $username = 'aria_temp_' . $shortId;
        $host = wp_parse_url(home_url(), PHP_URL_HOST) ?: 'example.invalid';
        if (strpos($host, '.') === false) {
            $host .= '.invalid';
        }
        $email = $username . '@' . $host;
        $password = wp_generate_password(32, true, true);

        $userId = wp_insert_user([
            'user_login' => $username,
            'user_pass' => $password,
            'user_email' => $email,
            'display_name' => 'Temporary Support (' . $shortId . ')',
            'role' => $role,
        ]);
        if (is_wp_error($userId)) {
            return ['ok' => false, 'error' => $userId->get_error_message()];
        }

        $creator = $creatorId > 0 ? $creatorId : get_current_user_id();
        update_user_meta($userId, self::META_EXPIRES, $expiresAt);
        update_user_meta($userId, self::META_CREATOR, $creator);

        $rawToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $rawToken);
        $recordId = 'ta_' . $shortId;

        $records = self::rawRecords();
        $records[$recordId] = [
            'id' => $recordId,
            'user_id' => (int) $userId,
            'user_login' => $username,
            'role' => $role,
            'note' => substr(sanitize_text_field($note), 0, 120),
            'token_hash' => $tokenHash,
            'created_at' => time(),
            'expires_at' => $expiresAt,
            'creator_id' => $creator,
            'uses' => 0,
        ];
        update_option(self::OPTION, $records, false);

        RemoteLogger::log('temp_access_created', 'notice', 'Temporary access account created', [
            'user_id' => $userId,
            'role' => $role,
            'expires_at' => $expiresAt,
            'creator_id' => $creator,
            'ip' => ClientIp::get(),
        ]);

        $url = add_query_arg([
            'action' => 'ariasesu_temp_login',
            'token' => $rawToken,
        ], site_url('wp-login.php', 'login'));

        return [
            'ok' => true,
            'id' => $recordId,
            'url' => $url,
            'user_login' => $username,
            'expires_at' => $expiresAt,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function listActive(): array
    {
        self::cleanupExpired();
        $out = [];
        foreach (self::rawRecords() as $rec) {
            $out[] = [
                'id' => (string) ($rec['id'] ?? ''),
                'user_id' => (int) ($rec['user_id'] ?? 0),
                'user_login' => (string) ($rec['user_login'] ?? ''),
                'role' => (string) ($rec['role'] ?? ''),
                'note' => (string) ($rec['note'] ?? ''),
                'created_at' => (int) ($rec['created_at'] ?? 0),
                'expires_at' => (int) ($rec['expires_at'] ?? 0),
                'uses' => (int) ($rec['uses'] ?? 0),
            ];
        }

        return $out;
    }

    public static function revoke(string $id): bool
    {
        $records = self::rawRecords();
        if (! isset($records[$id])) {
            return false;
        }
        $rec = $records[$id];
        self::deleteTempUser((int) ($rec['user_id'] ?? 0), (int) ($rec['creator_id'] ?? 0));
        unset($records[$id]);
        update_option(self::OPTION, $records, false);

        RemoteLogger::log('temp_access_revoked', 'notice', 'Temporary access revoked', [
            'id' => $id,
            'ip' => ClientIp::get(),
        ]);

        return true;
    }

    public static function cleanupExpired(): void
    {
        $records = self::rawRecords();
        $now = time();
        $changed = false;
        foreach ($records as $id => $rec) {
            $exp = (int) ($rec['expires_at'] ?? 0);
            if ($exp <= $now) {
                self::deleteTempUser((int) ($rec['user_id'] ?? 0), (int) ($rec['creator_id'] ?? 0));
                unset($records[$id]);
                $changed = true;
            }
        }
        if ($changed) {
            update_option(self::OPTION, $records, false);
        }
    }

    public static function enforceCurrentUserExpiry(): void
    {
        if (! function_exists('is_user_logged_in') || ! is_user_logged_in()) {
            return;
        }
        $uid = get_current_user_id();
        $exp = (int) get_user_meta($uid, self::META_EXPIRES, true);
        if ($exp > 0 && $exp <= time()) {
            $creator = (int) get_user_meta($uid, self::META_CREATOR, true);
            wp_logout();
            self::deleteTempUser($uid, $creator);
            self::cleanupExpired();
            wp_die(
                esc_html__('Your temporary access link has expired.', 'aria-security-suite'),
                esc_html__('Access Expired', 'aria-security-suite'),
                ['response' => 403]
            );
        }
    }

    /**
     * @param mixed $user
     * @return mixed
     */
    public static function blockExpiredTempUser($user, $username, $password)
    {
        unset($password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        $u = $user instanceof \WP_User
            ? $user
            : (is_string($username) && $username !== ''
                ? (is_email($username) ? get_user_by('email', $username) : get_user_by('login', $username))
                : false);
        if ($u instanceof \WP_User) {
            $exp = (int) get_user_meta($u->ID, self::META_EXPIRES, true);
            if ($exp > 0 && $exp <= time()) {
                self::cleanupExpired();

                return new \WP_Error('ariasesu_temp_expired', __('Temporary access has expired.', 'aria-security-suite'));
            }
        }

        return $user;
    }

    public static function handleLogin(): void
    {
        self::cleanupExpired();
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : 'GET';

        if ($method !== 'POST') {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $token = isset($_GET['token']) ? sanitize_text_field(wp_unslash((string) $_GET['token'])) : '';
            if (! preg_match('/^[a-f0-9]{64}$/', $token) || self::findByToken($token) === null) {
                wp_die(esc_html__('This temporary access link is invalid or has expired.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
            }
            login_header(__('Temporary Access', 'aria-security-suite'), '<p class="message">' . esc_html__('Click below to sign in with your temporary access link.', 'aria-security-suite') . '</p>');
            ?>
            <form method="post" action="<?php echo esc_url(site_url('wp-login.php?action=ariasesu_temp_login', 'login_post')); ?>">
                <?php wp_nonce_field('ariasesu_temp_login', 'ariasesu_temp_nonce'); ?>
                <input type="hidden" name="token" value="<?php echo esc_attr($token); ?>" />
                <p class="submit">
                    <input type="submit" class="button button-primary button-large" value="<?php esc_attr_e('Sign In', 'aria-security-suite'); ?>" />
                </p>
            </form>
            <?php
            login_footer();
            exit;
        }

        $nonce = isset($_POST['ariasesu_temp_nonce']) ? sanitize_text_field(wp_unslash((string) $_POST['ariasesu_temp_nonce'])) : '';
        if (wp_verify_nonce($nonce, 'ariasesu_temp_login') === false) {
            wp_die(esc_html__('Invalid security token.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
        }
        $token = isset($_POST['token']) ? sanitize_text_field(wp_unslash((string) $_POST['token'])) : '';
        $match = preg_match('/^[a-f0-9]{64}$/', $token) ? self::findByToken($token) : null;
        if ($match === null) {
            wp_die(esc_html__('This temporary access link is invalid or has expired.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
        }

        [$recordId, $rec] = $match;
        $user = get_user_by('id', (int) $rec['user_id']);
        if (! $user instanceof \WP_User) {
            wp_die(esc_html__('Temporary account no longer exists.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 404]);
        }

        $records = self::rawRecords();
        if (isset($records[$recordId])) {
            $records[$recordId]['uses'] = (int) ($records[$recordId]['uses'] ?? 0) + 1;
            update_option(self::OPTION, $records, false);
        }

        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, false);
        do_action('wp_login', $user->user_login, $user);
        RemoteLogger::log('temp_access_used', 'notice', 'Temporary access link redeemed', [
            'id' => $recordId,
            'user_id' => $user->ID,
            'ip' => ClientIp::get(),
        ]);
        wp_safe_redirect(admin_url());
        exit;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function rawRecords(): array
    {
        $raw = get_option(self::OPTION, []);

        return is_array($raw) ? $raw : [];
    }

    /**
     * @return array{0: string, 1: array<string, mixed>}|null
     */
    private static function findByToken(string $rawToken): ?array
    {
        $hash = hash('sha256', $rawToken);
        $now = time();
        foreach (self::rawRecords() as $id => $rec) {
            if ((int) ($rec['expires_at'] ?? 0) <= $now) {
                continue;
            }
            $storedHash = (string) ($rec['token_hash'] ?? '');
            if ($storedHash !== '' && hash_equals($storedHash, $hash)) {
                return [$id, $rec];
            }
        }

        return null;
    }

    private static function deleteTempUser(int $userId, int $reassignTo): void
    {
        if ($userId < 1 || ! get_userdata($userId)) {
            return;
        }
        $manager = \WP_Session_Tokens::get_instance($userId);
        $manager->destroy_all();
        if (is_multisite()) {
            if (! function_exists('wpmu_delete_user')) {
                require_once ABSPATH . 'wp-admin/includes/ms.php';
            }
            wpmu_delete_user($userId);

            return;
        }
        if (! function_exists('wp_delete_user')) {
            require_once ABSPATH . 'wp-admin/includes/user.php';
        }
        $reassign = ($reassignTo > 0 && $reassignTo !== $userId && get_userdata($reassignTo)) ? $reassignTo : null;
        wp_delete_user($userId, $reassign);
    }
}
