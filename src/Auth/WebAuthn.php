<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ids\BruteForceProtection;
use AriaSecuritySuite\Ids\RateLimiter;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Passwordless Passkeys / WebAuthn Level 2 (ES256 & RS256) using native PHP OpenSSL.
 */
final class WebAuthn
{
    public const USER_META_KEY = 'ariasesu_webauthn_creds';

    public static function register(): void
    {
        if (! Options::passkeysEnabled()) {
            return;
        }
        add_action('rest_api_init', [self::class, 'registerRoutes']);
        add_action('login_form', [self::class, 'renderLoginButton']);
        add_action('login_enqueue_scripts', [self::class, 'enqueueLoginScript']);
    }

    public static function registerRoutes(): void
    {
        register_rest_route('aria-security-suite/v1', '/webauthn/register/options', [
            'methods' => 'POST',
            'permission_callback' => [self::class, 'canSelfWithNonce'],
            'callback' => [self::class, 'registerOptions'],
        ]);
        register_rest_route('aria-security-suite/v1', '/webauthn/register/verify', [
            'methods' => 'POST',
            'permission_callback' => [self::class, 'canSelfWithNonce'],
            'callback' => [self::class, 'registerVerify'],
        ]);
        register_rest_route('aria-security-suite/v1', '/webauthn/credentials/delete', [
            'methods' => 'POST',
            'permission_callback' => [self::class, 'canSelfWithNonce'],
            'callback' => [self::class, 'deleteCredential'],
        ]);
        register_rest_route('aria-security-suite/v1', '/webauthn/login/options', [
            'methods' => 'POST',
            'permission_callback' => '__return_true',
            'callback' => [self::class, 'loginOptions'],
        ]);
        register_rest_route('aria-security-suite/v1', '/webauthn/login/verify', [
            'methods' => 'POST',
            'permission_callback' => '__return_true',
            'callback' => [self::class, 'loginVerify'],
        ]);
    }

    public static function canSelfWithNonce(): bool
    {
        if (! is_user_logged_in()) {
            return false;
        }
        $nonce = isset($_SERVER['HTTP_X_WP_NONCE']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_X_WP_NONCE'])) : '';

        return wp_verify_nonce($nonce, 'wp_rest') !== false;
    }

    public static function rpId(): string
    {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);

        return is_string($host) && $host !== '' ? strtolower($host) : 'localhost';
    }

    public static function origin(): string
    {
        $base = site_url();
        $scheme = wp_parse_url($base, PHP_URL_SCHEME) ?: 'https';
        if (is_ssl() || (function_exists('force_ssl_admin') && force_ssl_admin())) {
            $scheme = 'https';
        }
        $host = self::rpId();
        $port = wp_parse_url($base, PHP_URL_PORT);
        $portSuffix = ($port && ! (($scheme === 'https' && (int) $port === 443) || ($scheme === 'http' && (int) $port === 80)))
            ? ':' . (int) $port
            : '';

        return $scheme . '://' . $host . $portSuffix;
    }

    private static function isAllowedOrigin(string $actual, string $expected): bool
    {
        $actual = strtolower(rtrim($actual, '/'));
        if ($actual === strtolower(rtrim($expected, '/'))) {
            return true;
        }
        foreach ([home_url(), site_url()] as $url) {
            $scheme = strtolower((string) (wp_parse_url($url, PHP_URL_SCHEME) ?: 'https'));
            $host = strtolower((string) (wp_parse_url($url, PHP_URL_HOST) ?: ''));
            if ($host === '') {
                continue;
            }
            $port = wp_parse_url($url, PHP_URL_PORT);
            $portSuffix = ($port && ! (($scheme === 'https' && (int) $port === 443) || ($scheme === 'http' && (int) $port === 80)))
                ? ':' . (int) $port
                : '';
            if ($actual === $scheme . '://' . $host . $portSuffix || $actual === 'https://' . $host . $portSuffix) {
                return true;
            }
        }

        return false;
    }

    public static function registerOptions(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        $user = wp_get_current_user();
        $challenge = self::base64UrlEncode(random_bytes(32));
        set_transient('ariasesu_wa_reg_' . $user->ID, $challenge, 5 * MINUTE_IN_SECONDS);

        $existing = self::getUserCredentials($user->ID);
        $exclude = [];
        foreach ($existing as $cred) {
            $exclude[] = [
                'type' => 'public-key',
                'id' => (string) $cred['id'],
            ];
        }

        return new \WP_REST_Response([
            'challenge' => $challenge,
            'rp' => [
                'name' => wp_specialchars_decode((string) get_option('blogname', 'WordPress'), ENT_QUOTES),
                'id' => self::rpId(),
            ],
            'user' => [
                'id' => self::base64UrlEncode((string) $user->ID),
                'name' => $user->user_login,
                'displayName' => $user->display_name ?: $user->user_login,
            ],
            'pubKeyCredParams' => [
                ['type' => 'public-key', 'alg' => -7],
                ['type' => 'public-key', 'alg' => -257],
            ],
            'timeout' => 60000,
            'attestation' => 'none',
            'excludeCredentials' => $exclude,
            'authenticatorSelection' => [
                'residentKey' => 'preferred',
                'userVerification' => 'required',
            ],
        ], 200);
    }

    public static function registerVerify(\WP_REST_Request $request): \WP_REST_Response
    {
        $user = wp_get_current_user();
        $params = $request->get_json_params();
        if (! is_array($params)) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'invalid_payload'], 400);
        }

        $expectedChallenge = get_transient('ariasesu_wa_reg_' . $user->ID);
        delete_transient('ariasesu_wa_reg_' . $user->ID);
        if (! is_string($expectedChallenge) || $expectedChallenge === '') {
            return new \WP_REST_Response(['ok' => false, 'error' => 'challenge_expired'], 400);
        }

        $clientDataRaw = self::base64UrlDecode((string) ($params['clientDataJSON'] ?? ''));
        $attObjRaw = self::base64UrlDecode((string) ($params['attestationObject'] ?? ''));
        $label = sanitize_text_field((string) ($params['label'] ?? __('Passkey', 'aria-security-suite')));

        $parsed = self::verifyRegistrationData($clientDataRaw, $attObjRaw, $expectedChallenge, self::rpId(), self::origin());
        if ($parsed === null) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'verification_failed'], 400);
        }

        $creds = self::getUserCredentials($user->ID);
        foreach ($creds as $existing) {
            if (($existing['id'] ?? '') === $parsed['id']) {
                return new \WP_REST_Response(['ok' => false, 'error' => 'duplicate_credential'], 409);
            }
        }
        // Enforce global credential ID uniqueness to prevent cross-user DoS.
        if (self::findCredentialById($parsed['id']) !== null) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'duplicate_credential'], 409);
        }
        $creds[] = [
            'id' => $parsed['id'],
            'pem' => $parsed['pem'],
            'alg' => $parsed['alg'],
            'sign_count' => $parsed['sign_count'],
            'label' => $label !== '' ? substr($label, 0, 64) : 'Passkey',
            'created_at' => time(),
            'last_used' => 0,
        ];
        update_user_meta($user->ID, self::USER_META_KEY, $creds);
        update_user_meta($user->ID, self::credentialIndexKey($parsed['id']), '1');
        RemoteLogger::log('webauthn_registered', 'info', 'Passkey registered', [
            'user_id' => $user->ID,
            'ip' => ClientIp::get(),
        ]);

        return new \WP_REST_Response(['ok' => true, 'id' => $parsed['id']], 200);
    }

    public static function deleteCredential(\WP_REST_Request $request): \WP_REST_Response
    {
        $user = wp_get_current_user();
        $params = $request->get_json_params();
        $id = is_array($params) && isset($params['id']) ? sanitize_text_field((string) $params['id']) : '';
        if ($id === '') {
            return new \WP_REST_Response(['ok' => false], 400);
        }
        $creds = self::getUserCredentials($user->ID);
        $filtered = array_values(array_filter($creds, static function (array $c) use ($id): bool {
            return (string) ($c['id'] ?? '') !== $id;
        }));
        update_user_meta($user->ID, self::USER_META_KEY, $filtered);
        delete_user_meta($user->ID, self::credentialIndexKey($id));

        return new \WP_REST_Response(['ok' => true], 200);
    }

    public static function loginOptions(\WP_REST_Request $request): \WP_REST_Response
    {
        $ip = ClientIp::get();
        $bucket = 'wa_login_' . hash('sha256', $ip);
        if (RateLimiter::isLimited($bucket, 40)) {
            return new \WP_REST_Response(['error' => 'rate_limited'], 429);
        }
        RateLimiter::hit($bucket, 40);

        $params = $request->get_json_params();
        $login = is_array($params) && isset($params['username']) ? trim(sanitize_text_field((string) $params['username'])) : '';
        $allow = [];
        if ($login !== '' && ! Options::hardeningUserEnumEnabled()) {
            $user = is_email($login) ? get_user_by('email', sanitize_email($login)) : get_user_by('login', sanitize_user($login));
            if ($user instanceof \WP_User) {
                foreach (self::getUserCredentials($user->ID) as $cred) {
                    $allow[] = ['type' => 'public-key', 'id' => (string) $cred['id']];
                }
            }
        }

        $challenge = self::base64UrlEncode(random_bytes(32));
        $token = bin2hex(random_bytes(16));
        set_transient('ariasesu_wa_auth_' . $token, ['challenge' => $challenge, 'ip' => $ip], 5 * MINUTE_IN_SECONDS);

        return new \WP_REST_Response([
            'token' => $token,
            'challenge' => $challenge,
            'rpId' => self::rpId(),
            'timeout' => 60000,
            'userVerification' => 'required',
            'allowCredentials' => $allow,
        ], 200);
    }

    public static function loginVerify(\WP_REST_Request $request): \WP_REST_Response
    {
        $ip = ClientIp::get();
        $bucket = 'wa_verify_' . hash('sha256', $ip);
        if (RateLimiter::isLimited($bucket, 70)) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'rate_limited'], 429);
        }
        RateLimiter::hit($bucket, 70);

        $params = $request->get_json_params();
        if (! is_array($params)) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'invalid_payload'], 400);
        }
        $token = sanitize_text_field((string) ($params['token'] ?? ''));
        if ($token === '' || ! preg_match('/^[a-f0-9]{32}$/', $token)) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'invalid_token'], 400);
        }
        $state = get_transient('ariasesu_wa_auth_' . $token);
        delete_transient('ariasesu_wa_auth_' . $token);
        if (! is_array($state) || empty($state['challenge'])) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'challenge_expired'], 400);
        }

        $credId = sanitize_text_field((string) ($params['id'] ?? ''));
        $found = self::findCredentialById($credId);
        if ($found === null) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'unknown_credential'], 403);
        }
        [$user, $credIndex, $cred] = $found;

        $clientDataRaw = self::base64UrlDecode((string) ($params['clientDataJSON'] ?? ''));
        $authDataRaw = self::base64UrlDecode((string) ($params['authenticatorData'] ?? ''));
        $sigRaw = self::base64UrlDecode((string) ($params['signature'] ?? ''));

        $newSignCount = self::verifyAssertionData(
            $clientDataRaw,
            $authDataRaw,
            $sigRaw,
            (string) $state['challenge'],
            self::rpId(),
            self::origin(),
            (string) $cred['pem'],
            (int) ($cred['sign_count'] ?? 0)
        );
        if ($newSignCount === null) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'signature_invalid'], 403);
        }

        // Enforce global IP ban and Administrator IP allowlist.
        $banCheck = BruteForceProtection::checkGlobalBan(null, $user->user_login, '');
        if ($banCheck instanceof \WP_Error) {
            return new \WP_REST_Response(['ok' => false, 'error' => $banCheck->get_error_message()], 403);
        }
        $ipCheck = TwoFactor::restrictAdminIp($user, $user->user_login, '');
        if ($ipCheck instanceof \WP_Error) {
            return new \WP_REST_Response(['ok' => false, 'error' => $ipCheck->get_error_message()], 403);
        }

        // Update signCount and last_used.
        $creds = self::getUserCredentials($user->ID);
        if (isset($creds[$credIndex])) {
            $creds[$credIndex]['sign_count'] = $newSignCount;
            $creds[$credIndex]['last_used'] = time();
            update_user_meta($user->ID, self::USER_META_KEY, $creds);
        }

        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, false);
        do_action('wp_login', $user->user_login, $user);

        return new \WP_REST_Response(['ok' => true, 'redirect' => admin_url()], 200);
    }

    /**
     * Pure-PHP verification of registration attestation data (exported for testing).
     *
     * @return array{id: string, pem: string, alg: int, sign_count: int}|null
     */
    public static function verifyRegistrationData(
        string $clientDataRaw,
        string $attObjRaw,
        string $expectedChallenge,
        string $rpId,
        string $expectedOrigin
    ): ?array {
        $clientData = json_decode($clientDataRaw, true);
        if (! is_array($clientData)) {
            return null;
        }
        if (($clientData['type'] ?? '') !== 'webauthn.create') {
            return null;
        }
        if (! hash_equals($expectedChallenge, (string) ($clientData['challenge'] ?? ''))) {
            return null;
        }
        if (! self::isAllowedOrigin((string) ($clientData['origin'] ?? ''), $expectedOrigin)) {
            return null;
        }

        $offset = 0;
        $attObj = self::cborDecode($attObjRaw, $offset);
        if (! is_array($attObj) || ! isset($attObj['authData']) || ! is_string($attObj['authData'])) {
            return null;
        }
        $authData = $attObj['authData'];
        if (strlen($authData) < 55) {
            return null;
        }
        $rpHash = substr($authData, 0, 32);
        if (! hash_equals(hash('sha256', $rpId, true), $rpHash)) {
            return null;
        }
        $flags = ord($authData[32]);
        // Require User Present (0x01) and Attested Credential Data (0x40).
        if (($flags & 0x01) === 0 || ($flags & 0x40) === 0) {
            return null;
        }
        $signCount = unpack('N', substr($authData, 33, 4))[1];
        $credIdLen = unpack('n', substr($authData, 53, 2))[1];
        if ($credIdLen < 1 || $credIdLen > 1023 || strlen($authData) < 55 + $credIdLen) {
            return null;
        }
        $credIdBin = substr($authData, 55, $credIdLen);
        $coseRaw = substr($authData, 55 + $credIdLen);
        $coseOffset = 0;
        $cose = self::cborDecode($coseRaw, $coseOffset);
        if (! is_array($cose)) {
            return null;
        }
        $pem = self::coseKeyToPem($cose);
        if ($pem === null) {
            return null;
        }

        return [
            'id' => self::base64UrlEncode($credIdBin),
            'pem' => $pem,
            'alg' => (int) ($cose[3] ?? -7),
            'sign_count' => (int) $signCount,
        ];
    }

    /**
     * Pure-PHP verification of WebAuthn login assertion (exported for testing).
     */
    public static function verifyAssertionData(
        string $clientDataRaw,
        string $authDataRaw,
        string $signatureRaw,
        string $expectedChallenge,
        string $rpId,
        string $expectedOrigin,
        string $publicKeyPem,
        int $previousSignCount
    ): ?int {
        $clientData = json_decode($clientDataRaw, true);
        if (! is_array($clientData)) {
            return null;
        }
        if (($clientData['type'] ?? '') !== 'webauthn.get') {
            return null;
        }
        if (! hash_equals($expectedChallenge, (string) ($clientData['challenge'] ?? ''))) {
            return null;
        }
        if (! self::isAllowedOrigin((string) ($clientData['origin'] ?? ''), $expectedOrigin)) {
            return null;
        }
        if (strlen($authDataRaw) < 37) {
            return null;
        }
        if (! hash_equals(hash('sha256', $rpId, true), substr($authDataRaw, 0, 32))) {
            return null;
        }
        $flags = ord($authDataRaw[32]);
        // Require both User Present (0x01) and User Verified (0x04) so passkeys cannot downgrade 2FA.
        if (($flags & 0x01) === 0 || ($flags & 0x04) === 0) {
            return null;
        }
        $signCount = (int) unpack('N', substr($authDataRaw, 33, 4))[1];
        if (($previousSignCount > 0 || $signCount > 0) && $signCount <= $previousSignCount) {
            return null;
        }

        $signedData = $authDataRaw . hash('sha256', $clientDataRaw, true);
        $ok = openssl_verify($signedData, $signatureRaw, $publicKeyPem, OPENSSL_ALGO_SHA256);

        return $ok === 1 ? $signCount : null;
    }

    /**
     * Converts a decoded COSE public key map (ES256 P-256 or RS256) to PEM.
     *
     * @param array<int|string, mixed> $cose
     */
    public static function coseKeyToPem(array $cose): ?string
    {
        $kty = (int) ($cose[1] ?? 0);
        $alg = (int) ($cose[3] ?? 0);
        // EC2 (P-256 / ES256)
        if ($kty === 2 && $alg === -7 && (int) ($cose[-1] ?? 0) === 1) {
            $x = $cose[-2] ?? null;
            $y = $cose[-3] ?? null;
            if (! is_string($x) || ! is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) {
                return null;
            }
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $x . $y;

            return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        }
        // RSA (RS256)
        if ($kty === 3 && $alg === -257) {
            $n = $cose[-1] ?? null;
            $e = $cose[-2] ?? null;
            if (! is_string($n) || ! is_string($e) || $n === '' || $e === '') {
                return null;
            }
            $rsaPub = self::asn1Sequence(self::asn1Integer($n) . self::asn1Integer($e));
            $algId = hex2bin('300d06092a864886f70d0101010500');
            $bitString = "\x03" . self::asn1Length(strlen($rsaPub) + 1) . "\x00" . $rsaPub;
            $der = self::asn1Sequence($algId . $bitString);

            return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        }

        return null;
    }

    /**
     * Minimal RFC 8949 CBOR decoder supporting maps, arrays, ints, byte/text strings, and bool/null.
     *
     * @return mixed
     */
    public static function cborDecode(string $data, int &$offset, int $depth = 0)
    {
        if ($depth > 12 || $offset >= strlen($data)) {
            return null;
        }
        $initial = ord($data[$offset++]);
        $major = $initial >> 5;
        $info = $initial & 0x1F;
        $val = self::cborReadLength($data, $offset, $info);
        if ($val === null) {
            return null;
        }

        $remaining = strlen($data) - $offset;
        switch ($major) {
            case 0:
                return $val;
            case 1:
                return -1 - $val;
            case 2:
            case 3:
                if ($val < 0 || $val > $remaining) {
                    return null;
                }
                $str = substr($data, $offset, $val);
                $offset += $val;

                return $str;
            case 4:
                if ($val < 0 || $val > 1024 || $val > $remaining) {
                    return null;
                }
                $arr = [];
                for ($i = 0; $i < $val; $i++) {
                    if ($offset >= strlen($data)) {
                        return null;
                    }
                    $arr[] = self::cborDecode($data, $offset, $depth + 1);
                }

                return $arr;
            case 5:
                if ($val < 0 || $val > 1024 || ($val * 2) > $remaining) {
                    return null;
                }
                $map = [];
                for ($i = 0; $i < $val; $i++) {
                    if ($offset >= strlen($data)) {
                        return null;
                    }
                    $k = self::cborDecode($data, $offset, $depth + 1);
                    if ($offset >= strlen($data)) {
                        return null;
                    }
                    $v = self::cborDecode($data, $offset, $depth + 1);
                    if (is_int($k) || is_string($k)) {
                        $map[$k] = $v;
                    }
                }

                return $map;
            case 6:
                return self::cborDecode($data, $offset, $depth + 1);
            case 7:
                if ($info === 20) {
                    return false;
                }
                if ($info === 21) {
                    return true;
                }

                return null;
            default:
                return null;
        }
    }

    private static function cborReadLength(string $data, int &$offset, int $info): ?int
    {
        if ($info < 24) {
            return $info;
        }
        if ($info === 24 && $offset + 1 <= strlen($data)) {
            return ord($data[$offset++]);
        }
        if ($info === 25 && $offset + 2 <= strlen($data)) {
            $v = unpack('n', substr($data, $offset, 2))[1];
            $offset += 2;

            return (int) $v;
        }
        if ($info === 26 && $offset + 4 <= strlen($data)) {
            $v = unpack('N', substr($data, $offset, 4))[1];
            $offset += 4;

            return (int) $v;
        }
        if ($info === 27 && $offset + 8 <= strlen($data)) {
            $v = unpack('J', substr($data, $offset, 8))[1];
            $offset += 8;
            $iv = (int) $v;

            return $iv >= 0 ? $iv : null;
        }

        return null;
    }

    private static function asn1Length(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $bytes = ltrim(pack('N', $len), "\x00");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function asn1Sequence(string $content): string
    {
        return "\x30" . self::asn1Length(strlen($content)) . $content;
    }

    private static function asn1Integer(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . self::asn1Length(strlen($bytes)) . $bytes;
    }

    public static function base64UrlEncode(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $b64): string
    {
        $pad = strlen($b64) % 4;
        if ($pad > 0) {
            $b64 .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode(strtr($b64, '-_', '+/'), true);

        return is_string($decoded) ? $decoded : '';
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function getUserCredentials(int $userId): array
    {
        $raw = get_user_meta($userId, self::USER_META_KEY, true);

        return is_array($raw) ? array_values($raw) : [];
    }

    private static function credentialIndexKey(string $credId): string
    {
        return 'ariasesu_wa_cid_' . hash('sha256', $credId);
    }

    /**
     * @return array{0: \WP_User, 1: int, 2: array<string, mixed>}|null
     */
    private static function findCredentialById(string $credId): ?array
    {
        if ($credId === '') {
            return null;
        }
        // O(1) indexed lookup first (no 500-user cap).
        $indexedUsers = get_users([
            'meta_key' => self::credentialIndexKey($credId),
            'meta_value' => '1',
            'number' => 2,
        ]);
        foreach ($indexedUsers as $user) {
            if (! $user instanceof \WP_User) {
                continue;
            }
            $creds = self::getUserCredentials($user->ID);
            foreach ($creds as $idx => $cred) {
                if (isset($cred['id']) && is_string($cred['id']) && hash_equals($cred['id'], $credId)) {
                    return [$user, $idx, $cred];
                }
            }
        }
        // Fallback scan for legacy credentials registered before the index existed.
        $users = get_users([
            'meta_key' => self::USER_META_KEY,
            'meta_compare' => 'EXISTS',
            'number' => 500,
        ]);
        foreach ($users as $user) {
            if (! $user instanceof \WP_User) {
                continue;
            }
            $creds = self::getUserCredentials($user->ID);
            foreach ($creds as $idx => $cred) {
                if (isset($cred['id']) && is_string($cred['id']) && hash_equals($cred['id'], $credId)) {
                    update_user_meta($user->ID, self::credentialIndexKey($credId), '1');

                    return [$user, $idx, $cred];
                }
            }
        }

        return null;
    }

    public static function renderLoginButton(): void
    {
        if (! Options::passkeysEnabled()) {
            return;
        }
        echo '<p class="ariasesu-passkey-login-wrap">';
        echo '<button type="button" id="ariasesu-passkey-login" class="button button-secondary" style="width:100%;margin-top:8px;">';
        echo esc_html__('Sign in with Passkey', 'aria-security-suite');
        echo '</button>';
        echo '<span id="ariasesu-passkey-status" style="display:block;margin-top:6px;font-size:12px;"></span>';
        echo '</p>';
    }

    public static function enqueueLoginScript(): void
    {
        if (! Options::passkeysEnabled()) {
            return;
        }
        wp_enqueue_script(
            'aria-security-suite-webauthn',
            plugins_url('assets/webauthn.js', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION,
            ['in_footer' => true]
        );
        wp_localize_script('aria-security-suite-webauthn', 'ariasesuWebAuthn', [
            'root' => esc_url_raw(rest_url('aria-security-suite/v1/webauthn/')),
        ]);
    }
}
