<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Crypto;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Encrypts sensitive plugin data at rest (AES-256-GCM).
 * Key material is derived from wp_salt() + a static domain separator.
 */
final class Vault
{
    private const OPTION_KEY = 'ariasesu_vault_key';
    private const CIPHER = 'aes-256-gcm';
    private const V2_PREFIX = 'v2:';

    public static function encrypt(string $plaintext): string
    {
        $key = self::encryptionKeyV2();
        $ivLength = openssl_cipher_iv_length(self::CIPHER);
        if ($ivLength === false || $ivLength < 1) {
            throw new \RuntimeException('Encryption failed.');
        }
        $iv = random_bytes($ivLength);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($ciphertext === false) {
            throw new \RuntimeException('Encryption failed.');
        }

        return self::V2_PREFIX . base64_encode($iv . $tag . $ciphertext);
    }

    public static function decrypt(string $payload): string
    {
        $isV2 = strpos($payload, self::V2_PREFIX) === 0;
        $b64 = $isV2 ? substr($payload, strlen(self::V2_PREFIX)) : $payload;
        $raw = base64_decode($b64, true);
        if ($raw === false || $raw === '') {
            throw new \RuntimeException('Invalid ciphertext.');
        }
        $ivLen = openssl_cipher_iv_length(self::CIPHER);
        $tagLen = 16;
        if ($ivLen === false || $ivLen < 1 || strlen($raw) < $ivLen + $tagLen) {
            throw new \RuntimeException('Decryption failed.');
        }
        $iv = substr($raw, 0, $ivLen);
        $tag = substr($raw, $ivLen, $tagLen);
        $ciphertext = substr($raw, $ivLen + $tagLen);

        $keys = $isV2 ? [self::encryptionKeyV2()] : [self::encryptionKeyV1(), self::encryptionKeyV2()];
        foreach ($keys as $key) {
            $plain = openssl_decrypt($ciphertext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag);
            if ($plain !== false) {
                return $plain;
            }
        }

        throw new \RuntimeException('Decryption failed.');
    }

    private static function storedKeyMaterial(): string
    {
        $stored = get_option(self::OPTION_KEY, '');
        if (! is_string($stored) || $stored === '') {
            $candidate = bin2hex(random_bytes(32));
            if (add_option(self::OPTION_KEY, $candidate, '', false)) {
                return $candidate;
            }
            $reread = get_option(self::OPTION_KEY, '');

            return is_string($reread) && $reread !== '' ? $reread : $candidate;
        }

        return $stored;
    }

    private static function encryptionKeyV2(): string
    {
        return hash('sha256', wp_salt('auth') . '|ariasesu_vault_v2|' . self::storedKeyMaterial(), true);
    }

    private static function encryptionKeyV1(): string
    {
        return hash('sha256', wp_salt('ariasesu') . self::storedKeyMaterial(), true);
    }
}
