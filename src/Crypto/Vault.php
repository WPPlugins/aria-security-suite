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

    public static function encrypt(string $plaintext): string
    {
        $key = self::encryptionKey();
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
        return base64_encode($iv . $tag . $ciphertext);
    }

    public static function decrypt(string $payload): string
    {
        $raw = base64_decode($payload, true);
        if ($raw === false || $raw === '') {
            throw new \RuntimeException('Invalid ciphertext.');
        }
        $ivLen = openssl_cipher_iv_length(self::CIPHER);
        if ($ivLen === false || $ivLen < 1) {
            throw new \RuntimeException('Decryption failed.');
        }
        $tagLen = 16;
        $iv = substr($raw, 0, $ivLen);
        $tag = substr($raw, $ivLen, $tagLen);
        $ciphertext = substr($raw, $ivLen + $tagLen);
        $key = self::encryptionKey();
        $plain = openssl_decrypt($ciphertext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($plain === false) {
            throw new \RuntimeException('Decryption failed.');
        }
        return $plain;
    }

    private static function encryptionKey(): string
    {
        $stored = get_option(self::OPTION_KEY, '');
        if (! is_string($stored) || $stored === '') {
            $stored = bin2hex(random_bytes(32));
            add_option(self::OPTION_KEY, $stored, '', false);
        }
        return hash('sha256', wp_salt('ariasesu') . $stored, true);
    }
}
