<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Api;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * HMAC request signing aligned with openapi/openapi.yaml:
 * signing_input = "{timestamp}\n{METHOD}\n{path}\n{body_sha256_hex}"
 * X-Signature = hex(HMAC-SHA256(site_secret, signing_input))
 */
final class Signer
{
    public static function bodySha256Hex(string $body): string
    {
        return hash('sha256', $body);
    }

    public static function signingString(int $timestamp, string $method, string $path, string $bodySha256Hex): string
    {
        return $timestamp . "\n" . strtoupper($method) . "\n" . $path . "\n" . $bodySha256Hex;
    }

    public static function sign(string $siteSecret, int $timestamp, string $method, string $path, string $body): string
    {
        $sha = self::bodySha256Hex($body);
        $msg = self::signingString($timestamp, $method, $path, $sha);
        return hash_hmac('sha256', $msg, $siteSecret);
    }

    public static function isTimestampValid(int $ts, int $skewSeconds = 300): bool
    {
        $now = time();
        return abs($now - $ts) <= $skewSeconds;
    }
}
