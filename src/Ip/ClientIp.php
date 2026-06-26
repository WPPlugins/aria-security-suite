<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ip;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Resolves client IP behind CDNs using configurable trusted headers.
 */
final class ClientIp
{
    public static function get(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $headers = Options::getTrustedProxyHeaders();
        foreach ($headers as $key) {
            if (! isset($server[$key])) {
                continue;
            }
            $val = RequestSanitizer::clientIpCandidate($server, $key);
            if ($val === '') {
                continue;
            }
            if ($key === 'HTTP_X_FORWARDED_FOR') {
                $parts = array_map('trim', explode(',', $val));
                $first = $parts[0] ?? '';
                if ($first !== '' && self::isValidIp($first)) {
                    return $first;
                }
            } elseif (self::isValidIp($val)) {
                return $val;
            }
        }

        $remote = RequestSanitizer::remoteAddr($server);

        return self::isValidIp($remote) ? $remote : '0.0.0.0';
    }

    private static function isValidIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }
}
