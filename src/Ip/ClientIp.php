<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ip;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Firewall\TrustedProxySync;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Resolves client IP behind CDNs using configurable trusted headers and proxy CIDRs.
 */
final class ClientIp
{
    public static function get(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $remote = RequestSanitizer::remoteAddr($server);
        $headers = Options::getTrustedProxyHeaders();
        $proxyTrusted = self::isValidIp($remote) && TrustedProxySync::isTrustedRemoteAddr($remote);

        foreach ($headers as $key) {
            if ($key === 'REMOTE_ADDR') {
                if (self::isValidIp($remote)) {
                    return $remote;
                }
                continue;
            }
            if (! $proxyTrusted || ! isset($server[$key])) {
                continue;
            }
            $val = RequestSanitizer::clientIpCandidate($server, $key);
            if ($val === '') {
                continue;
            }
            if ($key === 'HTTP_X_FORWARDED_FOR') {
                $resolved = self::resolveForwardedFor($val);
                if ($resolved !== '') {
                    return $resolved;
                }
            } elseif (self::isValidIp($val)) {
                return $val;
            }
        }

        return self::isValidIp($remote) ? $remote : '0.0.0.0';
    }

    /**
     * Walk X-Forwarded-For from right to left so client-prepended values cannot spoof the IP.
     */
    private static function resolveForwardedFor(string $headerValue): string
    {
        $parts = array_reverse(array_map('trim', explode(',', $headerValue)));
        $trustedCidrs = TrustedProxySync::allTrustedCidrs();
        $fallback = '';
        foreach ($parts as $candidate) {
            if ($candidate === '' || ! self::isValidIp($candidate)) {
                continue;
            }
            if ($trustedCidrs !== [] && IpMatcher::matches($candidate, $trustedCidrs)) {
                continue;
            }
            if ($fallback === '') {
                $fallback = $candidate;
            }
            if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                return $candidate;
            }
        }

        return $fallback;
    }

    private static function isValidIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }
}
