<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Util;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Sanitizes superglobal request data for safe processing.
 */
final class RequestSanitizer
{
    /**
     * @param array<string, mixed> $server
     */
    public static function serverString(array $server, string $key): string
    {
        if (! isset($server[$key])) {
            return '';
        }

        return sanitize_text_field((string) wp_unslash($server[$key]));
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function requestMethod(array $server): string
    {
        $method = strtoupper(self::serverString($server, 'REQUEST_METHOD'));
        $allowed = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

        return in_array($method, $allowed, true) ? $method : 'GET';
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function requestPath(array $server): string
    {
        $uri = self::serverString($server, 'REQUEST_URI');
        if ($uri === '') {
            return '/';
        }
        $path = wp_parse_url($uri, PHP_URL_PATH);

        return is_string($path) && $path !== '' ? $path : '/';
    }

    /**
     * @param array<string, mixed> $server
     * @return list<string>
     */
    public static function queryKeys(array $server): array
    {
        $query = self::serverString($server, 'QUERY_STRING');
        if ($query === '') {
            return [];
        }
        parse_str($query, $params);
        if (! is_array($params)) {
            return [];
        }

        return array_values(array_map('strval', array_keys($params)));
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function userAgent(array $server): string
    {
        return substr(self::serverString($server, 'HTTP_USER_AGENT'), 0, 512);
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function countryCode(array $server): string
    {
        $trusted = \AriaSecuritySuite\Settings\Options::getTrustedProxyHeaders();
        if (! in_array('HTTP_CF_CONNECTING_IP', $trusted, true)) {
            return '';
        }
        $remote = self::remoteAddr($server);
        if ($remote !== '' && ! \AriaSecuritySuite\Firewall\TrustedProxySync::isTrustedRemoteAddr($remote)) {
            return '';
        }
        $code = strtoupper(self::serverString($server, 'HTTP_CF_IPCOUNTRY'));
        if (strlen($code) === 2 && ctype_alpha($code)) {
            return $code;
        }

        return '';
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function contentLength(array $server): int
    {
        $len = self::serverString($server, 'CONTENT_LENGTH');

        return $len !== '' ? absint($len) : 0;
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function clientIpCandidate(array $server, string $headerKey): string
    {
        if (! isset($server[$headerKey])) {
            return '';
        }

        return sanitize_text_field((string) wp_unslash($server[$headerKey]));
    }

    /**
     * @param array<string, mixed> $server
     */
    public static function remoteAddr(array $server): string
    {
        return self::clientIpCandidate($server, 'REMOTE_ADDR');
    }

    /**
     * @param list<string> $headers
     * @return list<string>
     */
    public static function proxyHeaderNames(array $headers): array
    {
        $out = [];
        foreach ($headers as $header) {
            $upper = strtoupper(sanitize_text_field($header));
            $key = preg_replace('/[^A-Z0-9_]/', '', $upper) ?: '';
            if ($key === '') {
                continue;
            }
            if (strpos($key, 'HTTP_') === 0 || $key === 'REMOTE_ADDR') {
                $out[] = $key;
            }
        }

        return $out !== [] ? array_values(array_unique($out)) : ['REMOTE_ADDR'];
    }
}
