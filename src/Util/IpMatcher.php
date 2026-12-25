<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Util;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * IP and CIDR matching helpers.
 */
final class IpMatcher
{
    /**
     * @param list<string> $entries IP or CIDR lines
     */
    public static function matches(string $ip, array $entries): bool
    {
        if ($ip === '' || ! self::isValidIp($ip)) {
            return false;
        }
        foreach ($entries as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '' || strpos($entry, '#') === 0) {
                continue;
            }
            if (strpos($entry, '/') !== false) {
                if (self::ipInCidr($ip, $entry)) {
                    return true;
                }
                continue;
            }
            if (self::isValidIp($entry)) {
                $entryBin = @inet_pton($entry);
                $ipBin = @inet_pton($ip);
                if ($entryBin !== false && $ipBin !== false && strlen($entryBin) === strlen($ipBin) && hash_equals($entryBin, $ipBin)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    public static function parseList(string $raw): array
    {
        $lines = preg_split('/\r\n|\r|\n/', $raw) ?: [];
        $out = [];
        foreach ($lines as $line) {
            $line = trim((string) $line);
            if ($line === '' || strpos($line, '#') === 0) {
                continue;
            }
            if (strpos($line, '/') !== false) {
                [$subnet, $mask] = array_pad(explode('/', $line, 2), 2, '');
                $subnet = trim($subnet);
                $mask = trim($mask);
                if (! self::isValidIp($subnet) || $mask === '' || ! ctype_digit($mask)) {
                    continue;
                }
                $max = strpos($subnet, ':') !== false ? 128 : 32;
                $maskN = (int) $mask;
                if ($maskN < 0 || $maskN > $max) {
                    continue;
                }
                $out[] = $subnet . '/' . $maskN;
                continue;
            }
            if (self::isValidIp($line)) {
                $out[] = $line;
            }
        }

        return array_values(array_unique($out));
    }

    public static function isValidIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    public static function ipInCidr(string $ip, string $cidr): bool
    {
        if (strpos($cidr, '/') === false) {
            return false;
        }
        [$subnet, $mask] = explode('/', $cidr, 2);
        $subnet = trim($subnet);
        $mask = trim($mask);
        if ($mask === '' || ! ctype_digit($mask)) {
            return false;
        }
        $mask = (int) $mask;
        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);
        if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
            return false;
        }
        $max = strlen($ipBin) === 16 ? 128 : 32;
        if ($mask < 0 || $mask > $max) {
            return false;
        }
        $bytes = (int) floor($mask / 8);
        $bits = $mask % 8;
        for ($i = 0; $i < $bytes; $i++) {
            if ($ipBin[$i] !== $subBin[$i]) {
                return false;
            }
        }
        if ($bits === 0) {
            return true;
        }
        $maskByte = chr((0xFF << (8 - $bits)) & 0xFF);

        return ($ipBin[$bytes] & $maskByte) === ($subBin[$bytes] & $maskByte);
    }
}
