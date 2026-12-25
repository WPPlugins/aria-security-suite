<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Api;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

/**
 * HTTP client for the central API (wp_remote_request).
 */
final class Client
{
    private string $baseUrl;

    private string $siteId;

    private string $siteSecret;

    private string $apiKey;

    public function __construct(?string $baseUrl = null, ?string $siteId = null, ?string $siteSecret = null, ?string $apiKey = null)
    {
        $creds = Options::getCredentials();
        $this->baseUrl = rtrim($baseUrl ?? Options::getApiBaseUrl(), '/');
        $this->siteId = $siteId ?? Options::getSiteId();
        $this->siteSecret = $siteSecret ?? Options::getSiteSecret();
        $this->apiKey = $apiKey ?? (string) ($creds['api_key'] ?? '');
    }

    /**
     * @param array<string, mixed> $query
     * @return array{ok: bool, code: int, body: mixed, raw: string}
     */
    public function request(string $method, string $path, string $body = '', array $query = [], int $timeout = 15, int $maxRetries = 2): array
    {
        if ($this->baseUrl === '' || $this->siteId === '' || $this->siteSecret === '') {
            return ['ok' => false, 'code' => 0, 'body' => null, 'raw' => 'API not configured'];
        }
        $scheme = strtolower((string) wp_parse_url($this->baseUrl, PHP_URL_SCHEME));
        if ($scheme !== 'https' && ! apply_filters('ariasesu_allow_http_api', false)) {
            return ['ok' => false, 'code' => 0, 'body' => null, 'raw' => 'API URL must use HTTPS'];
        }

        $path = '/' . ltrim($path, '/');
        $timeout = max(1, min(30, $timeout));
        $maxRetries = max(0, min(3, $maxRetries));
        $last = ['ok' => false, 'code' => 0, 'body' => null, 'raw' => ''];

        for ($attempt = 0; $attempt <= $maxRetries; $attempt++) {
            $url = $this->baseUrl . $path;
            if ($query !== []) {
                $url = add_query_arg($query, $url);
            }

            $ts = time();
            $sig = Signer::sign($this->siteSecret, $ts, $method, $path, $body);

            $headers = [
                'Content-Type' => 'application/json',
                'X-Timestamp' => (string) $ts,
                'X-Site-Id' => $this->siteId,
                'X-Signature' => $sig,
            ];
            if ($this->apiKey !== '') {
                $headers['X-Api-Key'] = $this->apiKey;
            }

            $args = [
                'method' => strtoupper($method),
                'timeout' => $timeout,
                'redirection' => 0,
                'headers' => $headers,
                'body' => $body !== '' ? $body : null,
            ];

            $response = wp_safe_remote_request($url, $args);
            if (is_wp_error($response)) {
                $last = [
                    'ok' => false,
                    'code' => 0,
                    'body' => null,
                    'raw' => $response->get_error_message(),
                ];
            } else {
                $code = (int) wp_remote_retrieve_response_code($response);
                $raw = (string) wp_remote_retrieve_body($response);
                $decoded = json_decode($raw, true);
                $last = [
                    'ok' => $code >= 200 && $code < 300,
                    'code' => $code,
                    'body' => $decoded,
                    'raw' => $raw,
                ];
            }

            if ($last['ok'] || ! self::shouldRetry($last['code'])) {
                return $last;
            }
            if ($attempt < $maxRetries) {
                usleep(150000 * ($attempt + 1));
            }
        }

        return $last;
    }

    private static function shouldRetry(int $code): bool
    {
        return $code === 0 || $code === 502 || $code === 503 || $code === 504 || $code === 429;
    }

    public function get(string $path, array $query = [], int $timeout = 15, int $maxRetries = 2): array
    {
        return $this->request('GET', $path, '', $query, $timeout, $maxRetries);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function postJson(string $path, array $data, int $timeout = 15, int $maxRetries = 2): array
    {
        $body = wp_json_encode($data);
        if ($body === false) {
            return ['ok' => false, 'code' => 0, 'body' => null, 'raw' => 'json_encode failed'];
        }

        return $this->request('POST', $path, $body, [], $timeout, $maxRetries);
    }
}
