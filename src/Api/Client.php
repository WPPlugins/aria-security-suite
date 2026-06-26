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

    public function __construct(?string $baseUrl = null, ?string $siteId = null, ?string $siteSecret = null)
    {
        $this->baseUrl = rtrim($baseUrl ?? Options::getApiBaseUrl(), '/');
        $this->siteId = $siteId ?? Options::getSiteId();
        $this->siteSecret = $siteSecret ?? Options::getSiteSecret();
    }

    /**
     * @param array<string, mixed> $query
     * @return array{ok: bool, code: int, body: mixed, raw: string}
     */
    public function request(string $method, string $path, string $body = '', array $query = []): array
    {
        if ($this->baseUrl === '' || $this->siteId === '' || $this->siteSecret === '') {
            return ['ok' => false, 'code' => 0, 'body' => null, 'raw' => 'API not configured'];
        }

        $path = '/' . ltrim($path, '/');
        $maxRetries = 2;
        $last = ['ok' => false, 'code' => 0, 'body' => null, 'raw' => ''];

        for ($attempt = 0; $attempt <= $maxRetries; $attempt++) {
            $url = $this->baseUrl . $path;
            if ($query !== []) {
                $url = add_query_arg($query, $url);
            }

            $ts = time();
            $sig = Signer::sign($this->siteSecret, $ts, $method, $path, $body);

            $args = [
                'method' => strtoupper($method),
                'timeout' => 15,
                'headers' => [
                    'Content-Type' => 'application/json',
                    'X-Timestamp' => (string) $ts,
                    'X-Site-Id' => $this->siteId,
                    'X-Signature' => $sig,
                ],
                'body' => $body !== '' ? $body : null,
            ];

            $response = wp_remote_request($url, $args);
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

    public function get(string $path, array $query = []): array
    {
        return $this->request('GET', $path, '', $query);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function postJson(string $path, array $data): array
    {
        $body = wp_json_encode($data);
        if ($body === false) {
            return ['ok' => false, 'code' => 0, 'body' => null, 'raw' => 'json_encode failed'];
        }

        return $this->request('POST', $path, $body);
    }
}
