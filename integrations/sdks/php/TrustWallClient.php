<?php
declare(strict_types=1);

/**
 * Zero-dependency TrustWall SaaS HTTP client for PHP 8.1+ (Laravel, Symfony, WordPress, custom APIs).
 * Enforces strict TLS verification (never disables CURLOPT_SSL_VERIFYPEER).
 */
final class TrustWallClient
{
    private string $baseUrl;
    private string $token;
    private int $timeoutSec;

    public function __construct(string $baseUrl, string $token, int $timeoutSec = 5)
    {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->token = $token;
        $this->timeoutSec = $timeoutSec;
    }

    /** @return array<string, mixed> */
    public function ban(string $target, string $duration = '1h', string $direction = 'both', string $reason = 'saas', string $idempotencyKey = ''): array
    {
        $headers = $idempotencyKey !== '' ? ['Idempotency-Key: ' . $idempotencyKey] : [];
        return $this->request('POST', '/v1/bans', [
            'target' => $target,
            'direction' => $direction,
            'duration' => $duration,
            'reason' => $reason,
        ], $headers);
    }

    /** @param array<int, array<string, string>> $bans @return array<string, mixed> */
    public function banBatch(array $bans, string $idempotencyKey = ''): array
    {
        $headers = $idempotencyKey !== '' ? ['Idempotency-Key: ' . $idempotencyKey] : [];
        return $this->request('POST', '/v1/bans/batch', ['bans' => $bans], $headers);
    }

    /** @return array<string, mixed> */
    public function unban(string $target): array
    {
        return $this->request('DELETE', '/v1/bans?target=' . rawurlencode($target));
    }

    /** @return array<string, mixed> */
    public function listBans(): array
    {
        return $this->request('GET', '/v1/bans');
    }

    /** @return array<string, mixed> */
    public function explainIP(string $ip): array
    {
        return $this->request('GET', '/v1/explain?ip=' . rawurlencode($ip));
    }

    /** @param array<string, mixed> $event @return array<string, mixed> */
    public function reportEvent(array $event): array
    {
        return $this->request('POST', '/v1/events', $event);
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<int, string> $extraHeaders
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null, array $extraHeaders = []): array
    {
        $ch = curl_init($this->baseUrl . $path);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL');
        }
        $headers = array_merge(['Authorization: Bearer ' . $this->token], $extraHeaders);
        $opts = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeoutSec,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ];
        if ($payload !== null) {
            $headers[] = 'Content-Type: application/json';
            $opts[CURLOPT_POSTFIELDS] = json_encode($payload, JSON_THROW_ON_ERROR);
        }
        $opts[CURLOPT_HTTPHEADER] = $headers;
        curl_setopt_array($ch, $opts);
        $raw = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        if ($raw === false) {
            throw new RuntimeException('TrustWall API request failed: ' . $err);
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            throw new RuntimeException("TrustWall API returned non-JSON (HTTP {$code})");
        }
        if ($code >= 400) {
            $msg = (string) ($decoded['error'] ?? "HTTP {$code}");
            throw new RuntimeException("TrustWall API error ({$code}): {$msg}");
        }
        return $decoded;
    }
}
