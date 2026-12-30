<?php
declare(strict_types=1);

/**
 * Open Server Firewall (OSFW) — Laravel / WordPress / PHP 8.1+ Integration Example.
 *
 * Security rule: keep OSFW_BAN_TOKEN in backend .env only — never expose to browser JS.
 */
require_once __DIR__ . '/TrustWallClient.php';

$client = new TrustWallClient(
    getenv('OSFW_API_URL') ?: 'https://127.0.0.1:9443',
    getenv('OSFW_BAN_TOKEN') ?: 'replace-with-scoped-ban-token',
    3
);

$clientIp = $_SERVER['REMOTE_ADDR'] ?? '203.0.113.5';
$failedAttempts = 12;

try {
    $client->reportEvent([
        'source' => 'php-app',
        'service' => 'httpd',
        'ip' => $clientIp,
        'severity' => 'high',
        'message' => "wp-login repeated failures ({$failedAttempts})",
    ]);

    if ($failedAttempts >= 10) {
        $idemKey = 'wp-' . substr(hash('sha256', $clientIp . date('YmdH')), 0, 16);
        $result = $client->ban($clientIp, '2h', 'both', 'wp-login brute force', $idemKey);
        error_log('[osfw] ban applied: ' . json_encode($result));
    }
} catch (RuntimeException $e) {
    // Fail open: API downtime or WhitelistGuard 403/409 must not break the web app.
    error_log('[osfw] fail-open: ' . $e->getMessage());
}
