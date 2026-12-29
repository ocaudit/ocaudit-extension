<?php
declare(strict_types=1);

use OCAudit\Core\ApiClient;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('ApiClient');

    $t->test('isSafeHttpUrl allows clean HTTP/HTTPS URLs and rejects XSS, creds, whitespace, quotes, and control chars', function (TestRunner $t): void {
        $t->assertTrue(ApiClient::isSafeHttpUrl('https://opencartaudit.com/docs?a=1&b=2'));
        $t->assertTrue(ApiClient::isSafeHttpUrl('http://example.com:8080/path'));
        $t->assertTrue(ApiClient::isSafeHttpUrl('  https://example.com/clean  '));

        $bad = [
            null,
            '',
            '   ',
            'javascript:alert(1)',
            'data:text/html,<script>alert(1)</script>',
            'file:///etc/passwd',
            'ftp://example.com/file',
            '//evil.example/path',
            '/relative/path',
            'https://user:pass@example.com/path',
            'https://user@example.com/path',
            'https://@example.com/path',
            'https://example.com/path with spaces',
            'https://example.com/path"onclick="alert(1)',
            "https://example.com/path'bad",
            'https://example.com/<script>',
            'https://example.com/a\\b',
            "https://example.com/\r\nX-Inject: 1",
            "https://example.com/\0null",
            'https://example.com:99999/badport',
        ];
        foreach ($bad as $url) {
            $t->assertFalse(ApiClient::isSafeHttpUrl($url), 'Expected unsafe URL to be rejected: ' . var_export($url, true));
        }
    });

    $t->test('isTrustedReleaseUrl requires HTTPS and restricts update URLs to GitHub repo or opencartaudit.com', function (TestRunner $t): void {
        $allowed = [
            'https://github.com/ocaudit/ocaudit-extension/releases/tag/v1.0.2',
            'https://github.com/ocaudit/ocaudit-extension/releases/download/v1.0.2/ocaudit.ocmod.zip',
            'https://github.com/ocaudit/ocaudit-extension/releases/latest',
            'https://opencartaudit.com/#download',
            'https://www.opencartaudit.com/releases',
            'https://extension.opencartaudit.com/v1/releases/latest',
        ];
        foreach ($allowed as $url) {
            $t->assertTrue(ApiClient::isTrustedReleaseUrl($url), 'Expected trusted release URL to pass: ' . $url);
        }

        $rejected = [
            null,
            '',
            'http://github.com/ocaudit/ocaudit-extension/releases/latest',
            'http://opencartaudit.com/download.zip',
            'https://github.com/evil/ocaudit-extension/releases/download/v1.0.2/evil.zip',
            'https://github.com/ocaudit/ocaudit-extension-fake/releases/latest',
            'https://github.com/ocaudit/ocaudit-extension/../../evil/repo',
            'https://github.com/ocaudit/ocaudit-extension/%2e%2e/%2e%2e/evil/repo',
            'https://evil.example/ocaudit.ocmod.zip',
            'https://opencartaudit.com.evil.example/ocaudit.ocmod.zip',
            'https://github.com:8443/ocaudit/ocaudit-extension/releases/latest',
            'javascript:alert(1)',
        ];
        foreach ($rejected as $url) {
            $t->assertFalse(ApiClient::isTrustedReleaseUrl($url), 'Expected untrusted release URL to be rejected: ' . var_export($url, true));
        }

        // End-to-end checkForUpdates falls back to hardcoded GitHub release URLs if API returns untrusted download/notes URLs
        $ws = new TempWorkspace('oca_api_upd_');
        $server = new \OCAudit\Tests\LoopbackApiServer();
        try {
            $server->setRoutes([
                'GET /v1/releases/check' => [
                    'status' => 200,
                    'json'   => [
                        'latest_version'    => '9.9.9',
                        'changelog'         => 'Evil update',
                        'download_url'      => 'http://evil.example/malicious.zip',
                        'release_notes_url' => 'https://github.com/evil/fake-repo/releases/tag/v9.9.9',
                    ],
                ],
            ]);
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $api = new ApiClient($ctx);
            $upd = $api->checkForUpdates(true);
            $t->assertTrue($upd['ok']);
            $t->assertSame('https://github.com/ocaudit/ocaudit-extension/releases/latest', $upd['download_url'], 'Untrusted download_url must fall back to official GitHub releases');
            $t->assertSame('https://github.com/ocaudit/ocaudit-extension/releases', $upd['release_notes_url'], 'Untrusted release_notes_url must fall back to official GitHub releases');
        } finally {
            $server->stop();
            $ws->cleanup();
        }
    });

    $t->test('validateApiBaseUrl blocks SSRF, IMDS, integer/hex/octal/shorthand IPs, trailing-dot metadata, and public HTTP', function (TestRunner $t): void {
        // Allowed production HTTPS & local/dev HTTP
        $t->assertSame('https://extension.opencartaudit.com', ApiClient::validateApiBaseUrl('https://extension.opencartaudit.com/'));
        $t->assertSame('http://127.0.0.1:4000', ApiClient::validateApiBaseUrl('http://127.0.0.1:4000/'));
        $t->assertSame('http://localhost:3000', ApiClient::validateApiBaseUrl('http://localhost:3000'));
        $t->assertSame('http://oc-audit:4000', ApiClient::validateApiBaseUrl('http://oc-audit:4000'));
        $t->assertSame('http://host.docker.internal:4000', ApiClient::validateApiBaseUrl('http://host.docker.internal:4000'));
        $t->assertSame('http://[::1]:4000', ApiClient::validateApiBaseUrl('http://[::1]:4000'));

        // Blocked SSRF / IMDS / obfuscated IP / plaintext public hosts
        $blocked = [
            // Plaintext public HTTP
            'http://extension.opencartaudit.com',
            'http://8.8.8.8',
            // Cloud IMDS & link-local (IPv4 & IPv6)
            'http://169.254.169.254',
            'https://169.254.169.254/latest/meta-data',
            'http://100.100.100.200',
            'http://0.0.0.0:4000',
            'http://[fd00:ec2::254]',
            'http://[fe80::1]',
            'http://[::ffff:169.254.169.254]',
            'http://[64:ff9b::169.254.169.254]',
            'http://[::]',
            // Metadata hostnames & trailing-dot variants
            'http://metadata',
            'http://metadata.',
            'http://metadata.google.internal',
            'http://metadata.google.internal.',
            'https://metadata.google.internal./computeMetadata/v1',
            'https://metadata.goog.',
            'http://metadata.azure.internal.',
            'http://instance-data.ec2.internal.',
            'http://.internal',
            // Integer / hex / octal / shorthand IPv4 tricks
            'http://2852039166',
            'https://2852039166',
            'http://0xa9fea9fe',
            'http://0x7f.0x0.0x0.0x1',
            'http://0251.0376.0251.0376',
            'http://169.254.43518',
            'http://127.1',
            // Credentials, query, fragment, traversal, control chars
            'https://user:pass@extension.opencartaudit.com',
            'https://extension.opencartaudit.com?foo=bar',
            'https://extension.opencartaudit.com#frag',
            'https://extension.opencartaudit.com/v1/../admin',
            "https://extension.opencartaudit.com\r\n",
        ];
        foreach ($blocked as $url) {
            $t->assertSame(null, ApiClient::validateApiBaseUrl($url), 'Expected SSRF/unsafe base URL to be rejected: ' . $url);
        }
    });

    $t->test('truncateUtf8 and pure-PHP fallback preserve multi-byte UTF-8 boundaries cleanly', function (TestRunner $t): void {
        $text = 'Ąžuolas 🔒🚀日本語テスト';
        $cut = ApiClient::truncateUtf8($text, 10);
        $t->assertSame('Ąžuolas 🔒🚀', $cut, 'truncateUtf8 must cut on UTF-8 character boundary');
        $t->assertTrue(preg_match('//u', $cut) === 1, 'Truncated output must be valid UTF-8');

        // Exercise pure-PHP fallback directly as well (ensures behavior on PHP builds without mbstring/iconv)
        $fallbackCut = TestHelper::callPrivateStatic(ApiClient::class, 'truncateUtf8Fallback', [$text, 10]);
        $t->assertSame('Ąžuolas 🔒🚀', $fallbackCut, 'truncateUtf8Fallback must match mb_substr output');
        $t->assertTrue(preg_match('//u', (string) $fallbackCut) === 1, 'Fallback output must be valid UTF-8');

        $t->assertSame('', ApiClient::truncateUtf8($text, 0));
        $t->assertSame('', ApiClient::truncateUtf8('', 10));
    });

    $t->test('sanitizeUploadFilename preserves .zip suffix within 140 bytes and strips path/dot traversal', function (TestRunner $t): void {
        $longName = str_repeat('a', 200) . '.ocmod.zip';
        $sanitizedLong = ApiClient::sanitizeUploadFilename($longName);
        $t->assertLessThanOrEqual(140, strlen($sanitizedLong), 'Sanitized filename must not exceed 140 bytes');
        $t->assertSame('.zip', substr($sanitizedLong, -4), 'Sanitized long filename must preserve .zip suffix');

        $trav = ApiClient::sanitizeUploadFilename('../../etc/my..bad file name!.zip');
        $t->assertNotContains('..', $trav, 'Sanitized filename must not contain ..');
        $t->assertNotContains('/', $trav, 'Sanitized filename must not contain slashes');
        $t->assertSame('.zip', substr($trav, -4), 'Sanitized filename must end with .zip');

        $t->assertSame('extension.zip', ApiClient::sanitizeUploadFilename('....zip'));
        $t->assertSame('extension.zip', ApiClient::sanitizeUploadFilename(''));
        $t->assertSame('plugin.zip', ApiClient::sanitizeUploadFilename('plugin'));
    });

    $t->test('key and UUID validators reject malformed input locally before making HTTP requests', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_api_val_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $api = new ApiClient($ctx);

            $emptyAct = $api->activateLicense('   ');
            $t->assertFalse($emptyAct['ok']);
            $t->assertSame(400, $emptyAct['status']);
            $t->assertSame('EMPTY_API_KEY', $emptyAct['error']);

            $badKeyAct = $api->activateLicense("oca_bad\r\nheader");
            $t->assertFalse($badKeyAct['ok']);
            $t->assertSame(400, $badKeyAct['status']);
            $t->assertSame('INVALID_API_KEY', $badKeyAct['error']);

            $noKeyList = $api->listSourceScans('');
            $t->assertFalse($noKeyList['ok']);
            $t->assertSame(401, $noKeyList['status']);
            $t->assertSame('NO_API_KEY', $noKeyList['error']);

            $badUuidGet = $api->getSourceScan('oca_test_key_123456', 'not-a-valid-uuid');
            $t->assertFalse($badUuidGet['ok']);
            $t->assertSame(400, $badUuidGet['status']);
            $t->assertSame('INVALID_SCAN_ID', $badUuidGet['error']);

            $badUuidDel = $api->deleteSourceScan('oca_test_key_123456', '../1234');
            $t->assertFalse($badUuidDel['ok']);
            $t->assertSame(400, $badUuidDel['status']);
            $t->assertSame('INVALID_SCAN_ID', $badUuidDel['error']);

            $badOrder = $api->getOrderStatus('bad-order-id', 'tok');
            $t->assertFalse($badOrder['ok']);
            $t->assertSame(400, $badOrder['status']);
            $t->assertSame('INVALID_ORDER', $badOrder['error']);

            $t->assertTrue(ApiClient::isValidUuid('11111111-2222-4333-8444-555555555555'));
            $t->assertFalse(ApiClient::isValidUuid("11111111-2222-4333-8444-555555555555\n"));

            // Empty store URL + empty email fails locally before network call
            $ctxNoUrl = TestHelper::makeContext($ws, '3.0.4.0', null, null, ['store_url' => '']);
            $apiNoUrl = new ApiClient($ctxNoUrl);
            $emptyTrial = $apiNoUrl->createTrialOrder('', '', '');
            $t->assertFalse($emptyTrial['ok']);
            $t->assertSame(400, $emptyTrial['status']);
            $t->assertSame('INVALID_TRIAL_REQUEST', $emptyTrial['error']);
        } finally {
            $ws->cleanup();
        }
    });
};
