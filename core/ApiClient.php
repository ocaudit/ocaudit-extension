<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Hardened cURL client for https://extension.opencartaudit.com.
 * Signatures never leave the API server — evaluation happens server-side via POST /v1/scan/evaluate.
 */
final class ApiClient
{
    public const DEFAULT_API_BASE = 'https://extension.opencartaudit.com';
    public const SERVICE_UNAVAILABLE_MESSAGE = 'OCAudit service is temporarily unavailable. Please try again in a few minutes.';
    public const UPDATE_CACHE_FILE = 'ocaudit_update_check.json';
    public const PLAN_TIER_PATTERN = '/^[a-z0-9][a-z0-9_-]{1,31}\z/';

    private const MAX_RESPONSE_BYTES = 16777216; // 16 MiB cap prevents OOM on unexpected/proxied responses
    private const UPDATE_CACHE_TTL_SECONDS = 21600; // 6 hours
    private const DEFAULT_CONNECT_TIMEOUT_SECONDS = 4;
    private const DEFAULT_TIMEOUT_SECONDS = 15;
    private const CREATE_ORDER_TIMEOUT_SECONDS = 35;
    private const ORDER_STATUS_TIMEOUT_SECONDS = 25;
    private const DEFAULT_RELEASE_NOTES_URL = 'https://github.com/ocaudit/ocaudit-extension/releases';
    private const DEFAULT_DOWNLOAD_URL = 'https://github.com/ocaudit/ocaudit-extension/releases/latest';
    private const UUID_PATTERN = '/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z/';

    /** @var EnvironmentContext */
    private $ctx;
    /** @var string */
    private $apiBaseUrl;

    public function __construct(EnvironmentContext $ctx)
    {
        $this->ctx = $ctx;

        // Only allow overriding API URL via server environment variable (never user HTTP input — prevents SSRF)
        $envOverride = getenv('OCAUDIT_API_URL');
        $validated = is_string($envOverride) ? self::validateApiBaseUrl($envOverride) : null;
        $this->apiBaseUrl = $validated !== null ? $validated : self::DEFAULT_API_BASE;
    }

    public function getApiBaseUrl(): string
    {
        return $this->apiBaseUrl;
    }

    /**
     * Validates that an external URL returned by the API uses only http:// or https://
     * with a valid host and no credentials, whitespace, quotes, angle brackets, backslashes, or control characters.
     */
    public static function isSafeHttpUrl(?string $url): bool
    {
        if (!is_string($url) || preg_match('/[\x00-\x1f\x7f]/', $url) === 1) {
            return false;
        }
        $trimmed = trim($url, ' ');
        if (
            $trimmed === ''
            || preg_match('/\s/', $trimmed) === 1
            || preg_match('/["\'`<>\\\\]/', $trimmed) === 1
        ) {
            return false;
        }

        $parts = parse_url($trimmed);
        if (
            !is_array($parts)
            || empty($parts['scheme'])
            || empty($parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
        ) {
            return false;
        }

        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme !== 'https' && $scheme !== 'http') {
            return false;
        }

        // Reject degenerate authority forms such as https://@example.com
        $afterScheme = substr($trimmed, strlen($scheme) + 3);
        if (strncmp(strtolower($trimmed), $scheme . '://', strlen($scheme) + 3) !== 0) {
            return false;
        }
        $authorityEnd = strcspn($afterScheme, '/?#');
        $authority = substr($afterScheme, 0, $authorityEnd);
        if ($authority === '' || strpos($authority, '@') !== false) {
            return false;
        }

        if (isset($parts['port'])) {
            $port = (int) $parts['port'];
            if ($port < 1 || $port > 65535) {
                return false;
            }
        }

        return true;
    }

    /**
     * Validates that a plugin update/release URL uses HTTPS on a trusted OCAudit host:
     * - https://github.com/ocaudit/ocaudit-extension/...
     * - https://opencartaudit.com/... (or www.opencartaudit.com / extension.opencartaudit.com)
     */
    public static function isTrustedReleaseUrl(?string $url): bool
    {
        if (!self::isSafeHttpUrl($url)) {
            return false;
        }
        $trimmed = trim((string) $url, ' ');
        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            return false;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            return false;
        }
        if (isset($parts['port']) && (int) $parts['port'] !== 443) {
            return false;
        }
        $host = strtolower(rtrim((string) ($parts['host'] ?? ''), '.'));
        if ($host === 'github.com') {
            $path = (string) ($parts['path'] ?? '');
            $decodedPath = rawurldecode($path);
            if (
                $path !== '/ocaudit/ocaudit-extension'
                && strncmp($path, '/ocaudit/ocaudit-extension/', 27) !== 0
            ) {
                return false;
            }
            if (
                strpos($path, '..') !== false
                || strpos($path, '//') !== false
                || strpos($decodedPath, '..') !== false
                || strpos($decodedPath, '//') !== false
                || strpos($decodedPath, '\\') !== false
                || preg_match('/[\x00-\x1f\x7f]/', $decodedPath) === 1
            ) {
                return false;
            }
            return true;
        }
        if (
            $host === 'opencartaudit.com'
            || $host === 'www.opencartaudit.com'
            || $host === 'extension.opencartaudit.com'
        ) {
            return true;
        }
        return false;
    }

    public static function isValidUuid(string $value): bool
    {
        return preg_match(self::UUID_PATTERN, $value) === 1;
    }

    public static function isValidHeaderToken(string $token): bool
    {
        return preg_match('/^[\x21-\x7e]{1,256}\z/', $token) === 1;
    }

    /**
     * @return array<string, mixed>
     */
    public function activateLicense(string $apiKey): array
    {
        $checked = self::validateApiKey(
            $apiKey,
            400,
            'EMPTY_API_KEY',
            'API key cannot be empty.',
            'Invalid license key format.'
        );
        if ($checked['error'] !== null) {
            return $checked['error'];
        }
        $cleanKey = (string) $checked['key'];

        $payload = [
            'domain'           => substr(trim($this->ctx->storeUrl), 0, 255),
            'opencart_version' => substr(trim($this->ctx->opencartVersion), 0, 32),
            'plugin_version'   => EnvironmentContext::PLUGIN_VERSION,
            'php_version'      => substr(trim($this->ctx->phpVersion), 0, 32),
        ];

        $response = $this->request('POST', '/v1/license/activate', $cleanKey, $payload);

        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'API_ERROR', 'Failed to activate license.');
    }

    /**
     * @return array<string, mixed>
     */
    public function getLicenseStatus(string $apiKey): array
    {
        $checked = self::validateApiKey(
            $apiKey,
            0,
            'NO_API_KEY',
            'No license API key configured (running in Free mode).'
        );
        if ($checked['error'] !== null) {
            return $checked['error'];
        }
        $cleanKey = (string) $checked['key'];

        $response = $this->request('GET', '/v1/license/status', $cleanKey);
        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'API_ERROR', 'Failed to verify license status.');
    }

    /**
     * Submits the privacy-safe extension manifest to POST /v1/scan/evaluate for server-side vulnerability matching.
     *
     * @param array<string, mixed> $manifest
     * @return array<string, mixed>
     */
    public function evaluateManifest(array $manifest, ?string $apiKey = null): array
    {
        $cleanKey = is_string($apiKey) ? trim($apiKey) : null;
        if ($cleanKey === '') {
            $cleanKey = null;
        }
        if ($cleanKey !== null && !self::isValidHeaderToken($cleanKey)) {
            return [
                'ok'                  => false,
                'status'              => 400,
                'api_unreachable'     => false,
                'plan_tier'           => 'free',
                'checked_rules_count' => 0,
                'findings'            => [],
                'locked_findings'     => ['critical' => 0, 'high' => 0, 'total' => 0],
                'error'               => 'INVALID_API_KEY',
                'message'             => 'Stored license key has an invalid format.',
            ];
        }

        $response = $this->request('POST', '/v1/scan/evaluate', $cleanKey, $manifest);

        if ($response['status'] === 200 && is_array($response['json'])) {
            $rawLocked = is_array($response['json']['locked_findings'] ?? null)
                ? $response['json']['locked_findings']
                : [];
            $lockedFindings = [
                'critical' => max(0, (int) ($rawLocked['critical'] ?? 0)),
                'high'     => max(0, (int) ($rawLocked['high'] ?? 0)),
                'total'    => max(0, (int) ($rawLocked['total'] ?? 0)),
            ];

            return [
                'ok'                  => true,
                'api_unreachable'     => false,
                'plan_tier'           => is_scalar($response['json']['plan_tier'] ?? null)
                    ? (string) $response['json']['plan_tier']
                    : 'free',
                'checked_rules_count' => max(0, (int) ($response['json']['checked_rules_count'] ?? 0)),
                'findings'            => is_array($response['json']['findings'] ?? null) ? $response['json']['findings'] : [],
                'locked_findings'     => $lockedFindings,
                'evaluated_at'        => is_string($response['json']['evaluated_at'] ?? null)
                    ? $response['json']['evaluated_at']
                    : gmdate('c'),
            ];
        }

        $err = $this->buildErrorResult(
            $response,
            'API_ERROR',
            'Unable to evaluate manifest against OCAudit API.'
        );
        return [
            'ok'                  => false,
            'status'              => $err['status'],
            'api_unreachable'     => $err['api_unreachable'],
            'plan_tier'           => 'free',
            'checked_rules_count' => 0,
            'findings'            => [],
            'locked_findings'     => ['critical' => 0, 'high' => 0, 'total' => 0],
            'error'               => $err['error'],
            'message'             => $err['message'],
        ];
    }

    /**
     * Uploads a packaged extension ZIP archive directly via multipart/form-data to POST /v1/source-scans/upload.
     *
     * @return array<string, mixed>
     */
    public function uploadSourceScan(
        string $apiKey,
        string $zipPath,
        string $filename,
        string $extensionName
    ): array {
        $checked = self::validateApiKey(
            $apiKey,
            401,
            'NO_API_KEY',
            'A Trial, Pro, or Agency license key is required for Deep Source Code Scans.'
        );
        if ($checked['error'] !== null) {
            return $checked['error'];
        }
        $cleanKey = (string) $checked['key'];

        if (!function_exists('curl_init') || !class_exists(\CURLFile::class)) {
            return [
                'ok'              => false,
                'status'          => 0,
                'error'           => 'CURL_UNAVAILABLE',
                'message'         => 'PHP cURL extension with CURLFile support is required for source code uploads.',
                'api_unreachable' => false,
            ];
        }
        if (
            $zipPath === ''
            || strpos($zipPath, "\0") !== false
            || !is_file($zipPath)
            || !is_readable($zipPath)
            || ((int) @filesize($zipPath)) <= 0
        ) {
            return [
                'ok'              => false,
                'status'          => 0,
                'error'           => 'ARCHIVE_MISSING',
                'message'         => 'Packaged extension archive could not be read.',
                'api_unreachable' => false,
            ];
        }

        $safeFilename = self::sanitizeUploadFilename($filename);
        $safeExtName = self::truncateUtf8(trim(self::stripControlChars($extensionName)), 120);

        $httpHeaders = [
            'Accept: application/json',
            'Authorization: Bearer ' . $cleanKey,
            'User-Agent: ' . $this->buildUserAgent(),
            'Expect:', // Prevent 100-continue stalls on some reverse proxies
        ];

        $postFields = [
            'extension_name' => $safeExtName,
            'file'           => new \CURLFile($zipPath, 'application/zip', $safeFilename),
        ];

        $response = $this->executeCurlRequest(
            $this->apiBaseUrl . '/v1/source-scans/upload',
            [
                CURLOPT_CONNECTTIMEOUT => 10,
                CURLOPT_TIMEOUT        => 180, // Allow up to 3 minutes for large 150 MiB uploads
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $postFields,
            ],
            $httpHeaders
        );

        if ($response['status'] === 202 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'UPLOAD_ERROR', 'Failed to upload extension source archive.');
    }

    /**
     * Lists recent deep source code scans and current monthly quota for the active license account.
     *
     * @return array<string, mixed>
     */
    public function listSourceScans(string $apiKey, int $limit = 25): array
    {
        $checked = self::validateApiKey($apiKey);
        if ($checked['error'] !== null) {
            return $checked['error'];
        }
        $cleanKey = (string) $checked['key'];

        $safeLimit = max(1, min(100, $limit));
        $response = $this->request('GET', '/v1/source-scans?limit=' . $safeLimit, $cleanKey);
        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'API_ERROR', 'Failed to load source scans.');
    }

    /**
     * Retrieves a single source code scan status and full JSON report.
     *
     * @return array<string, mixed>
     */
    public function getSourceScan(string $apiKey, string $scanId): array
    {
        $checked = self::validateApiKey($apiKey);
        if ($checked['error'] !== null) {
            return $checked['error'];
        }
        $cleanKey = (string) $checked['key'];

        $cleanId = trim($scanId, ' ');
        if (!self::isValidUuid($cleanId)) {
            return [
                'ok'              => false,
                'status'          => 400,
                'error'           => 'INVALID_SCAN_ID',
                'message'         => 'Invalid source scan identifier.',
                'api_unreachable' => false,
            ];
        }

        $response = $this->request('GET', '/v1/source-scans/' . $cleanId . '?include_report=true', $cleanKey);
        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'API_ERROR', 'Failed to fetch source scan details.');
    }

    /**
     * Deletes a completed or failed source code scan and its stored report.
     *
     * @return array<string, mixed>
     */
    public function deleteSourceScan(string $apiKey, string $scanId): array
    {
        $checked = self::validateApiKey($apiKey);
        if ($checked['error'] !== null) {
            return $checked['error'];
        }
        $cleanKey = (string) $checked['key'];

        $cleanId = trim($scanId, ' ');
        if (!self::isValidUuid($cleanId)) {
            return [
                'ok'              => false,
                'status'          => 400,
                'error'           => 'INVALID_SCAN_ID',
                'message'         => 'Invalid source scan identifier.',
                'api_unreachable' => false,
            ];
        }

        $response = $this->request('DELETE', '/v1/source-scans/' . $cleanId, $cleanKey);
        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'DELETE_ERROR', 'Failed to delete source scan.');
    }

    /**
     * Fetches public plan definitions and live pricing from GET /v1/plans.
     *
     * @return array<string, mixed>
     */
    public function getPlans(): array
    {
        $response = $this->request('GET', '/v1/plans');
        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'plans'           => is_array($response['json']['plans'] ?? null) ? $response['json']['plans'] : [],
            ];
        }

        $err = $this->buildErrorResult($response, 'API_ERROR', 'Failed to load plan pricing.');
        $err['plans'] = [];
        return $err;
    }

    /**
     * Creates a paid plan order (POST /v1/orders) and generates a customer payment invoice.
     *
     * @return array<string, mixed>
     */
    public function createOrder(string $email, string $name = '', string $planTier = 'pro'): array
    {
        $cleanTier = strtolower(trim($planTier));
        if ($cleanTier === '') {
            $cleanTier = 'pro';
        }
        if (preg_match(self::PLAN_TIER_PATTERN, $cleanTier) !== 1) {
            return [
                'ok'              => false,
                'status'          => 400,
                'error'           => 'INVALID_PLAN_TIER',
                'message'         => 'Selected plan tier is invalid.',
                'order_id'        => null,
                'api_unreachable' => false,
            ];
        }

        $payload = [
            'email'     => trim($email),
            'plan_tier' => $cleanTier,
        ];
        $cleanName = self::truncateUtf8(trim(self::stripControlChars($name)), 120);
        if ($cleanName !== '') {
            $payload['name'] = $cleanName;
        }

        // Allow 35s so backend upstream invoice creation (up to 25s) cannot abort client-side and trigger duplicate orders
        $response = $this->request('POST', '/v1/orders', null, $payload, [], self::CREATE_ORDER_TIMEOUT_SECONDS);
        if (($response['status'] === 201 || $response['status'] === 200) && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        // Preserve non-retryable invoice email delivery notice so merchant does not duplicate order
        if (
            $response['status'] === 502
            && is_array($response['json'])
            && ($response['json']['error'] ?? '') === 'INVOICE_EMAIL_FAILED'
        ) {
            return [
                'ok'              => false,
                'status'          => 502,
                'error'           => 'INVOICE_EMAIL_FAILED',
                'message'         => 'Your invoice was created, but the billing email could not be sent. Please do not resubmit; contact support with your order ID.',
                'order_id'        => is_string($response['json']['order_id'] ?? null) ? $response['json']['order_id'] : null,
                'api_unreachable' => false,
            ];
        }

        $err = $this->buildErrorResult($response, 'ORDER_ERROR', 'Unable to create order invoice.');
        $err['order_id'] = (
            !$err['api_unreachable']
            && is_array($response['json'])
            && is_string($response['json']['order_id'] ?? null)
        )
            ? $response['json']['order_id']
            : null;
        return $err;
    }

    /**
     * Checks payment status for an existing order via GET /v1/orders/{id} using X-Order-Token header.
     *
     * @return array<string, mixed>
     */
    public function getOrderStatus(string $orderId, string $statusToken): array
    {
        $cleanId = trim($orderId, ' ');
        $cleanToken = trim($statusToken, ' ');
        if (
            !self::isValidUuid($cleanId)
            || $cleanToken === ''
            || !self::isValidHeaderToken($cleanToken)
        ) {
            return [
                'ok'              => false,
                'status'          => 400,
                'error'           => 'INVALID_ORDER',
                'message'         => 'Invalid order identifier or status token.',
                'api_unreachable' => false,
            ];
        }

        $response = $this->request(
            'GET',
            '/v1/orders/' . $cleanId,
            null,
            null,
            ['X-Order-Token' => $cleanToken],
            self::ORDER_STATUS_TIMEOUT_SECONDS
        );

        if ($response['status'] === 200 && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'ORDER_STATUS_ERROR', 'Unable to check order status.');
    }

    /**
     * Issues a free trial license key via POST /v1/orders/trial.
     * Email is optional — when omitted, the API issues a 1-click store-domain trial.
     *
     * @return array<string, mixed>
     */
    public function createTrialOrder(string $email = '', string $name = '', string $domain = ''): array
    {
        $payload = [];
        $cleanDomain = substr(trim($domain !== '' ? $domain : $this->ctx->storeUrl), 0, 255);
        if ($cleanDomain !== '') {
            $payload['domain'] = $cleanDomain;
        }

        $cleanEmail = trim($email);
        if ($cleanEmail !== '') {
            $payload['email'] = $cleanEmail;
        }

        $cleanName = self::truncateUtf8(trim(self::stripControlChars($name)), 120);
        if ($cleanName !== '') {
            $payload['name'] = $cleanName;
        }

        if (!isset($payload['domain']) && !isset($payload['email'])) {
            return [
                'ok'              => false,
                'status'          => 400,
                'error'           => 'INVALID_TRIAL_REQUEST',
                'message'         => 'Store domain or email address is required to start a free trial.',
                'api_unreachable' => false,
            ];
        }

        $response = $this->request('POST', '/v1/orders/trial', null, $payload);
        if (($response['status'] === 201 || $response['status'] === 200) && is_array($response['json'])) {
            return [
                'ok'              => true,
                'api_unreachable' => false,
                'data'            => $response['json'],
            ];
        }

        return $this->buildErrorResult($response, 'TRIAL_ERROR', 'Unable to start free trial.');
    }

    /**
     * Checks GET /v1/releases/check with a 6-hour local file cache so admin page loads stay fast.
     * Fails silently if the update server is unreachable.
     *
     * @return array<string, mixed>
     */
    public function checkForUpdates(bool $force = false): array
    {
        $current = EnvironmentContext::PLUGIN_VERSION;
        $branch = $this->ctx->getOpenCartBranch();

        if (!$force) {
            $cached = $this->ctx->readCacheJson(self::UPDATE_CACHE_FILE, 65536);
            if (
                is_array($cached)
                && ($cached['current_version'] ?? '') === $current
                && ($cached['opencart_branch'] ?? '') === $branch
                && isset($cached['checked_at_ts'])
                && is_numeric($cached['checked_at_ts'])
            ) {
                $age = time() - (int) $cached['checked_at_ts'];
                if ($age >= 0 && $age < self::UPDATE_CACHE_TTL_SECONDS) {
                    $cached['release_notes_url'] = self::sanitizeTrustedReleaseUrl(
                        is_string($cached['release_notes_url'] ?? null) ? $cached['release_notes_url'] : null,
                        self::DEFAULT_RELEASE_NOTES_URL
                    );
                    $cached['download_url'] = self::sanitizeTrustedReleaseUrl(
                        is_string($cached['download_url'] ?? null) ? $cached['download_url'] : null,
                        self::DEFAULT_DOWNLOAD_URL
                    );
                    return $cached;
                }
            }
        }

        $qs = '?branch=' . rawurlencode($branch) . '&current=' . rawurlencode($current);
        $response = $this->request('GET', '/v1/releases/check' . $qs);

        if ($response['status'] === 200 && is_array($response['json'])) {
            $d = $response['json'];
            $latest = is_string($d['latest_version'] ?? null) && trim($d['latest_version']) !== ''
                ? trim($d['latest_version'])
                : $current;
            $updateAvailable = version_compare(ltrim($latest, 'vV'), ltrim($current, 'vV'), '>');
            $result = [
                'ok'                => true,
                'opencart_branch'   => $branch,
                'current_version'   => $current,
                'latest_version'    => $latest,
                'update_available'  => $updateAvailable,
                'changelog'         => is_string($d['changelog'] ?? null) ? $d['changelog'] : null,
                'release_notes_url' => self::sanitizeTrustedReleaseUrl(
                    is_string($d['release_notes_url'] ?? null) ? $d['release_notes_url'] : null,
                    self::DEFAULT_RELEASE_NOTES_URL
                ),
                'download_url'      => self::sanitizeTrustedReleaseUrl(
                    is_string($d['download_url'] ?? null) ? $d['download_url'] : null,
                    self::DEFAULT_DOWNLOAD_URL
                ),
                'checked_at_ts'     => time(),
            ];
            $this->ctx->writeCacheJson(self::UPDATE_CACHE_FILE, $result);
            return $result;
        }

        return [
            'ok'               => false,
            'api_unreachable'  => ($response['status'] === 0 || $response['status'] >= 500 || ($response['status'] < 400 && !is_array($response['json']))),
            'opencart_branch'  => $branch,
            'current_version'  => $current,
            'latest_version'   => null,
            'update_available' => false,
        ];
    }

    /**
     * Normalizes network outages (status 0), 5xx/proxy errors, and unexpected non-JSON 2xx/3xx responses
     * into a clean merchant-friendly message so raw cURL errors, hostnames, or Internal Server Error responses
     * never leak into the admin UI.
     *
     * @param array{status: int, json: array<string, mixed>|null} $response
     * @return array<string, mixed>
     */
    private function buildErrorResult(array $response, string $defaultCode, string $defaultMessage): array
    {
        $status = (int) ($response['status'] ?? 0);
        $json = is_array($response['json'] ?? null) ? $response['json'] : null;

        if ($status === 0 || $status >= 500 || ($status < 400 && $json === null)) {
            return [
                'ok'              => false,
                'status'          => $status,
                'error'           => 'API_UNAVAILABLE',
                'message'         => self::SERVICE_UNAVAILABLE_MESSAGE,
                'api_unreachable' => true,
            ];
        }

        $errorCode = ($json !== null && is_string($json['error'] ?? null) && trim($json['error']) !== '')
            ? trim($json['error'])
            : $defaultCode;
        $errorMessage = ($json !== null && is_string($json['message'] ?? null) && trim($json['message']) !== '')
            ? trim($json['message'])
            : $defaultMessage;

        return [
            'ok'              => false,
            'status'          => $status,
            'error'           => $errorCode,
            'message'         => $errorMessage,
            'api_unreachable' => false,
        ];
    }

    /**
     * @param array<string, mixed>|null $jsonBody
     * @param array<string, string> $extraHeaders
     * @return array{status: int, json: array<string, mixed>|null}
     */
    private function request(
        string $method,
        string $path,
        ?string $apiKey = null,
        ?array $jsonBody = null,
        array $extraHeaders = [],
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        int $connectTimeoutSeconds = self::DEFAULT_CONNECT_TIMEOUT_SECONDS
    ): array {
        if (!function_exists('curl_init')) {
            return [
                'status' => 0,
                'json'   => null,
            ];
        }

        $httpHeaders = [
            'Accept: application/json',
            'User-Agent: ' . $this->buildUserAgent(),
        ];

        if (is_string($apiKey) && trim($apiKey) !== '') {
            $cleanKey = trim($apiKey);
            if (!self::isValidHeaderToken($cleanKey)) {
                return [
                    'status' => 400,
                    'json'   => [
                        'error'   => 'INVALID_API_KEY',
                        'message' => 'Invalid license key format.',
                    ],
                ];
            }
            $httpHeaders[] = 'Authorization: Bearer ' . $cleanKey;
        }

        foreach ($extraHeaders as $k => $v) {
            if (!is_string($k) || !is_string($v)) {
                continue;
            }
            if (preg_match('/^[A-Za-z0-9-]+\z/', $k) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $v) === 1) {
                continue;
            }
            $httpHeaders[] = $k . ': ' . $v;
        }

        $upperMethod = strtoupper($method);
        $curlOpts = [
            CURLOPT_CONNECTTIMEOUT => max(1, $connectTimeoutSeconds),
            CURLOPT_TIMEOUT        => max(1, $timeoutSeconds),
        ];

        if ($upperMethod === 'GET') {
            $curlOpts[CURLOPT_HTTPGET] = true;
        } elseif ($upperMethod === 'POST') {
            $curlOpts[CURLOPT_POST] = true;
        } else {
            $curlOpts[CURLOPT_CUSTOMREQUEST] = $upperMethod;
        }

        if ($jsonBody !== null) {
            $encoded = EnvironmentContext::encodeJson($jsonBody);
            if ($encoded === null) {
                return [
                    'status' => 400,
                    'json'   => [
                        'error'   => 'ENCODING_ERROR',
                        'message' => 'Unable to encode request payload as UTF-8 JSON.',
                    ],
                ];
            }
            $httpHeaders[] = 'Content-Type: application/json';
            $curlOpts[CURLOPT_POSTFIELDS] = $encoded;
        }

        return $this->executeCurlRequest($this->apiBaseUrl . $path, $curlOpts, $httpHeaders);
    }

    /**
     * Executes a hardened cURL transfer with strict protocol pinning, TLS verification, disabled redirects,
     * bounded response buffering, fail-closed option application, and PHP 7.1–8.5 clean handle disposal.
     *
     * @param array<int, mixed> $curlOpts
     * @param array<int, string> $httpHeaders
     * @return array{status: int, json: array<string, mixed>|null}
     */
    private function executeCurlRequest(string $url, array $curlOpts, array $httpHeaders): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return [
                'status' => 0,
                'json'   => null,
            ];
        }

        $rawBody = '';
        $bodyBytes = 0;
        $bodyTruncated = false;
        $maxBytes = self::MAX_RESPONSE_BYTES;

        // Apply security-critical options first and never allow caller options to override them
        $securityOpts = [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER     => $httpHeaders,
            CURLOPT_WRITEFUNCTION  => static function ($curl, string $chunk) use (&$rawBody, &$bodyBytes, &$bodyTruncated, $maxBytes): int {
                $len = strlen($chunk);
                if ($bodyBytes + $len > $maxBytes) {
                    $bodyTruncated = true;
                    return 0;
                }
                $rawBody .= $chunk;
                $bodyBytes += $len;
                return $len;
            },
        ];

        $isHttps = stripos($url, 'https://') === 0;
        if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS') && defined('CURLPROTO_HTTP')) {
            $securityOpts[CURLOPT_PROTOCOLS] = $isHttps ? CURLPROTO_HTTPS : (CURLPROTO_HTTP | CURLPROTO_HTTPS);
        }
        if ($isHttps) {
            $securityOpts[CURLOPT_SSL_VERIFYPEER] = true;
            $securityOpts[CURLOPT_SSL_VERIFYHOST] = 2;
            if (defined('CURL_SSLVERSION_TLSv1_2')) {
                $securityOpts[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
            }
        }

        $finalOpts = $securityOpts;
        foreach ($curlOpts as $opt => $value) {
            if (!array_key_exists($opt, $securityOpts)) {
                $finalOpts[$opt] = $value;
            }
        }

        // Fail closed if any cURL option fails to apply (or throws ValueError on PHP 8+) so security controls can never be skipped
        try {
            $optsApplied = @curl_setopt_array($ch, $finalOpts);
        } catch (\Throwable $e) {
            $optsApplied = false;
        }
        if ($optsApplied === false) {
            self::closeCurlHandle($ch);
            return [
                'status' => 0,
                'json'   => null,
            ];
        }

        $ok = curl_exec($ch);
        $status = $ok !== false ? (int) curl_getinfo($ch, CURLINFO_HTTP_CODE) : 0;
        self::closeCurlHandle($ch);

        if ($ok === false || $bodyTruncated) {
            return [
                'status' => 0,
                'json'   => null,
            ];
        }

        $decoded = null;
        if ($rawBody !== '') {
            $parsed = json_decode($rawBody, true);
            if (is_array($parsed)) {
                $decoded = $parsed;
            }
        }

        return [
            'status' => $status,
            'json'   => $decoded,
        ];
    }

    /**
     * Releases a cURL handle on PHP 7.x while avoiding the PHP 8.5 deprecation of curl_close().
     *
     * @param mixed $ch
     */
    private static function closeCurlHandle($ch): void
    {
        if (PHP_VERSION_ID < 80000 && is_resource($ch)) {
            curl_close($ch);
        }
    }

    private function buildUserAgent(): string
    {
        $ocVer = self::stripControlChars($this->ctx->opencartVersion);
        $phpVer = self::stripControlChars($this->ctx->phpVersion);
        return 'OCAudit-Plugin/' . EnvironmentContext::PLUGIN_VERSION
            . ' (OpenCart/' . $ocVer . '; PHP/' . $phpVer . ')';
    }

    /**
     * Validates an optional OCAUDIT_API_URL override against SSRF and plaintext-token leakage:
     * - Only http:// and https:// schemes without credentials, query strings, fragments, or ".." segments
     * - Rejects integer, hex, octal, and shorthand IPv4 host representations and trailing-dot metadata hosts
     * - Always blocks cloud metadata / link-local addresses (169.254.0.0/16, fe80::/10, fd00:ec2::254, 64:ff9b::/96, GCP/Azure/Alibaba IMDS)
     * - Allows plaintext http:// only for local/dev hosts (localhost, Docker internal/service names, RFC1918/ULA)
     */
    public static function validateApiBaseUrl(string $rawUrl): ?string
    {
        if (preg_match('/[\x00-\x1f\x7f]/', $rawUrl) === 1) {
            return null;
        }
        $trimmed = rtrim(trim($rawUrl, ' '), '/');
        if ($trimmed === '' || preg_match('/\s/', $trimmed) === 1) {
            return null;
        }

        $parts = parse_url($trimmed);
        if (
            !is_array($parts)
            || empty($parts['scheme'])
            || empty($parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
        ) {
            return null;
        }

        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme !== 'https' && $scheme !== 'http') {
            return null;
        }

        if (isset($parts['port'])) {
            $port = (int) $parts['port'];
            if ($port < 1 || $port > 65535) {
                return null;
            }
        }

        if (isset($parts['path']) && in_array('..', explode('/', (string) $parts['path']), true)) {
            return null;
        }

        $host = strtolower((string) $parts['host']);
        $isBracketed = strlen($host) >= 2 && $host[0] === '[' && substr($host, -1) === ']';
        $bareHost = $isBracketed ? substr($host, 1, -1) : $host;
        if ($bareHost === '') {
            return null;
        }

        if ($isBracketed) {
            if (filter_var($bareHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return null;
            }
            $canonicalHost = $bareHost;
        } else {
            $canonicalHost = rtrim($bareHost, '.');
            if ($canonicalHost === '') {
                return null;
            }
            if (filter_var($canonicalHost, FILTER_VALIDATE_IP) === false) {
                if (!self::isValidHostnameNotNumericIp($canonicalHost)) {
                    return null;
                }
            }
        }

        if (self::isBlockedMetadataHost($canonicalHost)) {
            return null;
        }

        if ($scheme === 'http' && !self::isAllowedLocalHttpHost($canonicalHost)) {
            return null;
        }

        return $trimmed;
    }

    /**
     * Validates a DNS hostname and rejects integer, hex, octal, and shorthand IPv4 formats
     * (e.g. 2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518, 127.1).
     */
    private static function isValidHostnameNotNumericIp(string $hostname): bool
    {
        if ($hostname === '' || strlen($hostname) > 253) {
            return false;
        }

        $labels = explode('.', $hostname);
        $allNumericOrHex = true;
        foreach ($labels as $label) {
            if ($label === '' || preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $label) !== 1) {
                return false;
            }
            if (preg_match('/^(?:[0-9]+|0x[0-9a-f]+)\z/', $label) !== 1) {
                $allNumericOrHex = false;
            }
        }

        // Reject hostnames where every label is decimal, octal, or hex (ambiguous non-canonical IPv4 literals)
        return !$allNumericOrHex;
    }

    private static function isBlockedMetadataHost(string $bareHost): bool
    {
        $normalized = rtrim(strtolower($bareHost), '.');
        if ($normalized === '') {
            return true;
        }

        $blockedNames = [
            'metadata'                   => true,
            'metadata.google.internal'   => true,
            'metadata.goog'              => true,
            'metadata.azure.internal'    => true,
            'instance-data'              => true,
            'instance-data.ec2.internal' => true,
        ];
        if (isset($blockedNames[$normalized])) {
            return true;
        }

        $packed = @inet_pton($normalized);
        if ($packed === false) {
            return false;
        }

        return self::isBlockedPackedIp($packed);
    }

    private static function isAllowedLocalHttpHost(string $bareHost): bool
    {
        $normalized = rtrim(strtolower($bareHost), '.');
        if ($normalized === '') {
            return false;
        }

        if ($normalized === 'localhost' || $normalized === 'host.docker.internal') {
            return true;
        }

        $packed = @inet_pton($normalized);
        if ($packed !== false) {
            return self::isPrivateOrLoopbackPackedIp($packed);
        }

        // Allow single-label Docker service hostnames (e.g. "oc-audit") and valid .local / .internal dev domains
        if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $normalized) === 1) {
            return true;
        }
        if (strlen($normalized) > 6 && substr($normalized, -6) === '.local' && $normalized[0] !== '.') {
            return true;
        }
        return strlen($normalized) > 9 && substr($normalized, -9) === '.internal' && $normalized[0] !== '.';
    }

    private static function isBlockedPackedIp(string $packed): bool
    {
        $len = strlen($packed);
        if ($len === 4) {
            $b0 = ord($packed[0]);
            $b1 = ord($packed[1]);
            $b2 = ord($packed[2]);
            $b3 = ord($packed[3]);
            // Block 0.0.0.0/8 (unspecified), 169.254.0.0/16 (link-local / cloud IMDS), and 100.100.100.200 (Alibaba IMDS)
            return $b0 === 0
                || ($b0 === 169 && $b1 === 254)
                || ($b0 === 100 && $b1 === 100 && $b2 === 100 && $b3 === 200);
        }

        if ($len === 16) {
            if ($packed === str_repeat("\0", 16)) {
                return true; // :: unspecified
            }
            $awsImdsV6 = @inet_pton('fd00:ec2::254');
            if ($awsImdsV6 !== false && $packed === $awsImdsV6) {
                return true;
            }
            $b0 = ord($packed[0]);
            $b1 = ord($packed[1]);
            if ($b0 === 0xfe && ($b1 & 0xc0) === 0x80) {
                return true; // fe80::/10 link-local
            }
            // Inspect IPv4-mapped IPv6 addresses (::ffff:0:0/96) with IPv4 rules
            if (substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
                return self::isBlockedPackedIp(substr($packed, 12, 4));
            }
            // Inspect NAT64 well-known prefix (64:ff9b::/96) with IPv4 rules
            if (substr($packed, 0, 12) === "\x00\x64\xff\x9b" . str_repeat("\0", 8)) {
                return self::isBlockedPackedIp(substr($packed, 12, 4));
            }
        }

        return false;
    }

    private static function isPrivateOrLoopbackPackedIp(string $packed): bool
    {
        $len = strlen($packed);
        if ($len === 4) {
            $b0 = ord($packed[0]);
            $b1 = ord($packed[1]);
            return $b0 === 127
                || $b0 === 10
                || ($b0 === 172 && $b1 >= 16 && $b1 <= 31)
                || ($b0 === 192 && $b1 === 168);
        }

        if ($len === 16) {
            $loopbackV6 = @inet_pton('::1');
            if ($loopbackV6 !== false && $packed === $loopbackV6) {
                return true;
            }
            if (substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
                return self::isPrivateOrLoopbackPackedIp(substr($packed, 12, 4));
            }
            return (ord($packed[0]) & 0xfe) === 0xfc; // fc00::/7 unique local addresses
        }

        return false;
    }

    /**
     * Validates and trims a required license API key, returning either ['key' => string, 'error' => null]
     * or ['key' => null, 'error' => array<string, mixed>].
     *
     * @return array{key: string|null, error: array<string, mixed>|null}
     */
    private static function validateApiKey(
        string $apiKey,
        int $emptyStatus = 401,
        string $emptyCode = 'NO_API_KEY',
        string $emptyMessage = 'No license API key configured.',
        string $invalidMessage = 'Stored license key has an invalid format.'
    ): array {
        $cleanKey = trim($apiKey);
        if ($cleanKey === '') {
            return [
                'key'   => null,
                'error' => [
                    'ok'              => false,
                    'status'          => $emptyStatus,
                    'error'           => $emptyCode,
                    'message'         => $emptyMessage,
                    'api_unreachable' => false,
                ],
            ];
        }

        if (!self::isValidHeaderToken($cleanKey)) {
            return [
                'key'   => null,
                'error' => [
                    'ok'              => false,
                    'status'          => 400,
                    'error'           => 'INVALID_API_KEY',
                    'message'         => $invalidMessage,
                    'api_unreachable' => false,
                ],
            ];
        }

        return [
            'key'   => $cleanKey,
            'error' => null,
        ];
    }

    public static function sanitizeUploadFilename(string $filename): string
    {
        $base = basename(str_replace('\\', '/', $filename));
        $clean = preg_replace('/[^A-Za-z0-9._-]+/', '_', $base);
        $clean = is_string($clean) ? preg_replace('/\.{2,}/', '.', $clean) : '';
        if (!is_string($clean) || $clean === '') {
            return 'extension.zip';
        }

        $hasZip = strlen($clean) >= 4 && strtolower(substr($clean, -4)) === '.zip';
        $stem = $hasZip ? substr($clean, 0, -4) : $clean;
        $stem = trim($stem, '._');
        if ($stem === '') {
            return 'extension.zip';
        }

        // Reserve 4 bytes for the .zip suffix within the 140-byte cap
        $stem = rtrim(substr($stem, 0, 136), '._');
        if ($stem === '') {
            return 'extension.zip';
        }

        return $stem . '.zip';
    }

    private static function sanitizeExternalUrl(?string $url, string $fallback): string
    {
        return self::isSafeHttpUrl($url) ? trim((string) $url) : $fallback;
    }

    private static function sanitizeTrustedReleaseUrl(?string $url, string $fallback): string
    {
        return self::isTrustedReleaseUrl($url) ? trim((string) $url) : $fallback;
    }

    private static function stripControlChars(string $value): string
    {
        $clean = preg_replace('/[\x00-\x1f\x7f]+/', '', $value);
        return is_string($clean) ? $clean : '';
    }

    public static function truncateUtf8(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxLength, 'UTF-8');
        }
        if (function_exists('iconv_substr')) {
            $cut = @iconv_substr($value, 0, $maxLength, 'UTF-8');
            if (is_string($cut)) {
                return $cut;
            }
        }
        return self::truncateUtf8Fallback($value, $maxLength);
    }

    /**
     * Pure-PHP UTF-8 codepoint-safe truncation fallback that never splits multi-byte sequences.
     */
    private static function truncateUtf8Fallback(string $value, int $maxLength): string
    {
        $len = strlen($value);
        $offset = 0;
        $chars = 0;

        while ($offset < $len && $chars < $maxLength) {
            $byte = ord($value[$offset]);
            if ($byte < 0x80) {
                $step = 1;
            } elseif (($byte & 0xE0) === 0xC0) {
                $step = 2;
            } elseif (($byte & 0xF0) === 0xE0) {
                $step = 3;
            } elseif (($byte & 0xF8) === 0xF0) {
                $step = 4;
            } else {
                $step = 1;
            }

            if ($offset + $step > $len) {
                break;
            }

            $validSeq = true;
            for ($i = 1; $i < $step; $i++) {
                if ((ord($value[$offset + $i]) & 0xC0) !== 0x80) {
                    $validSeq = false;
                    break;
                }
            }

            $offset += $validSeq ? $step : 1;
            $chars++;
        }

        return substr($value, 0, $offset);
    }
}
