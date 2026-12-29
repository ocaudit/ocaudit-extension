<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Version-agnostic AJAX action dispatcher shared by OC 1.5, OC 2.3, OC 3.0, and OC 4.x adapters.
 * Every adapter only authenticates the OpenCart admin session/permissions and delegates here.
 */
final class AjaxDispatcher
{
    private const MAX_EMAIL_LENGTH = 180;
    private const MAX_REPORT_BYTES = 5242880; // 5 MiB cap on persisted last-report payloads
    private const MAX_REPORT_FINDINGS = 1000;
    private const MAX_REPORT_INVENTORY = 2000;
    private const MAX_SELECTED_EXTENSIONS = 1000;
    private const DEFAULT_SOURCE_SCANS_LIMIT = 25;

    /** @var EnvironmentContext */
    private $ctx;
    /** @var ApiClient */
    private $api;
    /** @var AuditEngine */
    private $engine;
    /** @var string */
    private $settingPrefix;
    /** @var ExtensionPackager|null */
    private $packager;

    public function __construct(
        EnvironmentContext $ctx,
        ApiClient $api,
        AuditEngine $engine,
        string $settingPrefix = 'module_ocaudit_',
        ?ExtensionPackager $packager = null
    ) {
        $this->ctx = $ctx;
        $this->api = $api;
        $this->engine = $engine;
        $this->settingPrefix = $settingPrefix;
        $this->packager = $packager;
    }

    /**
     * @param array<string, mixed> $get
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    public function handle(string $action, string $method, array $get, array $body, bool $canModify): array
    {
        $action = trim($action);
        $method = strtoupper(trim($method));
        $storedKey = $this->getStoredApiKey();

        switch ($action) {
            case 'bootstrap':
                return $this->handleBootstrap($storedKey, $canModify);
            case 'check_updates':
                return $this->handleCheckUpdates($method, $canModify);
            case 'activate_license':
                return $this->handleActivateLicense($method, $body, $canModify);
            case 'create_order':
                return $this->handleCreateOrder($method, $body, $canModify);
            case 'check_order':
                return $this->handleCheckOrder($method, $canModify);
            case 'clear_pending_order':
                return $this->handleClearPendingOrder($method, $canModify);
            case 'start_trial':
                return $this->handleStartTrial($method, $body, $canModify);
            case 'scan_step':
                return $this->handleScanStep($method, $body, $canModify, $storedKey);
            case 'save_report':
                return $this->handleSaveReport($method, $body, $canModify);
            case 'source_scan_targets':
                return $this->handleSourceScanTargets($canModify, $storedKey);
            case 'list_source_scans':
                return $this->handleListSourceScans($canModify, $storedKey);
            case 'get_source_scan':
                return $this->handleGetSourceScan($get, $body, $canModify, $storedKey);
            case 'delete_source_scan':
                return $this->handleDeleteSourceScan($method, $body, $canModify, $storedKey);
            case 'start_source_scan':
                return $this->handleStartSourceScan($method, $body, $canModify, $storedKey);
            default:
                return $this->respond(400, [
                    'ok'      => false,
                    'error'   => 'UNKNOWN_ACTION',
                    'message' => 'Unsupported AJAX action.',
                ]);
        }
    }

    /**
     * Strictly read-only dashboard bootstrap: never mutates oc_setting or activates orders on GET.
     * Any pending_order is returned so the UI can trigger an explicit POST check_order follow-up.
     *
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleBootstrap(string $storedKey, bool $canModify): array
    {
        $pending = $canModify ? $this->getPendingOrder() : null;
        $pendingForUi = $this->sanitizePendingOrderForUi($pending);
        $license = null;
        $sourceScans = null;
        $updateInfo = [
            'ok'               => false,
            'update_available' => false,
        ];

        // Probe GET /v1/plans first so an unreachable API fails fast in 1 request instead of 4 sequential timeouts
        $plans = $this->api->getPlans();
        $apiOnline = empty($plans['api_unreachable']);

        if ($apiOnline) {
            $license = $this->api->getLicenseStatus($storedKey);
            if (!empty($license['api_unreachable'])) {
                $apiOnline = false;
            }

            if ($apiOnline) {
                $sourceScans = ($canModify && $storedKey !== '')
                    ? $this->api->listSourceScans($storedKey, self::DEFAULT_SOURCE_SCANS_LIMIT)
                    : null;
                if (is_array($sourceScans) && !empty($sourceScans['api_unreachable'])) {
                    $apiOnline = false;
                }
            }

            if ($apiOnline) {
                $updateInfo = $this->api->checkForUpdates(false);
            }
        }

        if ($license === null) {
            $license = $storedKey !== ''
                ? [
                    'ok'              => false,
                    'status'          => 0,
                    'error'           => 'API_UNAVAILABLE',
                    'message'         => ApiClient::SERVICE_UNAVAILABLE_MESSAGE,
                    'api_unreachable' => true,
                ]
                : [
                    'ok'              => false,
                    'status'          => 0,
                    'error'           => 'NO_API_KEY',
                    'message'         => 'No license API key configured (running in Free mode).',
                    'api_unreachable' => false,
                ];
        }

        return $this->ok([
            'can_modify'         => $canModify,
            'api_online'         => $apiOnline,
            'api_status_message' => $apiOnline ? null : ApiClient::SERVICE_UNAVAILABLE_MESSAGE,
            'license'            => $license,
            'has_api_key'        => $storedKey !== '',
            'key_prefix'         => $storedKey !== '' ? substr($storedKey, 0, 17) : '',
            'auto_activated'     => false,
            'pending_order'      => $pendingForUi,
            'plans'              => !empty($plans['ok']) ? $plans['plans'] : [],
            'update_info'        => $updateInfo,
            'last_report'        => $this->engine->loadLastReport(),
            'source_scans'       => $sourceScans,
        ]);
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleCheckUpdates(string $method, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        return $this->ok($this->api->checkForUpdates(true));
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleActivateLicense(string $method, array $body, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        $newKey = self::readStringParam($body, 'api_key');
        if ($newKey === '') {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'EMPTY_API_KEY',
                'message' => 'API key cannot be empty.',
            ]);
        }
        if (!ApiClient::isValidHeaderToken($newKey)) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_API_KEY',
                'message' => 'Invalid license key format.',
            ]);
        }

        $result = $this->api->activateLicense($newKey);
        if (!empty($result['ok'])) {
            $this->saveModuleSettings([
                'api_key'       => $newKey,
                'pending_order' => '',
            ]);
        }

        return $this->ok($result);
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleCreateOrder(string $method, array $body, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        $email = self::readStringParam($body, 'email');
        $name = self::readStringParam($body, 'name');
        $planTier = strtolower(self::readStringParam($body, 'plan_tier', 'pro'));
        if ($planTier === '') {
            $planTier = 'pro';
        }

        if ($email === '' || strlen($email) > self::MAX_EMAIL_LENGTH || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_EMAIL',
                'message' => 'Enter a valid billing email address.',
            ]);
        }

        if (preg_match(ApiClient::PLAN_TIER_PATTERN, $planTier) !== 1) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_PLAN_TIER',
                'message' => 'Selected plan tier is invalid.',
            ]);
        }

        $res = $this->api->createOrder($email, $name, $planTier);
        if (!empty($res['ok']) && is_array($res['data'] ?? null)) {
            $d = $res['data'];
            $orderId = is_string($d['order_id'] ?? null) ? trim($d['order_id']) : '';
            $statusToken = is_string($d['status_token'] ?? null) ? trim($d['status_token']) : '';
            if ($orderId === '' || $statusToken === '') {
                return $this->respond(503, [
                    'ok'              => false,
                    'error'           => 'API_UNAVAILABLE',
                    'message'         => ApiClient::SERVICE_UNAVAILABLE_MESSAGE,
                    'api_unreachable' => true,
                ]);
            }

            $customerUrl = is_string($d['customer_url'] ?? null) && ApiClient::isSafeHttpUrl($d['customer_url'])
                ? trim($d['customer_url'])
                : null;

            $pending = [
                'order_id'       => $orderId,
                'status_token'   => $statusToken,
                'email'          => $email,
                'plan_tier'      => is_string($d['plan_tier'] ?? null) && $d['plan_tier'] !== '' ? $d['plan_tier'] : $planTier,
                'amount'         => isset($d['amount']) && is_numeric($d['amount']) ? (float) $d['amount'] : 0.0,
                'currency'       => is_string($d['currency'] ?? null) && $d['currency'] !== '' ? $d['currency'] : 'USD',
                'period_days'    => isset($d['period_days']) && is_numeric($d['period_days']) ? (int) $d['period_days'] : 30,
                'order_status'   => is_string($d['order_status'] ?? null) && $d['order_status'] !== '' ? $d['order_status'] : 'pending_payment',
                'invoice_code'   => is_string($d['invoice_code'] ?? null) ? $d['invoice_code'] : null,
                'invoice_status' => is_string($d['invoice_status'] ?? null) ? $d['invoice_status'] : null,
                'customer_url'   => $customerUrl,
                'created_at'     => is_string($d['created_at'] ?? null) ? $d['created_at'] : gmdate('c'),
            ];

            $encodedPending = EnvironmentContext::encodeJson($pending);
            $this->saveModuleSettings([
                'pending_order' => $encodedPending !== null ? $encodedPending : '',
            ]);

            return $this->ok([
                'ok'            => true,
                'pending_order' => $this->sanitizePendingOrderForUi($pending),
            ]);
        }

        return $this->respond($this->resolveErrorHttpStatus($res, 503), $res);
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleCheckOrder(string $method, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        $pending = $this->getPendingOrder();
        if ($pending === null) {
            return $this->ok([
                'ok'            => true,
                'activated'     => false,
                'pending_order' => null,
            ]);
        }

        $syncRes = $this->syncPendingOrderAndActivate($pending);
        if (!empty($syncRes['activated']) || !empty($syncRes['key_saved'])) {
            $storedKey = $this->getStoredApiKey();
            $syncRes['has_api_key'] = $storedKey !== '';
            $syncRes['key_prefix'] = $storedKey !== '' ? substr($storedKey, 0, 17) : '';
            if (!empty($syncRes['activated']) && $storedKey !== '') {
                $syncRes['source_scans'] = $this->api->listSourceScans($storedKey, self::DEFAULT_SOURCE_SCANS_LIMIT);
            }
        }
        return $this->ok($syncRes);
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleClearPendingOrder(string $method, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        $this->saveModuleSettings(['pending_order' => '']);
        return $this->ok(['ok' => true]);
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleStartTrial(string $method, array $body, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        $email = self::readStringParam($body, 'email');
        $name = self::readStringParam($body, 'name');
        if ($email !== '' && (strlen($email) > self::MAX_EMAIL_LENGTH || !filter_var($email, FILTER_VALIDATE_EMAIL))) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_EMAIL',
                'message' => 'Enter a valid email address.',
            ]);
        }

        $trialRes = $this->api->createTrialOrder($email, $name);
        $trialKey = (
            !empty($trialRes['ok'])
            && is_array($trialRes['data'] ?? null)
            && is_string($trialRes['data']['license_key'] ?? null)
        )
            ? trim($trialRes['data']['license_key'])
            : '';

        if ($trialKey === '') {
            if (!empty($trialRes['ok'])) {
                return $this->respond(503, [
                    'ok'              => false,
                    'error'           => 'API_UNAVAILABLE',
                    'message'         => ApiClient::SERVICE_UNAVAILABLE_MESSAGE,
                    'api_unreachable' => true,
                ]);
            }
            return $this->respond($this->resolveErrorHttpStatus($trialRes, 400), $trialRes);
        }

        $actRes = $this->api->activateLicense($trialKey);
        if (!empty($actRes['ok'])) {
            $this->saveModuleSettings([
                'api_key'       => $trialKey,
                'pending_order' => '',
            ]);
            return $this->ok([
                'ok'           => true,
                'activated'    => true,
                'has_api_key'  => true,
                'key_prefix'   => substr($trialKey, 0, 17),
                'license'      => $actRes,
                'source_scans' => $this->api->listSourceScans($trialKey, self::DEFAULT_SOURCE_SCANS_LIMIT),
            ]);
        }

        return $this->respond($this->resolveErrorHttpStatus($actRes, 400), [
            'ok'              => false,
            'api_unreachable' => !empty($actRes['api_unreachable']),
            'error'           => is_string($actRes['error'] ?? null) ? $actRes['error'] : 'ACTIVATION_ERROR',
            'message'         => is_string($actRes['message'] ?? null)
                ? $actRes['message']
                : 'Trial key issued but could not be activated on this domain.',
        ]);
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleScanStep(string $method, array $body, bool $canModify, string $storedKey): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        $step = self::readStringParam($body, 'step');
        if ($step !== 'evaluate') {
            return $this->respond(400, [
                'ok'      => false,
                'step'    => $step,
                'error'   => 'UNKNOWN_SCAN_STEP',
                'message' => 'Unsupported scan step.',
            ]);
        }

        return $this->ok($this->engine->runStep($step, $storedKey));
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleSaveReport(string $method, array $body, bool $canModify): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        if (!isset($body['findings']) || !is_array($body['findings'])) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_REPORT',
                'message' => 'Report findings must be provided as an array.',
            ]);
        }
        if (array_key_exists('inventory', $body) && $body['inventory'] !== null && !is_array($body['inventory'])) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_REPORT',
                'message' => 'Report inventory must be an array.',
            ]);
        }
        if (array_key_exists('locked_findings', $body) && $body['locked_findings'] !== null && !is_array($body['locked_findings'])) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_REPORT',
                'message' => 'Locked findings metadata must be an object.',
            ]);
        }
        if (array_key_exists('evaluation_meta', $body) && $body['evaluation_meta'] !== null && !is_array($body['evaluation_meta'])) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_REPORT',
                'message' => 'Evaluation metadata must be an object.',
            ]);
        }

        $findings = [];
        foreach (array_slice($body['findings'], 0, self::MAX_REPORT_FINDINGS) as $item) {
            if (!is_array($item)) {
                return $this->respond(400, [
                    'ok'      => false,
                    'error'   => 'INVALID_REPORT',
                    'message' => 'Each report finding entry must be an object.',
                ]);
            }
            $findings[] = self::sanitizeReportFinding($item);
        }

        $inventory = [];
        if (isset($body['inventory']) && is_array($body['inventory'])) {
            foreach (array_slice($body['inventory'], 0, self::MAX_REPORT_INVENTORY) as $item) {
                if (!is_array($item)) {
                    return $this->respond(400, [
                        'ok'      => false,
                        'error'   => 'INVALID_REPORT',
                        'message' => 'Each report inventory entry must be an object.',
                    ]);
                }
                $inventory[] = self::sanitizeReportInventoryItem($item);
            }
        }

        $lockedFindings = null;
        if (isset($body['locked_findings']) && is_array($body['locked_findings'])) {
            $lf = $body['locked_findings'];
            $lockedFindings = [
                'critical' => isset($lf['critical']) && is_numeric($lf['critical']) ? max(0, (int) $lf['critical']) : 0,
                'high'     => isset($lf['high']) && is_numeric($lf['high']) ? max(0, (int) $lf['high']) : 0,
                'total'    => isset($lf['total']) && is_numeric($lf['total']) ? max(0, (int) $lf['total']) : 0,
            ];
        }

        $evalMeta = isset($body['evaluation_meta']) && is_array($body['evaluation_meta'])
            ? self::sanitizeEvaluationMeta($body['evaluation_meta'])
            : null;

        $report = [
            'scanned_at'       => gmdate('c'),
            'opencart_version' => $this->ctx->opencartVersion,
            'php_version'      => $this->ctx->phpVersion,
            'plugin_version'   => EnvironmentContext::PLUGIN_VERSION,
            'score'            => AuditEngine::calculateScore($findings, $lockedFindings),
            'locked_findings'  => $lockedFindings,
            'evaluation_meta'  => $evalMeta,
            'findings'         => $findings,
            'inventory'        => $inventory,
        ];

        // Measure exact pretty-printed JSON size matching AuditEngine::saveLastReport()
        $encodedPretty = EnvironmentContext::encodeJson($report, JSON_PRETTY_PRINT);
        if ($encodedPretty === null || strlen($encodedPretty) > self::MAX_REPORT_BYTES) {
            return $this->respond(413, [
                'ok'      => false,
                'error'   => 'REPORT_TOO_LARGE',
                'message' => 'Scan report exceeds the maximum cache size.',
            ]);
        }

        if (!$this->engine->saveLastReport($report)) {
            return $this->respond(500, [
                'ok'      => false,
                'error'   => 'REPORT_SAVE_FAILED',
                'message' => 'Unable to persist scan report to the cache directory.',
            ]);
        }

        return $this->ok(['ok' => true, 'report' => $report]);
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleSourceScanTargets(bool $canModify, string $storedKey): array
    {
        $denied = $this->requireModify($canModify);
        if ($denied !== null) {
            return $denied;
        }

        try {
            $packager = $this->getPackager();
            $targets = $packager->listPackableTargets();
        } catch (\Throwable $e) {
            return $this->respond(500, [
                'ok'      => false,
                'error'   => 'TARGET_DISCOVERY_ERROR',
                'message' => 'Unable to inspect store extensions for source scanning.',
            ]);
        }

        $sourceScans = $storedKey !== ''
            ? $this->api->listSourceScans($storedKey, self::DEFAULT_SOURCE_SCANS_LIMIT)
            : null;
        return $this->ok([
            'ok'           => true,
            'targets'      => $targets,
            'source_scans' => $sourceScans,
        ]);
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleListSourceScans(bool $canModify, string $storedKey): array
    {
        $denied = $this->requireModify($canModify);
        if ($denied !== null) {
            return $denied;
        }

        return $this->ok($this->api->listSourceScans($storedKey, self::DEFAULT_SOURCE_SCANS_LIMIT));
    }

    /**
     * @param array<string, mixed> $get
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleGetSourceScan(array $get, array $body, bool $canModify, string $storedKey): array
    {
        $denied = $this->requireModify($canModify);
        if ($denied !== null) {
            return $denied;
        }

        $scanId = self::readStringParam($get, 'scan_id');
        if ($scanId === '') {
            $scanId = self::readStringParam($body, 'scan_id');
        }
        return $this->ok($this->api->getSourceScan($storedKey, $scanId));
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleDeleteSourceScan(string $method, array $body, bool $canModify, string $storedKey): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        if ($storedKey === '') {
            return $this->respond(401, [
                'ok'      => false,
                'error'   => 'NO_API_KEY',
                'message' => 'No license API key configured.',
            ]);
        }

        $scanId = self::readStringParam($body, 'scan_id');
        if ($scanId === '') {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_SCAN_ID',
                'message' => 'Invalid source scan identifier.',
            ]);
        }

        $deleteRes = $this->api->deleteSourceScan($storedKey, $scanId);
        if (!empty($deleteRes['ok'])) {
            return $this->ok($deleteRes);
        }

        return $this->respond($this->resolveErrorHttpStatus($deleteRes, 400), $deleteRes);
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function handleStartSourceScan(string $method, array $body, bool $canModify, string $storedKey): array
    {
        $denied = $this->requirePostModify($method, $canModify);
        if ($denied !== null) {
            return $denied;
        }

        if ($storedKey === '') {
            return $this->respond(401, [
                'ok'      => false,
                'error'   => 'NO_API_KEY',
                'message' => 'Connect a Trial, Pro, or Agency license key to run Deep Source Code Scans.',
            ]);
        }

        $mode = self::readStringParam($body, 'mode', 'custom');
        if (!in_array($mode, ['all', 'custom', 'selected'], true)) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'INVALID_MODE',
                'message' => 'Scan scope must be all, custom, or selected.',
            ]);
        }

        $selectedIds = [];
        if (isset($body['selected']) && is_array($body['selected'])) {
            foreach (array_slice($body['selected'], 0, self::MAX_SELECTED_EXTENSIONS) as $item) {
                if (is_string($item)) {
                    $trimmed = trim($item);
                    if ($trimmed !== '' && strlen($trimmed) <= 256) {
                        $selectedIds[] = $trimmed;
                    }
                }
            }
        }
        if ($mode === 'selected' && $selectedIds === []) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'EMPTY_SELECTION',
                'message' => 'Please select at least one extension to scan.',
            ]);
        }

        // Guard function_exists because disabled functions throw Error (not warning) on PHP 8+
        if (function_exists('set_time_limit')) {
            @set_time_limit(240);
        }

        $packager = $this->getPackager();
        $zipPath = null;

        try {
            $pkg = $packager->packageToTempZip($mode, $selectedIds);
            $zipPath = $pkg['zip_path'];

            $uploadRes = $this->api->uploadSourceScan(
                $storedKey,
                $pkg['zip_path'],
                $pkg['filename'],
                $pkg['extension_name']
            );

            if (!empty($uploadRes['ok'])) {
                return $this->ok([
                    'ok'   => true,
                    'data' => $uploadRes['data'],
                ]);
            }

            return $this->respond($this->resolveErrorHttpStatus($uploadRes, 400), $uploadRes);
        } catch (\RuntimeException $e) {
            return $this->respond(400, [
                'ok'      => false,
                'error'   => 'PACKAGE_ERROR',
                'message' => $e->getMessage(),
            ]);
        } catch (\Throwable $e) {
            return $this->respond(500, [
                'ok'      => false,
                'error'   => 'PACKAGE_ERROR',
                'message' => 'Unable to package extensions for source scanning.',
            ]);
        } finally {
            if (is_string($zipPath) && $zipPath !== '') {
                ExtensionPackager::cleanupTempZip($zipPath);
            }
        }
    }

    private function getPackager(): ExtensionPackager
    {
        if ($this->packager !== null) {
            return $this->packager;
        }
        return new ExtensionPackager($this->ctx);
    }

    private function getStoredApiKey(): string
    {
        $raw = $this->ctx->getSetting($this->settingPrefix . 'api_key', '');
        return is_string($raw) ? trim($raw) : '';
    }

    /**
     * @return array<string, mixed>|null
     */
    private function getPendingOrder(): ?array
    {
        $raw = $this->ctx->getSetting($this->settingPrefix . 'pending_order', '');
        if (
            is_array($raw)
            && is_string($raw['order_id'] ?? null)
            && $raw['order_id'] !== ''
            && is_string($raw['status_token'] ?? null)
            && $raw['status_token'] !== ''
        ) {
            return $raw;
        }
        if (is_string($raw) && $raw !== '') {
            $decoded = json_decode($raw, true);
            if (
                is_array($decoded)
                && is_string($decoded['order_id'] ?? null)
                && $decoded['order_id'] !== ''
                && is_string($decoded['status_token'] ?? null)
                && $decoded['status_token'] !== ''
            ) {
                return $decoded;
            }
        }
        return null;
    }

    /**
     * Strips secret status_token before returning pending order metadata to the browser UI.
     *
     * @param array<string, mixed>|null $pending
     * @return array<string, mixed>|null
     */
    private function sanitizePendingOrderForUi(?array $pending): ?array
    {
        if (!is_array($pending) || !is_string($pending['order_id'] ?? null) || $pending['order_id'] === '') {
            return null;
        }
        $customerUrl = is_string($pending['customer_url'] ?? null) && ApiClient::isSafeHttpUrl($pending['customer_url'])
            ? trim($pending['customer_url'])
            : null;

        return [
            'order_id'       => $pending['order_id'],
            'email'          => is_string($pending['email'] ?? null) ? $pending['email'] : '',
            'plan_tier'      => is_string($pending['plan_tier'] ?? null) && $pending['plan_tier'] !== '' ? $pending['plan_tier'] : 'pro',
            'amount'         => isset($pending['amount']) && is_numeric($pending['amount']) ? (float) $pending['amount'] : 0.0,
            'currency'       => is_string($pending['currency'] ?? null) && $pending['currency'] !== '' ? $pending['currency'] : 'USD',
            'period_days'    => isset($pending['period_days']) && is_numeric($pending['period_days']) ? (int) $pending['period_days'] : 30,
            'order_status'   => is_string($pending['order_status'] ?? null) && $pending['order_status'] !== '' ? $pending['order_status'] : 'pending_payment',
            'invoice_code'   => is_string($pending['invoice_code'] ?? null) ? $pending['invoice_code'] : null,
            'invoice_status' => is_string($pending['invoice_status'] ?? null) ? $pending['invoice_status'] : null,
            'customer_url'   => $customerUrl,
        ];
    }

    /**
     * Persists module settings via OpenCart's editSetting() (which replaces the entire code group,
     * so untouched keys including existing status must be preserved on every write).
     *
     * @param array<string, mixed> $overrides Short keys: 'api_key', 'pending_order', 'status'
     */
    private function saveModuleSettings(array $overrides): void
    {
        $p = $this->settingPrefix;
        $rawStatus = $this->ctx->getSetting($p . 'status', 1);
        $currentStatus = is_scalar($rawStatus) && $rawStatus !== '' ? (int) $rawStatus : 1;

        $rawPending = $this->ctx->getSetting($p . 'pending_order', '');
        if (is_array($rawPending)) {
            $encodedPending = EnvironmentContext::encodeJson($rawPending);
            $rawPending = $encodedPending !== null ? $encodedPending : '';
        } elseif (!is_string($rawPending)) {
            $rawPending = '';
        }

        $current = [
            $p . 'status'        => $currentStatus,
            $p . 'api_key'       => $this->getStoredApiKey(),
            $p . 'pending_order' => $rawPending,
        ];
        foreach ($overrides as $shortKey => $val) {
            $current[$p . $shortKey] = $val === null ? '' : $val;
        }
        $this->ctx->saveSettings($current);
    }

    /**
     * @param array<string, mixed> $pending
     * @return array<string, mixed>
     */
    private function syncPendingOrderAndActivate(array $pending): array
    {
        $res = $this->api->getOrderStatus((string) $pending['order_id'], (string) $pending['status_token']);
        if (empty($res['ok']) || !is_array($res['data'] ?? null)) {
            return [
                'ok'              => false,
                'activated'       => false,
                'api_unreachable' => !empty($res['api_unreachable']),
                'error'           => is_string($res['error'] ?? null) ? $res['error'] : 'ORDER_CHECK_FAILED',
                'message'         => is_string($res['message'] ?? null) ? $res['message'] : 'Unable to check payment status.',
                'pending_order'   => $this->sanitizePendingOrderForUi($pending),
            ];
        }

        $ord = $res['data'];
        $status = is_string($ord['order_status'] ?? null) && $ord['order_status'] !== ''
            ? $ord['order_status']
            : 'pending_payment';

        if ($status === 'fulfilled') {
            $newKey = is_string($ord['license_key'] ?? null) ? trim($ord['license_key']) : '';
            if ($newKey === '') {
                // The server's 24h key-reveal window has expired; clear pending_order instead of zombie-polling forever
                $this->saveModuleSettings(['pending_order' => '']);
                return [
                    'ok'             => true,
                    'activated'      => false,
                    'order_status'   => 'fulfilled',
                    'invoice_status' => is_string($ord['invoice_status'] ?? null) ? $ord['invoice_status'] : '',
                    'message'        => 'Order was fulfilled, but the automatic key-reveal window has expired. Enter the license key from your confirmation email manually.',
                    'pending_order'  => null,
                ];
            }

            $actRes = $this->api->activateLicense($newKey);
            $this->saveModuleSettings([
                'api_key'       => $newKey,
                'pending_order' => '',
            ]);

            $storedKey = $this->getStoredApiKey();
            $effectiveKey = $storedKey !== '' ? $storedKey : $newKey;

            if (!empty($actRes['ok'])) {
                return [
                    'ok'              => true,
                    'activated'       => true,
                    'key_saved'       => true,
                    'api_unreachable' => false,
                    'order_status'    => 'fulfilled',
                    'license'         => $actRes,
                    'has_api_key'     => $effectiveKey !== '',
                    'key_prefix'      => $effectiveKey !== '' ? substr($effectiveKey, 0, 17) : '',
                    'pending_order'   => null,
                ];
            }

            $licenseResult = !empty($actRes['api_unreachable'])
                ? $actRes
                : $this->api->getLicenseStatus($effectiveKey);

            $errCode = is_string($actRes['error'] ?? null) && trim($actRes['error']) !== ''
                ? trim($actRes['error'])
                : 'ACTIVATION_ERROR';
            $errMessage = is_string($actRes['message'] ?? null) && trim($actRes['message']) !== ''
                ? trim($actRes['message'])
                : 'Payment confirmed and license key saved, but automatic domain activation failed.';

            return [
                'ok'              => false,
                'activated'       => false,
                'key_saved'       => true,
                'api_unreachable' => !empty($actRes['api_unreachable']),
                'error'           => $errCode,
                'message'         => $errMessage,
                'order_status'    => 'fulfilled',
                'license'         => $licenseResult,
                'has_api_key'     => $effectiveKey !== '',
                'key_prefix'      => $effectiveKey !== '' ? substr($effectiveKey, 0, 17) : '',
                'pending_order'   => null,
            ];
        }

        if ($status === 'canceled' || $status === 'refunded') {
            $this->saveModuleSettings(['pending_order' => '']);
            return [
                'ok'             => true,
                'activated'      => false,
                'order_status'   => $status,
                'invoice_status' => is_string($ord['invoice_status'] ?? null) ? $ord['invoice_status'] : '',
                'pending_order'  => null,
            ];
        }

        $pending['order_status'] = $status;
        $pending['invoice_status'] = is_string($ord['invoice_status'] ?? null)
            ? $ord['invoice_status']
            : (is_string($pending['invoice_status'] ?? null) ? $pending['invoice_status'] : null);
        if (is_string($ord['customer_url'] ?? null) && ApiClient::isSafeHttpUrl($ord['customer_url'])) {
            $pending['customer_url'] = trim($ord['customer_url']);
        }
        $encodedPending = EnvironmentContext::encodeJson($pending);
        $this->saveModuleSettings([
            'pending_order' => $encodedPending !== null ? $encodedPending : '',
        ]);

        return [
            'ok'             => true,
            'activated'      => false,
            'order_status'   => $status,
            'invoice_status' => $pending['invoice_status'],
            'pending_order'  => $this->sanitizePendingOrderForUi($pending),
        ];
    }

    /**
     * @param array<string, mixed> $item
     * @return array<string, mixed>
     */
    private static function sanitizeReportFinding(array $item): array
    {
        $rawStatus = is_string($item['status'] ?? null) ? strtolower(trim($item['status'])) : 'fail';
        $status = $rawStatus === 'pass' ? 'pass' : 'fail';

        $rawSeverity = is_string($item['severity'] ?? null) ? strtolower(trim($item['severity'])) : 'low';
        $allowedSeverities = ['critical', 'high', 'medium', 'low', 'info'];
        $severity = in_array($rawSeverity, $allowedSeverities, true) ? $rawSeverity : 'low';

        $clean = [
            'id'          => is_scalar($item['id'] ?? null) ? (string) $item['id'] : '',
            'category'    => is_scalar($item['category'] ?? null) ? (string) $item['category'] : '',
            'severity'    => $severity,
            'status'      => $status,
            'title'       => is_scalar($item['title'] ?? null) ? (string) $item['title'] : '',
            'details'     => is_scalar($item['details'] ?? null) ? (string) $item['details'] : '',
            'remediation' => is_scalar($item['remediation'] ?? null) ? (string) $item['remediation'] : '',
        ];

        if (is_string($item['remediation_url'] ?? null) && ApiClient::isSafeHttpUrl($item['remediation_url'])) {
            $clean['remediation_url'] = trim($item['remediation_url']);
        }

        foreach (['cve_id', 'cwe', 'file_path', 'rule_id', 'evidence'] as $optKey) {
            if (isset($item[$optKey]) && is_scalar($item[$optKey])) {
                $val = (string) $item[$optKey];
                if ($val !== '') {
                    $clean[$optKey] = $val;
                }
            }
        }

        return $clean;
    }

    /**
     * @param array<string, mixed> $item
     * @return array<string, mixed>
     */
    private static function sanitizeReportInventoryItem(array $item): array
    {
        $clean = [];
        foreach (['source', 'type', 'vendor', 'code', 'name', 'author', 'status', 'file'] as $key) {
            if (isset($item[$key]) && is_scalar($item[$key])) {
                $clean[$key] = (string) $item[$key];
            }
        }
        if (array_key_exists('version', $item)) {
            $clean['version'] = is_scalar($item['version']) ? (string) $item['version'] : null;
        }
        return $clean;
    }

    /**
     * @param array<string, mixed> $meta
     * @return array<string, mixed>
     */
    private static function sanitizeEvaluationMeta(array $meta): array
    {
        return [
            'ok'                   => !empty($meta['ok']),
            'plan_tier'            => is_scalar($meta['plan_tier'] ?? null) ? (string) $meta['plan_tier'] : 'free',
            'checked_rules_count'  => isset($meta['checked_rules_count']) && is_numeric($meta['checked_rules_count'])
                ? max(0, (int) $meta['checked_rules_count'])
                : 0,
            'manifest_files_count' => isset($meta['manifest_files_count']) && is_numeric($meta['manifest_files_count'])
                ? max(0, (int) $meta['manifest_files_count'])
                : 0,
            'manifest_facts_count' => isset($meta['manifest_facts_count']) && is_numeric($meta['manifest_facts_count'])
                ? max(0, (int) $meta['manifest_facts_count'])
                : 0,
            'error'                => is_scalar($meta['error'] ?? null) && (string) $meta['error'] !== ''
                ? (string) $meta['error']
                : null,
        ];
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}|null
     */
    private function requireModify(bool $canModify): ?array
    {
        if (!$canModify) {
            return $this->respond(403, [
                'ok'      => false,
                'error'   => 'FORBIDDEN',
                'message' => 'Modify permission required.',
            ]);
        }
        return null;
    }

    /**
     * @return array{status: int, payload: array<string, mixed>}|null
     */
    private function requirePostModify(string $method, bool $canModify): ?array
    {
        if ($method !== 'POST' || !$canModify) {
            return $this->respond(403, [
                'ok'      => false,
                'error'   => 'FORBIDDEN',
                'message' => 'POST request with modify permission required.',
            ]);
        }
        return null;
    }

    /**
     * @param array<string, mixed> $result
     */
    private function resolveErrorHttpStatus(array $result, int $fallback): int
    {
        if (!empty($result['api_unreachable'])) {
            return 503;
        }
        $status = isset($result['status']) && is_numeric($result['status']) ? (int) $result['status'] : 0;
        if ($status >= 400 && $status <= 599) {
            return $status;
        }
        return $fallback;
    }

    /**
     * Reads a trimmed string parameter without triggering Array-to-string conversion warnings on malformed JSON.
     *
     * @param array<string, mixed> $source
     */
    private static function readStringParam(array $source, string $key, string $default = ''): string
    {
        if (!isset($source[$key]) || !is_string($source[$key])) {
            return $default;
        }
        return trim($source[$key]);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function ok(array $payload): array
    {
        return ['status' => 200, 'payload' => $payload];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status: int, payload: array<string, mixed>}
     */
    private function respond(int $status, array $payload): array
    {
        return ['status' => $status, 'payload' => $payload];
    }
}
