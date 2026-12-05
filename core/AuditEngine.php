<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Orchestrates server-driven security audits.
 * Zero hardcoded vulnerability signatures live in PHP — the plugin only collects privacy-safe
 * metadata and security facts, then renders findings evaluated by POST /v1/scan/evaluate.
 */
final class AuditEngine
{
    private const LAST_REPORT_FILE = 'ocaudit_last_report.json';

    /** @var EnvironmentContext */
    private $ctx;
    /** @var ApiClient */
    private $api;

    public function __construct(EnvironmentContext $ctx, ApiClient $api)
    {
        $this->ctx = $ctx;
        $this->api = $api;
    }

    /**
     * @return array<string, mixed>
     */
    public function runStep(string $step, ?string $apiKey = null): array
    {
        $started = microtime(true);

        switch ($step) {
            case 'evaluate':
                try {
                    $inventory = (new ExtensionInventory($this->ctx))->discover();
                    $manifest = (new ExtensionManifestCollector($this->ctx))->collect($inventory);
                } catch (\Throwable $e) {
                    return [
                        'ok'              => false,
                        'api_unreachable' => false,
                        'error'           => 'MANIFEST_COLLECTION_ERROR',
                        'message'         => 'Unable to inspect store files and extensions. Check directory permissions and try again.',
                        'step'            => $step,
                        'inventory'       => [],
                        'locked_findings' => ['critical' => 0, 'high' => 0, 'total' => 0],
                        'evaluation_meta' => null,
                        'findings'        => [],
                        'duration_ms'     => (int) round((microtime(true) - $started) * 1000),
                    ];
                }

                $filesCount = isset($manifest['files']) && is_array($manifest['files']) ? count($manifest['files']) : 0;
                $factsCount = isset($manifest['facts']) && is_array($manifest['facts']) ? count($manifest['facts']) : 0;

                $eval = $this->api->evaluateManifest($manifest, $apiKey);
                $findings = is_array($eval['findings'] ?? null) ? $eval['findings'] : [];
                $locked = is_array($eval['locked_findings'] ?? null)
                    ? $eval['locked_findings']
                    : ['critical' => 0, 'high' => 0, 'total' => 0];

                if (empty($eval['ok'])) {
                    $errMessage = is_string($eval['message'] ?? null) && $eval['message'] !== ''
                        ? $eval['message']
                        : ApiClient::SERVICE_UNAVAILABLE_MESSAGE;
                    return [
                        'ok'              => false,
                        'api_unreachable' => !empty($eval['api_unreachable']),
                        'error'           => is_string($eval['error'] ?? null) ? $eval['error'] : 'API_UNAVAILABLE',
                        'message'         => $errMessage,
                        'step'            => $step,
                        'inventory'       => $inventory,
                        'locked_findings' => $locked,
                        'evaluation_meta' => [
                            'ok'                   => false,
                            'plan_tier'            => (string) ($eval['plan_tier'] ?? 'free'),
                            'checked_rules_count'  => 0,
                            'manifest_files_count' => $filesCount,
                            'manifest_facts_count' => $factsCount,
                            'error'                => $errMessage,
                        ],
                        'findings'        => [],
                        'duration_ms'     => (int) round((microtime(true) - $started) * 1000),
                    ];
                }

                $checkedRulesCount = (int) ($eval['checked_rules_count'] ?? 0);
                $planTier = (string) ($eval['plan_tier'] ?? 'free');

                if ($checkedRulesCount > 0 && $findings === [] && (int) ($locked['total'] ?? 0) === 0) {
                    $findings[] = [
                        'id'          => 'EVAL-CLEAN',
                        'category'    => 'misconfiguration',
                        'severity'    => 'info',
                        'status'      => 'pass',
                        'title'       => 'No security issues matched (' . $checkedRulesCount . ' server rule(s) checked)',
                        'details'     => 'Evaluated ' . $filesCount . ' files and ' . $factsCount . ' security facts server-side under plan: ' . strtoupper($planTier) . '.',
                        'remediation' => '',
                    ];
                }

                return [
                    'ok'              => true,
                    'api_unreachable' => false,
                    'step'            => $step,
                    'inventory'       => $inventory,
                    'locked_findings' => $locked,
                    'evaluation_meta' => [
                        'ok'                   => true,
                        'plan_tier'            => $planTier,
                        'checked_rules_count'  => $checkedRulesCount,
                        'manifest_files_count' => $filesCount,
                        'manifest_facts_count' => $factsCount,
                        'error'                => null,
                    ],
                    'findings'        => $findings,
                    'duration_ms'     => (int) round((microtime(true) - $started) * 1000),
                ];

            default:
                return [
                    'ok'      => false,
                    'step'    => $step,
                    'error'   => 'UNKNOWN_SCAN_STEP',
                    'message' => 'Unsupported scan step.',
                ];
        }
    }

    /**
     * Computes 0-100 Security Score from aggregated server findings and locked High/Critical counts.
     *
     * @param array<int, mixed> $findings
     * @param array{critical?: int, high?: int, total?: int}|null $lockedFindings
     * @return array{score: int, band: string, counts: array<string, int>}
     */
    public static function calculateScore(array $findings, ?array $lockedFindings = null): array
    {
        $weights = [
            'critical' => 30,
            'high'     => 15,
            'medium'   => 7,
            'low'      => 2,
        ];

        $counts = [
            'critical' => 0,
            'high'     => 0,
            'medium'   => 0,
            'low'      => 0,
            'pass'     => 0,
        ];

        $deduction = 0;
        foreach ($findings as $f) {
            if (!is_array($f)) {
                continue;
            }
            $status = is_string($f['status'] ?? null) ? strtolower(trim($f['status'])) : 'pass';
            if ($status === 'pass') {
                $counts['pass']++;
                continue;
            }
            $sev = is_string($f['severity'] ?? null) ? strtolower(trim($f['severity'])) : 'low';
            if (isset($counts[$sev])) {
                $counts[$sev]++;
            }
            $deduction += $weights[$sev] ?? 0;
        }

        if (is_array($lockedFindings)) {
            $lockedCrit = isset($lockedFindings['critical']) && is_numeric($lockedFindings['critical'])
                ? max(0, (int) $lockedFindings['critical'])
                : 0;
            $lockedHigh = isset($lockedFindings['high']) && is_numeric($lockedFindings['high'])
                ? max(0, (int) $lockedFindings['high'])
                : 0;
            $counts['critical'] += $lockedCrit;
            $counts['high'] += $lockedHigh;
            $deduction += ($lockedCrit * $weights['critical']) + ($lockedHigh * $weights['high']);
        }

        $score = max(0, min(100, 100 - $deduction));
        $band = 'Critical Action Required';
        if ($score >= 90) {
            $band = 'Strong';
        } elseif ($score >= 70) {
            $band = 'Needs Attention';
        } elseif ($score >= 40) {
            $band = 'At Risk';
        }

        return [
            'score'  => $score,
            'band'   => $band,
            'counts' => $counts,
        ];
    }

    /**
     * @param array<string, mixed> $report
     */
    public function saveLastReport(array $report): bool
    {
        return $this->ctx->writeCacheJson(self::LAST_REPORT_FILE, $report, JSON_PRETTY_PRINT);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function loadLastReport(): ?array
    {
        return $this->ctx->readCacheJson(self::LAST_REPORT_FILE);
    }

    public function clearLastReport(): void
    {
        $this->ctx->deleteCacheFile(self::LAST_REPORT_FILE);
    }
}
