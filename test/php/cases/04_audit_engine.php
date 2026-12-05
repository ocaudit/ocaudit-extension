<?php
declare(strict_types=1);

use OCAudit\Core\ApiClient;
use OCAudit\Core\AuditEngine;
use OCAudit\Tests\LoopbackApiServer;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('AuditEngine');

    $t->test('EVAL-CLEAN is NOT emitted when checked_rules_count === 0, and IS emitted when checked_rules_count > 0', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_eng_eval_');
        $server = new LoopbackApiServer();
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);

            // Case 1: checked_rules_count === 0 -> MUST NOT emit EVAL-CLEAN
            $server->setRoutes([
                'POST /v1/scan/evaluate' => [
                    'status' => 200,
                    'json'   => [
                        'plan_tier'           => 'pro',
                        'checked_rules_count' => 0,
                        'findings'            => [],
                        'locked_findings'     => ['critical' => 0, 'high' => 0, 'total' => 0],
                    ],
                ],
            ]);

            $resZero = $engine->runStep('evaluate', 'oca_test_key_123456');
            $t->assertTrue($resZero['ok']);
            $t->assertSame(0, $resZero['evaluation_meta']['checked_rules_count']);
            $t->assertSame([], $resZero['findings'], 'EVAL-CLEAN must NOT be emitted when checked_rules_count === 0');

            // Case 2: checked_rules_count > 0 with 0 findings and 0 locked -> MUST emit EVAL-CLEAN
            $server->setRoutes([
                'POST /v1/scan/evaluate' => [
                    'status' => 200,
                    'json'   => [
                        'plan_tier'           => 'pro',
                        'checked_rules_count' => 42,
                        'findings'            => [],
                        'locked_findings'     => ['critical' => 0, 'high' => 0, 'total' => 0],
                    ],
                ],
            ]);

            $resChecked = $engine->runStep('evaluate', 'oca_test_key_123456');
            $t->assertTrue($resChecked['ok']);
            $t->assertSame(42, $resChecked['evaluation_meta']['checked_rules_count']);
            $t->assertSame(1, count($resChecked['findings']), 'EVAL-CLEAN must be emitted when rules were checked and clean');
            $t->assertSame('EVAL-CLEAN', $resChecked['findings'][0]['id']);
            $t->assertSame('pass', $resChecked['findings'][0]['status']);
        } finally {
            $server->stop();
            $ws->cleanup();
        }
    });

    $t->test('saveLastReport returns bool (true on success, false on write failure) and load/clear work', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_eng_save_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);

            $report = [
                'scanned_at' => '2026-12-05T00:00:00Z',
                'score'      => 100,
                'findings'   => [],
            ];
            $saved = $engine->saveLastReport($report);
            $t->assertSame(true, $saved, 'saveLastReport must return boolean true on success');
            $t->assertSame($report, $engine->loadLastReport());

            $engine->clearLastReport();
            $t->assertSame(null, $engine->loadLastReport());

            // Force write failure via symlinked target on POSIX
            if (TestHelper::isPosix() && function_exists('symlink')) {
                $cacheDir = $ctx->getCacheDirectory();
                $guarded = $cacheDir . 'ocaudit_last_report.json.php';
                $target = $ws->writeFile('symlink_target.txt', 'x');
                @symlink($target, $guarded);

                $failed = $engine->saveLastReport($report);
                $t->assertSame(false, $failed, 'saveLastReport must return boolean false when cache write fails');
                @unlink($guarded);
            }
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('calculateScore computes accurate bands, counts, and zero floor', function (TestRunner $t): void {
        $clean = AuditEngine::calculateScore([['status' => 'pass', 'severity' => 'high']]);
        $t->assertSame(100, $clean['score']);
        $t->assertSame('Strong', $clean['band']);
        $t->assertSame(1, $clean['counts']['pass']);

        $atRisk = AuditEngine::calculateScore(
            [['status' => 'fail', 'severity' => 'high'], ['status' => 'fail', 'severity' => 'medium']],
            ['critical' => 1, 'high' => 0]
        );
        $t->assertSame(48, $atRisk['score']);
        $t->assertSame('At Risk', $atRisk['band']);
        $t->assertSame(1, $atRisk['counts']['critical']);
        $t->assertSame(1, $atRisk['counts']['high']);
        $t->assertSame(1, $atRisk['counts']['medium']);
    });
};
