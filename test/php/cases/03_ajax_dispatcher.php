<?php
declare(strict_types=1);

use OCAudit\Core\AjaxDispatcher;
use OCAudit\Core\ApiClient;
use OCAudit\Core\AuditEngine;
use OCAudit\Tests\LoopbackApiServer;
use OCAudit\Tests\MockSettings;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('AjaxDispatcher');

    $t->test('check_order and check_updates require POST and modify permission (403 on GET or read-only)', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_ajax_post_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);
            $dispatcher = new AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

            foreach (['check_order', 'check_updates', 'scan_step'] as $action) {
                $getRes = $dispatcher->handle($action, 'GET', [], [], true);
                $t->assertSame(403, $getRes['status'], $action . ' must return 403 on GET');
                $t->assertFalse($getRes['payload']['ok']);
                $t->assertSame('FORBIDDEN', $getRes['payload']['error']);

                $noPermRes = $dispatcher->handle($action, 'POST', [], [], false);
                $t->assertSame(403, $noPermRes['status'], $action . ' must return 403 without modify permission');
                $t->assertFalse($noPermRes['payload']['ok']);
            }

            // Read-only staff (canModify=false) must also be blocked from Deep Source Scan targets, list, and PoC reports
            foreach (['source_scan_targets', 'list_source_scans', 'get_source_scan'] as $action) {
                $noPerm = $dispatcher->handle($action, 'GET', ['scan_id' => '11111111-2222-4333-8444-555555555555'], [], false);
                $t->assertSame(403, $noPerm['status'], $action . ' must return 403 without modify permission');
                $t->assertFalse($noPerm['payload']['ok']);
                $t->assertSame('FORBIDDEN', $noPerm['payload']['error']);
            }
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('bootstrap is strictly read-only on GET (never mutates settings or syncs pending_order)', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_ajax_boot_');
        $server = new LoopbackApiServer();
        try {
            $orderId = '11111111-2222-4333-8444-555555555555';
            $server->setRoutes([
                'GET /v1/plans' => [
                    'status' => 200,
                    'json'   => ['plans' => [['tier' => 'pro', 'name' => 'Pro']]],
                ],
                'GET /v1/releases/latest' => [
                    'status' => 200,
                    'json'   => ['version' => '0.0.1'],
                ],
                'GET /v1/orders/' . $orderId => [
                    'status' => 200,
                    'json'   => ['order_status' => 'fulfilled', 'license_key' => 'oca_should_not_be_fetched_on_get'],
                ],
            ]);

            $pendingJson = json_encode([
                'order_id'     => $orderId,
                'status_token' => 'secret_status_token_12345',
                'email'        => 'owner@example.test',
                'plan_tier'    => 'pro',
                'order_status' => 'pending_payment',
            ]);
            $settings = new MockSettings([
                'module_ocaudit_status'        => 1,
                'module_ocaudit_api_key'       => '',
                'module_ocaudit_pending_order' => $pendingJson,
            ]);

            $ctx = TestHelper::makeContext($ws, '3.0.4.0', null, $settings);
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);
            $dispatcher = new AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

            $res = $dispatcher->handle('bootstrap', 'GET', [], [], true);
            $t->assertSame(200, $res['status']);
            $t->assertSame([], $settings->saveCalls, 'bootstrap on GET must NEVER call saveSettings');
            $t->assertFalse($res['payload']['auto_activated'], 'bootstrap must not auto-activate on GET');
            $t->assertTrue(is_array($res['payload']['pending_order']), 'bootstrap must return pending_order for UI follow-up');
            $t->assertSame($orderId, $res['payload']['pending_order']['order_id']);
            $t->assertArrayNotHasKey('status_token', $res['payload']['pending_order'], 'status_token must be stripped from UI payload');

            // Confirm the mock server received zero requests to /v1/orders/*
            foreach ($server->getRequests() as $req) {
                $t->assertNotContains('/v1/orders/', (string) $req['path'], 'bootstrap must not poll order endpoint');
            }
        } finally {
            $server->stop();
            $ws->cleanup();
        }
    });

    $t->test('saveModuleSettings preserves existing status (e.g. status = 0) instead of hardcoding 1', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_ajax_status_');
        try {
            $settings = new MockSettings([
                'module_ocaudit_status'        => 0,
                'module_ocaudit_api_key'       => 'oca_existing_key_123456',
                'module_ocaudit_pending_order' => '{"order_id":"1","status_token":"tok"}',
            ]);

            $ctx = TestHelper::makeContext($ws, '3.0.4.0', null, $settings);
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);
            $dispatcher = new AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

            $res = $dispatcher->handle('clear_pending_order', 'POST', [], [], true);
            $t->assertSame(200, $res['status']);
            $t->assertSame(1, count($settings->saveCalls));
            $saved = $settings->saveCalls[0];
            $t->assertSame(0, $saved['module_ocaudit_status'], 'Existing status=0 must be preserved');
            $t->assertSame('oca_existing_key_123456', $saved['module_ocaudit_api_key'], 'Existing api_key must be preserved');
            $t->assertSame('', $saved['module_ocaudit_pending_order'], 'pending_order must be cleared');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('check_order handles expired 24h reveal window and activation failure cleanly', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_ajax_ord_');
        $server = new LoopbackApiServer();
        try {
            $orderId = '22222222-3333-4444-8555-666666666666';

            // Case 1: fulfilled order with empty license_key (expired 24h window) clears pending_order
            $server->setRoutes([
                'GET /v1/orders/' . $orderId => [
                    'status' => 200,
                    'json'   => [
                        'order_status'   => 'fulfilled',
                        'invoice_status' => 'paid',
                        'license_key'    => null,
                    ],
                ],
            ]);
            $pendingJson = json_encode([
                'order_id'     => $orderId,
                'status_token' => 'tok_abc123',
                'email'        => 'owner@example.test',
                'plan_tier'    => 'pro',
                'order_status' => 'pending_payment',
            ]);
            $settings = new MockSettings([
                'module_ocaudit_status'        => 1,
                'module_ocaudit_api_key'       => '',
                'module_ocaudit_pending_order' => $pendingJson,
            ]);

            $ctx = TestHelper::makeContext($ws, '3.0.4.0', null, $settings);
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);
            $dispatcher = new AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

            $resExpired = $dispatcher->handle('check_order', 'POST', [], [], true);
            $t->assertSame(200, $resExpired['status']);
            $t->assertTrue($resExpired['payload']['ok']);
            $t->assertFalse($resExpired['payload']['activated']);
            $t->assertSame(null, $resExpired['payload']['pending_order'], 'Expired reveal window must clear pending_order');
            $t->assertSame('', $settings->get('module_ocaudit_pending_order'), 'Settings pending_order must be cleared');

            // Case 2: fulfilled order with key where activateLicense returns 403 domain limit error -> ok: false, key_saved: true
            $server->setRoutes([
                'GET /v1/orders/' . $orderId => [
                    'status' => 200,
                    'json'   => [
                        'order_status' => 'fulfilled',
                        'license_key'  => 'oca_new_key_abcdef123456',
                    ],
                ],
                'POST /v1/license/activate' => [
                    'status' => 403,
                    'json'   => [
                        'error'   => 'DOMAIN_LIMIT_EXCEEDED',
                        'message' => 'Maximum number of domains reached.',
                    ],
                ],
                'GET /v1/license/status' => [
                    'status' => 200,
                    'json'   => ['plan_tier' => 'pro', 'subscription_status' => 'active'],
                ],
            ]);
            $settings->set('module_ocaudit_pending_order', $pendingJson);

            $resActFail = $dispatcher->handle('check_order', 'POST', [], [], true);
            $t->assertSame(200, $resActFail['status']);
            $t->assertFalse($resActFail['payload']['ok'], 'Activation failure must return ok: false');
            $t->assertFalse($resActFail['payload']['activated']);
            $t->assertTrue($resActFail['payload']['key_saved'], 'Paid license key should still be saved');
            $t->assertSame('DOMAIN_LIMIT_EXCEEDED', $resActFail['payload']['error']);
            $t->assertSame('oca_new_key_abcdef123456', $settings->get('module_ocaudit_api_key'));
            $t->assertTrue($resActFail['payload']['has_api_key']);
        } finally {
            $server->stop();
            $ws->cleanup();
        }
    });

    $t->test('save_report validates structure, caps size (413), returns 500 on write failure, and succeeds cleanly', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_ajax_save_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);
            $dispatcher = new AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

            // Invalid structure: missing findings -> 400
            $bad1 = $dispatcher->handle('save_report', 'POST', [], ['inventory' => []], true);
            $t->assertSame(400, $bad1['status']);
            $t->assertSame('INVALID_REPORT', $bad1['payload']['error']);

            // Invalid finding entry (non-array) -> 400
            $bad2 = $dispatcher->handle('save_report', 'POST', [], ['findings' => ['not-an-object']], true);
            $t->assertSame(400, $bad2['status']);
            $t->assertSame('INVALID_REPORT', $bad2['payload']['error']);

            // Valid save sanitizes remediation_url and writes guarded .json.php
            $good = $dispatcher->handle('save_report', 'POST', [], [
                'findings' => [
                    [
                        'id'              => 'TEST-1',
                        'severity'        => 'high',
                        'status'          => 'fail',
                        'title'           => 'Sample finding',
                        'remediation_url' => 'javascript:alert(1)',
                    ],
                    [
                        'id'              => 'TEST-2',
                        'severity'        => 'low',
                        'status'          => 'pass',
                        'title'           => 'Clean check',
                        'remediation_url' => 'https://opencartaudit.com/docs/test',
                    ],
                ],
                'inventory' => [],
            ], true);
            $t->assertSame(200, $good['status']);
            $t->assertTrue($good['payload']['ok']);
            $t->assertArrayNotHasKey('remediation_url', $good['payload']['report']['findings'][0], 'Unsafe javascript: URL must be dropped');
            $t->assertSame('https://opencartaudit.com/docs/test', $good['payload']['report']['findings'][1]['remediation_url']);

            // Oversized payload (>5 MiB) -> 413 REPORT_TOO_LARGE
            $hugeDetails = str_repeat('X', 5500000);
            $tooBig = $dispatcher->handle('save_report', 'POST', [], [
                'findings' => [
                    ['id' => 'HUGE', 'severity' => 'low', 'status' => 'fail', 'title' => 'Huge', 'details' => $hugeDetails],
                ],
            ], true);
            $t->assertSame(413, $tooBig['status'], 'Oversized report must return 413');
            $t->assertSame('REPORT_TOO_LARGE', $tooBig['payload']['error']);

            // Write failure -> 500 REPORT_SAVE_FAILED (simulate by replacing cache file with symlink on POSIX, or unwritable dir)
            if (TestHelper::isPosix() && function_exists('symlink')) {
                $cacheDir = $ctx->getCacheDirectory();
                $guardedFile = $cacheDir . 'ocaudit_last_report.json.php';
                @unlink($guardedFile);
                $dummyTarget = $ws->writeFile('dummy_target.txt', 'x');
                @symlink($dummyTarget, $guardedFile);

                $writeFail = $dispatcher->handle('save_report', 'POST', [], [
                    'findings' => [['id' => 'F1', 'severity' => 'low', 'status' => 'pass', 'title' => 'Ok']],
                ], true);
                $t->assertSame(500, $writeFail['status'], 'Failed saveLastReport must return 500');
                $t->assertSame('REPORT_SAVE_FAILED', $writeFail['payload']['error']);
                @unlink($guardedFile);
            }
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('start_trial supports 1-click no-email activation via store domain while still validating non-empty emails', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_ajax_trial_');
        $server = new LoopbackApiServer();
        try {
            $server->setRoutes([
                'POST /v1/orders/trial' => [
                    'status' => 201,
                    'json'   => [
                        'plan_tier'   => 'trial',
                        'license_key' => 'oca_live_trial_12345678901234567890',
                        'key_prefix'  => 'oca_live_trial_12',
                    ],
                ],
                'POST /v1/license/activate' => [
                    'status' => 200,
                    'json'   => [
                        'plan_tier'           => 'trial',
                        'subscription_status' => 'trialing',
                        'domain'              => 'shop.example.test',
                        'features'            => ['source_scans_per_month' => 3],
                    ],
                ],
                'GET /v1/source-scans' => [
                    'status' => 200,
                    'json'   => [
                        'scans' => [],
                        'quota' => ['monthly_limit' => 3, 'used_this_month' => 0],
                    ],
                ],
            ]);

            $settings = new MockSettings([
                'module_ocaudit_status'  => 1,
                'module_ocaudit_api_key' => '',
            ]);
            $ctx = TestHelper::makeContext($ws, '3.0.4.0', null, $settings);
            $api = new ApiClient($ctx);
            $engine = new AuditEngine($ctx, $api);
            $dispatcher = new AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

            // Invalid email supplied explicitly is still rejected locally
            $badEmail = $dispatcher->handle('start_trial', 'POST', [], ['email' => 'not-an-email'], true);
            $t->assertSame(400, $badEmail['status']);
            $t->assertSame('INVALID_EMAIL', $badEmail['payload']['error']);

            // 1-click empty body activates trial with store domain and saves API key
            $res = $dispatcher->handle('start_trial', 'POST', [], [], true);
            $t->assertSame(200, $res['status']);
            $t->assertTrue($res['payload']['ok']);
            $t->assertTrue($res['payload']['activated']);
            $t->assertTrue($res['payload']['has_api_key']);
            $t->assertSame('oca_live_trial_12345678901234567890', $settings->get('module_ocaudit_api_key'));

            $trialReq = null;
            foreach ($server->getRequests() as $req) {
                if (($req['method'] ?? '') === 'POST' && ($req['path'] ?? '') === '/v1/orders/trial') {
                    $trialReq = $req;
                    break;
                }
            }
            $t->assertTrue(is_array($trialReq), 'Expected POST /v1/orders/trial request');
            $body = json_decode((string) ($trialReq['body'] ?? ''), true);
            $t->assertTrue(is_array($body), 'Expected JSON body for /v1/orders/trial');
            $t->assertArrayHasKey('domain', $body, '1-click trial must send store domain');
            $t->assertArrayNotHasKey('email', $body, '1-click trial must omit email when not supplied');
        } finally {
            $server->stop();
            $ws->cleanup();
        }
    });
};
