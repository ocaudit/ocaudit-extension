#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Zero-dependency PHP 7.1-8.5 unit & integration test runner for OCAudit extension.
 * Usage: php test/php/run.php
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "This test runner must be executed from the command line.\n");
    exit(1);
}

error_reporting(E_ALL);
set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    throw new \ErrorException($message, 0, $severity, $file, $line);
});

$extensionRoot = dirname(dirname(__DIR__));
require_once $extensionRoot . '/core/autoload.php';
require_once __DIR__ . '/TestHarness.php';

$runner = new \OCAudit\Tests\TestRunner();

$caseFiles = [
    __DIR__ . '/cases/01_environment_context.php',
    __DIR__ . '/cases/02_api_client.php',
    __DIR__ . '/cases/03_ajax_dispatcher.php',
    __DIR__ . '/cases/04_audit_engine.php',
    __DIR__ . '/cases/05_store_facts_collector.php',
    __DIR__ . '/cases/06_manifest_inventory.php',
    __DIR__ . '/cases/07_extension_packager.php',
    __DIR__ . '/cases/08_adapters_static.php',
];

foreach ($caseFiles as $caseFile) {
    if (!is_file($caseFile)) {
        fwrite(STDERR, "Missing test case file: " . $caseFile . "\n");
        exit(1);
    }
    $register = require $caseFile;
    if (!is_callable($register)) {
        fwrite(STDERR, "Test case file did not return a callable: " . $caseFile . "\n");
        exit(1);
    }
    $register($runner, $extensionRoot);
}

exit($runner->summary());
