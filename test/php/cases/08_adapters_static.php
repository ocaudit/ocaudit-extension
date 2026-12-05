<?php
declare(strict_types=1);

use OCAudit\Core\EnvironmentContext;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('Adapters Static & Hygiene Checks (oc15, oc23, oc3, oc4)');

    $adapters = [
        'oc15' => [
            'controller' => $extensionRoot . '/adapters/oc15/upload/admin/controller/module/ocaudit.php',
            'language'   => $extensionRoot . '/adapters/oc15/upload/admin/language/english/module/ocaudit.php',
            'template'   => $extensionRoot . '/adapters/oc15/upload/admin/view/template/module/ocaudit.tpl',
            'is_tpl'     => true,
            'legacy_53'  => true,
            'parent_perm' => 'extension/module',
        ],
        'oc23' => [
            'controller' => $extensionRoot . '/adapters/oc23/upload/admin/controller/extension/module/ocaudit.php',
            'language'   => $extensionRoot . '/adapters/oc23/upload/admin/language/en-gb/extension/module/ocaudit.php',
            'template'   => $extensionRoot . '/adapters/oc23/upload/admin/view/template/extension/module/ocaudit.tpl',
            'is_tpl'     => true,
            'legacy_53'  => true,
            'parent_perm' => 'extension/extension/module',
        ],
        'oc3' => [
            'controller' => $extensionRoot . '/adapters/oc3/upload/admin/controller/extension/module/ocaudit.php',
            'language'   => $extensionRoot . '/adapters/oc3/upload/admin/language/en-gb/extension/module/ocaudit.php',
            'template'   => $extensionRoot . '/adapters/oc3/upload/admin/view/template/extension/module/ocaudit.twig',
            'is_tpl'     => false,
            'legacy_53'  => true,
            'parent_perm' => 'extension/extension/module',
        ],
        'oc4' => [
            'controller' => $extensionRoot . '/adapters/oc4/admin/controller/module/ocaudit.php',
            'language'   => $extensionRoot . '/adapters/oc4/admin/language/en-gb/module/ocaudit.php',
            'template'   => $extensionRoot . '/adapters/oc4/admin/view/template/module/ocaudit.twig',
            'is_tpl'     => false,
            'legacy_53'  => false,
            'parent_perm' => 'extension/module',
        ],
    ];

    $t->test('php -l passes cleanly on all 4 adapters (controllers, language files, .tpl templates)', function (TestRunner $t) use ($adapters): void {
        if (!function_exists('exec')) {
            return;
        }
        $phpBin = defined('PHP_BINARY') && PHP_BINARY !== '' ? PHP_BINARY : 'php';
        $filesToLint = [];
        foreach ($adapters as $ver => $meta) {
            $filesToLint[] = $meta['controller'];
            $filesToLint[] = $meta['language'];
            if ($meta['is_tpl']) {
                $filesToLint[] = $meta['template'];
            }
        }
        foreach ($filesToLint as $file) {
            $t->assertTrue(is_file($file), 'Adapter file must exist: ' . $file);
            $out = [];
            $code = 0;
            exec(escapeshellarg($phpBin) . ' -l ' . escapeshellarg($file) . ' 2>&1', $out, $code);
            $t->assertSame(0, $code, 'php -l failed for ' . $file . ': ' . implode("\n", $out));
        }
    });

    $t->test('data-api-url removed from all 4 templates and unused api_url/ApiClient removed from index()', function (TestRunner $t) use ($adapters): void {
        foreach ($adapters as $ver => $meta) {
            $tpl = (string) file_get_contents($meta['template']);
            $t->assertNotContains('data-api-url', $tpl, $ver . ' template must not contain dead data-api-url');

            $ctrl = (string) file_get_contents($meta['controller']);
            $t->assertNotContains("['api_url']", $ctrl, $ver . ' controller must not assign dead api_url');

            // Extract index() method body and confirm it does not instantiate ApiClient
            $m = [];
            $t->assertTrue(
                preg_match('/public\s+function\s+index\s*\([^)]*\)[^{]*\{(.*?)public\s+function\s+ajax\s*\(/s', $ctrl, $m) === 1,
                $ver . ' controller index() body should be extractable'
            );
            $t->assertNotContains('ApiClient', $m[1], $ver . ' index() must not instantiate unused ApiClient');
        }
    });

    $t->test('$assetMtime and $assetVersion cache-busting present in all 4 adapters', function (TestRunner $t) use ($adapters): void {
        foreach ($adapters as $ver => $meta) {
            $ctrl = (string) file_get_contents($meta['controller']);
            $tpl = (string) file_get_contents($meta['template']);

            $t->assertContains('$assetMtime', $ctrl, $ver . ' controller must compute $assetMtime');
            $t->assertContains('$assetVersion', $ctrl, $ver . ' controller must compute $assetVersion');
            $t->assertContains("['asset_version']", $ctrl, $ver . ' controller must pass asset_version to template');
            $t->assertContains('asset_version', $tpl, $ver . ' template must use asset_version for script cache-busting');
        }
    });

    $t->test('redundant text_home removed from all 4 language files', function (TestRunner $t) use ($adapters): void {
        foreach ($adapters as $ver => $meta) {
            $lang = (string) file_get_contents($meta['language']);
            $t->assertNotContains("'text_home'", $lang, $ver . ' language file must not override localized text_home');
            $t->assertNotContains('"text_home"', $lang, $ver . ' language file must not override localized text_home');
        }
    });

    $t->test('CONTENT_LENGTH early check and bounded php://input present in all 4 adapters', function (TestRunner $t) use ($adapters): void {
        foreach ($adapters as $ver => $meta) {
            $ctrl = (string) file_get_contents($meta['controller']);
            $t->assertContains('CONTENT_LENGTH', $ctrl, $ver . ' ajax() must check CONTENT_LENGTH early');
            $t->assertRegex(
                "/file_get_contents\\(\\s*'php:\\/\\/input'\\s*,\\s*false\\s*,\\s*null\\s*,\\s*0\\s*,\\s*self::MAX_BODY_BYTES\\s*\\+\\s*1\\s*\\)/",
                $ctrl,
                $ver . ' ajax() must bound php://input read to MAX_BODY_BYTES + 1'
            );
            $t->assertContains('PAYLOAD_TOO_LARGE', $ctrl, $ver . ' ajax() must return PAYLOAD_TOO_LARGE (413)');
        }
    });

    $t->test('auth restriction, direct lifecycle route guard, non-destructive install, and autoload guard in all 4 adapters', function (TestRunner $t) use ($adapters): void {
        foreach ($adapters as $ver => $meta) {
            $ctrl = (string) file_get_contents($meta['controller']);

            // canManageExtension must check parent permission only, NOT self::ROUTE
            $m = [];
            $t->assertTrue(
                preg_match('/private\s+function\s+canManageExtension\s*\([^)]*\)[^{]*\{(.*?)\}/s', $ctrl, $m) === 1,
                $ver . ' must define canManageExtension()'
            );
            $t->assertContains($meta['parent_perm'], $m[1], $ver . ' canManageExtension() must require parent perm ' . $meta['parent_perm']);
            $t->assertNotContains('self::ROUTE', $m[1], $ver . ' canManageExtension() must not accept self::ROUTE modify permission');

            // Direct lifecycle route guard in install & uninstall
            $t->assertContains('isDirectLifecycleRoute()', $ctrl, $ver . ' must guard install()/uninstall() against direct HTTP routes');

            // Non-destructive install reads existing settings before writing
            $t->assertContains('getSetting(', $ctrl, $ver . ' install() must preserve existing settings via getSetting()');

            // createContext guards require_once with is_file()
            $t->assertRegex(
                '/private\s+function\s+createContext\s*\([^)]*\)[^{]*\{.*?if\s*\(\s*!is_file\s*\(\s*\$autoload\s*\)\s*\)/s',
                $ctrl,
                $ver . ' createContext() must guard autoload require_once with is_file()'
            );

            // Exception logging present
            $t->assertContains('logAjaxException(', $ctrl, $ver . ' ajax() must log caught exceptions via logAjaxException()');
        }

        // OC 4 eventColumnLeft checks registry->has('user')
        $oc4Ctrl = (string) file_get_contents($adapters['oc4']['controller']);
        $m = [];
        $t->assertTrue(
            preg_match('/public\s+function\s+eventColumnLeft\s*\([^)]*\)[^{]*\{(.*?)\n\t\}/s', $oc4Ctrl, $m) === 1,
            'oc4 must define eventColumnLeft()'
        );
        $t->assertContains("\$this->registry->has('user')", $m[1], 'oc4 eventColumnLeft() must check registry->has(user)');
    });

    $t->test('legacy adapters (oc15, oc23, oc3) avoid PHP 7+ syntax so PHP <7.1 guard renders cleanly', function (TestRunner $t) use ($adapters): void {
        foreach ($adapters as $ver => $meta) {
            if (!$meta['legacy_53']) {
                continue;
            }
            $ctrl = (string) file_get_contents($meta['controller']);
            $t->assertNotContains('??', $ctrl, $ver . ' controller must not use PHP 7.0 ?? operator');
            $t->assertNotRegex('/\b(?:public|protected|private)\s+const\b/', $ctrl, $ver . ' controller must not use PHP 7.1 const visibility');
        }
    });

    $t->test('OC 4 install.json metadata matches EnvironmentContext::PLUGIN_VERSION', function (TestRunner $t) use ($extensionRoot): void {
        $path = $extensionRoot . '/adapters/oc4/install.json';
        $t->assertTrue(is_file($path), 'adapters/oc4/install.json must exist');
        $meta = json_decode((string) file_get_contents($path), true);
        $t->assertTrue(is_array($meta), 'install.json must be valid JSON object');
        $t->assertSame('ocaudit', $meta['code'] ?? '', 'install.json code must be ocaudit');
        $t->assertSame(EnvironmentContext::PLUGIN_VERSION, $meta['version'] ?? '', 'install.json version must match PLUGIN_VERSION');
    });
};
