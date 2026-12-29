<?php
declare(strict_types=1);

use OCAudit\Core\ExtensionInventory;
use OCAudit\Core\ExtensionManifestCollector;
use OCAudit\Tests\MockDb;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('ExtensionManifestCollector & ExtensionInventory');

    $t->test('OC 4 language/ and view/ excluded while install.json, controller/, model/, and system/ are included', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_man_oc4_');
        try {
            $ws->writeFile('extension/acme/install.json', '{"name":"Acme","version":"2.3.1"}');
            $ws->writeFile('extension/acme/admin/controller/module/acme.php', '<?php class Acme {}');
            $ws->writeFile('extension/acme/catalog/model/module/acme.php', '<?php class AcmeModel {}');
            $ws->writeFile('extension/acme/system/library/helper.php', '<?php class Helper {}');
            // Must be excluded:
            $ws->writeFile('extension/acme/admin/language/en-gb/module/acme.php', '<?php $_["heading_title"] = "Acme";');
            $ws->writeFile('extension/acme/catalog/language/fr-fr/module/acme.php', '<?php $_["heading_title"] = "Acme";');
            $ws->writeFile('extension/acme/admin/view/template/module/acme.twig', '<div>view</div>');
            // Core security files (newly added)
            $ws->writeFile('admin/controller/common/security.php', '<?php class Security {}');
            $ws->writeFile('admin/controller/tool/log.php', '<?php class Log {}');
            $ws->writeFile('catalog/controller/startup/api.php', '<?php class Api {}');

            $ctx = TestHelper::makeContext($ws, '4.1.0.4');
            $manifest = (new ExtensionManifestCollector($ctx))->collect([], []);

            $paths = array_map(static function (array $f): string {
                return (string) $f['path'];
            }, $manifest['files']);

            $t->assertTrue(in_array('extension/acme/install.json', $paths, true), 'OC 4 install.json must be included');
            $t->assertTrue(in_array('extension/acme/admin/controller/module/acme.php', $paths, true), 'OC 4 controller must be included');
            $t->assertTrue(in_array('extension/acme/catalog/model/module/acme.php', $paths, true), 'OC 4 model must be included');
            $t->assertTrue(in_array('extension/acme/system/library/helper.php', $paths, true), 'OC 4 system/ library must be included');
            $t->assertTrue(in_array('admin/controller/common/security.php', $paths, true), 'CORE_SECURITY_FILES security.php must be included');
            $t->assertTrue(in_array('admin/controller/tool/log.php', $paths, true), 'CORE_SECURITY_FILES tool/log.php must be included');
            $t->assertTrue(in_array('catalog/controller/startup/api.php', $paths, true), 'CORE_SECURITY_FILES startup/api.php must be included');

            foreach ($paths as $p) {
                $t->assertNotContains('/language/', $p, 'OC 4 language/ files must be excluded: ' . $p);
                $t->assertNotContains('/view/', $p, 'OC 4 view/ files must be excluded: ' . $p);
            }
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('third-party extensions and vqmod/xml are prioritized before bundled core under MAX_MANIFEST_FILES cap', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_man_prio_');
        try {
            // Create 520 bundled core files under extension/opencart/ to overflow the 500-file manifest cap
            for ($i = 0; $i < 520; $i++) {
                $ws->writeFile(
                    sprintf('extension/opencart/admin/controller/module/core_%03d.php', $i),
                    '<?php // bundled ' . $i
                );
            }
            // Add a third-party OC 4 vendor ("zzz_vendor" sorts alphabetically AFTER "opencart")
            $ws->writeFile('extension/zzz_vendor/catalog/controller/module/custom.php', '<?php // custom oc4');
            // Add a VQMod XML script
            $ws->writeFile('vqmod/xml/custom_patch.xml', '<modification><version><![CDATA[1.4.0]]></version></modification>');
            // Add a custom legacy extension (alphabetically after bundled "banner")
            $ws->writeFile('catalog/controller/extension/module/banner.php', '<?php // bundled legacy');
            $ws->writeFile('catalog/controller/extension/module/zzz_custom.php', '<?php // custom legacy');

            $ctx = TestHelper::makeContext($ws, '4.1.0.4');
            $manifest = (new ExtensionManifestCollector($ctx))->collect([], []);

            $paths = array_map(static function (array $f): string {
                return (string) $f['path'];
            }, $manifest['files']);

            $t->assertLessThanOrEqual(500, count($paths), 'Manifest files must stay within MAX_MANIFEST_FILES = 500');
            $t->assertTrue(in_array('vqmod/xml/custom_patch.xml', $paths, true), 'vqmod/xml must be prioritized ahead of bundled core');
            $t->assertTrue(in_array('extension/zzz_vendor/catalog/controller/module/custom.php', $paths, true), 'Third-party OC 4 vendor must be prioritized ahead of extension/opencart/');
            $t->assertTrue(in_array('catalog/controller/extension/module/zzz_custom.php', $paths, true), 'Third-party legacy extension must be prioritized ahead of bundled core');

            // Verify ordering: vqmod & custom appear BEFORE extension/opencart/
            $vqIdx = array_search('vqmod/xml/custom_patch.xml', $paths, true);
            $customOc4Idx = array_search('extension/zzz_vendor/catalog/controller/module/custom.php', $paths, true);
            $firstCoreIdx = null;
            foreach ($paths as $idx => $p) {
                if (strpos($p, 'extension/opencart/') === 0) {
                    $firstCoreIdx = $idx;
                    break;
                }
            }
            $t->assertTrue(is_int($firstCoreIdx), 'Remaining capacity should still include bundled core files');
            $t->assertTrue($vqIdx < $firstCoreIdx, 'vqmod/xml must appear before bundled core');
            $t->assertTrue($customOc4Idx < $firstCoreIdx, 'Third-party vendor must appear before bundled core');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('disabled items excluded from manifest.extensions while kept in ExtensionInventory, and enabled OC 4 version wins', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_man_inv_');
        try {
            $db = new MockDb([
                'oc_extension_install' => ['extension_install_id', 'name', 'code', 'version', 'author', 'status'],
                'oc_extension'         => ['extension_id', 'extension', 'type', 'code'],
                'oc_modification'      => ['modification_id', 'name', 'code', 'author', 'version', 'status'],
            ]);
            // Disabled newer-looking row (status=0, id=20) vs enabled row (status=1, id=10) -> enabled MUST win
            $db->onMatch('/FROM\s+`?oc_extension_install`?/i', [
                ['extension_install_id' => 20, 'name' => 'Acme Disabled', 'code' => 'acme', 'version' => '9.9.9', 'author' => 'Acme', 'status' => 0],
                ['extension_install_id' => 10, 'name' => 'Acme Active', 'code' => 'acme', 'version' => '2.1.0', 'author' => 'Acme', 'status' => 1],
                ['extension_install_id' => 30, 'name' => 'Old Disabled Pkg', 'code' => 'old_disabled', 'version' => '1.0.0', 'author' => 'Old', 'status' => 0],
            ]);
            $db->onMatch('/FROM\s+`?oc_extension`?/i', [
                ['extension' => 'acme', 'type' => 'module', 'code' => 'widget'],
            ]);
            $db->onMatch('/FROM\s+`?oc_modification`?/i', [
                ['name' => 'Disabled Mod', 'code' => 'disabled_mod', 'author' => 'Dev', 'version' => '1.0', 'status' => 0],
                ['name' => 'Enabled Mod', 'code' => 'enabled_mod', 'author' => 'Dev', 'version' => '1.1', 'status' => 1],
            ]);

            $ws->writeFile('vqmod/xml/cdata_test.xml', '<modification><version><![CDATA[3.2.1]]></version></modification>');

            $ctx = TestHelper::makeContext($ws, '4.1.0.4', $db);
            $inventory = (new ExtensionInventory($ctx))->discover();

            // Inventory keeps both enabled and disabled rows for UI visibility
            $invByCodeStatus = [];
            $acmeWidgetVer = null;
            $vqmodVer = null;
            foreach ($inventory as $item) {
                $invByCodeStatus[$item['code'] . ':' . $item['status']] = true;
                if ($item['source'] === 'db_extension' && $item['code'] === 'widget') {
                    $acmeWidgetVer = $item['version'];
                }
                if ($item['source'] === 'vqmod' && $item['code'] === 'cdata_test.xml') {
                    $vqmodVer = $item['version'];
                }
            }

            $t->assertArrayHasKey('disabled_mod:disabled', $invByCodeStatus, 'Disabled OCMOD should remain in UI inventory');
            $t->assertArrayHasKey('old_disabled:disabled', $invByCodeStatus, 'Disabled OC 4 package should remain in UI inventory');
            $t->assertSame('2.1.0', $acmeWidgetVer, 'Enabled (status=1) extension_install version must take precedence over disabled row');
            $t->assertSame('3.2.1', $vqmodVer, 'VQMod CDATA version must be parsed cleanly');

            // Manifest excludes disabled items
            $manifest = (new ExtensionManifestCollector($ctx))->collect($inventory, []);
            $manifestCodes = array_map(static function (array $e): string {
                return (string) $e['code'];
            }, $manifest['extensions']);

            $t->assertFalse(in_array('disabled_mod', $manifestCodes, true), 'Disabled OCMOD must be excluded from manifest.extensions');
            $t->assertFalse(in_array('old_disabled', $manifestCodes, true), 'Disabled OC 4 package must be excluded from manifest.extensions');
            $t->assertTrue(in_array('enabled_mod', $manifestCodes, true), 'Enabled OCMOD must be included in manifest.extensions');
            $t->assertTrue(in_array('widget', $manifestCodes, true), 'Installed extension must be included in manifest.extensions');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('exact self-exclusion skips genuine OCAudit files while keeping rogue files with ocaudit in their name', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_man_self_');
        try {
            // Genuine OCAudit files (excluded)
            $ws->writeFile('admin/controller/extension/module/ocaudit.php', '<?php // genuine controller');
            $ws->writeFile('extension/ocaudit/install.json', '{"code":"ocaudit"}');
            $ws->writeFile('extension/ocaudit/admin/controller/module/ocaudit.php', '<?php // genuine oc4 controller');

            // Rogue files containing "ocaudit" in path/name (MUST NOT be excluded)
            $ws->writeFile('admin/controller/extension/module/ocaudit_helper.php', '<?php // suspicious helper');
            $ws->writeFile('extension/ocaudit/admin/controller/module/backdoor.php', '<?php // suspicious file inside ocaudit dir');

            $ctx = TestHelper::makeContext($ws, '4.1.0.4');
            $manifest = (new ExtensionManifestCollector($ctx))->collect([], []);
            $paths = array_map(static function (array $f): string {
                return (string) $f['path'];
            }, $manifest['files']);

            $t->assertFalse(in_array('admin/controller/extension/module/ocaudit.php', $paths, true), 'Genuine OC 3 controller must be excluded');
            $t->assertFalse(in_array('extension/ocaudit/install.json', $paths, true), 'Genuine OC 4 install.json must be excluded');
            $t->assertFalse(in_array('extension/ocaudit/admin/controller/module/ocaudit.php', $paths, true), 'Genuine OC 4 controller must be excluded');
            $t->assertTrue(in_array('admin/controller/extension/module/ocaudit_helper.php', $paths, true), 'Rogue ocaudit_helper.php must NOT be excluded');
            $t->assertTrue(in_array('extension/ocaudit/admin/controller/module/backdoor.php', $paths, true), 'Rogue backdoor inside extension/ocaudit/ must NOT be excluded');
        } finally {
            $ws->cleanup();
        }
    });
};
