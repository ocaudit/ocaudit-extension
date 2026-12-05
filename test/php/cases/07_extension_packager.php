<?php
declare(strict_types=1);

use OCAudit\Core\ExtensionPackager;
use OCAudit\Tests\MockDb;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('ExtensionPackager');

    $t->test('OC 1.5-2.2 admin controllers and templates included even when admin/controller/extension/ exists', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_pkg_oc15_');
        $db = new MockDb([
            'oc_extension' => ['extension_id', 'type', 'code'],
        ]);
        $db->onMatch('/FROM\s+`?oc_extension`?/i', [
            ['type' => 'module', 'code' => 'my_custom_mod'],
        ]);

        // Stock OC 1.5 ALWAYS has admin/controller/extension/ (module.php, payment.php, etc.)
        $ws->writeFile('admin/controller/extension/module.php', '<?php class ControllerExtensionModule {}');
        $ws->writeFile('admin/view/template/extension/module.tpl', '<div>core</div>');

        // Custom module lives in legacy paths (admin/controller/module/, admin/view/template/module/, catalog/controller/module/)
        $ws->writeFile('admin/controller/module/my_custom_mod.php', '<?php class ControllerModuleMyCustomMod {}');
        $ws->writeFile('admin/view/template/module/my_custom_mod.tpl', '<div>custom tpl</div>');
        $ws->writeFile('catalog/controller/module/my_custom_mod.php', '<?php class ControllerModuleMyCustomMod {}');
        // Disk-only legacy module not even in oc_extension
        $ws->writeFile('admin/controller/module/disk_only_mod.php', '<?php class ControllerModuleDiskOnlyMod {}');

        $ctx = TestHelper::makeContext($ws, '1.5.6.4', $db);
        $packager = new ExtensionPackager($ctx);

        $listed = $packager->listPackableTargets();
        $ids = array_map(static function (array $item): string {
            return (string) $item['id'];
        }, $listed['items']);

        $t->assertTrue(in_array('ext:module:my_custom_mod', $ids, true), 'OC 1.5 DB module must be listed');
        $t->assertTrue(in_array('ext:module:disk_only_mod', $ids, true), 'OC 1.5 disk-only legacy module must be discovered');

        $pkg = $packager->packageToTempZip('selected', ['ext:module:my_custom_mod']);
        try {
            $zip = new \ZipArchive();
            $t->assertSame(true, $zip->open($pkg['zip_path']), 'Temp ZIP must open cleanly');
            $names = [];
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $names[] = (string) $zip->getNameIndex($i);
            }
            $zip->close();

            $t->assertTrue(
                in_array('upload/admin/controller/module/my_custom_mod.php', $names, true),
                'OC 1.5 admin controller must be packaged even when admin/controller/extension/ exists'
            );
            $t->assertTrue(
                in_array('upload/admin/view/template/module/my_custom_mod.tpl', $names, true),
                'OC 1.5 admin template must be packaged even when admin/view/template/extension/ exists'
            );
            $t->assertTrue(
                in_array('upload/catalog/controller/module/my_custom_mod.php', $names, true),
                'OC 1.5 catalog controller must be packaged'
            );
        } finally {
            ExtensionPackager::cleanupTempZip($pkg['zip_path']);
            $ws->cleanup();
        }
    });

    $t->test('secret and sensitive filenames excluded while legitimate extension files remain', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_pkg_secrets_');
        $db = new MockDb([
            'oc_extension_install' => ['extension_install_id', 'name', 'code', 'version', 'author'],
        ]);
        $db->onMatch('/FROM\s+`?oc_extension_install`?/i', [
            ['name' => 'Acme Vendor', 'code' => 'acme', 'version' => '1.0.0', 'author' => 'Acme'],
        ]);

        // Legitimate files that MUST be included
        $ws->writeFile('extension/acme/install.json', '{"name":"Acme"}');
        $ws->writeFile('extension/acme/catalog/controller/module/acme.php', '<?php class Acme {}');
        $ws->writeFile('extension/acme/system/library/envelope.php', '<?php class Envelope {}');
        $ws->writeFile('extension/acme/system/library/environment.php', '<?php class Environment {}');
        $ws->writeFile('extension/acme/admin/view/javascript/foo..bar.js', 'console.log(1);');

        // Sensitive files that MUST be excluded
        $ws->writeFile('extension/acme/auth.json', '{"token":"secret"}');
        $ws->writeFile('extension/acme/credentials.json', '{"key":"secret"}');
        $ws->writeFile('extension/acme/service-account.json', '{"private_key":"secret"}');
        $ws->writeFile('extension/acme/client_secret_oauth.json', '{"secret":"123"}');
        $ws->writeFile('extension/acme/secrets.json', '{"api":"xyz"}');
        $ws->writeFile('extension/acme/config.local.php', '<?php $pw = "secret";');
        $ws->writeFile('extension/acme/config.old.php', '<?php $pw = "secret";');
        $ws->writeFile('extension/acme/config_backup.php', '<?php $pw = "secret";');
        $ws->writeFile('extension/acme/prod.env.php', '<?php return ["KEY"=>"secret"];');
        $ws->writeFile('extension/acme/error_log.txt', 'stack trace with secret');
        $ws->writeFile('extension/acme/debug_log.txt', 'debug dump');
        $ws->writeFile('extension/acme/my_private_key.php', '<?php return "PEM";');

        $ctx = TestHelper::makeContext($ws, '4.1.0.4', $db);
        $packager = new ExtensionPackager($ctx);

        $pkg = $packager->packageToTempZip('selected', ['oc4:acme']);
        try {
            $zip = new \ZipArchive();
            $t->assertSame(true, $zip->open($pkg['zip_path']), 'ZIP must open cleanly');
            $names = [];
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $names[] = (string) $zip->getNameIndex($i);
            }
            $zip->close();

            $joined = implode("\n", $names);
            foreach ([
                'auth.json',
                'credentials.json',
                'service-account.json',
                'client_secret_oauth.json',
                'secrets.json',
                'config.local.php',
                'config.old.php',
                'config_backup.php',
                'prod.env.php',
                'error_log.txt',
                'debug_log.txt',
                'my_private_key.php',
            ] as $secret) {
                $t->assertNotContains($secret, $joined, 'Secret file must be excluded from ZIP: ' . $secret);
            }

            $t->assertContains('extension/acme/catalog/controller/module/acme.php', $joined, 'Legit controller included');
            $t->assertContains('extension/acme/system/library/envelope.php', $joined, 'Legit envelope.php included');
            $t->assertContains('extension/acme/system/library/environment.php', $joined, 'Legit environment.php included');
            $t->assertContains('extension/acme/admin/view/javascript/foo..bar.js', $joined, 'Benign foo..bar.js included');
        } finally {
            ExtensionPackager::cleanupTempZip($pkg['zip_path']);
            $ws->cleanup();
        }
    });

    $t->test('module/blog is classified as custom (not bundled), while module/banner is bundled', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_pkg_blog_');
        $db = new MockDb([
            'oc_extension' => ['extension_id', 'type', 'code'],
        ]);
        $db->onMatch('/FROM\s+`?oc_extension`?/i', [
            ['type' => 'module', 'code' => 'blog'],
            ['type' => 'module', 'code' => 'banner'],
        ]);

        $ws->writeFile('admin/controller/extension/module/blog.php', '<?php class Blog {}');
        $ws->writeFile('admin/controller/extension/module/banner.php', '<?php class Banner {}');

        $ctx = TestHelper::makeContext($ws, '3.0.4.0', $db);
        $packager = new ExtensionPackager($ctx);
        $listed = $packager->listPackableTargets();

        $byId = [];
        foreach ($listed['items'] as $item) {
            $byId[$item['id']] = $item;
        }

        $t->assertArrayHasKey('ext:module:blog', $byId, 'module/blog must be listed');
        $t->assertFalse($byId['ext:module:blog']['is_bundled'], 'module/blog must be classified as custom');
        $t->assertArrayHasKey('ext:module:banner', $byId, 'module/banner must be listed');
        $t->assertTrue($byId['ext:module:banner']['is_bundled'], 'module/banner must be classified as bundled');

        $ws->cleanup();
    });

    $t->test('temp ZIP created with 0600 permissions and stale ocaudit_src_*.zip (>1h) swept', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_pkg_perms_');
        $db = new MockDb([
            'oc_extension' => ['extension_id', 'type', 'code'],
        ]);
        $db->onMatch('/FROM\s+`?oc_extension`?/i', [
            ['type' => 'module', 'code' => 'acme_mod'],
        ]);
        $ws->writeFile('admin/controller/extension/module/acme_mod.php', '<?php class AcmeMod {}');

        $ctx = TestHelper::makeContext($ws, '3.0.4.0', $db);
        $cacheDir = $ctx->getCacheDirectory();

        // Create one stale (>2h old) and one recent (10s old) temp ZIP
        $stalePath = $cacheDir . 'ocaudit_src_deadbeef00001111.zip';
        $freshPath = $cacheDir . 'ocaudit_src_cafebabe22223333.zip';
        file_put_contents($stalePath, 'stale');
        @touch($stalePath, time() - 7200);
        file_put_contents($freshPath, 'fresh');
        @touch($freshPath, time() - 10);

        $packager = new ExtensionPackager($ctx);
        $pkg = $packager->packageToTempZip('custom');
        try {
            $t->assertTrue(is_file($pkg['zip_path']), 'Temp ZIP must exist');
            if (TestHelper::isPosix()) {
                $t->assertSame(0600, TestHelper::filePerms($pkg['zip_path']), 'Temp ZIP must have 0600 permissions');
            }
            $t->assertFalse(is_file($stalePath), 'Stale ocaudit_src_*.zip (>1h) must be swept');
            $t->assertTrue(is_file($freshPath), 'Recent ocaudit_src_*.zip (<1h) must not be swept');
        } finally {
            ExtensionPackager::cleanupTempZip($pkg['zip_path']);
            @unlink($freshPath);
            $ws->cleanup();
        }

        $t->assertFalse(is_file($pkg['zip_path']), 'cleanupTempZip must remove the temp ZIP');
    });

    $t->test('OCMOD discovery uses OCTET_LENGTH(xml) lazily and hydrates XML only when packaging', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_pkg_ocmod_');
        $db = new MockDb([
            'oc_modification' => ['modification_id', 'name', 'code', 'author', 'version', 'xml', 'status'],
        ]);
        $xmlBlob = '<?xml version="1.0"?><modification><name>CustomMod</name><code>custom_mod</code></modification>';
        $db->onMatch('/OCTET_LENGTH\s*\(\s*`?xml`?\s*\)/i', [
            [
                'modification_id' => 7,
                'name'            => 'CustomMod',
                'code'            => 'custom_mod',
                'author'          => 'Acme',
                'version'         => '1.0',
                'xml_bytes'       => strlen($xmlBlob),
            ],
        ]);
        $db->onMatch('/SELECT\s+`?modification_id`?,\s*`?xml`?\s+FROM/i', [
            ['modification_id' => 7, 'xml' => $xmlBlob],
        ]);

        $ctx = TestHelper::makeContext($ws, '3.0.4.0', $db);
        $packager = new ExtensionPackager($ctx);

        $listed = $packager->listPackableTargets();
        $t->assertSame(1, count($listed['items']), 'OCMOD target should be listed');
        $t->assertSame('ocmod:7', $listed['items'][0]['id']);

        // Confirm discovery did NOT select full `xml` column
        foreach ($db->queries as $q) {
            if (stripos($q, 'oc_modification') !== false && stripos($q, 'SHOW ') !== 0) {
                $t->assertContains('OCTET_LENGTH', $q, 'listPackableTargets should query OCTET_LENGTH(xml)');
            }
        }

        $pkg = $packager->packageToTempZip('selected', ['ocmod:7']);
        try {
            $zip = new \ZipArchive();
            $t->assertSame(true, $zip->open($pkg['zip_path']));
            $foundXml = false;
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = (string) $zip->getNameIndex($i);
                if (strpos($name, 'ocmod/') === 0 && substr($name, -10) === '.ocmod.xml') {
                    $foundXml = true;
                    $t->assertSame($xmlBlob, $zip->getFromIndex($i));
                }
            }
            $zip->close();
            $t->assertTrue($foundXml, 'Packaged ZIP must contain hydrated OCMOD XML');
        } finally {
            ExtensionPackager::cleanupTempZip($pkg['zip_path']);
            $ws->cleanup();
        }
    });
};
