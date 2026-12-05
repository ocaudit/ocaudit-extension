<?php
declare(strict_types=1);

use OCAudit\Core\EnvironmentContext;
use OCAudit\Tests\MockDb;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('EnvironmentContext');

    $t->test('writeCacheJson writes <?php exit; ?> guarded .json.php with 0600 perms and hardened cache dir', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_env_cache_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $data = ['score' => 92, 'findings' => [['id' => 'F1', 'status' => 'pass']]];

            $ok = $ctx->writeCacheJson('ocaudit_last_report.json', $data, JSON_PRETTY_PRINT);
            $t->assertTrue($ok, 'writeCacheJson must return true');

            $cacheDir = $ctx->getCacheDirectory();
            $guarded = $cacheDir . 'ocaudit_last_report.json.php';
            $legacy = $cacheDir . 'ocaudit_last_report.json';

            $t->assertTrue(is_file($guarded), 'Guarded .json.php cache file must exist');
            $t->assertFalse(is_file($legacy), 'Unguarded legacy .json file must not be created');

            $raw = (string) file_get_contents($guarded);
            $t->assertSame(0, strncmp($raw, "<?php exit; ?>\n", 15), 'Cache file must start with PHP exit guard');
            if (TestHelper::isPosix()) {
                $t->assertSame(0600, TestHelper::filePerms($guarded), 'Cache file must have 0600 permissions');
            }

            // Hardened cache dir must contain .htaccess and index.html
            $htaccess = $cacheDir . '.htaccess';
            $indexHtml = $cacheDir . 'index.html';
            $t->assertTrue(is_file($htaccess), 'Cache dir must contain .htaccess');
            $t->assertContains('Require all denied', (string) file_get_contents($htaccess));
            $t->assertContains('Deny from all', (string) file_get_contents($htaccess));
            $t->assertTrue(is_file($indexHtml), 'Cache dir must contain index.html');

            $readBack = $ctx->readCacheJson('ocaudit_last_report.json');
            $t->assertSame($data, $readBack, 'readCacheJson must decode guarded .json.php cleanly');

            // Bounded maxBytes check
            $t->assertSame(null, $ctx->readCacheJson('ocaudit_last_report.json', 5), 'Oversized cache file must return null');

            // deleteCacheFile returns true and removes guarded file
            $t->assertTrue($ctx->deleteCacheFile('ocaudit_last_report.json'), 'deleteCacheFile must return true');
            $t->assertFalse(is_file($guarded), 'deleteCacheFile must remove guarded .json.php');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('legacy unguarded .json cache file is transparently migrated to .json.php and deleted', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_env_migrate_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $cacheDir = $ctx->getCacheDirectory();
            $legacy = $cacheDir . 'legacy_test.json';
            $guarded = $cacheDir . 'legacy_test.json.php';

            file_put_contents($legacy, '{"migrated":true,"version":"1.2.3"}');
            $t->assertTrue(is_file($legacy));
            $t->assertFalse(is_file($guarded));

            $decoded = $ctx->readCacheJson('legacy_test.json');
            $t->assertSame(['migrated' => true, 'version' => '1.2.3'], $decoded, 'Legacy .json must be read transparently');
            $t->assertTrue(is_file($guarded), 'Migration must create guarded .json.php');
            $t->assertFalse(is_file($legacy), 'Migration must delete legacy unguarded .json');

            // Writing also deletes any stray legacy .json
            file_put_contents($legacy, '{"stale":true}');
            $t->assertTrue($ctx->writeCacheJson('legacy_test.json', ['fresh' => true]));
            $t->assertFalse(is_file($legacy), 'writeCacheJson must remove stray legacy .json');

            // Rejects invalid cache filenames (traversal / slashes)
            $t->assertFalse($ctx->writeCacheJson('../escape.json', ['bad' => 1]));
            $t->assertSame(null, $ctx->readCacheJson('../escape.json'));
            $t->assertFalse($ctx->deleteCacheFile('../escape.json'));
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('cache operations refuse symlinked files', function (TestRunner $t): void {
        if (!TestHelper::isPosix() || !function_exists('symlink')) {
            return;
        }
        $ws = new TempWorkspace('oca_env_symlink_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $cacheDir = $ctx->getCacheDirectory();
            $outside = $ws->writeFile('outside_secret.txt', "<?php exit; ?>\n{\"secret\":true}");
            $linkPath = $cacheDir . 'evil.json.php';
            @symlink($outside, $linkPath);

            $t->assertSame(null, $ctx->readCacheJson('evil.json'), 'readCacheJson must refuse symlinked cache file');
            $t->assertFalse($ctx->writeCacheJson('evil.json', ['overwrite' => 1]), 'writeCacheJson must refuse symlink target');
            $t->assertContains('outside_secret', basename($outside));
            $t->assertContains('secret', (string) file_get_contents($outside), 'Outside file must remain untouched');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('isPathWithin enforces fail-closed POSIX (case-sensitive) and Windows (case-insensitive) semantics', function (TestRunner $t): void {
        // POSIX (case-sensitive)
        $t->assertTrue(EnvironmentContext::isPathWithin('/var/www/shop', '/var/www/shop', false));
        $t->assertTrue(EnvironmentContext::isPathWithin('/var/www/shop/catalog/file.php', '/var/www/shop/', false));
        $t->assertFalse(EnvironmentContext::isPathWithin('/var/www/shop2/file.php', '/var/www/shop', false), 'Sibling prefix must not match');
        $t->assertFalse(EnvironmentContext::isPathWithin('/var/www/Shop/file.php', '/var/www/shop', false), 'POSIX check must be case-sensitive');
        $t->assertFalse(EnvironmentContext::isPathWithin('/var/www/shop/../other/file.php', '/var/www/shop', false), '.. segment must be rejected');

        // Windows (case-insensitive)
        $t->assertTrue(EnvironmentContext::isPathWithin('C:\\Inetpub\\Shop\\catalog\\a.php', 'c:/inetpub/shop', true));
        $t->assertTrue(EnvironmentContext::isPathWithin('C:\\INETPUB\\SHOP', 'c:\\inetpub\\shop\\', true));
        $t->assertFalse(EnvironmentContext::isPathWithin('C:\\Inetpub\\Shop2\\a.php', 'C:\\Inetpub\\Shop', true));
        $t->assertFalse(EnvironmentContext::isPathWithin('D:\\Inetpub\\Shop\\a.php', 'C:\\Inetpub\\Shop', true));

        // Fail-closed edge cases
        $t->assertFalse(EnvironmentContext::isPathWithin('', '/var/www', false));
        $t->assertFalse(EnvironmentContext::isPathWithin('/var/www/a.php', '', false));
        $t->assertFalse(EnvironmentContext::isPathWithin("/var/www/a\0.php", '/var/www', false));
        $t->assertFalse(EnvironmentContext::isPathWithin('/var/www/a.php', "/var/www\0", false));
    });

    $t->test('/tmp fallback cache dir is isolated per-UID and store root with 0700 perms and rejects symlinks', function (TestRunner $t): void {
        $ws1 = new TempWorkspace('oca_env_tmp1_');
        $ws2 = new TempWorkspace('oca_env_tmp2_');
        $tmpDir1 = '';
        $tmpDir2 = '';
        $symlinkFallback = '';
        try {
            $ctx1 = TestHelper::makeContext($ws1, '3.0.4.0', null, null, ['dir_storage' => '']);
            $ctx2 = TestHelper::makeContext($ws2, '3.0.4.0', null, null, ['dir_storage' => '']);

            $tmpDir1 = $ctx1->getCacheDirectory();
            $tmpDir2 = $ctx2->getCacheDirectory();

            $t->assertNotSame('', $tmpDir1, '/tmp fallback must resolve');
            $t->assertNotSame($tmpDir1, $tmpDir2, 'Different stores must get distinct isolated /tmp fallback dirs');
            $t->assertContains('ocaudit_cache_', $tmpDir1);
            if (TestHelper::isPosix()) {
                $t->assertSame(0700, TestHelper::filePerms(rtrim($tmpDir1, '/')), '/tmp fallback dir must have 0700 permissions');
            }

            // Symlinked /tmp fallback dir must be refused
            if (TestHelper::isPosix() && function_exists('symlink')) {
                $ws3 = new TempWorkspace('oca_env_tmp3_');
                try {
                    $ctx3 = TestHelper::makeContext($ws3, '3.0.4.0', null, null, ['dir_storage' => '']);
                    $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : (string) @getmyuid();
                    $hash = substr(hash('sha256', $ctx3->dirRoot), 0, 16);
                    $symlinkFallback = rtrim(sys_get_temp_dir(), '/\\') . '/ocaudit_cache_' . $uid . '_' . $hash;
                    $target = $ws3->mkdir('real_target');
                    @symlink($target, $symlinkFallback);

                    $t->assertSame('', $ctx3->getCacheDirectory(), 'Symlinked /tmp fallback dir must be rejected');
                } finally {
                    if ($symlinkFallback !== '' && is_link($symlinkFallback)) {
                        @unlink($symlinkFallback);
                    }
                    $ws3->cleanup();
                }
            }
        } finally {
            if ($tmpDir1 !== '') {
                TempWorkspace::removeTree(rtrim($tmpDir1, '/\\'));
            }
            if ($tmpDir2 !== '') {
                TempWorkspace::removeTree(rtrim($tmpDir2, '/\\'));
            }
            $ws1->cleanup();
            $ws2->cleanup();
        }
    });

    $t->test('resolveSafePath resolves regular files and rejects traversal, symlinks, dirs, and control chars', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_env_path_');
        $outsideWs = new TempWorkspace('oca_env_outside_');
        try {
            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $ws->writeFile('catalog/controller/common/home.php', '<?php // ok');
            $outsideFile = $outsideWs->writeFile('secret.php', '<?php // outside');

            $resolved = $ctx->resolveSafePath('catalog/controller/common/home.php');
            $t->assertTrue(is_string($resolved) && is_file($resolved), 'Valid relative file must resolve');

            // Traversal, dot segments, control chars, directory paths
            $t->assertSame(null, $ctx->resolveSafePath('../outside/secret.php'), 'Parent traversal must return null');
            $t->assertSame(null, $ctx->resolveSafePath('catalog/./controller/common/home.php'), 'Dot segment must return null');
            $t->assertSame(null, $ctx->resolveSafePath("catalog/home\0.php"), 'Null byte must return null');
            $t->assertSame(null, $ctx->resolveSafePath('catalog/controller'), 'Directory path must return null');
            $t->assertSame(null, $ctx->resolveSafePath('catalog/nonexistent.php'), 'Missing file must return null');

            // Symlinked file & symlinked intermediate directory
            if (TestHelper::isPosix() && function_exists('symlink')) {
                @symlink($outsideFile, $ws->path('catalog/linked_file.php'));
                $t->assertSame(null, $ctx->resolveSafePath('catalog/linked_file.php'), 'Symlinked file must be rejected');

                @symlink($outsideWs->root, $ws->path('catalog/linked_dir'));
                $t->assertSame(null, $ctx->resolveSafePath('catalog/linked_dir/secret.php'), 'Intermediate symlinked dir must be rejected');
            }
        } finally {
            $ws->cleanup();
            $outsideWs->cleanup();
        }
    });

    $t->test('encodeJson handles valid UTF-8, invalid UTF-8 bytes, and returns null on non-UTF-8 errors', function (TestRunner $t): void {
        $valid = EnvironmentContext::encodeJson(['hello' => 'Lietuva 🚀']);
        $t->assertTrue(is_string($valid));
        $t->assertSame(['hello' => 'Lietuva 🚀'], json_decode((string) $valid, true));

        // Invalid UTF-8 byte sequence (Latin-1 0xE9 / lone 0xFF) must still encode cleanly instead of returning null
        $invalidUtf8 = EnvironmentContext::encodeJson(['legacy' => "Caf\xe9 \xff"]);
        $t->assertTrue(is_string($invalidUtf8), 'encodeJson must recover from invalid UTF-8 bytes');
        $decoded = json_decode((string) $invalidUtf8, true);
        $t->assertTrue(is_array($decoded) && array_key_exists('legacy', $decoded));

        // Non-UTF-8 json_encode error (NAN) must fail cleanly (return null) without corrupting data
        $nanResult = EnvironmentContext::encodeJson(['bad' => NAN]);
        $t->assertSame(null, $nanResult, 'Non-UTF-8 encoding errors like NAN must return null');
    });

    $t->test('columnExists resolves mixed-case tables cleanly via canonical SHOW TABLES casing', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_env_db_');
        try {
            $db = new MockDb([
                'Oc_Setting' => ['setting_id', 'Store_ID', 'key', 'value'],
            ]);
            $ctx = TestHelper::makeContext($ws, '3.0.4.0', $db, null, ['db_prefix' => 'oc_']);

            $t->assertTrue($ctx->tableExists('setting'), 'tableExists must match case-insensitively');
            $t->assertTrue($ctx->columnExists('setting', 'store_id'), 'columnExists must use canonical table name and match column case-insensitively');
            $t->assertFalse($ctx->columnExists('setting', 'nonexistent_col'));
        } finally {
            $ws->cleanup();
        }
    });
};
