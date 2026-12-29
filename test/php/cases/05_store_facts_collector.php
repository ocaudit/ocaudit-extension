<?php
declare(strict_types=1);

use OCAudit\Core\StoreFactsCollector;
use OCAudit\Tests\MockDb;
use OCAudit\Tests\MockSettings;
use OCAudit\Tests\TempWorkspace;
use OCAudit\Tests\TestHelper;
use OCAudit\Tests\TestRunner;

return static function (TestRunner $t, string $extensionRoot): void {
    $t->suite('StoreFactsCollector');

    $t->test('OC 1.5 upload extensions fallback reads config_file_extension_allowed and config_upload_allowed', function (TestRunner $t): void {
        // OC 1.5.5-1.5.6: config_file_extension_allowed
        $ws1 = new TempWorkspace('oca_facts_up1_');
        try {
            $settings1 = new MockSettings([
                'config_file_extension_allowed' => "jpg\npng\nphp\nsvg\nhtml",
            ]);
            $ctx1 = TestHelper::makeContext($ws1, '1.5.6.4', null, $settings1);
            $facts1 = (new StoreFactsCollector($ctx1))->collect();

            $t->assertTrue($facts1['upload.allows_executable_ext'], 'OC 1.5.6 config_file_extension_allowed must detect php');
            $t->assertTrue($facts1['upload.allows_svg'], 'OC 1.5.6 config_file_extension_allowed must detect svg');
            $t->assertTrue($facts1['upload.allows_html'], 'OC 1.5.6 config_file_extension_allowed must detect html');
            $t->assertTrue(in_array('php', $facts1['upload.dangerous_extensions'], true));
        } finally {
            $ws1->cleanup();
        }

        // OC 1.5.0-1.5.4: config_upload_allowed
        $ws2 = new TempWorkspace('oca_facts_up2_');
        try {
            $settings2 = new MockSettings([
                'config_upload_allowed' => 'zip,pdf,phtml,svg',
            ]);
            $ctx2 = TestHelper::makeContext($ws2, '1.5.4.1', null, $settings2);
            $facts2 = (new StoreFactsCollector($ctx2))->collect();

            $t->assertTrue($facts2['upload.allows_executable_ext'], 'OC 1.5.4 config_upload_allowed must detect phtml');
            $t->assertTrue($facts2['upload.allows_svg'], 'OC 1.5.4 config_upload_allowed must detect svg');
            $t->assertFalse($facts2['upload.allows_html']);
        } finally {
            $ws2->cleanup();
        }
    });

    $t->test('OC 2.3 system/library/session.php SameSite detection and OC 4 empty config_session_samesite (no Strict fallback)', function (TestRunner $t): void {
        // OC 2.3 positional setcookie($key, $this->session_id, ...) without SameSite -> session.samesite === ''
        $ws23 = new TempWorkspace('oca_facts_ss23_');
        try {
            $ws23->writeFile(
                'system/library/session.php',
                "<?php\nclass Session {\n    public function start(\$key = 'default', \$value = '') {\n"
                . "        setcookie(\$key, \$this->session_id, ini_get('session.cookie_lifetime'), ini_get('session.cookie_path'), ini_get('session.cookie_domain'), ini_get('session.cookie_secure'), ini_get('session.cookie_httponly'));\n"
                . "    }\n}\n"
            );
            // Also verify .htaccess negative-lookahead regex pattern does NOT false-positive SameSite
            $ws23->writeFile(
                '.htaccess',
                "Header edit Set-Cookie \"^((?!SameSite=Strict).*)$\" \"$1; HttpOnly\"\n"
            );

            $ctx23 = TestHelper::makeContext($ws23, '2.3.0.2');
            $facts23 = (new StoreFactsCollector($ctx23))->collect();

            $t->assertSame('', $facts23['session.samesite'], 'OC 2.3 positional setcookie without SameSite must report empty SameSite');
            $t->assertTrue($facts23['session.cookie_httponly'], '.htaccess replacement HttpOnly must be detected');
        } finally {
            $ws23->cleanup();
        }

        // OC 4.x: config_session_samesite empty/unset MUST NOT fall back to system/config/default.php 'Strict'
        $ws4 = new TempWorkspace('oca_facts_ss4_');
        try {
            $ws4->writeFile(
                'system/config/default.php',
                "<?php\n\$_['config_session_samesite'] = 'Strict';\n"
            );
            $ws4->writeFile(
                'catalog/controller/startup/session.php',
                "<?php\nclass Session {\n    public function index(): void {\n"
                . "        \$option = [\n"
                . "            'expires'  => 0,\n"
                . "            'path'     => '/',\n"
                . "            'domain'   => '',\n"
                . "            'secure'   => true,\n"
                . "            'httponly' => true,\n"
                . "            'samesite' => \$this->config->get('config_session_samesite')\n"
                . "        ];\n"
                . "        setcookie(\$this->config->get('session_name'), \$this->session->getId(), \$option);\n"
                . "    }\n}\n"
            );

            // Empty setting -> must report '' (NOT 'Strict')
            $settingsEmpty = new MockSettings(['config_session_samesite' => '']);
            $ctx4Empty = TestHelper::makeContext($ws4, '4.1.0.4', null, $settingsEmpty);
            $facts4Empty = (new StoreFactsCollector($ctx4Empty))->collect();
            $t->assertSame('', $facts4Empty['session.samesite'], 'OC 4 empty config_session_samesite must NOT fall back to Strict');

            // Configured 'Lax' -> must report 'Lax'
            $settingsLax = new MockSettings(['config_session_samesite' => 'Lax']);
            $ctx4Lax = TestHelper::makeContext($ws4, '4.1.0.4', null, $settingsLax);
            $facts4Lax = (new StoreFactsCollector($ctx4Lax))->collect();
            $t->assertSame('Lax', $facts4Lax['session.samesite'], 'OC 4 configured Lax must report Lax');
        } finally {
            $ws4->cleanup();
        }
    });

    $t->test('active custom theme and OCMOD-modified template skimmers are detected', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_facts_skim_');
        try {
            // 1. Clean core default footer, but OCMOD-modified copy injects a Magecart skimmer
            $ws->writeFile('catalog/view/theme/default/template/common/footer.twig', '<footer>Clean</footer>');
            $ws->writeFile(
                'system/storage/modification/catalog/view/theme/default/template/common/footer.twig',
                '<footer><script>eval(atob("YWxlcnQoMSk="));</script></footer>'
            );

            // 2. Active custom theme (journal3) has a checkout skimmer
            $ws->writeFile(
                'catalog/view/theme/journal3/template/checkout/confirm.twig',
                '<div><script>var s=document.createElement("script");s.src=String.fromCharCode(104,116);</script></div>'
            );

            $settings = new MockSettings([
                'config_theme' => 'theme_journal3',
            ]);
            $ctx = TestHelper::makeContext($ws, '3.0.4.0', null, $settings);
            $facts = (new StoreFactsCollector($ctx))->collect();

            $t->assertGreaterThan(1, $facts['core.skimmer_indicator_count'], 'Both OCMOD and active custom theme skimmers must be detected');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('rogue PHP/phtml/phar detection covers storage/upload, OC 1.5 download, image/cache, and OC 4 extension webshells', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_facts_walk_');
        try {
            // Rogue scripts across all upload surfaces (including .phtml, .phar, and image/cache/)
            $ws->writeFile('system/storage/upload/payload.phtml', '<?php echo 1;');
            $ws->writeFile('download/dropper.phar', '<?php echo 2;');
            $ws->writeFile('image/cache/thumb_shell.php', '<?php echo 3;');
            $ws->writeFile('image/catalog/legit.jpg', 'binary');

            // Recent webshells in admin/ and OC 4 extension/ (including .phtml & system($_POST[...]))
            $ws->writeFile('admin/controller/common/evil_shell.php', '<?php eval(base64_decode($_POST["x"]));');
            $ws->writeFile('extension/evil_vendor/catalog/controller/module/backdoor.phtml', '<?php system($_POST["cmd"]);');
            // Clean file should not trigger
            $ws->writeFile('catalog/controller/common/home.php', '<?php class Home { public function index() {} }');

            $ctx = TestHelper::makeContext($ws, '4.1.0.4');
            $facts = (new StoreFactsCollector($ctx))->collect();

            $t->assertSame(3, $facts['malware.rogue_php_in_uploads_count'], 'Must detect rogue .phtml in upload/, .phar in download/, and .php in image/cache/');
            $t->assertSame(2, $facts['malware.webshell_pattern_count'], 'Must detect recent webshells in admin/ and OC 4 extension/ including .phtml');
            $t->assertSame(4, $facts['oc.major'], 'oc.major must be 4');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('per-directory walk budgets prevent large image/ catalog from starving storage/upload and download checks', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_facts_budget_');
        try {
            // Create 1600 benign product images (> MAX_WALK_CHECKED_FILES = 1500)
            $imgDir = $ws->mkdir('image/catalog/products');
            for ($i = 0; $i < 1600; $i++) {
                file_put_contents($imgDir . '/p_' . $i . '.jpg', 'x');
            }
            // Place rogue scripts in storage/upload/ and OC 1.5 download/
            $ws->writeFile('system/storage/upload/hidden_shell.phtml', '<?php echo 1;');
            $ws->writeFile('download/legacy_shell.php', '<?php echo 2;');

            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $facts = (new StoreFactsCollector($ctx))->collect();

            $t->assertSame(2, $facts['malware.rogue_php_in_uploads_count'], 'Large image/ tree must not starve storage/upload/ or download/ rogue PHP detection');
        } finally {
            $ws->cleanup();
        }
    });

    $t->test('webshells containing ocaudit in filename or directory cannot evade malware detection', function (TestRunner $t): void {
        $ws = new TempWorkspace('oca_facts_evasion_');
        try {
            // Reproduces Issue #1 Finding 3: identical webshell named shell.php vs ocaudit_helper.php vs inside ocaudit dir
            $ws->writeFile('admin/controller/extension/module/shell.php', '<?php eval(base64_decode($_POST["x"]));');
            $ws->writeFile('admin/controller/extension/module/ocaudit_helper.php', '<?php eval(base64_decode($_POST["x"]));');
            $ws->writeFile('extension/ocaudit/admin/controller/module/backdoor.php', '<?php system($_POST["cmd"]);');
            // Clean OCAudit controller must NOT trigger a false positive
            $ws->writeFile('admin/controller/extension/module/ocaudit.php', '<?php class ControllerExtensionModuleOcaudit { public function index() {} }');

            $ctx = TestHelper::makeContext($ws, '3.0.4.0');
            $facts = (new StoreFactsCollector($ctx))->collect();

            $t->assertSame(3, $facts['malware.webshell_pattern_count'], 'All 3 webshells including ocaudit_helper.php and extension/ocaudit/backdoor.php must be counted');
        } finally {
            $ws->cleanup();
        }
    });
};
