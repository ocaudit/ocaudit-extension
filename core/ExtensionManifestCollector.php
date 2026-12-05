<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Collects a privacy-safe manifest across OpenCart 1.5.x, 2.x, 3.x, and 4.x:
 * - Installed active extensions (with OC 4 vendor namespace when present; disabled items excluded from manifest)
 * - Allowlisted extension file paths, SHA-256 hashes, and generic version headers
 * - Curated security-critical OpenCart Core file SHA-256 hashes (for patch verification)
 * - Allowlisted, anonymized security facts from StoreFactsCollector
 *
 * Security & Privacy Invariant:
 * - NEVER reads config.php*, .env*, storage/, image/, symlinks escaping root, or transmits any source code.
 * - Excludes OCAudit's own files (ocaudit) across OC 1.5–4.x.
 * - Normalizes any custom renamed admin folder to canonical "admin/..." so custom admin paths are never leaked.
 */
final class ExtensionManifestCollector
{
    private const MAX_MANIFEST_EXTENSIONS = 250;
    private const MAX_MANIFEST_FILES = 500;
    private const MAX_SCAN_VISITED_ENTRIES = 20000;
    private const MAX_DIR_VISITED_ENTRIES = 5000;
    private const MAX_SCAN_WALL_SECONDS = 5.0;
    private const VERSION_READ_BYTES = 4096;

    /**
     * Directories skipped during extension traversal (dependencies, VCS, caches, logs, OC 4.1 compiled OCMOD cache, and self).
     *
     * @var array<string, bool>
     */
    private const SKIPPED_DIRS = [
        '.git'          => true,
        '.svn'          => true,
        '.hg'           => true,
        '.idea'         => true,
        '.vscode'       => true,
        'vendor'        => true,
        'node_modules'  => true,
        'cache'         => true,
        'log'           => true,
        'logs'          => true,
        'backup'        => true,
        'backups'       => true,
        'ocmod'         => true,
        'ocaudit'       => true,
    ];

    /**
     * Subdirectories additionally excluded under OC 4.x extension/<vendor>/ trees
     * so translation/template files cannot exhaust MAX_MANIFEST_FILES.
     *
     * @var array<string, bool>
     */
    private const OC4_EXCLUDED_SUBDIRS = [
        'language' => true,
        'view'     => true,
    ];

    /**
     * Bundled OpenCart 1.5–3.0 core extensions deprioritized behind third-party extensions
     * so MAX_MANIFEST_FILES never evicts custom modules or VQMod scripts.
     *
     * @var array<string, array<string, bool>>
     */
    private const BUNDLED_LEGACY_EXTENSIONS = [
        'module' => [
            'account' => true, 'affiliate' => true, 'amazon_checkout_layout' => true, 'amazon_login' => true,
            'amazon_pay' => true, 'banner' => true, 'bestseller' => true, 'carousel' => true,
            'category' => true, 'divido_calculator' => true, 'ebay_listing' => true, 'ebaydisplay' => true,
            'featured' => true, 'filter' => true, 'google_hangouts' => true, 'google_talk' => true,
            'html' => true, 'information' => true, 'klarna_checkout_account' => true, 'latest' => true,
            'laybuy_layout' => true, 'openbaypro' => true, 'paypal_smart_button' => true, 'pilibaba_button' => true,
            'pp_braintree_button' => true, 'pp_button' => true, 'pp_layout' => true, 'pp_login' => true,
            'sagepay_direct_cards' => true, 'sagepay_server_cards' => true, 'slideshow' => true,
            'special' => true, 'store' => true, 'topic' => true, 'welcome' => true,
        ],
        'payment' => [
            'alipay' => true, 'alipay_cross' => true, 'amazon_login_pay' => true,
            'authorizenet_aim' => true, 'authorizenet_sim' => true, 'bank_transfer' => true,
            'bluepay_hosted' => true, 'bluepay_redirect' => true, 'cardconnect' => true,
            'cardinity' => true, 'cheque' => true, 'cod' => true, 'divido' => true, 'eway' => true,
            'firstdata' => true, 'firstdata_remote' => true, 'free_checkout' => true, 'g2apay' => true,
            'globalpay' => true, 'globalpay_remote' => true, 'klarna_account' => true,
            'klarna_checkout' => true, 'klarna_invoice' => true, 'laybuy' => true, 'liqpay' => true,
            'nochex' => true, 'opayo' => true, 'paymate' => true, 'paypal' => true,
            'paypal_applepay' => true, 'paypal_fastlane' => true, 'paypal_googlepay' => true,
            'paypal_paylater' => true, 'paypoint' => true, 'payza' => true,
            'perpetual_payments' => true, 'pilibaba' => true, 'pp_braintree' => true,
            'pp_express' => true, 'pp_payflow' => true, 'pp_payflow_iframe' => true, 'pp_pro' => true,
            'pp_pro_iframe' => true, 'pp_standard' => true, 'realex' => true, 'realex_remote' => true,
            'sagepay_direct' => true, 'sagepay_server' => true, 'sagepay_us' => true,
            'securetrading_pp' => true, 'securetrading_ws' => true, 'skrill' => true,
            'squareup' => true, 'twocheckout' => true, 'web_payment_software' => true,
            'wechat_pay' => true, 'worldpay' => true,
        ],
        'shipping' => [
            'auspost' => true, 'citylink' => true, 'ec_ship' => true, 'fedex' => true,
            'flat' => true, 'free' => true, 'item' => true, 'parcelforce_48' => true,
            'pickup' => true, 'royal_mail' => true, 'ups' => true, 'usps' => true,
            'usps_oauth' => true, 'weight' => true,
        ],
        'credit_card' => [
            'sagepay_direct' => true, 'sagepay_server' => true, 'squareup' => true,
        ],
        'recurring' => [
            'paypal' => true, 'pp_express' => true, 'squareup' => true,
        ],
        'total' => [
            'coupon' => true, 'credit' => true, 'handling' => true, 'klarna_fee' => true,
            'low_order_fee' => true, 'reward' => true, 'shipping' => true, 'sub_total' => true,
            'tax' => true, 'total' => true, 'voucher' => true,
        ],
        'feed' => [
            'google_base' => true, 'google_sitemap' => true, 'openbaypro' => true,
        ],
        'theme' => [
            'default' => true, 'theme_default' => true,
        ],
        'analytics' => [
            'google' => true,
        ],
        'captcha' => [
            'basic' => true, 'google' => true,
        ],
        'fraud' => [
            'fraudlabspro' => true, 'ip' => true, 'maxmind' => true,
        ],
        'dashboard' => [
            'activity' => true, 'chart' => true, 'customer' => true, 'map' => true,
            'online' => true, 'order' => true, 'recent' => true, 'sale' => true,
        ],
        'report' => [
            'customer_activity' => true, 'customer_order' => true, 'customer_reward' => true,
            'customer_search' => true, 'customer_transaction' => true, 'marketing' => true,
            'product_purchased' => true, 'product_viewed' => true, 'sale_coupon' => true,
            'sale_order' => true, 'sale_return' => true, 'sale_shipping' => true,
            'sale_tax' => true, 'subscription' => true,
        ],
        'advertise' => [
            'google' => true,
        ],
        'currency' => [
            'ecb' => true, 'fixer' => true,
        ],
        'menu' => [
            'default' => true,
        ],
    ];

    /**
     * Curated security-critical OpenCart Core files hashed for exact CVE & patch verification across OC 1.5–4.1.
     */
    private const CORE_SECURITY_FILES = [
        'catalog/controller/account/login.php',
        'catalog/model/account/customer.php',
        'catalog/controller/tool/upload.php',
        'catalog/controller/api/login.php',
        'catalog/controller/startup/api.php',
        'admin/controller/common/login.php',
        'admin/controller/common/security.php',
        'admin/controller/tool/log.php',
        'admin/model/user/user.php',
        'admin/controller/marketplace/installer.php',
        'admin/controller/extension/installer.php',
        'admin/controller/design/theme.php',
        'system/library/cart/user.php',
        'system/library/user.php',
        'system/library/cart/customer.php',
        'system/library/customer.php',
        'system/framework.php',
    ];

    /** @var EnvironmentContext */
    private $ctx;

    public function __construct(EnvironmentContext $ctx)
    {
        $this->ctx = $ctx;
    }

    /**
     * Builds the server-ready manifest payload conforming to POST /v1/scan/evaluate schema limits.
     *
     * @param array<int, array<string, mixed>> $inventory
     * @param array<string, bool|int|string|array<int, string>>|null $facts
     * @return array{
     *   domain: string,
     *   opencart_version: string,
     *   plugin_version: string,
     *   extensions: array<int, array<string, mixed>>,
     *   files: array<int, array<string, mixed>>,
     *   facts: array<string, bool|int|string|array<int, string>>
     * }
     */
    public function collect(array $inventory, ?array $facts = null): array
    {
        $extensions = [];
        foreach ($inventory as $item) {
            if (count($extensions) >= self::MAX_MANIFEST_EXTENSIONS) {
                break;
            }
            $status = isset($item['status']) && is_scalar($item['status'])
                ? strtolower(trim((string) $item['status']))
                : '';
            // Exclude disabled OCMOD / OC 4 extension_install items from server CVE evaluation
            if ($status === 'disabled') {
                continue;
            }

            $code = trim((string) ($item['code'] ?? ''));
            if ($code === '') {
                continue;
            }
            $type = trim((string) ($item['type'] ?? ''));
            if ($type === '') {
                $type = 'module';
            }
            $vendor = isset($item['vendor']) && is_scalar($item['vendor']) ? trim((string) $item['vendor']) : '';
            if (strtolower($code) === 'ocaudit' || strtolower($vendor) === 'ocaudit') {
                continue;
            }
            $version = isset($item['version']) && is_scalar($item['version']) ? trim((string) $item['version']) : '';
            $source = trim((string) ($item['source'] ?? ''));
            if ($source === '') {
                $source = 'db';
            }

            $extensions[] = [
                'code'    => substr($code, 0, 128),
                'type'    => substr($type, 0, 32),
                'vendor'  => $vendor !== '' ? substr($vendor, 0, 64) : null,
                'version' => $version !== '' ? substr($version, 0, 64) : null,
                'source'  => substr($source, 0, 32),
            ];
        }

        $collectedFacts = $facts ?? (new StoreFactsCollector($this->ctx))->collect();
        $ocVersion = substr(trim($this->ctx->opencartVersion) !== '' ? trim($this->ctx->opencartVersion) : '0.0.0', 0, 32);

        $files = [];
        $seen = [];
        $realRoot = @realpath($this->ctx->dirRoot);
        $realAdmin = @realpath($this->ctx->dirAdmin);
        if ($realRoot === false) {
            return [
                'domain'           => substr($this->ctx->storeUrl, 0, 255),
                'opencart_version' => $ocVersion,
                'plugin_version'   => EnvironmentContext::PLUGIN_VERSION,
                'extensions'       => $extensions,
                'files'            => [],
                'facts'            => $collectedFacts,
            ];
        }

        $rootPrefix = rtrim($realRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        $adminPrefix = $realAdmin !== false ? rtrim($realAdmin, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR : null;
        $deadline = microtime(true) + self::MAX_SCAN_WALL_SECONDS;
        $totalVisited = 0;

        // 1. Curated security-critical OpenCart Core file SHA-256 hashes (always first so never crowded out)
        $this->collectCoreSecurityFiles($files, $seen, $ocVersion);

        // 2. VQMod XML scripts (third-party modifications prioritized before bundled core extensions)
        $vqmodDir = $this->ctx->dirRoot . 'vqmod/xml';
        $unusedDeferred = [];
        if (count($files) < self::MAX_MANIFEST_FILES && @is_dir($vqmodDir) && @is_readable($vqmodDir)) {
            $this->scanDirectory(
                $vqmodDir,
                $realRoot,
                $realAdmin !== false ? $realAdmin : null,
                $rootPrefix,
                $adminPrefix,
                $files,
                $seen,
                $totalVisited,
                $deadline,
                false,
                false,
                $unusedDeferred
            );
        }

        // 3. OC 4.x third-party extension vendors (non-`opencart`), excluding `language/` and `view/`
        $oc4Vendors = $this->discoverOc4Vendors($realRoot);
        foreach ($oc4Vendors['custom'] as $vendorDir) {
            if (count($files) >= self::MAX_MANIFEST_FILES || $totalVisited >= self::MAX_SCAN_VISITED_ENTRIES || microtime(true) >= $deadline) {
                break;
            }
            $this->scanOc4VendorDirectory(
                $vendorDir,
                $realRoot,
                $realAdmin !== false ? $realAdmin : null,
                $rootPrefix,
                $adminPrefix,
                $files,
                $seen,
                $totalVisited,
                $deadline
            );
        }

        // 4. OC 1.5 / 2.x / 3.0 allowlisted extension directories:
        //    collect custom (third-party) files first, deferring bundled core extensions until after custom code
        $legacyScanTargets = [
            // OC 2.3 & 3.0
            $this->ctx->dirCatalog . 'controller/extension',
            $this->ctx->dirCatalog . 'model/extension',
            $this->ctx->dirAdmin . 'controller/extension',
            $this->ctx->dirAdmin . 'model/extension',
            // OC 1.5 & 2.0–2.2
            $this->ctx->dirCatalog . 'controller/module',
            $this->ctx->dirCatalog . 'controller/payment',
            $this->ctx->dirCatalog . 'controller/shipping',
            $this->ctx->dirCatalog . 'controller/feed',
            $this->ctx->dirCatalog . 'controller/total',
            $this->ctx->dirCatalog . 'controller/captcha',
            $this->ctx->dirCatalog . 'model/module',
            $this->ctx->dirCatalog . 'model/payment',
            $this->ctx->dirCatalog . 'model/shipping',
            $this->ctx->dirCatalog . 'model/feed',
            $this->ctx->dirCatalog . 'model/total',
            $this->ctx->dirCatalog . 'model/captcha',
            $this->ctx->dirAdmin . 'controller/module',
            $this->ctx->dirAdmin . 'controller/payment',
            $this->ctx->dirAdmin . 'controller/shipping',
            $this->ctx->dirAdmin . 'controller/feed',
            $this->ctx->dirAdmin . 'controller/total',
            $this->ctx->dirAdmin . 'controller/captcha',
            $this->ctx->dirAdmin . 'model/module',
            $this->ctx->dirAdmin . 'model/payment',
            $this->ctx->dirAdmin . 'model/shipping',
            $this->ctx->dirAdmin . 'model/feed',
            $this->ctx->dirAdmin . 'model/total',
            $this->ctx->dirAdmin . 'model/captcha',
        ];

        $deferredBundled = [];
        foreach ($legacyScanTargets as $dir) {
            if (count($files) >= self::MAX_MANIFEST_FILES || $totalVisited >= self::MAX_SCAN_VISITED_ENTRIES || microtime(true) >= $deadline) {
                break;
            }
            if (!@is_dir($dir) || !@is_readable($dir)) {
                continue;
            }
            $this->scanDirectory(
                $dir,
                $realRoot,
                $realAdmin !== false ? $realAdmin : null,
                $rootPrefix,
                $adminPrefix,
                $files,
                $seen,
                $totalVisited,
                $deadline,
                false,
                true,
                $deferredBundled
            );
        }

        // 5. OC 4.x bundled core `extension/opencart/` (after all third-party vendors and custom extensions)
        foreach ($oc4Vendors['core'] as $vendorDir) {
            if (count($files) >= self::MAX_MANIFEST_FILES || $totalVisited >= self::MAX_SCAN_VISITED_ENTRIES || microtime(true) >= $deadline) {
                break;
            }
            $this->scanOc4VendorDirectory(
                $vendorDir,
                $realRoot,
                $realAdmin !== false ? $realAdmin : null,
                $rootPrefix,
                $adminPrefix,
                $files,
                $seen,
                $totalVisited,
                $deadline
            );
        }

        // 6. Fill any remaining capacity with deferred OC 1.5–3.0 bundled core extension files
        if ($deferredBundled !== [] && count($files) < self::MAX_MANIFEST_FILES) {
            ksort($deferredBundled, SORT_STRING);
            foreach ($deferredBundled as $relPath => $meta) {
                if (count($files) >= self::MAX_MANIFEST_FILES || microtime(true) >= $deadline) {
                    break;
                }
                $this->appendHashedFile($relPath, $meta['real'], $meta['ext'], $meta['base'], $files, $seen);
            }
        }

        return [
            'domain'           => substr($this->ctx->storeUrl, 0, 255),
            'opencart_version' => $ocVersion,
            'plugin_version'   => EnvironmentContext::PLUGIN_VERSION,
            'extensions'       => $extensions,
            'files'            => $files,
            'facts'            => $collectedFacts,
        ];
    }

    /**
     * Discovers OC 4.x vendor directories under `<root>/extension/` split into third-party (`custom`)
     * and bundled OpenCart core (`core`, i.e. `opencart`) in deterministic sorted order.
     *
     * @return array{custom: array<int, string>, core: array<int, string>}
     */
    private function discoverOc4Vendors(string $realRoot): array
    {
        $result = ['custom' => [], 'core' => []];
        $extRoot = $this->ctx->dirRoot . 'extension';
        if (@is_link($extRoot) || !@is_dir($extRoot) || !@is_readable($extRoot)) {
            return $result;
        }
        $realExtRoot = @realpath($extRoot);
        if ($realExtRoot === false || !EnvironmentContext::isPathWithin($realExtRoot, $realRoot)) {
            return $result;
        }

        $entries = @scandir($realExtRoot);
        if (!is_array($entries)) {
            return $result;
        }
        sort($entries, SORT_STRING);

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $lower = strtolower($entry);
            if (isset(self::SKIPPED_DIRS[$lower]) || strpos($lower, 'ocaudit') !== false) {
                continue;
            }
            $vendorPath = $realExtRoot . DIRECTORY_SEPARATOR . $entry;
            if (@is_link($vendorPath) || !@is_dir($vendorPath) || !@is_readable($vendorPath)) {
                continue;
            }
            $realVendor = @realpath($vendorPath);
            if ($realVendor === false || !EnvironmentContext::isPathWithin($realVendor, $realRoot)) {
                continue;
            }
            if ($lower === 'opencart') {
                $result['core'][] = $realVendor;
            } else {
                $result['custom'][] = $realVendor;
            }
        }

        return $result;
    }

    /**
     * Scans a single OC 4.x vendor directory: root `install.json`, `controller/`, `model/`, and `system/`
     * (explicitly skipping `language/` and `view/` directories).
     *
     * @param array<int, array<string, mixed>> $files
     * @param array<string, bool> $seen
     */
    private function scanOc4VendorDirectory(
        string $vendorDir,
        string $realRoot,
        ?string $realAdmin,
        string $rootPrefix,
        ?string $adminPrefix,
        array &$files,
        array &$seen,
        int &$totalVisited,
        float $deadline
    ): void {
        // Root install.json directly inside extension/<vendor>/
        $installJson = $vendorDir . DIRECTORY_SEPARATOR . 'install.json';
        if (
            count($files) < self::MAX_MANIFEST_FILES
            && !@is_link($installJson)
            && @is_file($installJson)
            && @is_readable($installJson)
        ) {
            $realInstall = @realpath($installJson);
            if ($realInstall !== false && EnvironmentContext::isPathWithin($realInstall, $realRoot)) {
                $relPath = $this->buildCanonicalRelativePath($realInstall, $realRoot, $realAdmin, $rootPrefix, $adminPrefix);
                if ($relPath !== null) {
                    $this->appendHashedFile($relPath, $realInstall, 'json', 'install.json', $files, $seen);
                }
            }
        }

        $subDirs = [
            $vendorDir . DIRECTORY_SEPARATOR . 'admin' . DIRECTORY_SEPARATOR . 'controller',
            $vendorDir . DIRECTORY_SEPARATOR . 'admin' . DIRECTORY_SEPARATOR . 'model',
            $vendorDir . DIRECTORY_SEPARATOR . 'catalog' . DIRECTORY_SEPARATOR . 'controller',
            $vendorDir . DIRECTORY_SEPARATOR . 'catalog' . DIRECTORY_SEPARATOR . 'model',
            $vendorDir . DIRECTORY_SEPARATOR . 'system',
            $vendorDir . DIRECTORY_SEPARATOR . 'controller',
            $vendorDir . DIRECTORY_SEPARATOR . 'model',
        ];

        $unusedDeferred = [];
        foreach ($subDirs as $subDir) {
            if (
                count($files) >= self::MAX_MANIFEST_FILES
                || $totalVisited >= self::MAX_SCAN_VISITED_ENTRIES
                || microtime(true) >= $deadline
            ) {
                break;
            }
            if (@is_link($subDir) || !@is_dir($subDir) || !@is_readable($subDir)) {
                continue;
            }
            $this->scanDirectory(
                $subDir,
                $realRoot,
                $realAdmin,
                $rootPrefix,
                $adminPrefix,
                $files,
                $seen,
                $totalVisited,
                $deadline,
                true,
                false,
                $unusedDeferred
            );
        }
    }

    /**
     * Hashes curated security-critical core files using canonical paths (normalizing custom admin folders).
     *
     * @param array<int, array<string, mixed>> $files
     * @param array<string, bool> $seen
     */
    private function collectCoreSecurityFiles(array &$files, array &$seen, string $ocVersion): void
    {
        foreach (self::CORE_SECURITY_FILES as $canonicalRel) {
            if (strncmp($canonicalRel, 'admin/', 6) === 0) {
                $fullPath = $this->ctx->dirAdmin . substr($canonicalRel, 6);
            } elseif (strncmp($canonicalRel, 'catalog/', 8) === 0) {
                $fullPath = $this->ctx->dirCatalog . substr($canonicalRel, 8);
            } elseif (strncmp($canonicalRel, 'system/', 7) === 0) {
                $fullPath = $this->ctx->dirSystem . substr($canonicalRel, 7);
            } else {
                $fullPath = $this->ctx->dirRoot . $canonicalRel;
            }

            if (@is_link($fullPath) || !@is_file($fullPath) || !@is_readable($fullPath)) {
                continue;
            }

            $sha256 = @hash_file('sha256', $fullPath);
            if (!is_string($sha256) || strlen($sha256) !== 64) {
                continue;
            }

            $seen[$canonicalRel] = true;
            $files[] = [
                'path'    => $canonicalRel,
                'sha256'  => $sha256,
                'version' => substr($ocVersion, 0, 64),
            ];
        }
    }

    /**
     * Scans a single allowlisted extension directory for PHP, XML, and OC 4 install.json hashes,
     * bounded by per-directory and total visited-entry caps and a wall-clock deadline.
     *
     * @param array<int, array<string, mixed>> $files
     * @param array<string, bool> $seen
     * @param array<string, array{real: string, ext: string, base: string}> $deferredBundled
     */
    private function scanDirectory(
        string $dir,
        string $realRoot,
        ?string $realAdmin,
        string $rootPrefix,
        ?string $adminPrefix,
        array &$files,
        array &$seen,
        int &$totalVisited,
        float $deadline,
        bool $skipOc4ExcludedSubdirs,
        bool $deferBundled,
        array &$deferredBundled
    ): void {
        if ($totalVisited >= self::MAX_SCAN_VISITED_ENTRIES || microtime(true) >= $deadline) {
            return;
        }

        $dirVisited = 0;
        try {
            $it = new \RecursiveIteratorIterator(
                new \RecursiveCallbackFilterIterator(
                    new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
                    static function (\SplFileInfo $current) use ($skipOc4ExcludedSubdirs): bool {
                        // Never follow symlinks (prevents escaping store root or symlink loops)
                        if ($current->isLink()) {
                            return false;
                        }
                        if ($current->isDir()) {
                            $name = strtolower($current->getFilename());
                            if (isset(self::SKIPPED_DIRS[$name])) {
                                return false;
                            }
                            if ($skipOc4ExcludedSubdirs && isset(self::OC4_EXCLUDED_SUBDIRS[$name])) {
                                return false;
                            }
                            if (strpos($name, 'ocaudit') !== false) {
                                return false;
                            }
                        }
                        return true;
                    }
                ),
                \RecursiveIteratorIterator::LEAVES_ONLY,
                \RecursiveIteratorIterator::CATCH_GET_CHILD
            );

            foreach ($it as $fileInfo) {
                if (
                    count($files) >= self::MAX_MANIFEST_FILES
                    || $dirVisited >= self::MAX_DIR_VISITED_ENTRIES
                    || $totalVisited >= self::MAX_SCAN_VISITED_ENTRIES
                ) {
                    break;
                }
                $dirVisited++;
                $totalVisited++;
                if (($dirVisited & 63) === 0 && microtime(true) >= $deadline) {
                    break;
                }

                if (!$fileInfo instanceof \SplFileInfo || $fileInfo->isLink() || !$fileInfo->isFile()) {
                    continue;
                }

                $ext = strtolower($fileInfo->getExtension());
                $base = strtolower($fileInfo->getFilename());
                if ($ext !== 'php' && $ext !== 'xml' && $base !== 'install.json') {
                    continue;
                }
                // Never inspect config/secret files or OCAudit's own files
                if (
                    strpos($base, 'config.php') === 0
                    || strpos($base, '.env') === 0
                    || strpos($base, 'ocaudit') !== false
                ) {
                    continue;
                }

                $realFile = $fileInfo->getRealPath();
                if ($realFile === false || !@is_readable($realFile)) {
                    continue;
                }

                $relPath = $this->buildCanonicalRelativePath($realFile, $realRoot, $realAdmin, $rootPrefix, $adminPrefix);
                if ($relPath === null || isset($seen[$relPath])) {
                    continue;
                }

                if ($deferBundled && $this->isBundledLegacyExtensionPath($relPath)) {
                    if (count($deferredBundled) < self::MAX_MANIFEST_FILES && !isset($deferredBundled[$relPath])) {
                        $deferredBundled[$relPath] = [
                            'real' => $realFile,
                            'ext'  => $ext,
                            'base' => $base,
                        ];
                    }
                    continue;
                }

                $this->appendHashedFile($relPath, $realFile, $ext, $base, $files, $seen);
            }
        } catch (\Throwable $e) {
            // Skip unreadable directories safely
        }
    }

    /**
     * Resolves a canonical relative path (normalizing custom admin folders to "admin/...")
     * using OS-aware root/admin containment and enforcing ManifestFileSchema path constraints.
     */
    private function buildCanonicalRelativePath(
        string $realFile,
        string $realRoot,
        ?string $realAdmin,
        string $rootPrefix,
        ?string $adminPrefix
    ): ?string {
        $inAdmin = $realAdmin !== null && EnvironmentContext::isPathWithin($realFile, $realAdmin);
        $inRoot = EnvironmentContext::isPathWithin($realFile, $realRoot);
        if (!$inAdmin && !$inRoot) {
            return null;
        }

        // Privacy & cross-store matching: normalize any custom renamed admin folder to canonical "admin/..."
        if ($inAdmin && $adminPrefix !== null) {
            $relPath = 'admin/' . ltrim(str_replace('\\', '/', substr($realFile, strlen($adminPrefix))), '/');
        } else {
            $relPath = ltrim(str_replace('\\', '/', substr($realFile, strlen($rootPrefix))), '/');
        }

        // Exclude any nested OCAudit path (e.g. OC 4 extension/ocaudit/install.json)
        if (stripos($relPath, 'ocaudit') !== false) {
            return null;
        }

        // Enforce server ManifestFileSchema constraints (minLength 3, maxLength 255, no "..", safe chars)
        $relLen = strlen($relPath);
        if (
            $relLen < 3
            || $relLen > 255
            || strpos($relPath, '..') !== false
            || preg_match('/^[a-zA-Z0-9_.\/-]+\z/', $relPath) !== 1
        ) {
            return null;
        }

        return $relPath;
    }

    /**
     * Checks whether a canonical OC 1.5–3.0 extension path belongs to a bundled OpenCart core extension.
     */
    private function isBundledLegacyExtensionPath(string $relPath): bool
    {
        if (preg_match('#^(?:catalog|admin)/(?:controller|model)/extension/([a-z0-9_]+)/([a-z0-9_]+)(?:\.php|/|\z)#i', $relPath, $m) === 1) {
            $type = strtolower($m[1]);
            $code = strtolower($m[2]);
            return isset(self::BUNDLED_LEGACY_EXTENSIONS[$type][$code]);
        }

        if (preg_match('#^(?:catalog|admin)/(?:controller|model)/(module|payment|shipping|feed|total|captcha)/([a-z0-9_]+)(?:\.php|/|\z)#i', $relPath, $m) === 1) {
            $type = strtolower($m[1]);
            $code = strtolower($m[2]);
            return isset(self::BUNDLED_LEGACY_EXTENSIONS[$type][$code]);
        }

        return false;
    }

    /**
     * Computes SHA-256 and extracts generic version metadata for a validated file entry.
     *
     * @param array<int, array<string, mixed>> $files
     * @param array<string, bool> $seen
     */
    private function appendHashedFile(
        string $relPath,
        string $realFile,
        string $ext,
        string $base,
        array &$files,
        array &$seen
    ): void {
        if (isset($seen[$relPath]) || count($files) >= self::MAX_MANIFEST_FILES) {
            return;
        }

        $sha256 = @hash_file('sha256', $realFile);
        if (!is_string($sha256) || strlen($sha256) !== 64) {
            return;
        }

        $seen[$relPath] = true;
        $files[] = [
            'path'    => $relPath,
            'sha256'  => $sha256,
            'version' => $this->extractGenericVersion($realFile, $ext, $base),
        ];
    }

    /**
     * Extracts common version declarations from extension headers without transmitting any code.
     */
    private function extractGenericVersion(string $filePath, string $ext, string $base): ?string
    {
        $head = @file_get_contents($filePath, false, null, 0, self::VERSION_READ_BYTES);
        if (!is_string($head) || $head === '') {
            return null;
        }

        if ($base === 'install.json') {
            $decoded = json_decode($head, true);
            if (is_array($decoded) && isset($decoded['version']) && is_string($decoded['version'])) {
                $ver = trim($decoded['version']);
                return $ver !== '' ? substr($ver, 0, 64) : null;
            }
            return null;
        }

        if ($ext === 'xml') {
            if (
                preg_match('/<version>\s*(?:<!\[CDATA\[\s*([0-9][0-9a-zA-Z._-]{0,30})\s*\]\]>|([0-9][0-9a-zA-Z._-]{0,30}))\s*<\/version>/i', $head, $m) === 1
            ) {
                $ver = trim($m[1] !== '' ? $m[1] : ($m[2] ?? ''));
                return $ver !== '' ? substr($ver, 0, 64) : null;
            }
            return null;
        }

        // Bounded suffixes ({0,32}) avoid excessive backtracking on malformed comment headers
        $patterns = [
            '/@version\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-._a-zA-Z0-9]{0,32})?)/i',
            '/(?:const\s+VERSION|\$version|\$_version)\s*=\s*[\'"]v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-._a-zA-Z0-9]{0,32})?)[\'"]/i',
        ];

        foreach ($patterns as $regex) {
            if (preg_match($regex, $head, $m) === 1 && isset($m[1])) {
                $ver = trim($m[1]);
                return $ver !== '' ? substr($ver, 0, 64) : null;
            }
        }

        return null;
    }
}
