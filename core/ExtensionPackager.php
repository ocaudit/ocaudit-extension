<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Discovers packable OpenCart extensions (installed + on-disk + OCMOD + VQMod)
 * and packages either all, custom-only, or user-selected extensions into a privacy-sanitized ZIP
 * for deep AI source code auditing via POST /v1/source-scans/upload.
 *
 * Privacy & Security Guarantees:
 * - Strictly excludes config.php*, admin/config.php, .env*, *.sql, *.bak, logs, backups, DIR_STORAGE,
 *   .git/.svn/.hg, vendor/, node_modules/, binary media, and any symlink or path escaping store root.
 * - Normalizes any custom renamed admin directory to canonical "admin/" inside the archive.
 * - Excludes OCAudit's own files (ocaudit) across OC 1.5, 2.3, 3.0, and 4.x.
 */
final class ExtensionPackager
{
    public const MAX_ARCHIVE_BYTES = 145 * 1024 * 1024; // 145 MiB (API limit is 150 MiB)
    public const MAX_UNCOMPRESSED_BYTES = 300 * 1024 * 1024; // 300 MiB
    public const MAX_SINGLE_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB per source file
    public const MAX_FILES = 10000;
    private const MAX_DIR_SCAN_ENTRIES = 25000;
    private const STALE_TEMP_ZIP_TTL_SECONDS = 3600;

    /**
     * Strict allowlist of auditable source/text extensions (implicitly excludes all binary media,
     * fonts, PDFs, archives, SQL dumps, and key/certificate files).
     *
     * @var array<string, bool>
     */
    private const ALLOWED_EXTENSIONS = [
        'php'      => true,
        'phtml'    => true,
        'inc'      => true,
        'twig'     => true,
        'tpl'      => true,
        'xml'      => true,
        'js'       => true,
        'mjs'      => true,
        'json'     => true,
        'html'     => true,
        'htm'      => true,
        'htaccess' => true,
        'txt'      => true,
        'md'       => true,
    ];

    /** @var array<string, bool> */
    private const BLOCKED_FILENAMES = [
        'config.php'           => true,
        '.env'                 => true,
        '.env.local'           => true,
        '.env.production'      => true,
        '.htpasswd'            => true,
        '.npmrc'               => true,
        '.netrc'               => true,
        '.pgpass'              => true,
        '.pypirc'              => true,
        'php.ini'              => true,
        '.user.ini'            => true,
        'id_rsa'               => true,
        'id_ed25519'           => true,
        'auth.json'            => true,
        'credentials.json'     => true,
        'service-account.json' => true,
        'secrets.json'         => true,
        'error_log.txt'        => true,
        'debug_log.txt'        => true,
    ];

    /** @var array<string, bool> */
    private const BLOCKED_DIRS = [
        '.git'          => true,
        '.svn'          => true,
        '.hg'           => true,
        '.idea'         => true,
        '.vscode'       => true,
        'node_modules'  => true,
        'vendor'        => true,
        '__pycache__'   => true,
        'cache'         => true,
        'log'           => true,
        'logs'          => true,
        'backup'        => true,
        'backups'       => true,
    ];

    private const MAX_PREVIEW_FILES_PER_TARGET = 40;
    private const REDACTED_TOKEN = '[REDACTED_BY_OCAUDIT]';

    /** @var array<string, bool> */
    private const CORE_SYSTEM_LIBRARIES = [
        'cache' => true, 'cart' => true, 'config' => true, 'db' => true, 'document' => true,
        'encryption' => true, 'googleshopping' => true, 'image' => true, 'language' => true,
        'log' => true, 'mail' => true, 'openbay' => true, 'pagination' => true, 'request' => true,
        'response' => true, 'session' => true, 'squareup' => true, 'template' => true, 'url' => true,
    ];

    /** @var array<string, array<string, bool>> */
    private const BUNDLED_EXTENSIONS = [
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
     * Subdirectories under system/ treated as runtime storage on OpenCart 1.5 (where dir_storage === DIR_SYSTEM).
     * Blocking only these preserves custom third-party libraries under system/library/<code> on OC 1.5.
     *
     * @var array<string, bool>
     */
    private const OC15_SYSTEM_STORAGE_SUBDIRS = [
        'cache'        => true,
        'logs'         => true,
        'log'          => true,
        'download'     => true,
        'upload'       => true,
        'session'      => true,
        'backup'       => true,
        'backups'      => true,
        'modification' => true,
    ];

    /** @var array<string, bool> */
    private static $shutdownCleanupPaths = [];
    /** @var bool */
    private static $shutdownHandlerRegistered = false;

    /** @var EnvironmentContext */
    private $ctx;
    /** @var string|null */
    private $realRoot;
    /** @var string|null */
    private $realAdmin;
    /** @var string|null */
    private $realSystem;
    /** @var string|null */
    private $realStorage;
    /** @var array<string, array<int, string>> */
    private $controllerCodesCache = [];

    public function __construct(EnvironmentContext $ctx)
    {
        $this->ctx = $ctx;
        $this->realRoot = self::resolveRealDir($ctx->dirRoot);
        $this->realAdmin = self::resolveRealDir($ctx->dirAdmin);
        $this->realSystem = self::resolveRealDir($ctx->dirSystem);
        $this->realStorage = self::resolveRealDir($ctx->dirStorage);
    }

    /**
     * Deletes a temporary source-scan ZIP and removes it from the fatal-shutdown cleanup registry.
     */
    public static function cleanupTempZip(string $zipPath): void
    {
        if ($zipPath === '') {
            return;
        }
        unset(self::$shutdownCleanupPaths[$zipPath]);
        if (!@is_link($zipPath) && @is_file($zipPath)) {
            @unlink($zipPath);
        }
    }

    /**
     * Lists every selectable extension target with file counts, sizes, and bundled vs custom classification.
     *
     * @return array<string, mixed>
     */
    public function listPackableTargets(): array
    {
        $targets = $this->discoverTargetsInternal();

        $publicItems = [];
        $totalFiles = 0;
        $totalBytes = 0;
        $customCount = 0;
        $customFiles = 0;
        $customBytes = 0;

        foreach ($targets as $t) {
            if ($t['files_count'] <= 0) {
                continue;
            }
            $totalFiles += $t['files_count'];
            $totalBytes += $t['size_bytes'];
            if (!$t['is_bundled']) {
                $customCount++;
                $customFiles += $t['files_count'];
                $customBytes += $t['size_bytes'];
            }

            $previewPaths = [];
            foreach ($t['files'] as $fEntry) {
                if (count($previewPaths) >= self::MAX_PREVIEW_FILES_PER_TARGET) {
                    break;
                }
                if (isset($fEntry['zip_path']) && is_string($fEntry['zip_path'])) {
                    $previewPaths[] = $fEntry['zip_path'];
                }
            }
            foreach ($t['virtual_files'] as $vEntry) {
                if (count($previewPaths) >= self::MAX_PREVIEW_FILES_PER_TARGET) {
                    break;
                }
                if (isset($vEntry['zip_path']) && is_string($vEntry['zip_path'])) {
                    $previewPaths[] = $vEntry['zip_path'];
                }
            }

            $publicItems[] = [
                'id'            => $t['id'],
                'name'          => $t['name'],
                'type'          => $t['type'],
                'code'          => $t['code'],
                'version'       => $t['version'],
                'author'        => $t['author'],
                'is_bundled'    => $t['is_bundled'],
                'files_count'   => $t['files_count'],
                'size_bytes'    => $t['size_bytes'],
                'files_preview' => $previewPaths,
            ];
        }

        // Sort custom extensions first, then OCMOD/VQMod, then alphabetical by type & name
        usort($publicItems, static function (array $a, array $b): int {
            if ($a['is_bundled'] !== $b['is_bundled']) {
                return $a['is_bundled'] ? 1 : -1;
            }
            $cmpType = strcmp((string) $a['type'], (string) $b['type']);
            if ($cmpType !== 0) {
                return $cmpType;
            }
            return strcasecmp((string) $a['name'], (string) $b['name']);
        });

        return [
            'zip_supported'          => class_exists(\ZipArchive::class),
            'max_size_bytes'         => self::MAX_ARCHIVE_BYTES,
            'max_uncompressed_bytes' => self::MAX_UNCOMPRESSED_BYTES,
            'max_files'              => self::MAX_FILES,
            'items'                  => $publicItems,
            'totals'                 => [
                'total_extensions'  => count($publicItems),
                'custom_extensions' => $customCount,
                'bundled_extensions' => count($publicItems) - $customCount,
                'total_files'       => $totalFiles,
                'total_bytes'       => $totalBytes,
                'custom_files'      => $customFiles,
                'custom_bytes'      => $customBytes,
            ],
        ];
    }

    /**
     * Packages extensions into a temporary ZIP inside storage/cache/.
     * Caller MUST delete the returned zip_path in a finally block after upload.
     *
     * @param string $mode 'all' | 'custom' | 'selected'
     * @param array<int, string> $selectedIds
     * @return array{
     *   zip_path: string,
     *   filename: string,
     *   extension_name: string,
     *   files_count: int,
     *   extensions_count: int,
     *   size_bytes: int
     * }
     */
    public function packageToTempZip(string $mode, array $selectedIds = []): array
    {
        if (!class_exists(\ZipArchive::class)) {
            throw new \RuntimeException('PHP ZipArchive extension (ext-zip) is not enabled on this server.');
        }

        if (!in_array($mode, ['all', 'custom', 'selected'], true)) {
            throw new \RuntimeException('Invalid packaging scope. Expected all, custom, or selected.');
        }

        $allTargets = $this->discoverTargetsInternal();
        $selectedLookup = [];
        foreach ($selectedIds as $id) {
            if (!is_scalar($id)) {
                continue;
            }
            $trim = trim((string) $id);
            if ($trim !== '') {
                $selectedLookup[$trim] = true;
            }
        }

        $chosen = [];
        foreach ($allTargets as $t) {
            if ($t['files_count'] <= 0) {
                continue;
            }
            if ($mode === 'all') {
                $chosen[] = $t;
            } elseif ($mode === 'custom') {
                if (!$t['is_bundled']) {
                    $chosen[] = $t;
                }
            } elseif ($mode === 'selected') {
                if (isset($selectedLookup[$t['id']])) {
                    $chosen[] = $t;
                }
            }
        }

        if ($chosen === []) {
            throw new \RuntimeException(
                $mode === 'custom'
                    ? 'No custom/third-party extensions found to package. Try "All Extensions" or select specific items.'
                    : 'No auditable extension files matched your selection.'
            );
        }

        $cacheDir = $this->ctx->getCacheDirectory();
        if (!@is_dir($cacheDir) || !@is_writable($cacheDir)) {
            throw new \RuntimeException('OpenCart storage/cache/ directory is not writable for temporary ZIP packaging.');
        }

        // Sweep stale orphaned temp archives (>1 hour old) left behind by prior crashes/fatals
        $this->sweepStaleTempZips($cacheDir);

        // Fetch DB OCMOD XML blobs lazily ONLY for selected OCMOD targets
        $this->hydrateSelectedOcmodXml($chosen);

        $zip = new \ZipArchive();
        $zipPath = '';
        $opened = false;
        for ($attempt = 0; $attempt < 5; $attempt++) {
            $token = self::generateRandomHex(16);
            $candidate = rtrim($cacheDir, '/\\') . '/ocaudit_src_' . $token . '.zip';
            $openResult = $zip->open($candidate, \ZipArchive::CREATE | \ZipArchive::EXCL);
            if ($openResult === true) {
                $zipPath = $candidate;
                $opened = true;
                self::registerTempZipCleanup($zipPath);
                break;
            }
            if ($openResult !== \ZipArchive::ER_EXISTS) {
                break;
            }
        }
        if (!$opened) {
            throw new \RuntimeException('Unable to create temporary ZIP archive in storage/cache/.');
        }

        $addedPaths = [];
        $filesCount = 0;
        $uncompressedTotal = 0;
        $redactedFilesCount = 0;
        $skippedSecretFilesCount = 0;
        $manifestExtensions = [];
        $closed = false;

        try {
            foreach ($chosen as $target) {
                $targetFilesAdded = 0;

                // 1. Real files on disk (pre-validated by validateDiskFile + client-side secret inspection/redaction)
                foreach ($target['files'] as $entry) {
                    $zipEntry = 'upload/' . ltrim($entry['zip_path'], '/');
                    if (isset($addedPaths[$zipEntry])) {
                        continue;
                    }
                    if ($filesCount >= self::MAX_FILES) {
                        throw new \RuntimeException(
                            'Selected extensions exceed the ' . self::MAX_FILES . ' files packaging safety limit. Please select fewer extensions.'
                        );
                    }
                    $rawContent = @file_get_contents($entry['abs_path']);
                    if (!is_string($rawContent)) {
                        continue;
                    }
                    $inspected = self::inspectAndRedactContent($rawContent, $entry['zip_path']);
                    if (!empty($inspected['skip'])) {
                        $skippedSecretFilesCount++;
                        continue;
                    }
                    $sanitizedContent = (string) $inspected['content'];
                    if ((int) $inspected['redactions'] > 0) {
                        $redactedFilesCount++;
                    }
                    $size = strlen($sanitizedContent);
                    if ($size <= 0 || $size > self::MAX_SINGLE_FILE_BYTES) {
                        continue;
                    }
                    if ($uncompressedTotal + $size > self::MAX_UNCOMPRESSED_BYTES) {
                        throw new \RuntimeException(
                            'Selected extensions exceed the 300 MiB uncompressed packaging safety limit. Please select fewer extensions.'
                        );
                    }
                    if (!$zip->addFromString($zipEntry, $sanitizedContent)) {
                        throw new \RuntimeException('Failed to add source file to temporary ZIP archive: ' . $zipEntry);
                    }
                    $addedPaths[$zipEntry] = true;
                    $filesCount++;
                    $targetFilesAdded++;
                    $uncompressedTotal += $size;
                }

                // 2. Virtual entries (e.g. OCMOD XML stored in database, also sanitized for hardcoded secrets)
                foreach ($target['virtual_files'] as $vEntry) {
                    $zipEntry = ltrim(str_replace('\\', '/', (string) $vEntry['zip_path']), '/');
                    if (
                        !$this->hasSafeZipSegments($zipEntry)
                        || isset($addedPaths[$zipEntry])
                    ) {
                        continue;
                    }
                    if (!isset($vEntry['content']) || !is_string($vEntry['content'])) {
                        continue;
                    }
                    $rawContent = $vEntry['content'];
                    if (trim($rawContent) === '') {
                        continue;
                    }
                    $inspected = self::inspectAndRedactContent($rawContent, $zipEntry);
                    if (!empty($inspected['skip'])) {
                        $skippedSecretFilesCount++;
                        continue;
                    }
                    $content = (string) $inspected['content'];
                    if ((int) $inspected['redactions'] > 0) {
                        $redactedFilesCount++;
                    }
                    $size = strlen($content);
                    if ($size <= 0 || $size > self::MAX_SINGLE_FILE_BYTES) {
                        continue;
                    }
                    if ($filesCount >= self::MAX_FILES) {
                        throw new \RuntimeException(
                            'Selected extensions exceed the ' . self::MAX_FILES . ' files packaging safety limit. Please select fewer extensions.'
                        );
                    }
                    if ($uncompressedTotal + $size > self::MAX_UNCOMPRESSED_BYTES) {
                        throw new \RuntimeException('Selected extensions exceed the 300 MiB packaging safety limit.');
                    }
                    if (!$zip->addFromString($zipEntry, $content)) {
                        throw new \RuntimeException('Failed to add virtual file to temporary ZIP archive: ' . $zipEntry);
                    }
                    $addedPaths[$zipEntry] = true;
                    $filesCount++;
                    $targetFilesAdded++;
                    $uncompressedTotal += $size;
                }

                if ($targetFilesAdded > 0) {
                    $manifestExtensions[] = [
                        'id'         => $target['id'],
                        'name'       => $target['name'],
                        'type'       => $target['type'],
                        'code'       => $target['code'],
                        'is_bundled' => $target['is_bundled'],
                    ];
                }
            }

            if ($filesCount === 0) {
                throw new \RuntimeException('Archive contained 0 auditable source files.');
            }

            // Include lightweight metadata manifest for scanner context (UTF-8-resilient for legacy OC 1.5/2.x names)
            $metaJson = EnvironmentContext::encodeJson([
                'packaged_by'                => 'OCAudit/' . EnvironmentContext::PLUGIN_VERSION,
                'packaged_at'                => gmdate('c'),
                'opencart_version'           => $this->ctx->opencartVersion,
                'php_version'                => $this->ctx->phpVersion,
                'mode'                       => $mode,
                'extensions_count'           => count($manifestExtensions),
                'files_count'                => $filesCount,
                'redacted_files_count'       => $redactedFilesCount,
                'skipped_secret_files_count' => $skippedSecretFilesCount,
                'extensions'                 => $manifestExtensions,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            if (!is_string($metaJson) || !$zip->addFromString('ocaudit-package-manifest.json', $metaJson)) {
                throw new \RuntimeException('Failed to write package manifest into temporary ZIP archive.');
            }

            if ($zip->close() !== true) {
                throw new \RuntimeException('Failed to finalize temporary ZIP archive (disk full or permission error).');
            }
            $closed = true;
            @chmod($zipPath, 0600);
        } catch (\Throwable $e) {
            if (!$closed) {
                @$zip->close();
            }
            self::cleanupTempZip($zipPath);
            throw $e;
        }

        clearstatcache(true, $zipPath);
        $rawFinalSize = @is_file($zipPath) ? @filesize($zipPath) : false;
        $finalSize = is_int($rawFinalSize) ? $rawFinalSize : 0;
        if ($finalSize <= 0) {
            self::cleanupTempZip($zipPath);
            throw new \RuntimeException('Failed to finalize temporary ZIP archive.');
        }
        if ($finalSize > self::MAX_ARCHIVE_BYTES) {
            self::cleanupTempZip($zipPath);
            $maxMiB = (int) round(self::MAX_ARCHIVE_BYTES / (1024 * 1024));
            throw new \RuntimeException("Packaged ZIP size exceeds the {$maxMiB} MiB upload limit. Select fewer extensions.");
        }

        // Build readable label & archive filename (alphanumeric/hyphen/underscore only so ".." can never appear)
        $extCount = count($manifestExtensions);
        if ($extCount === 1) {
            $single = $manifestExtensions[0];
            $slug = preg_replace('/[^a-zA-Z0-9_-]+/', '_', $single['type'] . '_' . $single['code']) ?: 'extension';
            $trimmedSlug = trim($slug, '_-');
            if ($trimmedSlug === '') {
                $trimmedSlug = 'extension';
            }
            $filename = substr($trimmedSlug, 0, 80) . '.ocmod.zip';
            $extensionName = (string) $single['name'];
        } elseif ($mode === 'custom') {
            $filename = 'custom-extensions-' . $extCount . '.ocmod.zip';
            $extensionName = 'All Custom Extensions (' . $extCount . ')';
        } elseif ($mode === 'all') {
            $filename = 'all-extensions-' . $extCount . '.ocmod.zip';
            $extensionName = 'All Store Extensions (' . $extCount . ')';
        } else {
            $names = array_slice(array_map(static function (array $t): string {
                return (string) $t['code'];
            }, $manifestExtensions), 0, 3);
            $suffix = $extCount > 3 ? ' +' . ($extCount - 3) . ' more' : '';
            $filename = 'selected-extensions-' . $extCount . '.ocmod.zip';
            $extensionName = 'Selected (' . $extCount . '): ' . implode(', ', $names) . $suffix;
        }

        return [
            'zip_path'         => $zipPath,
            'filename'         => $filename,
            'extension_name'   => self::truncateUtf8($extensionName, 120),
            'files_count'      => $filesCount,
            'extensions_count' => $extCount,
            'size_bytes'       => $finalSize,
        ];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function discoverTargetsInternal(): array
    {
        $prefix = $this->ctx->dbPrefix;
        $targetsById = [];
        $oc4VendorsAdded = [];

        // 1. OpenCart 4.x extension_install packages
        if (
            $this->ctx->columnExists('extension_install', 'name')
            && $this->ctx->columnExists('extension_install', 'code')
        ) {
            $hasVersion = $this->ctx->columnExists('extension_install', 'version');
            $hasAuthor = $this->ctx->columnExists('extension_install', 'author');
            $verExpr = $hasVersion ? '`version`' : "'' AS `version`";
            $authorExpr = $hasAuthor ? '`author`' : "'' AS `author`";
            $escapedInstallTable = str_replace('`', '``', $prefix . 'extension_install');

            try {
                $rows = $this->ctx->query(
                    "SELECT `name`, `code`, {$verExpr}, {$authorExpr} FROM `{$escapedInstallTable}` ORDER BY `name`"
                );
                foreach ($rows as $row) {
                    $code = trim((string) ($row['code'] ?? ''));
                    $lowerCode = strtolower($code);
                    if (
                        $lowerCode === 'ocmod'
                        || !$this->isSafePathSegment($code)
                        || $this->isSelfExtension($code)
                    ) {
                        continue;
                    }
                    $vendorDir = $this->ctx->dirRoot . 'extension/' . $code;
                    if (!@is_dir($vendorDir) || @is_link($vendorDir)) {
                        continue;
                    }
                    $files = $this->collectDirectoryFiles($vendorDir, 'extension/' . $code);
                    $id = 'oc4:' . $code;
                    $oc4VendorsAdded[$lowerCode] = true;
                    $rawVer = trim((string) ($row['version'] ?? ''));
                    $name = trim((string) ($row['name'] ?? ''));
                    $targetsById[$id] = $this->buildTargetRecord(
                        $id,
                        $name !== '' ? $name : $code,
                        'package',
                        $code,
                        $rawVer !== '' ? $rawVer : null,
                        trim((string) ($row['author'] ?? '')),
                        $lowerCode === 'opencart',
                        $files,
                        []
                    );
                }
            } catch (\Throwable $e) {
                // Ignore
            }
        }

        // 2. Installed extensions in oc_extension
        $knownCodesByType = [];
        if (
            $this->ctx->tableExists('extension')
            && $this->ctx->columnExists('extension', 'type')
            && $this->ctx->columnExists('extension', 'code')
        ) {
            $hasVendorCol = $this->ctx->columnExists('extension', 'extension');
            $escapedExtTable = str_replace('`', '``', $prefix . 'extension');
            try {
                $sql = $hasVendorCol
                    ? "SELECT `extension`, `type`, `code` FROM `{$escapedExtTable}` ORDER BY `type`, `code`"
                    : "SELECT `type`, `code` FROM `{$escapedExtTable}` ORDER BY `type`, `code`";
                $rows = $this->ctx->query($sql);

                // Pre-index all known codes per type for sibling-prefix template filtering
                foreach ($rows as $row) {
                    $rType = trim((string) ($row['type'] ?? ''));
                    $rCode = trim((string) ($row['code'] ?? ''));
                    if ($rType === '') {
                        $rType = 'module';
                    }
                    if ($rCode !== '' && $this->isSafePathSegment($rCode) && $this->isSafePathSegment($rType)) {
                        $knownCodesByType[strtolower($rType)][strtolower($rCode)] = $rCode;
                    }
                }

                // Track OC 4 vendors seen in oc_extension separately so multiple extensions under the same
                // FTP-installed vendor are all kept here while still deduplicating against oc4:<vendor> in step 3.
                $oc4DbVendors = [];
                foreach ($rows as $row) {
                    $vendor = $hasVendorCol ? trim((string) ($row['extension'] ?? '')) : '';
                    $type = trim((string) ($row['type'] ?? ''));
                    $code = trim((string) ($row['code'] ?? ''));
                    if ($type === '') {
                        $type = 'module';
                    }
                    if (
                        !$this->isSafePathSegment($code)
                        || !$this->isSafePathSegment($type)
                        || ($vendor !== '' && !$this->isSafePathSegment($vendor))
                        || ($vendor !== '' && strtolower($vendor) === 'ocmod')
                        || $this->isSelfExtension($code)
                        || ($vendor !== '' && $this->isSelfExtension($vendor))
                    ) {
                        continue;
                    }
                    if ($vendor !== '' && isset($oc4VendorsAdded[strtolower($vendor)])) {
                        continue;
                    }

                    $id = ($vendor !== '' ? $vendor . ':' : 'ext:') . $type . ':' . $code;
                    if (isset($targetsById[$id])) {
                        continue;
                    }

                    $extraTypeCodes = isset($knownCodesByType[strtolower($type)])
                        ? array_values($knownCodesByType[strtolower($type)])
                        : [];
                    $files = $this->collectExtensionFiles($type, $code, $vendor !== '' ? $vendor : null, $extraTypeCodes);
                    if ($vendor !== '' && $files !== []) {
                        $oc4DbVendors[strtolower($vendor)] = true;
                    }
                    $isBundled = $this->isBundledExtension($type, $code, $vendor !== '' ? $vendor : null);
                    $targetsById[$id] = $this->buildTargetRecord(
                        $id,
                        $this->formatExtensionTitle($code, $vendor !== '' ? $vendor : null),
                        $type,
                        $code,
                        null,
                        '',
                        $isBundled,
                        $files,
                        []
                    );
                }

                foreach ($oc4DbVendors as $lowerVendor => $_) {
                    $oc4VendorsAdded[$lowerVendor] = true;
                }
            } catch (\Throwable $e) {
                // Ignore
            }
        }

        // 3. Also scan on-disk extension directories (catches uploaded but disabled/uninstalled 3rd-party extensions)
        $this->discoverDiskExtensions($targetsById, $oc4VendorsAdded, $knownCodesByType);

        // 4. OCMOD modifications stored in oc_modification (OC 2.x / 3.x / 4.1+)
        // Query OCTET_LENGTH(xml) only during discovery to avoid loading all MEDIUMTEXT blobs into RAM.
        if ($this->ctx->tableExists('modification') && $this->ctx->columnExists('modification', 'xml')) {
            $hasModId = $this->ctx->columnExists('modification', 'modification_id');
            $hasName = $this->ctx->columnExists('modification', 'name');
            $hasCode = $this->ctx->columnExists('modification', 'code');
            $hasAuthor = $this->ctx->columnExists('modification', 'author');
            $hasVersion = $this->ctx->columnExists('modification', 'version');

            $idExpr = $hasModId ? '`modification_id`' : "'' AS `modification_id`";
            $nameExpr = $hasName ? '`name`' : "'' AS `name`";
            $codeExpr = $hasCode ? '`code`' : "'' AS `code`";
            $authorExpr = $hasAuthor ? '`author`' : "'' AS `author`";
            $versionExpr = $hasVersion ? '`version`' : "'' AS `version`";
            $orderExpr = $hasName ? ' ORDER BY `name`' : '';
            $escapedModTable = str_replace('`', '``', $prefix . 'modification');

            try {
                $mods = $this->ctx->query(
                    "SELECT {$idExpr}, {$nameExpr}, {$codeExpr}, {$authorExpr}, {$versionExpr}, OCTET_LENGTH(`xml`) AS `xml_bytes` FROM `{$escapedModTable}`{$orderExpr}"
                );
                foreach ($mods as $mod) {
                    $modId = trim((string) ($mod['modification_id'] ?? ''));
                    $code = trim((string) ($mod['code'] ?? ''));
                    $modName = trim((string) ($mod['name'] ?? ''));
                    $inlineXml = isset($mod['xml']) && is_string($mod['xml']) ? $mod['xml'] : null;
                    if (isset($mod['xml_bytes']) && is_numeric($mod['xml_bytes'])) {
                        $xmlBytes = (int) $mod['xml_bytes'];
                    } elseif ($inlineXml !== null) {
                        $xmlBytes = trim($inlineXml) !== '' ? strlen($inlineXml) : 0;
                    } else {
                        $xmlBytes = 0;
                    }
                    if ($xmlBytes <= 0 || $xmlBytes > self::MAX_SINGLE_FILE_BYTES) {
                        continue;
                    }
                    $safeCode = preg_replace('/[^a-zA-Z0-9_-]+/', '_', $code !== '' ? $code : 'mod_' . $modId) ?: 'mod';
                    $safeCode = trim($safeCode, '_-');
                    if ($safeCode === '') {
                        $safeCode = 'mod';
                    }
                    $safeModId = preg_replace('/[^a-zA-Z0-9_-]+/', '', $modId) ?: '0';
                    $id = 'ocmod:' . ($modId !== '' ? $safeModId : $safeCode);
                    $rawVer = trim((string) ($mod['version'] ?? ''));
                    $targetsById[$id] = $this->buildTargetRecord(
                        $id,
                        $modName !== '' ? $modName : ('OCMOD: ' . $safeCode),
                        'ocmod',
                        $code !== '' ? $code : ('mod_' . $safeModId),
                        $rawVer !== '' ? $rawVer : null,
                        trim((string) ($mod['author'] ?? '')),
                        false,
                        [],
                        [
                            [
                                'zip_path'   => 'ocmod/' . substr($safeCode, 0, 80) . '_' . $safeModId . '.ocmod.xml',
                                'content'    => $inlineXml,
                                'size'       => $xmlBytes,
                                'ocmod_id'   => ($hasModId && $modId !== '' && ctype_digit($modId)) ? (int) $modId : null,
                                'ocmod_code' => $code,
                            ],
                        ]
                    );
                }
            } catch (\Throwable $e) {
                // Ignore
            }
        }

        // 4b. On-disk OCMOD XML files (DIR_SYSTEM/*.ocmod.xml loaded by OC 2.x / 3.x alongside oc_modification)
        $systemDir = rtrim($this->ctx->dirSystem, '/\\');
        if ($systemDir !== '' && @is_dir($systemDir) && @is_readable($systemDir)) {
            $entries = @scandir($systemDir);
            if (is_array($entries)) {
                sort($entries, SORT_STRING);
                foreach ($entries as $base) {
                    if ($base === '.' || $base === '..' || strtolower(substr($base, -10)) !== '.ocmod.xml') {
                        continue;
                    }
                    $xmlFile = $systemDir . '/' . $base;
                    $entry = $this->validateDiskFile($xmlFile, 'system/' . $base);
                    if ($entry === null) {
                        continue;
                    }
                    $meta = $this->readXmlModificationMeta($entry['abs_path']);
                    $id = 'ocmod-file:' . $base;
                    $targetsById[$id] = $this->buildTargetRecord(
                        $id,
                        $meta['name'] !== '' ? $meta['name'] : ('OCMOD: ' . $base),
                        'ocmod',
                        $base,
                        $meta['version'],
                        $meta['author'],
                        false,
                        [$entry],
                        []
                    );
                }
            }
        }

        // 5. VQMod XML files (vqmod/xml/*.xml) — use scandir() to avoid glob() issues with "[" / "]" paths
        $vqmodDir = $this->ctx->dirRoot . 'vqmod/xml';
        if (@is_dir($vqmodDir) && @is_readable($vqmodDir)) {
            $entries = @scandir($vqmodDir);
            if (is_array($entries)) {
                sort($entries, SORT_STRING);
                foreach ($entries as $base) {
                    if ($base === '.' || $base === '..' || strtolower(substr($base, -4)) !== '.xml') {
                        continue;
                    }
                    if (strtolower($base) === 'vqmod_opencart.xml') {
                        continue;
                    }
                    $xmlFile = $vqmodDir . '/' . $base;
                    $entry = $this->validateDiskFile($xmlFile, 'vqmod/xml/' . $base);
                    if ($entry === null) {
                        continue;
                    }
                    $meta = $this->readXmlModificationMeta($entry['abs_path']);
                    $id = 'vqmod:' . $base;
                    $targetsById[$id] = $this->buildTargetRecord(
                        $id,
                        'VQMod: ' . $base,
                        'vqmod',
                        $base,
                        $meta['version'],
                        $meta['author'],
                        false,
                        [$entry],
                        []
                    );
                }
            }
        }

        return array_values($targetsById);
    }

    /**
     * Finds extension files sitting on disk even when disabled/uninstalled in oc_extension:
     * - OC 1.5/2.0-2.2: catalog/controller/<type>/ and admin/controller/<type>/
     * - OC 2.3/3.x: catalog/controller/extension/<type>/ and admin/controller/extension/<type>/
     * - OC 4.x: extension/<vendor>/ directories not registered in oc_extension_install or oc_extension
     *
     * @param array<string, array<string, mixed>> $targetsById
     * @param array<string, bool> $oc4VendorsAdded
     * @param array<string, array<string, string>> $knownCodesByType
     */
    private function discoverDiskExtensions(
        array &$targetsById,
        array $oc4VendorsAdded = [],
        array $knownCodesByType = []
    ): void {
        // A. OC 4.x unpacked extension/<vendor>/ directories (skip bundled opencart, OC 4.1 ocmod cache, and self)
        $oc4ExtRoot = $this->ctx->dirRoot . 'extension/';
        if (@is_dir($oc4ExtRoot) && @is_readable($oc4ExtRoot)) {
            $vendors = @scandir($oc4ExtRoot);
            if (is_array($vendors)) {
                sort($vendors, SORT_STRING);
                foreach ($vendors as $vendor) {
                    if ($vendor === '.' || $vendor === '..') {
                        continue;
                    }
                    $lowerVendor = strtolower($vendor);
                    if (
                        $lowerVendor === 'opencart'
                        || $lowerVendor === 'ocmod'
                        || isset($oc4VendorsAdded[$lowerVendor])
                        || !$this->isSafePathSegment($vendor)
                        || $this->isSelfExtension($vendor)
                    ) {
                        continue;
                    }
                    $vendorDir = $oc4ExtRoot . $vendor;
                    if (@is_link($vendorDir) || !@is_dir($vendorDir)) {
                        continue;
                    }
                    $id = 'oc4:' . $vendor;
                    if (isset($targetsById[$id])) {
                        continue;
                    }
                    $files = $this->collectDirectoryFiles($vendorDir, 'extension/' . $vendor);
                    if ($files === []) {
                        continue;
                    }
                    $targetsById[$id] = $this->buildTargetRecord(
                        $id,
                        $this->formatExtensionTitle($vendor, null),
                        'package',
                        $vendor,
                        null,
                        '',
                        false,
                        $files,
                        []
                    );
                }
            }
        }

        // B. OC 2.3/3.x controller/extension/<type>/ directories
        $roots = [
            $this->ctx->dirCatalog . 'controller/extension/',
            $this->ctx->dirAdmin . 'controller/extension/',
        ];

        foreach ($roots as $extRoot) {
            if (!@is_dir($extRoot) || !@is_readable($extRoot)) {
                continue;
            }
            $typeDirs = @scandir($extRoot);
            if (!is_array($typeDirs)) {
                continue;
            }
            sort($typeDirs, SORT_STRING);
            foreach ($typeDirs as $type) {
                if (
                    $type === '.'
                    || $type === '..'
                    || strtolower($type) === 'extension'
                    || !$this->isSafePathSegment($type)
                    || $this->isSelfExtension($type)
                ) {
                    continue;
                }
                $typePath = $extRoot . $type;
                $extraCodes = isset($knownCodesByType[strtolower($type)])
                    ? array_values($knownCodesByType[strtolower($type)])
                    : [];
                $this->scanDiskTypeDirectory($type, $typePath, $targetsById, $extraCodes);
            }
        }

        // C. Legacy OC 1.5–2.2 controller/{module,payment,shipping,total,feed,captcha}/ directories
        $legacyTypes = ['module', 'payment', 'shipping', 'total', 'feed', 'captcha'];
        $legacyControllerRoots = [
            $this->ctx->dirCatalog . 'controller/',
            $this->ctx->dirAdmin . 'controller/',
        ];
        foreach ($legacyControllerRoots as $ctrlRoot) {
            foreach ($legacyTypes as $type) {
                $typePath = $ctrlRoot . $type;
                $extraCodes = isset($knownCodesByType[$type])
                    ? array_values($knownCodesByType[$type])
                    : [];
                $this->scanDiskTypeDirectory($type, $typePath, $targetsById, $extraCodes);
            }
        }
    }

    /**
     * Scans a single controller/<type> or controller/extension/<type> directory for custom disk extensions.
     *
     * @param array<string, array<string, mixed>> $targetsById
     * @param array<int, string> $extraTypeCodes
     */
    private function scanDiskTypeDirectory(
        string $type,
        string $typePath,
        array &$targetsById,
        array $extraTypeCodes = []
    ): void {
        if (@is_link($typePath) || !@is_dir($typePath) || !@is_readable($typePath)) {
            return;
        }
        $entries = @scandir($typePath);
        if (!is_array($entries)) {
            return;
        }
        sort($entries, SORT_STRING);
        foreach ($entries as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $full = $typePath . '/' . $item;
            if (@is_link($full)) {
                continue;
            }
            if (@is_file($full) && strtolower(substr($item, -4)) === '.php') {
                $slice = substr($item, 0, -4);
                $code = is_string($slice) ? $slice : '';
            } elseif (@is_dir($full)) {
                $code = $item;
            } else {
                continue;
            }

            if ($code === '' || $this->isSelfExtension($code) || preg_match('/^[a-zA-Z0-9_-]+\z/', $code) !== 1) {
                continue;
            }

            $id = 'ext:' . $type . ':' . $code;
            if (isset($targetsById[$id])) {
                continue;
            }

            // Only auto-surface uninstalled disk extensions if they are custom (avoid cluttering UI with 80 uninstalled stock payment gateways)
            if ($this->isBundledExtension($type, $code, null)) {
                continue;
            }

            $files = $this->collectExtensionFiles($type, $code, null, $extraTypeCodes);
            if ($files === []) {
                continue;
            }

            $targetsById[$id] = $this->buildTargetRecord(
                $id,
                $this->formatExtensionTitle($code, null),
                $type,
                $code,
                null,
                '',
                false,
                $files,
                []
            );
        }
    }

    /**
     * Collects all auditable files on disk belonging to an extension (type, code, optional OC4 vendor).
     *
     * @param array<int, string> $extraTypeCodes
     * @return array<int, array{abs_path: string, zip_path: string, size: int}>
     */
    private function collectExtensionFiles(string $type, string $code, ?string $vendor, array $extraTypeCodes = []): array
    {
        $found = [];

        $addFile = function (string $absPath, string $zipPath) use (&$found): void {
            $entry = $this->validateDiskFile($absPath, $zipPath);
            if ($entry !== null) {
                $found[$entry['zip_path']] = $entry;
            }
        };

        $addDir = function (string $absDir, string $zipPrefix) use (&$found): void {
            foreach ($this->collectDirectoryFiles($absDir, $zipPrefix) as $entry) {
                $found[$entry['zip_path']] = $entry;
            }
        };

        $siblingCodes = $this->findSiblingExtensionCodes($type, $code, $vendor, $extraTypeCodes);

        // OC 4.x namespaced extensions live strictly under extension/<vendor>/; do not fall through into legacy OC 1.5-3.x root paths
        if ($vendor !== null && $vendor !== '') {
            $vendorBase = $this->ctx->dirRoot . 'extension/' . $vendor . '/';
            if (@is_dir($vendorBase) && !@is_link(rtrim($vendorBase, '/\\'))) {
                foreach (['catalog', 'admin'] as $area) {
                    foreach (['controller', 'model'] as $layer) {
                        $addFile("{$vendorBase}{$area}/{$layer}/{$type}/{$code}.php", "extension/{$vendor}/{$area}/{$layer}/{$type}/{$code}.php");
                        $addDir("{$vendorBase}{$area}/{$layer}/{$type}/{$code}", "extension/{$vendor}/{$area}/{$layer}/{$type}/{$code}");
                    }
                    $tplRoot = "{$vendorBase}{$area}/view/template/{$type}/";
                    $this->collectMatchingTemplates($tplRoot, $code, "extension/{$vendor}/{$area}/view/template/{$type}", $found, $siblingCodes);
                    if (strlen($code) >= 3) {
                        $addFile("{$vendorBase}{$area}/view/javascript/{$code}.js", "extension/{$vendor}/{$area}/view/javascript/{$code}.js");
                        $addDir("{$vendorBase}{$area}/view/javascript/{$code}", "extension/{$vendor}/{$area}/view/javascript/{$code}");
                    }
                }
                if (strlen($code) >= 3 && !isset(self::CORE_SYSTEM_LIBRARIES[strtolower($code)])) {
                    $addFile("{$vendorBase}system/library/{$code}.php", "extension/{$vendor}/system/library/{$code}.php");
                    $addDir("{$vendorBase}system/library/{$code}", "extension/{$vendor}/system/library/{$code}");
                }
            }
            return array_values($found);
        }

        // OC 1.5 / 2.x / 3.x locations (dirAdmin is always mapped to canonical "admin" inside the ZIP)
        $areas = [
            ['dir' => $this->ctx->dirCatalog, 'zip' => 'catalog'],
            ['dir' => $this->ctx->dirAdmin,   'zip' => 'admin'],
        ];
        $isLegacyOc = $this->ctx->opencartVersion !== ''
            && version_compare($this->ctx->opencartVersion, '2.3.0.0', '<');

        foreach ($areas as $area) {
            $dir = $area['dir'];
            $zip = $area['zip'];

            // Controllers & models (OC 2.3/3.x extension/ path + OC 1.5/2.2 legacy path)
            foreach (['controller', 'model'] as $layer) {
                $addFile("{$dir}{$layer}/extension/{$type}/{$code}.php", "{$zip}/{$layer}/extension/{$type}/{$code}.php");
                $addDir("{$dir}{$layer}/extension/{$type}/{$code}", "{$zip}/{$layer}/extension/{$type}/{$code}");

                // Legacy OC 1.5–2.2 direct path: stock OC 1.5–2.2 always has admin/controller/extension/ (files, not <type>/ dirs),
                // so gate on extension/<type>/ rather than extension/.
                if ($isLegacyOc || !@is_dir("{$dir}{$layer}/extension/{$type}")) {
                    $addFile("{$dir}{$layer}/{$type}/{$code}.php", "{$zip}/{$layer}/{$type}/{$code}.php");
                    $addDir("{$dir}{$layer}/{$type}/{$code}", "{$zip}/{$layer}/{$type}/{$code}");
                }
            }

            // Admin templates
            if ($zip === 'admin') {
                $this->collectMatchingTemplates("{$dir}view/template/extension/{$type}/", $code, "admin/view/template/extension/{$type}", $found, $siblingCodes);
                if ($isLegacyOc || !@is_dir("{$dir}view/template/extension/{$type}")) {
                    $this->collectMatchingTemplates("{$dir}view/template/{$type}/", $code, "admin/view/template/{$type}", $found, $siblingCodes);
                }
            } else {
                // Catalog theme templates across all installed themes (scandir avoids glob bracket pitfalls)
                $themesRoot = $dir . 'view/theme';
                if (@is_dir($themesRoot) && @is_readable($themesRoot)) {
                    $themeEntries = @scandir($themesRoot);
                    if (is_array($themeEntries)) {
                        sort($themeEntries, SORT_STRING);
                        foreach ($themeEntries as $themeName) {
                            if ($themeName === '.' || $themeName === '..' || !$this->isSafePathSegment($themeName)) {
                                continue;
                            }
                            $themeDir = $themesRoot . '/' . $themeName;
                            if (@is_link($themeDir) || !@is_dir($themeDir)) {
                                continue;
                            }
                            $this->collectMatchingTemplates(
                                "{$themeDir}/template/extension/{$type}/",
                                $code,
                                "catalog/view/theme/{$themeName}/template/extension/{$type}",
                                $found,
                                $siblingCodes
                            );
                            if ($isLegacyOc || !@is_dir("{$themeDir}/template/extension/{$type}")) {
                                $this->collectMatchingTemplates(
                                    "{$themeDir}/template/{$type}/",
                                    $code,
                                    "catalog/view/theme/{$themeName}/template/{$type}",
                                    $found,
                                    $siblingCodes
                                );
                            }
                        }
                    }
                }
            }

            // Extension-specific JS directory or file
            if (strlen($code) >= 3) {
                $addFile("{$dir}view/javascript/{$code}.js", "{$zip}/view/javascript/{$code}.js");
                $addDir("{$dir}view/javascript/{$code}", "{$zip}/view/javascript/{$code}");
            }
        }

        // Custom storefront theme directory (check both literal <code> / theme_<name> and stripped <name>)
        if ($type === 'theme' && strtolower($code) !== 'default' && strtolower($code) !== 'theme_default') {
            $themeCandidates = [$code];
            if (stripos($code, 'theme_') === 0) {
                $stripped = substr($code, 6);
                if (is_string($stripped) && $stripped !== '') {
                    $themeCandidates[] = $stripped;
                }
            } else {
                $themeCandidates[] = 'theme_' . $code;
            }
            $seenThemeDirs = [];
            foreach ($themeCandidates as $themeCandidate) {
                $lowerCandidate = strtolower($themeCandidate);
                if (
                    $lowerCandidate === 'default'
                    || $lowerCandidate === 'theme_default'
                    || isset($seenThemeDirs[$lowerCandidate])
                    || !$this->isSafePathSegment($themeCandidate)
                ) {
                    continue;
                }
                $seenThemeDirs[$lowerCandidate] = true;
                $customThemeDir = $this->ctx->dirCatalog . 'view/theme/' . $themeCandidate;
                if (@is_dir($customThemeDir) && !@is_link($customThemeDir)) {
                    $addDir($customThemeDir, 'catalog/view/theme/' . $themeCandidate);
                }
            }
        }

        // Matching system/library/<code> (only for non-core libraries)
        if (strlen($code) >= 3 && !isset(self::CORE_SYSTEM_LIBRARIES[strtolower($code)])) {
            $addFile($this->ctx->dirSystem . 'library/' . $code . '.php', 'system/library/' . $code . '.php');
            $addDir($this->ctx->dirSystem . 'library/' . $code, 'system/library/' . $code);
        }

        return array_values($found);
    }

    /**
     * Collects `<code>.twig`, `<code>.tpl`, auxiliary `<code_*>.{twig,tpl}` (excluding sibling extensions),
     * and `<code>/` inside a template directory.
     *
     * @param array<string, array{abs_path: string, zip_path: string, size: int}> $found
     * @param array<int, string> $siblingCodes
     */
    private function collectMatchingTemplates(
        string $dir,
        string $code,
        string $zipPrefix,
        array &$found,
        array $siblingCodes = []
    ): void {
        if (!@is_dir($dir) || !@is_readable($dir)) {
            return;
        }
        $entries = @scandir($dir);
        if (!is_array($entries)) {
            return;
        }
        sort($entries, SORT_STRING);
        foreach ($entries as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $full = $dir . $item;
            if (@is_link($full)) {
                continue;
            }
            if (@is_dir($full) && $item === $code) {
                foreach ($this->collectDirectoryFiles($full, $zipPrefix . '/' . $item) as $entry) {
                    $found[$entry['zip_path']] = $entry;
                }
                continue;
            }
            if (!@is_file($full)) {
                continue;
            }

            $lowerItem = strtolower($item);
            $stem = null;
            if (substr($lowerItem, -5) === '.twig') {
                $slice = substr($item, 0, -5);
                $stem = is_string($slice) ? $slice : null;
            } elseif (substr($lowerItem, -4) === '.tpl') {
                $slice = substr($item, 0, -4);
                $stem = is_string($slice) ? $slice : null;
            }
            if ($stem === null || $stem === '') {
                continue;
            }

            if ($stem !== $code) {
                if (strpos($stem, $code . '_') !== 0) {
                    continue;
                }
                // Guard against sibling prefix bleed (e.g. paypal vs paypal_applepay, alipay vs alipay_cross)
                $lowerStem = strtolower($stem);
                $matchesSibling = false;
                foreach ($siblingCodes as $sib) {
                    $lowerSib = strtolower($sib);
                    if ($lowerStem === $lowerSib || strpos($lowerStem, $lowerSib . '_') === 0) {
                        $matchesSibling = true;
                        break;
                    }
                }
                if ($matchesSibling) {
                    continue;
                }
            }

            $entry = $this->validateDiskFile($full, $zipPrefix . '/' . $item);
            if ($entry !== null) {
                $found[$entry['zip_path']] = $entry;
            }
        }
    }

    /**
     * Recursively collects auditable files under a directory with strict symlink, storage, and size bounds.
     *
     * @return array<int, array{abs_path: string, zip_path: string, size: int}>
     */
    private function collectDirectoryFiles(string $absDir, string $zipPrefix): array
    {
        // Strip trailing slash before is_link(): PHP resolves symlinks when a trailing slash is present
        $trimmedDir = rtrim($absDir, '/\\');
        if ($trimmedDir === '' || @is_link($trimmedDir) || !@is_dir($trimmedDir) || !@is_readable($trimmedDir)) {
            return [];
        }
        $realDir = @realpath($trimmedDir);
        if (
            $realDir === false
            || !$this->isAllowedRealPath($realDir)
            || $this->isInsideStorage($realDir)
        ) {
            return [];
        }

        $results = [];
        $visited = 0;
        $normRealDir = rtrim($realDir, '/\\');

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveCallbackFilterIterator(
                    new \RecursiveDirectoryIterator($normRealDir, \FilesystemIterator::SKIP_DOTS),
                    static function (\SplFileInfo $current): bool {
                        if ($current->isLink()) {
                            return false;
                        }
                        if ($current->isDir()) {
                            $name = strtolower($current->getFilename());
                            if (isset(self::BLOCKED_DIRS[$name])) {
                                return false;
                            }
                        }
                        return true;
                    }
                ),
                \RecursiveIteratorIterator::LEAVES_ONLY,
                \RecursiveIteratorIterator::CATCH_GET_CHILD
            );

            foreach ($iterator as $file) {
                // Allow MAX_FILES + 1 so packageToTempZip() reliably throws when MAX_FILES is exceeded
                if ($visited >= self::MAX_DIR_SCAN_ENTRIES || count($results) > self::MAX_FILES) {
                    break;
                }
                $visited++;
                if (!$file instanceof \SplFileInfo || $file->isLink() || !$file->isFile()) {
                    continue;
                }
                $rel = self::relativePathUnder($file->getPathname(), $normRealDir);
                if ($rel === '') {
                    continue;
                }
                $entry = $this->validateDiskFile($file->getPathname(), rtrim($zipPrefix, '/') . '/' . $rel);
                if ($entry !== null) {
                    $results[] = $entry;
                }
            }
        } catch (\Throwable $e) {
            // Skip unreadable directory gracefully
        }

        return $results;
    }

    /**
     * Validates a single file on disk against all privacy and security invariants:
     * - Rejects symlinks, unreadable files, and any file escaping store/admin root or inside DIR_STORAGE
     * - Enforces canonical "admin/..." ZIP paths whenever a file resides inside $ctx->dirAdmin
     * - Blocks config.php*, .env*, *.sql, *.bak, credential JSONs, logs, backups, VCS/vendor/node_modules, binary media, and OCAudit itself
     *
     * @return array{abs_path: string, zip_path: string, size: int}|null
     */
    private function validateDiskFile(string $absPath, string $zipPath): ?array
    {
        if (strpos($absPath, "\0") !== false || @is_link($absPath) || !@is_file($absPath)) {
            return null;
        }
        $realPath = @realpath($absPath);
        if ($realPath === false || !@is_readable($realPath) || !$this->isAllowedRealPath($realPath)) {
            return null;
        }

        // Never package runtime storage data (logs, backups, sessions, cache, uploads);
        // on OC 1.5 where dir_storage === DIR_SYSTEM, allows custom system/library/<code> while blocking storage subdirs
        if ($this->isInsideStorage($realPath)) {
            return null;
        }

        // Hard privacy invariant: any file under $ctx->dirAdmin MUST use canonical "admin/..." in the archive
        // so secret renamed admin folders can never leak into ZIP entry paths
        if ($this->realAdmin !== null && EnvironmentContext::isPathWithin($realPath, $this->realAdmin)) {
            $relFromAdmin = self::relativePathUnder($realPath, $this->realAdmin);
            $cleanZip = $relFromAdmin !== '' ? ('admin/' . $relFromAdmin) : '';
        } else {
            $cleanZip = ltrim(str_replace('\\', '/', $zipPath), '/');
        }

        // Validate segment-by-segment (allows benign filenames like foo..bar.js while strictly rejecting ".." path segments)
        if (!$this->hasSafeZipSegments($cleanZip)) {
            return null;
        }

        // Exclude only OCAudit's exact known installation files (never arbitrary files containing "ocaudit")
        if (EnvironmentContext::isOwnPluginFile($cleanZip)) {
            return null;
        }

        $parts = explode('/', $cleanZip);
        $lastIdx = count($parts) - 1;
        foreach ($parts as $idx => $seg) {
            $lowerSeg = strtolower($seg);
            if ($idx < $lastIdx && isset(self::BLOCKED_DIRS[$lowerSeg])) {
                return null;
            }
        }

        // Also check store-relative real path segments in case $zipPath aliased a blocked directory
        if ($this->realRoot !== null && EnvironmentContext::isPathWithin($realPath, $this->realRoot)) {
            $relReal = self::relativePathUnder($realPath, $this->realRoot);
            if ($relReal !== '') {
                if (EnvironmentContext::isOwnPluginFile($relReal)) {
                    return null;
                }
                $realParts = explode('/', $relReal);
                $realLastIdx = count($realParts) - 1;
                foreach ($realParts as $idx => $seg) {
                    $lowerSeg = strtolower($seg);
                    if ($idx < $realLastIdx && isset(self::BLOCKED_DIRS[$lowerSeg])) {
                        return null;
                    }
                }
            }
        }

        $baseLower = strtolower(basename($realPath));
        if ($this->isSensitiveFilename($baseLower)) {
            return null;
        }

        $ext = strtolower(pathinfo($baseLower, PATHINFO_EXTENSION));
        if ($baseLower === '.htaccess') {
            $ext = 'htaccess';
        }
        if ($ext === '' || !isset(self::ALLOWED_EXTENSIONS[$ext])) {
            return null;
        }

        $size = @filesize($realPath);
        if (!is_int($size) || $size <= 0 || $size > self::MAX_SINGLE_FILE_BYTES) {
            return null;
        }

        return [
            'abs_path' => $realPath,
            'zip_path' => $cleanZip,
            'size'     => $size,
        ];
    }

    /**
     * Checks whether a lowercased basename represents a secret, credential, backup, key, or log file.
     */
    private function isSensitiveFilename(string $baseLower): bool
    {
        if (
            isset(self::BLOCKED_FILENAMES[$baseLower])
            || strpos($baseLower, '.env') === 0
            || strpos($baseLower, 'config.php') === 0
            || strpos($baseLower, 'id_rsa') === 0
            || strpos($baseLower, 'id_ed25519') === 0
            || strpos($baseLower, 'id_ecdsa') === 0
            || strpos($baseLower, 'id_dsa') === 0
        ) {
            return true;
        }

        // Block SQL dumps, backups, logs, private keys, certificates, and swap files even with compound extensions
        if (preg_match('/\.(?:sql|bak|backup|dump|log|pem|key|p8|p12|pfx|jks|crt|cer|der|kdbx|ovpn|ppk|htpasswd|swp|swo)(?:\.|\z)/i', $baseLower) === 1) {
            return true;
        }

        // Block credential / key / service-account JSON files (key.json, google-key.json, firebase-adminsdk.json, client_secret*.json, oauth-token.json, etc.)
        if (
            preg_match('/(?:^|[._-])(?:client[._-]?secret|service[._-]?account|adminsdk|firebase|gcloud|keyfile|keystore|oauth|token|credentials?|secrets?|api[._-]?key|passwd|password)(?:[._-].*)?\.json\z/i', $baseLower) === 1
            || preg_match('/(?:^|[._-])key\.json\z/i', $baseLower) === 1
        ) {
            return true;
        }

        // Block PHP config overrides/backups (config.local.php, config.old.php, config.orig.php, config_backup.php, config-*.php)
        // and env PHP files (prod.env.php, env.php, local_env.php, dotenv.php) while preserving legitimate files (config_helper.php, envelope.php)
        if (
            preg_match('/^config\.[a-z0-9._-]+\.php\z/i', $baseLower) === 1
            || preg_match('/^config-[a-z0-9._-]+\.php\z/i', $baseLower) === 1
            || preg_match('/^config_(?:backup|bak|local|old|orig|prod|production|dev|staging|secret)(?:[._-].*)?\.php\z/i', $baseLower) === 1
            || preg_match('/(?:^|[._-])(?:dot)?env(?:[0-9._-].*)?\.php\z/i', $baseLower) === 1
        ) {
            return true;
        }

        // Block error/debug logs with allowed text extensions (error_log.txt, debug_log.txt) and private key files (*private_key*)
        if (
            preg_match('/(?:^|[._-])(?:error|debug)[._-]?log(?:\.|\z)/i', $baseLower) === 1
            || preg_match('/(?:private[._-]?key|privkey)/i', $baseLower) === 1
        ) {
            return true;
        }

        return false;
    }

    /**
     * Client-side content scanner & line-preserving secret redactor executed before files enter the upload ZIP.
     * - Skips entire files containing PEM private key blocks or service-account JSON key blobs.
     * - Redacts high-confidence provider API keys, JWTs, URL credentials, and hardcoded key/secret/password
     *   string assignments in-place without altering line counts so line numbers in audit reports stay exact.
     *
     * @return array{skip: bool, content: string, redactions: int}
     */
    public static function inspectAndRedactContent(string $content, string $zipPath): array
    {
        if (preg_match('/-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY-----/i', $content) === 1) {
            return ['skip' => true, 'content' => '', 'redactions' => 0];
        }

        $ext = strtolower(pathinfo($zipPath, PATHINFO_EXTENSION));
        if (
            $ext === 'json'
            && stripos($content, '"private_key"') !== false
            && (
                stripos($content, '"client_email"') !== false
                || stripos($content, '"service_account"') !== false
                || stripos($content, '"private_key_id"') !== false
            )
        ) {
            return ['skip' => true, 'content' => '', 'redactions' => 0];
        }

        $redactions = 0;
        $sanitized = $content;

        // 1. High-confidence provider API keys, tokens, JWTs, and embedded URL passwords
        $providerPatterns = [
            '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
            '/\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/',
            '/\b(?:gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})\b/',
            '/\bsk-(?:proj-|ant-api\d+-)?[0-9A-Za-z_-]{24,}\b/',
            '/\bAIza[0-9A-Za-z\-_]{35}\b/',
            '/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/',
            '/\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b/',
            '/\bre_[0-9A-Za-z_]{20,}\b/',
            '/\boca_live_[0-9A-Za-z_-]{20,}\b/',
            '/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/',
            '/(?:https?|mysql|postgres(?:ql)?|redis|rediss|amqp|amqps|smtp|smtps|ftp|ftps):\/\/[^\/\s:@\'"<>]+:\K[^\/\s@\'"<>]{4,}(?=@)/i',
        ];
        foreach ($providerPatterns as $regex) {
            $count = 0;
            $next = preg_replace($regex, self::REDACTED_TOKEN, $sanitized, -1, $count);
            if (is_string($next)) {
                $sanitized = $next;
                $redactions += $count;
            }
        }

        // 2. Hardcoded secret/key/token/password literal assignments in PHP, JS, and JSON
        $secretKeyGroup = '(?:[a-z0-9_]*?(?:api[._-]?key|apikey|api[._-]?secret|apisecret|api[._-]?token|secret[._-]?key|secretkey|private[._-]?key|privatekey|access[._-]?key|auth[._-]?key|signing[._-]?key|encryption[._-]?key|client[._-]?secret|webhook[._-]?secret|signing[._-]?secret|merchant[._-]?key|merchant[._-]?secret|app[._-]?secret|access[._-]?token|refresh[._-]?token|auth[._-]?token|bearer[._-]?token|private[._-]?token|secret[._-]?token|service[._-]?account[._-]?key|passphrase|[a-z0-9_]+_(?:secret|token|password|passwd|pass)|(?:^|\b)(?:password|passwd|secret)))';

        $assignPatterns = [
            // define('API_SECRET', 'value')
            '/(\bdefine\s*\(\s*[\'"](' . $secretKeyGroup . ')[\'"]\s*,\s*)([\'"])([^\r\n\'"]{8,256})\3/i',
            // $api_key = 'value' or public const API_SECRET = "value"
            '/((?:\$|(?:\b(?:public|protected|private|static|readonly|const|let|var)\s+)+)(' . $secretKeyGroup . ')\s*=\s*)([\'"])([^\r\n\'"]{8,256})\3/i',
            // 'api_secret' => 'value' or "client_secret": "value"
            '/((?:[\'"](' . $secretKeyGroup . ')[\'"]|\b(' . $secretKeyGroup . '))\s*(?:=>|:)\s*)([\'"])([^\r\n\'"]{8,256})\4/i',
        ];

        foreach ($assignPatterns as $idx => $regex) {
            $next = preg_replace_callback(
                $regex,
                static function (array $m) use (&$redactions, $idx): string {
                    if ($idx === 2) {
                        $prefix = $m[1];
                        $keyName = $m[2] !== '' ? $m[2] : $m[3];
                        $quote = $m[4];
                        $val = $m[5];
                    } else {
                        $prefix = $m[1];
                        $keyName = $m[2];
                        $quote = $m[3];
                        $val = $m[4];
                    }
                    if (self::isBenignKeyOrLiteral($keyName, $val)) {
                        return $m[0];
                    }
                    $redactions++;
                    return $prefix . $quote . self::REDACTED_TOKEN . $quote;
                },
                $sanitized
            );
            if (is_string($next)) {
                $sanitized = $next;
            }
        }

        return [
            'skip'       => false,
            'content'    => $sanitized,
            'redactions' => $redactions,
        ];
    }

    /**
     * Returns true when a key/value pair represents UI translation labels, placeholders, variable interpolation, or config keys.
     */
    private static function isBenignKeyOrLiteral(string $keyName, string $value): bool
    {
        // Preserve OpenCart language/UI label keys (e.g. $_['entry_password'] = 'Enter password')
        if (preg_match('/^(?:text|entry|error|help|heading|button|column|tab|label|placeholder)_/i', $keyName) === 1) {
            return true;
        }
        $trimmed = trim($value);
        if ($trimmed === '' || $trimmed === self::REDACTED_TOKEN) {
            return true;
        }
        // Preserve PHP double-quoted variable references, template placeholders, or env placeholders
        if (strpos($trimmed, '$') !== false || strpos($trimmed, '{{') !== false || strpos($trimmed, '{%') !== false) {
            return true;
        }
        // Preserve obvious documentation/sample placeholders
        if (preg_match('/^(?:your[_-]|example|placeholder|changeme|replace[_-]?me|insert[_-]?here|dummy|sample|test[_-]?key|xxxx+|\*{4,}|0{8,}|12345678)/i', $trimmed) === 1) {
            return true;
        }
        // Preserve OpenCart config/language key paths (e.g. "payment_stripe_api_key")
        if (preg_match('/^(?:config|module|payment|shipping|total|feed|analytics|captcha|fraud|theme|extension)_[a-z0-9_]+\z/', $trimmed) === 1) {
            return true;
        }
        return false;
    }

    /**
     * Checks whether a resolved path falls inside runtime storage.
     * On OC 2.x/3.x/4.x, DIR_STORAGE is dedicated to runtime data and blocked in full.
     * On OC 1.5, dir_storage equals DIR_SYSTEM, so only storage subdirs (cache/logs/download/upload/session/backup/modification)
     * are blocked, keeping custom libraries under system/library/<code> packable.
     */
    private function isInsideStorage(string $realPath): bool
    {
        if ($this->realStorage === null || !EnvironmentContext::isPathWithin($realPath, $this->realStorage)) {
            return false;
        }
        if ($this->realSystem === null || !self::isSamePath($this->realStorage, $this->realSystem)) {
            return true;
        }
        if (self::isSamePath($realPath, $this->realStorage)) {
            return false;
        }
        $rel = self::relativePathUnder($realPath, $this->realStorage);
        $firstSeg = strtolower(explode('/', $rel)[0] ?? '');
        return isset(self::OC15_SYSTEM_STORAGE_SUBDIRS[$firstSeg]);
    }

    /**
     * Checks whether a resolved realpath stays strictly inside store root (or $ctx->dirAdmin when relocated).
     */
    private function isAllowedRealPath(string $realPath): bool
    {
        if ($this->realRoot === null) {
            return false;
        }
        if (EnvironmentContext::isPathWithin($realPath, $this->realRoot)) {
            return true;
        }
        return $this->realAdmin !== null && EnvironmentContext::isPathWithin($realPath, $this->realAdmin);
    }

    /**
     * Lazily fetches `oc_modification.xml` blobs ONLY for OCMOD targets actually chosen for packaging.
     *
     * @param array<int, array<string, mixed>> $chosen
     */
    private function hydrateSelectedOcmodXml(array &$chosen): void
    {
        $neededIds = [];
        $neededCodes = [];
        foreach ($chosen as $target) {
            foreach ($target['virtual_files'] as $vEntry) {
                if (isset($vEntry['content']) && is_string($vEntry['content'])) {
                    continue;
                }
                if (isset($vEntry['ocmod_id']) && is_int($vEntry['ocmod_id'])) {
                    $neededIds[$vEntry['ocmod_id']] = $vEntry['ocmod_id'];
                } elseif (isset($vEntry['ocmod_code']) && is_string($vEntry['ocmod_code']) && $vEntry['ocmod_code'] !== '') {
                    $neededCodes[$vEntry['ocmod_code']] = true;
                }
            }
        }

        if ($neededIds === [] && $neededCodes === []) {
            return;
        }

        $escapedModTable = str_replace('`', '``', $this->ctx->dbPrefix . 'modification');
        $xmlById = [];
        $xmlByCode = [];

        if ($neededIds !== []) {
            foreach (array_chunk(array_values($neededIds), 50) as $idChunk) {
                $inClause = implode(',', array_map('intval', $idChunk));
                try {
                    $rows = $this->ctx->query(
                        "SELECT `modification_id`, `xml` FROM `{$escapedModTable}` WHERE `modification_id` IN ({$inClause})"
                    );
                    foreach ($rows as $row) {
                        $rid = trim((string) ($row['modification_id'] ?? ''));
                        if ($rid !== '' && ctype_digit($rid) && isset($row['xml']) && is_string($row['xml'])) {
                            $xmlById[(int) $rid] = $row['xml'];
                        }
                    }
                } catch (\Throwable $e) {
                    // Ignore DB errors; entries without hydrated content are skipped cleanly
                }
            }
        }

        if ($neededCodes !== [] && $this->ctx->columnExists('modification', 'code')) {
            try {
                $rows = $this->ctx->query("SELECT `code`, `xml` FROM `{$escapedModTable}`");
                foreach ($rows as $row) {
                    $rCode = trim((string) ($row['code'] ?? ''));
                    if ($rCode !== '' && isset($neededCodes[$rCode]) && isset($row['xml']) && is_string($row['xml'])) {
                        $xmlByCode[$rCode] = $row['xml'];
                    }
                }
            } catch (\Throwable $e) {
                // Ignore
            }
        }

        foreach ($chosen as &$target) {
            foreach ($target['virtual_files'] as &$vEntry) {
                if (isset($vEntry['content']) && is_string($vEntry['content'])) {
                    continue;
                }
                if (isset($vEntry['ocmod_id']) && is_int($vEntry['ocmod_id']) && isset($xmlById[$vEntry['ocmod_id']])) {
                    $vEntry['content'] = $xmlById[$vEntry['ocmod_id']];
                } elseif (isset($vEntry['ocmod_code']) && is_string($vEntry['ocmod_code']) && isset($xmlByCode[$vEntry['ocmod_code']])) {
                    $vEntry['content'] = $xmlByCode[$vEntry['ocmod_code']];
                }
            }
            unset($vEntry);
        }
        unset($target);
    }

    /**
     * Sweeps orphaned `ocaudit_src_*.zip` archives older than 1 hour from the temp cache directory.
     */
    private function sweepStaleTempZips(string $cacheDir): void
    {
        $entries = @scandir($cacheDir);
        if (!is_array($entries)) {
            return;
        }
        $cutoff = time() - self::STALE_TEMP_ZIP_TTL_SECONDS;
        $baseDir = rtrim($cacheDir, '/\\');
        foreach ($entries as $name) {
            if (preg_match('/^ocaudit_src_[A-Za-z0-9_-]+\.zip\z/', $name) !== 1) {
                continue;
            }
            $fullPath = $baseDir . DIRECTORY_SEPARATOR . $name;
            if (isset(self::$shutdownCleanupPaths[$fullPath])) {
                continue;
            }
            if (@is_link($fullPath) || !@is_file($fullPath)) {
                continue;
            }
            $mtime = @filemtime($fullPath);
            if (is_int($mtime) && $mtime < $cutoff) {
                @unlink($fullPath);
            }
        }
    }

    /**
     * Finds sibling extension codes under the same type whose name starts with `<code>_`
     * so template matching never bleeds across sibling extensions (e.g. paypal vs paypal_applepay).
     *
     * @param array<int, string> $extraTypeCodes
     * @return array<int, string>
     */
    private function findSiblingExtensionCodes(string $type, string $code, ?string $vendor, array $extraTypeCodes = []): array
    {
        $lowerType = strtolower($type);
        $lowerCode = strtolower($code);
        $prefix = $lowerCode . '_';
        $prefixLen = strlen($prefix);

        $candidates = [];
        if (isset(self::BUNDLED_EXTENSIONS[$lowerType])) {
            foreach (array_keys(self::BUNDLED_EXTENSIONS[$lowerType]) as $bundledCode) {
                $candidates[$bundledCode] = (string) $bundledCode;
            }
        }
        foreach ($extraTypeCodes as $extra) {
            $candidates[strtolower($extra)] = $extra;
        }
        foreach ($this->getControllerCodesForType($type, $vendor) as $diskCode) {
            $candidates[strtolower($diskCode)] = $diskCode;
        }

        $siblings = [];
        foreach ($candidates as $lowerCand => $cand) {
            if ($lowerCand !== $lowerCode && strncmp($lowerCand, $prefix, $prefixLen) === 0) {
                $siblings[] = $cand;
            }
        }

        return $siblings;
    }

    /**
     * Caches controller code names on disk per extension type/vendor to prevent sibling template bleed.
     *
     * @return array<int, string>
     */
    private function getControllerCodesForType(string $type, ?string $vendor): array
    {
        $cacheKey = strtolower(($vendor !== null && $vendor !== '' ? $vendor : '') . '|' . $type);
        if (isset($this->controllerCodesCache[$cacheKey])) {
            return $this->controllerCodesCache[$cacheKey];
        }

        $dirs = [];
        if ($vendor !== null && $vendor !== '') {
            $vendorBase = $this->ctx->dirRoot . 'extension/' . $vendor . '/';
            $dirs[] = "{$vendorBase}catalog/controller/{$type}";
            $dirs[] = "{$vendorBase}admin/controller/{$type}";
        } else {
            $dirs[] = $this->ctx->dirCatalog . "controller/extension/{$type}";
            $dirs[] = $this->ctx->dirAdmin . "controller/extension/{$type}";
            $dirs[] = $this->ctx->dirCatalog . "controller/{$type}";
            $dirs[] = $this->ctx->dirAdmin . "controller/{$type}";
        }

        $codes = [];
        foreach ($dirs as $dir) {
            if (@is_link($dir) || !@is_dir($dir) || !@is_readable($dir)) {
                continue;
            }
            $entries = @scandir($dir);
            if (!is_array($entries)) {
                continue;
            }
            foreach ($entries as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $full = $dir . '/' . $item;
                if (@is_link($full)) {
                    continue;
                }
                if (@is_file($full) && strtolower(substr($item, -4)) === '.php') {
                    $slice = substr($item, 0, -4);
                    $c = is_string($slice) ? $slice : '';
                } elseif (@is_dir($full)) {
                    $c = $item;
                } else {
                    continue;
                }
                if ($c !== '' && preg_match('/^[a-zA-Z0-9_-]+\z/', $c) === 1) {
                    $codes[strtolower($c)] = $c;
                }
            }
        }

        $result = array_values($codes);
        $this->controllerCodesCache[$cacheKey] = $result;
        return $result;
    }

    /**
     * Reads lightweight `<name>`, `<version>`, `<author>` metadata from the first 4 KiB of an OCMOD/VQMod XML file.
     *
     * @return array{name: string, version: ?string, author: string}
     */
    private function readXmlModificationMeta(string $absPath): array
    {
        $name = '';
        $version = null;
        $author = '';
        $snippet = @file_get_contents($absPath, false, null, 0, 4096);
        if (is_string($snippet)) {
            if (preg_match('/<name>\s*([^<\r\n]{1,120}?)\s*<\/name>/i', $snippet, $m) === 1) {
                $name = trim($m[1]);
            }
            if (preg_match('/<version>\s*([^<\r\n]{1,64}?)\s*<\/version>/i', $snippet, $m) === 1) {
                $trimmedVer = trim($m[1]);
                if ($trimmedVer !== '') {
                    $version = $trimmedVer;
                }
            }
            if (preg_match('/<author>\s*([^<\r\n]{1,120}?)\s*<\/author>/i', $snippet, $m) === 1) {
                $author = trim($m[1]);
            }
        }
        return [
            'name'    => $name,
            'version' => $version,
            'author'  => $author,
        ];
    }

    private function hasSafeZipSegments(string $zipPath): bool
    {
        if ($zipPath === '' || strpos($zipPath, "\0") !== false) {
            return false;
        }
        foreach (explode('/', $zipPath) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..') {
                return false;
            }
        }
        return true;
    }

    private static function registerTempZipCleanup(string $zipPath): void
    {
        if ($zipPath === '') {
            return;
        }
        self::$shutdownCleanupPaths[$zipPath] = true;
        if (!self::$shutdownHandlerRegistered && function_exists('register_shutdown_function')) {
            self::$shutdownHandlerRegistered = true;
            register_shutdown_function(static function (): void {
                foreach (array_keys(self::$shutdownCleanupPaths) as $path) {
                    unset(self::$shutdownCleanupPaths[$path]);
                    if ($path !== '' && !@is_link($path) && @is_file($path)) {
                        @unlink($path);
                    }
                }
            });
        }
    }

    private static function generateRandomHex(int $bytes): string
    {
        try {
            return bin2hex(random_bytes($bytes));
        } catch (\Throwable $e) {
            return substr(hash('sha256', uniqid('', true) . microtime(true) . (string) getmypid()), 0, $bytes * 2);
        }
    }

    private static function resolveRealDir(string $dir): ?string
    {
        if ($dir === '') {
            return null;
        }
        $real = @realpath($dir);
        if ($real === false) {
            return null;
        }
        $trimmed = rtrim($real, '/\\');
        return $trimmed !== '' ? $trimmed : null;
    }

    private static function isSamePath(string $a, string $b): bool
    {
        $normA = rtrim(str_replace('\\', '/', $a), '/');
        $normB = rtrim(str_replace('\\', '/', $b), '/');
        if ($normA === '' || $normB === '') {
            return false;
        }
        return DIRECTORY_SEPARATOR === '\\'
            ? strcasecmp($normA, $normB) === 0
            : $normA === $normB;
    }

    private static function relativePathUnder(string $realPath, string $baseDir): string
    {
        if (strlen($realPath) <= strlen($baseDir)) {
            return '';
        }
        $slice = substr($realPath, strlen($baseDir));
        if (!is_string($slice)) {
            return '';
        }
        return ltrim(str_replace('\\', '/', $slice), '/');
    }

    private static function truncateUtf8(string $value, int $maxChars): string
    {
        if ($maxChars <= 0 || $value === '') {
            return '';
        }
        if (function_exists('mb_substr') && function_exists('mb_strlen')) {
            if (mb_strlen($value, 'UTF-8') <= $maxChars) {
                return $value;
            }
            return mb_substr($value, 0, $maxChars, 'UTF-8');
        }
        if (preg_match('/^.{0,' . $maxChars . '}/us', $value, $m) === 1) {
            return $m[0];
        }
        if (strlen($value) <= $maxChars) {
            return $value;
        }
        $slice = substr($value, 0, $maxChars);
        return is_string($slice) ? $slice : '';
    }

    private function isSelfExtension(string $name): bool
    {
        return strtolower(trim($name)) === 'ocaudit';
    }

    private function isSafePathSegment(string $segment): bool
    {
        return $segment !== ''
            && $segment !== '.'
            && $segment !== '..'
            && strpos($segment, '..') === false
            && preg_match('/^[a-zA-Z0-9._-]+\z/', $segment) === 1;
    }

    private function isBundledExtension(string $type, string $code, ?string $vendor): bool
    {
        if ($vendor !== null && $vendor !== '' && strtolower($vendor) !== 'opencart') {
            return false;
        }
        $t = strtolower($type);
        $c = strtolower($code);
        return isset(self::BUNDLED_EXTENSIONS[$t][$c]);
    }

    private function formatExtensionTitle(string $code, ?string $vendor): string
    {
        $prettyCode = ucwords(str_replace(['_', '-'], ' ', $code));
        if ($vendor !== null && $vendor !== '' && strtolower($vendor) !== 'opencart') {
            return $vendor . ' / ' . $prettyCode;
        }
        return $prettyCode;
    }

    /**
     * @param array<int, array{abs_path: string, zip_path: string, size: int}> $files
     * @param array<int, array{zip_path: string, content: ?string, size: int, ocmod_id?: ?int, ocmod_code?: string}> $virtualFiles
     * @return array<string, mixed>
     */
    private function buildTargetRecord(
        string $id,
        string $name,
        string $type,
        string $code,
        ?string $version,
        string $author,
        bool $isBundled,
        array $files,
        array $virtualFiles
    ): array {
        $sizeBytes = 0;
        foreach ($files as $f) {
            $sizeBytes += $f['size'];
        }
        foreach ($virtualFiles as $vf) {
            $sizeBytes += $vf['size'];
        }

        return [
            'id'            => $id,
            'name'          => $name,
            'type'          => $type,
            'code'          => $code,
            'version'       => $version,
            'author'        => $author,
            'is_bundled'    => $isBundled,
            'files'         => $files,
            'virtual_files' => $virtualFiles,
            'files_count'   => count($files) + count($virtualFiles),
            'size_bytes'    => $sizeBytes,
        ];
    }
}
