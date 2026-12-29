<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Framework-agnostic environment adapter injected by each OpenCart version wrapper (OC 1.5 / 2 / 3 / 4).
 * Uses untyped properties to maintain strict PHP 7.1 through 8.5 compatibility.
 */
final class EnvironmentContext
{
    public const PLUGIN_VERSION = '1.0.2';

    /**
     * Exact canonical relative paths shipped by OCAudit across OC 1.5, 2.3, 3.0, and 4.x.
     * Used for self-exclusion instead of broad substring checks so attacker files containing
     * "ocaudit" in their name cannot evade audits or packaging.
     *
     * @var array<string, bool>
     */
    private const OWN_PLUGIN_FILES = [
        'admin/controller/module/ocaudit.php'                                     => true,
        'admin/controller/extension/module/ocaudit.php'                           => true,
        'admin/language/english/module/ocaudit.php'                               => true,
        'admin/language/en-gb/extension/module/ocaudit.php'                       => true,
        'admin/view/template/module/ocaudit.tpl'                                  => true,
        'admin/view/template/extension/module/ocaudit.tpl'                        => true,
        'admin/view/template/extension/module/ocaudit.twig'                       => true,
        'admin/view/javascript/ocaudit/ocaudit-app.js'                            => true,
        'admin/view/stylesheet/ocaudit/ocaudit-app.css'                           => true,
        'system/library/ocaudit/autoload.php'                                     => true,
        'system/library/ocaudit/ajaxdispatcher.php'                               => true,
        'system/library/ocaudit/apiclient.php'                                    => true,
        'system/library/ocaudit/auditengine.php'                                  => true,
        'system/library/ocaudit/environmentcontext.php'                           => true,
        'system/library/ocaudit/extensioninventory.php'                           => true,
        'system/library/ocaudit/extensionmanifestcollector.php'                   => true,
        'system/library/ocaudit/extensionpackager.php'                            => true,
        'system/library/ocaudit/storefactscollector.php'                          => true,
        'extension/ocaudit/install.json'                                          => true,
        'extension/ocaudit/admin/controller/module/ocaudit.php'                   => true,
        'extension/ocaudit/admin/language/en-gb/module/ocaudit.php'               => true,
        'extension/ocaudit/admin/view/template/module/ocaudit.twig'               => true,
        'extension/ocaudit/admin/view/javascript/ocaudit/ocaudit-app.js'          => true,
        'extension/ocaudit/admin/view/stylesheet/ocaudit/ocaudit-app.css'         => true,
        'extension/ocaudit/system/library/ocaudit/autoload.php'                   => true,
        'extension/ocaudit/system/library/ocaudit/ajaxdispatcher.php'             => true,
        'extension/ocaudit/system/library/ocaudit/apiclient.php'                  => true,
        'extension/ocaudit/system/library/ocaudit/auditengine.php'                => true,
        'extension/ocaudit/system/library/ocaudit/environmentcontext.php'         => true,
        'extension/ocaudit/system/library/ocaudit/extensioninventory.php'         => true,
        'extension/ocaudit/system/library/ocaudit/extensionmanifestcollector.php' => true,
        'extension/ocaudit/system/library/ocaudit/extensionpackager.php'          => true,
        'extension/ocaudit/system/library/ocaudit/storefactscollector.php'        => true,
    ];

    private const CACHE_PHP_GUARD = "<?php exit; ?>\n";
    private const MAX_SANITIZE_DEPTH = 64;

    /** @var string */
    public $opencartVersion;
    /** @var string */
    public $phpVersion;
    /** @var string */
    public $dirRoot;
    /** @var string */
    public $dirAdmin;
    /** @var string */
    public $dirCatalog;
    /** @var string */
    public $dirSystem;
    /** @var string */
    public $dirStorage;
    /** @var string */
    public $dirImage;
    /** @var string */
    public $storeUrl;
    /** @var string */
    public $dbPrefix;

    /** @var callable(string): array<int, array<string, mixed>> */
    private $dbQueryFn;

    /** @var callable(string, mixed=): mixed */
    private $getSettingFn;

    /** @var callable(array<string, mixed>): void */
    private $saveSettingsFn;

    /** @var array<string, string>|null Maps lowercased table name => canonical name from SHOW TABLES */
    private $tablesCache = null;

    /** @var array<string, array<string, bool>> */
    private $columnsCache = [];

    /**
     * @param array{
     *   opencart_version: string,
     *   dir_root: string,
     *   dir_admin: string,
     *   dir_catalog: string,
     *   dir_system: string,
     *   dir_storage: string,
     *   dir_image: string,
     *   store_url: string,
     *   db_prefix: string,
     *   db_query: callable(string): array<int, array<string, mixed>>,
     *   get_setting: callable(string, mixed=): mixed,
     *   save_settings: callable(array<string, mixed>): void
     * } $config
     */
    public function __construct(array $config)
    {
        foreach (['db_query', 'get_setting', 'save_settings'] as $requiredCallable) {
            if (!isset($config[$requiredCallable]) || !is_callable($config[$requiredCallable])) {
                throw new \InvalidArgumentException('EnvironmentContext requires callable "' . $requiredCallable . '".');
            }
        }

        $this->opencartVersion = self::readConfigString($config, 'opencart_version');
        $this->phpVersion = PHP_VERSION;
        $this->dirRoot = self::normalizeDirPath(self::readConfigString($config, 'dir_root'));
        $this->dirAdmin = self::normalizeDirPath(self::readConfigString($config, 'dir_admin'));
        $this->dirCatalog = self::normalizeDirPath(self::readConfigString($config, 'dir_catalog'));
        $this->dirSystem = self::normalizeDirPath(self::readConfigString($config, 'dir_system'));
        $this->dirStorage = self::normalizeDirPath(self::readConfigString($config, 'dir_storage'));
        $this->dirImage = self::normalizeDirPath(self::readConfigString($config, 'dir_image'));
        $this->storeUrl = self::readConfigString($config, 'store_url');
        $this->dbPrefix = self::readConfigString($config, 'db_prefix');
        $this->dbQueryFn = $config['db_query'];
        $this->getSettingFn = $config['get_setting'];
        $this->saveSettingsFn = $config['save_settings'];
    }

    /**
     * Returns true only for exact canonical relative paths belonging to OCAudit itself.
     */
    public static function isOwnPluginFile(string $canonicalRelPath): bool
    {
        $norm = strtolower(ltrim(str_replace('\\', '/', trim($canonicalRelPath)), '/'));
        return $norm !== '' && isset(self::OWN_PLUGIN_FILES[$norm]);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function query(string $sql): array
    {
        $rows = ($this->dbQueryFn)($sql);
        return is_array($rows) ? $rows : [];
    }

    /**
     * Checks whether `<dbPrefix><suffix>` exists via a single cached SHOW TABLES lookup
     * so cross-version queries (OC 1.5–4.1) never trigger mysqli warnings when display_errors is enabled.
     */
    public function tableExists(string $tableSuffix): bool
    {
        if ($tableSuffix === '' || preg_match('/[\x00-\x1f\x7f]/', $tableSuffix) === 1) {
            return false;
        }

        if ($this->tablesCache === null) {
            $this->tablesCache = [];
            try {
                $rows = $this->query('SHOW TABLES');
                foreach ($rows as $row) {
                    if (!is_array($row) || $row === []) {
                        continue;
                    }
                    $first = reset($row);
                    if (!is_scalar($first)) {
                        continue;
                    }
                    $rawName = (string) $first;
                    $name = strtolower($rawName);
                    if ($name !== '') {
                        $this->tablesCache[$name] = $rawName;
                    }
                }
            } catch (\Throwable $e) {
                // Leave empty on DB error so callers degrade cleanly instead of repeating failed lookups
            }
        }

        $full = strtolower($this->dbPrefix . $tableSuffix);
        return isset($this->tablesCache[$full]);
    }

    /**
     * Checks whether a column exists on `<dbPrefix><suffix>` via cached SHOW COLUMNS lookup.
     * Uses the canonical table name returned by SHOW TABLES so mixed-case DB_PREFIX works on Linux MySQL.
     */
    public function columnExists(string $tableSuffix, string $columnName): bool
    {
        if ($columnName === '' || preg_match('/[\x00-\x1f\x7f]/', $columnName) === 1) {
            return false;
        }
        if (!$this->tableExists($tableSuffix)) {
            return false;
        }

        $fullLower = strtolower($this->dbPrefix . $tableSuffix);
        $key = strtolower($tableSuffix);
        if (!isset($this->columnsCache[$key])) {
            $this->columnsCache[$key] = [];
            try {
                // Use canonical table casing from SHOW TABLES and escape backticks as defense-in-depth
                $actualTable = ($this->tablesCache !== null && isset($this->tablesCache[$fullLower]))
                    ? $this->tablesCache[$fullLower]
                    : ($this->dbPrefix . $tableSuffix);
                $escapedTable = str_replace('`', '``', $actualTable);
                $rows = $this->query("SHOW COLUMNS FROM `{$escapedTable}`");
                foreach ($rows as $row) {
                    if (!is_array($row)) {
                        continue;
                    }
                    $rawField = $row['Field'] ?? $row['field'] ?? '';
                    if (!is_scalar($rawField)) {
                        continue;
                    }
                    $field = strtolower((string) $rawField);
                    if ($field !== '') {
                        $this->columnsCache[$key][$field] = true;
                    }
                }
            } catch (\Throwable $e) {
                // Leave empty on DB error
            }
        }

        return isset($this->columnsCache[$key][strtolower($columnName)]);
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    public function getSetting(string $key, $default = null)
    {
        return ($this->getSettingFn)($key, $default);
    }

    /**
     * @param array<string, mixed> $values
     */
    public function saveSettings(array $values): void
    {
        ($this->saveSettingsFn)($values);
    }

    /**
     * Returns major.minor OpenCart branch string (e.g. "3.0", "4.1", "2.3", "1.5").
     */
    public function getOpenCartBranch(): string
    {
        $ver = trim($this->opencartVersion);
        if (preg_match('/^(\d+\.\d+)/', $ver, $matches) === 1) {
            return $matches[1];
        }
        return $ver;
    }

    /**
     * Fail-closed, OS-aware containment check verifying that $path is equal to or strictly inside $baseDir.
     * Normalizes directory separators and trailing slashes; uses case-insensitive prefix matching on Windows
     * (or when $caseInsensitive is true) and case-sensitive matching on POSIX.
     */
    public static function isPathWithin(string $path, string $baseDir, ?bool $caseInsensitive = null): bool
    {
        if (
            $path === ''
            || $baseDir === ''
            || strpos($path, "\0") !== false
            || strpos($baseDir, "\0") !== false
        ) {
            return false;
        }

        $normPath = self::normalizeComparisonPath($path);
        $normBase = self::normalizeComparisonPath($baseDir);
        if ($normPath === '' || $normBase === '') {
            return false;
        }

        if (
            in_array('..', explode('/', $normPath), true)
            || in_array('..', explode('/', $normBase), true)
        ) {
            return false;
        }

        $ignoreCase = $caseInsensitive !== null ? $caseInsensitive : (DIRECTORY_SEPARATOR === '\\');
        $prefix = ($normBase === '/' || substr($normBase, -1) === '/') ? $normBase : $normBase . '/';

        if ($ignoreCase) {
            if (strcasecmp($normPath, $normBase) === 0) {
                return true;
            }
            return strncasecmp($normPath, $prefix, strlen($prefix)) === 0;
        }

        if ($normPath === $normBase) {
            return true;
        }
        return strncmp($normPath, $prefix, strlen($prefix)) === 0;
    }

    /**
     * Resolves a regular file path relative to the OpenCart store root and guarantees it cannot escape
     * via symlinks, parent directory segments, or control characters. Returns null for directories,
     * symlinks (including intermediate symlinked directories), missing files, or paths outside dirRoot.
     */
    public function resolveSafePath(string $relativePath): ?string
    {
        if (
            $this->dirRoot === ''
            || $relativePath === ''
            || preg_match('/[\x00-\x1f\x7f]/', $relativePath) === 1
        ) {
            return null;
        }

        $clean = ltrim(str_replace('\\', '/', $relativePath), '/');
        if ($clean === '' || substr($clean, -1) === '/') {
            return null;
        }

        $collapsed = preg_replace('#/+#', '/', $clean);
        if (!is_string($collapsed) || $collapsed === '') {
            return null;
        }

        $segments = explode('/', $collapsed);
        if (in_array('..', $segments, true) || in_array('.', $segments, true)) {
            return null;
        }

        $realRoot = @realpath($this->dirRoot);
        if ($realRoot === false) {
            return null;
        }

        $probe = rtrim($realRoot, '/\\');
        foreach ($segments as $segment) {
            $probe .= DIRECTORY_SEPARATOR . $segment;
            if (@is_link($probe)) {
                return null;
            }
        }

        $candidate = @realpath($probe);
        if ($candidate === false || @is_link($candidate) || !@is_file($candidate)) {
            return null;
        }

        if (!self::isPathWithin($candidate, $realRoot)) {
            return null;
        }

        return $candidate;
    }

    /**
     * Returns the hardened cache directory path with trailing slash, or empty string if unsafe/unavailable.
     * When dirStorage is empty, isolates the /tmp fallback per effective UID and store-root hash with 0700
     * permissions and refuses symlinked or foreign-owned directories.
     */
    public function getCacheDirectory(): string
    {
        $isTempFallback = $this->dirStorage === '';
        if ($isTempFallback) {
            $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : (string) @getmyuid();
            if ($uid === '') {
                $uid = '0';
            }
            $seed = $this->dirRoot !== ''
                ? $this->dirRoot
                : ($this->storeUrl !== '' ? $this->storeUrl : __DIR__);
            $hash = substr(hash('sha256', $seed), 0, 16);
            $trimmedDir = rtrim(sys_get_temp_dir(), '/\\') . '/ocaudit_cache_' . $uid . '_' . $hash;
            $mode = 0700;
        } else {
            $trimmedDir = rtrim($this->dirStorage, '/\\') . '/cache';
            $mode = 0755;
        }

        clearstatcache(true, $trimmedDir);
        if (@is_link($trimmedDir)) {
            return '';
        }

        if (!@is_dir($trimmedDir)) {
            @mkdir($trimmedDir, $mode, true);
            clearstatcache(true, $trimmedDir);
        }

        if (@is_link($trimmedDir) || !@is_dir($trimmedDir)) {
            return '';
        }

        if ($isTempFallback) {
            if (function_exists('posix_geteuid')) {
                $owner = @fileowner($trimmedDir);
                if ($owner === false || $owner !== posix_geteuid()) {
                    return '';
                }
            }
            @chmod($trimmedDir, 0700);
        }

        $dir = $trimmedDir . '/';
        $this->ensureCacheDirectoryHardened($dir, $trimmedDir);
        return $dir;
    }

    /**
     * Atomically writes JSON data into a PHP-guarded (.php) file in the extension cache directory,
     * setting 0600 permissions before writing, refusing symlink targets, and removing any legacy
     * unguarded JSON file.
     *
     * @param array<string, mixed> $data
     */
    public function writeCacheJson(string $filename, array $data, int $jsonFlags = 0): bool
    {
        $paths = $this->resolveCacheFilePaths($filename);
        if ($paths === null) {
            return false;
        }

        $guardedPath = $paths['guarded'];
        $legacyPath = $paths['legacy'];
        $dir = $paths['dir'];

        clearstatcache(true, $guardedPath);
        if (@is_link($guardedPath)) {
            return false;
        }

        $encoded = self::encodeJson($data, $jsonFlags);
        if ($encoded === null) {
            return false;
        }

        $trimmedDir = rtrim($dir, '/\\');
        clearstatcache(true, $trimmedDir);
        if (@is_link($trimmedDir) || !@is_dir($trimmedDir) || !@is_writable($trimmedDir)) {
            return false;
        }

        $payload = self::CACHE_PHP_GUARD . $encoded;

        try {
            $tmpPath = $dir . '.' . $filename . '.' . bin2hex(random_bytes(6)) . '.tmp';
        } catch (\Throwable $e) {
            $tmpPath = $dir . '.' . $filename . '.' . str_replace('.', '', uniqid('', true)) . '.tmp';
        }

        $fp = @fopen($tmpPath, 'xb');
        if ($fp === false) {
            return false;
        }

        // Restrict permissions immediately on creation before writing any sensitive cache data
        @chmod($tmpPath, 0600);

        $written = @fwrite($fp, $payload);
        @fflush($fp);
        @fclose($fp);

        if ($written !== strlen($payload)) {
            if (@is_file($tmpPath) || @is_link($tmpPath)) {
                @unlink($tmpPath);
            }
            return false;
        }

        clearstatcache(true, $guardedPath);
        if (@is_link($guardedPath)) {
            @unlink($tmpPath);
            return false;
        }

        $renamed = @rename($tmpPath, $guardedPath);
        if (!$renamed && DIRECTORY_SEPARATOR === '\\' && @is_file($guardedPath) && !@is_link($guardedPath)) {
            // Windows rename() may fail when overwriting an existing destination file
            @unlink($guardedPath);
            $renamed = @rename($tmpPath, $guardedPath);
        }

        if (!$renamed) {
            if (@is_file($tmpPath) || @is_link($tmpPath)) {
                @unlink($tmpPath);
            }
            return false;
        }

        @chmod($guardedPath, 0600);

        if ($legacyPath !== null) {
            clearstatcache(true, $legacyPath);
            if (@is_file($legacyPath) || @is_link($legacyPath)) {
                @unlink($legacyPath);
            }
        }

        return true;
    }

    /**
     * Safely reads a bounded JSON object from the extension cache directory under LOCK_SH,
     * refusing symlinks. Transparently reads and migrates a legacy unguarded JSON file once
     * if the PHP-guarded cache file does not exist yet.
     *
     * @return array<string, mixed>|null
     */
    public function readCacheJson(string $filename, int $maxBytes = 10485760): ?array
    {
        if ($maxBytes <= 0) {
            return null;
        }

        $paths = $this->resolveCacheFilePaths($filename);
        if ($paths === null) {
            return null;
        }

        $guardedPath = $paths['guarded'];
        $legacyPath = $paths['legacy'];
        $guardLen = strlen(self::CACHE_PHP_GUARD);

        clearstatcache(true, $guardedPath);
        if (@is_link($guardedPath)) {
            return null;
        }

        if (@is_file($guardedPath)) {
            $raw = self::readBoundedFile($guardedPath, $maxBytes + $guardLen);
            if ($raw === null || strncmp($raw, self::CACHE_PHP_GUARD, $guardLen) !== 0) {
                return null;
            }
            $jsonRaw = substr($raw, $guardLen);
            if (strlen($jsonRaw) > $maxBytes) {
                return null;
            }
            $decoded = json_decode($jsonRaw, true);
            return is_array($decoded) ? $decoded : null;
        }

        if ($legacyPath !== null) {
            clearstatcache(true, $legacyPath);
            if (@is_file($legacyPath) && !@is_link($legacyPath)) {
                $raw = self::readBoundedFile($legacyPath, $maxBytes);
                if ($raw === null) {
                    return null;
                }
                $decoded = json_decode($raw, true);
                if (!is_array($decoded)) {
                    return null;
                }
                // Migrate legacy unguarded cache file into PHP-guarded format and delete legacy copy
                $this->writeCacheJson($filename, $decoded);
                return $decoded;
            }
        }

        return null;
    }

    /**
     * Removes a single named cache file (both PHP-guarded and any legacy unguarded copy).
     */
    public function deleteCacheFile(string $filename): bool
    {
        $paths = $this->resolveCacheFilePaths($filename);
        if ($paths === null) {
            return false;
        }

        $ok = true;
        $candidates = [$paths['guarded']];
        if ($paths['legacy'] !== null) {
            $candidates[] = $paths['legacy'];
        }

        foreach ($candidates as $path) {
            clearstatcache(true, $path);
            if (@is_file($path) || @is_link($path)) {
                if (!@unlink($path)) {
                    clearstatcache(true, $path);
                    if (@is_file($path) || @is_link($path)) {
                        $ok = false;
                    }
                }
            }
        }

        return $ok;
    }

    /**
     * UTF-8-resilient JSON encoder compatible with PHP 7.1 through 8.5.
     * Legacy OC 1.5/2.x databases occasionally contain non-UTF-8 strings that cause plain json_encode() to fail.
     *
     * @param mixed $value
     */
    public static function encodeJson($value, int $flags = 0): ?string
    {
        if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
            $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
        }

        $encoded = json_encode($value, $flags);
        if (is_string($encoded)) {
            return $encoded;
        }

        // Only run UTF-8 sanitization fallback when json_encode failed specifically due to invalid UTF-8
        if (json_last_error() !== JSON_ERROR_UTF8) {
            return null;
        }

        // PHP 7.1 fallback when JSON_INVALID_UTF8_SUBSTITUTE is unavailable
        $sanitized = self::sanitizeUtf8($value, 0);
        $encoded = json_encode($sanitized, $flags);
        return is_string($encoded) ? $encoded : null;
    }

    /**
     * Resolves validated guarded (.php) and optional legacy cache file paths inside the cache directory.
     *
     * @return array{dir: string, guarded: string, legacy: string|null}|null
     */
    private function resolveCacheFilePaths(string $filename): ?array
    {
        if (
            preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/', $filename) !== 1
            || strpos($filename, '..') !== false
        ) {
            return null;
        }

        $dir = $this->getCacheDirectory();
        if ($dir === '') {
            return null;
        }

        $isPhpFile = strlen($filename) >= 4 && strtolower(substr($filename, -4)) === '.php';
        if ($isPhpFile) {
            return [
                'dir'     => $dir,
                'guarded' => $dir . $filename,
                'legacy'  => null,
            ];
        }

        return [
            'dir'     => $dir,
            'guarded' => $dir . $filename . '.php',
            'legacy'  => $dir . $filename,
        ];
    }

    /**
     * Drops defensive .htaccess and empty index.html files into the cache directory if absent.
     */
    private function ensureCacheDirectoryHardened(string $dir, string $trimmedDir): void
    {
        if (!@is_writable($trimmedDir)) {
            return;
        }

        $htaccessPath = $dir . '.htaccess';
        if (!@is_file($htaccessPath) && !@is_link($htaccessPath)) {
            $fp = @fopen($htaccessPath, 'xb');
            if ($fp !== false) {
                $rules = "<IfModule mod_authz_core.c>\n"
                    . "    Require all denied\n"
                    . "</IfModule>\n"
                    . "<IfModule !mod_authz_core.c>\n"
                    . "    Order deny,allow\n"
                    . "    Deny from all\n"
                    . "</IfModule>\n";
                @fwrite($fp, $rules);
                @fclose($fp);
                @chmod($htaccessPath, 0644);
            }
        }

        $indexPath = $dir . 'index.html';
        if (!@is_file($indexPath) && !@is_link($indexPath)) {
            $fp = @fopen($indexPath, 'xb');
            if ($fp !== false) {
                @fclose($fp);
                @chmod($indexPath, 0644);
            }
        }
    }

    /**
     * Reads up to $maxBytes from a regular, non-symlink file under a shared lock.
     * Returns null if the file is missing, a symlink, empty, unreadable, or exceeds $maxBytes.
     */
    private static function readBoundedFile(string $path, int $maxBytes): ?string
    {
        clearstatcache(true, $path);
        if (@is_link($path) || !@is_file($path) || !@is_readable($path)) {
            return null;
        }

        $fp = @fopen($path, 'rb');
        if ($fp === false) {
            return null;
        }

        $raw = null;
        try {
            if (!@flock($fp, LOCK_SH)) {
                return null;
            }

            clearstatcache(true, $path);
            $stat = @fstat($fp);
            if (is_array($stat) && isset($stat['size']) && (int) $stat['size'] > $maxBytes) {
                return null;
            }

            $buffer = '';
            $limit = $maxBytes + 1;
            while (!feof($fp) && strlen($buffer) < $limit) {
                $chunk = @fread($fp, $limit - strlen($buffer));
                if (!is_string($chunk)) {
                    return null;
                }
                if ($chunk === '') {
                    break;
                }
                $buffer .= $chunk;
            }

            if ($buffer === '' || strlen($buffer) > $maxBytes) {
                return null;
            }
            $raw = $buffer;
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }

        return $raw;
    }

    private static function normalizeComparisonPath(string $path): string
    {
        if (trim($path) === '') {
            return '';
        }

        $normalized = str_replace('\\', '/', $path);
        $isUnc = strncmp($normalized, '//', 2) === 0 && strlen($normalized) > 2 && $normalized[2] !== '/';
        $collapsed = preg_replace('#/+#', '/', $normalized);
        if (!is_string($collapsed) || $collapsed === '') {
            return '';
        }
        if ($isUnc) {
            $collapsed = '/' . $collapsed;
        }

        if ($collapsed === '/' || preg_match('/^[A-Za-z]:\/\z/', $collapsed) === 1) {
            return $collapsed;
        }

        return rtrim($collapsed, '/');
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function readConfigString(array $config, string $key): string
    {
        if (!isset($config[$key]) || !is_scalar($config[$key])) {
            return '';
        }
        return (string) $config[$key];
    }

    private static function normalizeDirPath(string $path): string
    {
        $trimmed = trim($path);
        if ($trimmed === '') {
            return '';
        }
        return rtrim($trimmed, '/\\') . '/';
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private static function sanitizeUtf8($value, int $depth = 0)
    {
        if ($depth >= self::MAX_SANITIZE_DEPTH) {
            return null;
        }

        if (is_string($value)) {
            if (function_exists('mb_convert_encoding')) {
                return mb_convert_encoding($value, 'UTF-8', 'UTF-8');
            }
            if (function_exists('iconv')) {
                $converted = @iconv('UTF-8', 'UTF-8//IGNORE', $value);
                if (is_string($converted)) {
                    return $converted;
                }
            }
            return preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\xFF]/', '', $value) ?? '';
        }

        if (is_array($value)) {
            $clean = [];
            foreach ($value as $k => $v) {
                $cleanKey = is_string($k) ? self::sanitizeUtf8($k, $depth + 1) : $k;
                if (!is_string($cleanKey) && !is_int($cleanKey)) {
                    continue;
                }
                $clean[$cleanKey] = self::sanitizeUtf8($v, $depth + 1);
            }
            return $clean;
        }

        return $value;
    }
}
