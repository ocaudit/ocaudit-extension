#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Multi-version OCAudit Extension Packager (PHP 7.1-8.5).
 * Combines shared core/ + ui/ + version-specific adapter into installable archives in dist/:
 *   - oc15 -> dist/ocaudit-oc15.zip        (OpenCart 1.5.x)
 *   - oc23 -> dist/ocaudit-oc23.ocmod.zip  (OpenCart 2.3.x)
 *   - oc3  -> dist/ocaudit-oc3.ocmod.zip   (OpenCart 3.0.x)
 *   - oc4  -> dist/ocaudit.ocmod.zip       (OpenCart 4.0.x - 4.1.x; stem must be valid PHP namespace)
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "[build] This script must be run from the command line.\n");
    exit(1);
}

if (!class_exists('ZipArchive')) {
    fwrite(STDERR, "[build] ERROR: PHP zip extension (ext-zip / ZipArchive) is required.\n");
    exit(1);
}

$envContextPath = __DIR__ . '/core/EnvironmentContext.php';
if (!is_file($envContextPath)) {
    fwrite(STDERR, "[build] ERROR: Missing core/EnvironmentContext.php.\n");
    exit(1);
}
require_once $envContextPath;

/**
 * Directories excluded from packaged release archives regardless of depth.
 */
function isJunkDirectory(string $name): bool
{
    static $blocked = [
        '.git'         => true,
        '.svn'         => true,
        '.hg'          => true,
        '.idea'        => true,
        '.vscode'      => true,
        '__macosx'     => true,
        'node_modules' => true,
        'test'         => true,
    ];

    return isset($blocked[strtolower($name)]);
}

/**
 * OS metadata, editor swap/backup files, VCS metadata, build manifests, and local secrets excluded from archives.
 */
function isJunkFile(string $name): bool
{
    static $blockedExact = [
        '.ds_store'         => true,
        'thumbs.db'         => true,
        'desktop.ini'       => true,
        '.gitignore'        => true,
        '.gitkeep'          => true,
        '.gitattributes'    => true,
        '.env'              => true,
        'package.json'      => true,
        'package-lock.json' => true,
    ];

    $lower = strtolower($name);
    if (isset($blockedExact[$lower])) {
        return true;
    }

    // macOS AppleDouble resource forks (._*), Emacs lockfiles (.#*), and local .env.* files
    if (strncmp($name, '._', 2) === 0 || strncmp($name, '.#', 2) === 0 || strncmp($lower, '.env.', 5) === 0) {
        return true;
    }

    // Editor backup and swap files
    if (substr($name, -1) === '~') {
        return true;
    }
    foreach (['.swp', '.swo', '.tmp', '.bak'] as $suffix) {
        $len = strlen($suffix);
        if (strlen($lower) > $len && substr($lower, -$len) === $suffix) {
            return true;
        }
    }

    return false;
}

/**
 * Normalizes a ZIP entry path to forward slashes and rejects traversal or empty segments.
 */
function normalizeZipEntryName(string $entryName): string
{
    $normalized = ltrim(str_replace('\\', '/', $entryName), '/');
    if ($normalized === '' || strpos($normalized, "\0") !== false) {
        throw new RuntimeException('Invalid ZIP entry name: ' . $entryName);
    }

    foreach (explode('/', $normalized) as $segment) {
        if ($segment === '' || $segment === '.' || $segment === '..') {
            throw new RuntimeException('Unsafe ZIP entry path: ' . $entryName);
        }
    }

    return $normalized;
}

/**
 * Registers a disk file into the build entry map, failing loudly on missing/unreadable files or duplicates.
 *
 * @param array<string, array{type: string, value: string}> $entries
 */
function collectFileEntry(array &$entries, string $filePath, string $entryName): void
{
    if (is_link($filePath)) {
        throw new RuntimeException('Unexpected symlink in package source: ' . $filePath);
    }
    if (!is_file($filePath) || !is_readable($filePath)) {
        throw new RuntimeException('Missing or unreadable source file: ' . $filePath);
    }

    $normalized = normalizeZipEntryName($entryName);
    if (isset($entries[$normalized])) {
        throw new RuntimeException('Duplicate ZIP entry path: ' . $normalized);
    }

    $entries[$normalized] = [
        'type'  => 'file',
        'value' => $filePath,
    ];
}

/**
 * Registers an in-memory entry (e.g. version-synced install.json) into the build entry map.
 *
 * @param array<string, array{type: string, value: string}> $entries
 */
function collectStringEntry(array &$entries, string $entryName, string $content): void
{
    $normalized = normalizeZipEntryName($entryName);
    if (isset($entries[$normalized])) {
        throw new RuntimeException('Duplicate ZIP entry path: ' . $normalized);
    }

    $entries[$normalized] = [
        'type'  => 'string',
        'value' => $content,
    ];
}

/**
 * Recursively collects all non-junk files from $sourceDir under $zipPrefix.
 *
 * @param array<string, array{type: string, value: string}> $entries
 */
function collectDirectoryEntries(array &$entries, string $sourceDir, string $zipPrefix): void
{
    if (!is_dir($sourceDir) || !is_readable($sourceDir)) {
        throw new RuntimeException('Missing or unreadable source directory: ' . $sourceDir);
    }

    $baseDir = rtrim($sourceDir, '/\\');
    $baseLen = strlen($baseDir) + 1;
    $prefix = trim(str_replace('\\', '/', $zipPrefix), '/');

    $dirIterator = new RecursiveDirectoryIterator($baseDir, FilesystemIterator::SKIP_DOTS);
    $filterIterator = new RecursiveCallbackFilterIterator(
        $dirIterator,
        static function (SplFileInfo $current): bool {
            $name = $current->getFilename();
            if ($current->isLink()) {
                // Ignore junk symlinks such as Emacs .#* lockfiles; reject real source symlinks.
                if (isJunkFile($name) || isJunkDirectory($name)) {
                    return false;
                }
                throw new RuntimeException('Unexpected symlink in package source: ' . $current->getPathname());
            }
            if ($current->isDir()) {
                return !isJunkDirectory($name);
            }
            return !isJunkFile($name);
        }
    );
    $iterator = new RecursiveIteratorIterator($filterIterator, RecursiveIteratorIterator::LEAVES_ONLY);

    $collected = 0;
    /** @var SplFileInfo $file */
    foreach ($iterator as $file) {
        if (!$file->isFile()) {
            continue;
        }
        $fullPath = $file->getPathname();
        $rel = str_replace('\\', '/', substr($fullPath, $baseLen));
        $entryName = $prefix !== '' ? ($prefix . '/' . $rel) : $rel;
        collectFileEntry($entries, $fullPath, $entryName);
        $collected++;
    }

    if ($collected === 0) {
        throw new RuntimeException('No packageable files found in directory: ' . $sourceDir);
    }
}

/**
 * Resolves a deterministic UNIX timestamp for ZIP entry mtimes (SOURCE_DATE_EPOCH or fixed fallback).
 */
function resolveBuildTimestamp(): int
{
    $raw = getenv('SOURCE_DATE_EPOCH');
    if (is_string($raw)) {
        $trimmed = trim($raw);
        if ($trimmed !== '' && ctype_digit($trimmed)) {
            $ts = (int) $trimmed;
            if ($ts >= 315532800) {
                return $ts;
            }
        }
    }

    // Deterministic fallback (2025-01-01T00:00:00Z) when SOURCE_DATE_EPOCH is unset
    return 1735689600;
}

/**
 * Writes $entries to $zipPath atomically via a temp file with deterministic bytewise entry ordering,
 * normalized mtimes (PHP 8+), and normalized 0644 UNIX file modes.
 *
 * @param array<string, array{type: string, value: string}> $entries
 * @return array{path: string, size: int, files: int}
 */
function writeZipArchive(string $zipPath, array $entries): array
{
    if ($entries === []) {
        throw new RuntimeException('Cannot create empty ZIP archive: ' . $zipPath);
    }

    // Binary string sort keeps ZIP central directory ordering identical across OSes and locales.
    ksort($entries, SORT_STRING);

    $tmpPath = $zipPath . '.tmp.' . (string) getmypid();
    if (is_file($tmpPath) && !@unlink($tmpPath)) {
        throw new RuntimeException('Failed to remove stale temporary file: ' . $tmpPath);
    }

    $zip = new ZipArchive();
    $openResult = $zip->open($tmpPath, ZipArchive::CREATE | ZipArchive::OVERWRITE);
    if ($openResult !== true) {
        throw new RuntimeException('Failed to create ZIP archive ' . $tmpPath . ' (ZipArchive error ' . (string) $openResult . ')');
    }

    $buildTimestamp = resolveBuildTimestamp();
    $canSetMtime = method_exists($zip, 'setMtimeName');
    $canSetExternalAttr = method_exists($zip, 'setExternalAttributesName') && defined('ZipArchive::OPSYS_UNIX');

    $closed = false;
    try {
        foreach ($entries as $entryName => $entry) {
            if ($entry['type'] === 'file') {
                $ok = $zip->addFile($entry['value'], $entryName);
            } else {
                $ok = $zip->addFromString($entryName, $entry['value']);
            }
            if (!$ok) {
                throw new RuntimeException(
                    'Failed to add entry "' . $entryName . '" to ' . basename($zipPath) . ': ' . $zip->getStatusString()
                );
            }
            if ($canSetMtime) {
                $zip->setMtimeName($entryName, $buildTimestamp);
            }
            if ($canSetExternalAttr) {
                $zip->setExternalAttributesName($entryName, ZipArchive::OPSYS_UNIX, (0100644 << 16));
            }
        }

        if (!$zip->close()) {
            throw new RuntimeException('Failed to finalize ZIP archive: ' . basename($zipPath));
        }
        $closed = true;

        if (!is_file($tmpPath)) {
            throw new RuntimeException('Built ZIP archive missing after close: ' . $tmpPath);
        }

        $size = filesize($tmpPath);
        if ($size === false || $size <= 0) {
            throw new RuntimeException('Built ZIP archive is empty: ' . $tmpPath);
        }

        // Atomic swap on POSIX; safe backup-and-restore fallback for Windows/SMB filesystems
        // so an existing good ZIP is never destroyed before the replacement is confirmed in place.
        if (!@rename($tmpPath, $zipPath)) {
            if (is_file($zipPath)) {
                $backupPath = $zipPath . '.prev.' . (string) getmypid();
                if (is_file($backupPath)) {
                    @unlink($backupPath);
                }
                if (!@rename($zipPath, $backupPath)) {
                    throw new RuntimeException('Failed to move built archive into place (existing archive preserved): ' . $zipPath);
                }
                if (!@rename($tmpPath, $zipPath)) {
                    @rename($backupPath, $zipPath);
                    throw new RuntimeException('Failed to move built archive into place (existing archive restored): ' . $zipPath);
                }
                if (is_file($backupPath)) {
                    @unlink($backupPath);
                }
            } else {
                throw new RuntimeException('Failed to move built archive into place: ' . $zipPath);
            }
        }

        return [
            'path'  => $zipPath,
            'size'  => $size,
            'files' => count($entries),
        ];
    } catch (Throwable $e) {
        if (!$closed) {
            @$zip->close();
        }
        if (is_file($tmpPath)) {
            @unlink($tmpPath);
        }
        throw $e;
    }
}

/**
 * Bundles ui/src/index.js into the single minified IIFE ui/ocaudit-app.js via esbuild
 * so php build.php is always a single source of truth and never packages stale JS.
 */
function buildUiBundle(string $root): void
{
    $entryFile = $root . '/ui/src/index.js';
    if (!is_file($entryFile)) {
        return;
    }

    if (!function_exists('exec')) {
        throw new RuntimeException('PHP exec() is disabled; cannot run esbuild to bundle ui/src/index.js.');
    }

    $localBin = $root . '/node_modules/.bin/esbuild';
    if (DIRECTORY_SEPARATOR === '\\' && is_file($localBin . '.cmd')) {
        $esbuildBin = $localBin . '.cmd';
    } elseif (DIRECTORY_SEPARATOR === '\\' && is_file($localBin . '.exe')) {
        $esbuildBin = $localBin . '.exe';
    } elseif (is_file($localBin) && is_executable($localBin)) {
        $esbuildBin = $localBin;
    } else {
        $esbuildBin = 'esbuild';
    }

    $outFile = $root . '/ui/ocaudit-app.js';
    $cmd = escapeshellarg($esbuildBin)
        . ' ' . escapeshellarg($entryFile)
        . ' --bundle --format=iife --minify --target=es2019'
        . ' ' . escapeshellarg('--outfile=' . $outFile)
        . ' 2>&1';

    $output = [];
    $exitCode = -1;
    $startedAt = microtime(true);
    $execResult = @exec($cmd, $output, $exitCode);
    $elapsedMs = (int) round((microtime(true) - $startedAt) * 1000);

    if ($execResult === false || $exitCode !== 0) {
        $details = trim(implode("\n", $output));
        $reason = $execResult === false
            ? 'exec() failed to invoke esbuild'
            : 'esbuild failed (exit ' . $exitCode . ')';
        throw new RuntimeException(
            $reason . '. Ensure esbuild is installed (`npm ci` or `npm install` in extension/):'
            . ($details !== '' ? "\n" . $details : '')
        );
    }

    clearstatcache(true, $outFile);
    $bundleSize = is_file($outFile) ? filesize($outFile) : false;
    if ($bundleSize === false || $bundleSize <= 0) {
        throw new RuntimeException('esbuild completed without producing a non-empty ui/ocaudit-app.js');
    }

    echo "[build] Bundled ui/ocaudit-app.js via esbuild ({$bundleSize} bytes, {$elapsedMs}ms)\n";
}

/**
 * Collects ONLY the built production UI assets (minified JS + CSS), never ui/src/ or tooling files.
 *
 * @param array<string, array{type: string, value: string}> $entries
 */
function collectUiAssets(array &$entries, string $root, string $zipPrefix): void
{
    $prefix = trim(str_replace('\\', '/', $zipPrefix), '/');
    foreach (['ocaudit-app.js', 'ocaudit-app.css'] as $asset) {
        $entryName = $prefix !== '' ? ($prefix . '/' . $asset) : $asset;
        collectFileEntry($entries, $root . '/ui/' . $asset, $entryName);
    }
}

/**
 * @return array{path: string, size: int, files: int}
 */
function buildOc15(string $root, string $distDir): array
{
    $entries = [];
    collectDirectoryEntries($entries, $root . '/adapters/oc15/upload', 'upload');
    collectDirectoryEntries($entries, $root . '/core', 'upload/system/library/ocaudit');
    collectUiAssets($entries, $root, 'upload/admin/view/javascript/ocaudit');
    collectFileEntry($entries, $root . '/adapters/oc15/INSTALL.txt', 'INSTALL.txt');

    return writeZipArchive($distDir . '/ocaudit-oc15.zip', $entries);
}

/**
 * @return array{path: string, size: int, files: int}
 */
function buildOc23(string $root, string $distDir): array
{
    $entries = [];
    collectDirectoryEntries($entries, $root . '/adapters/oc23/upload', 'upload');
    collectDirectoryEntries($entries, $root . '/core', 'upload/system/library/ocaudit');
    collectUiAssets($entries, $root, 'upload/admin/view/javascript/ocaudit');

    return writeZipArchive($distDir . '/ocaudit-oc23.ocmod.zip', $entries);
}

/**
 * @return array{path: string, size: int, files: int}
 */
function buildOc3(string $root, string $distDir): array
{
    $entries = [];
    collectDirectoryEntries($entries, $root . '/adapters/oc3/upload', 'upload');
    collectDirectoryEntries($entries, $root . '/core', 'upload/system/library/ocaudit');
    collectUiAssets($entries, $root, 'upload/admin/view/javascript/ocaudit');

    return writeZipArchive($distDir . '/ocaudit-oc3.ocmod.zip', $entries);
}

/**
 * @return array{path: string, size: int, files: int}
 */
function buildOc4(string $root, string $distDir): array
{
    // OpenCart 4 Extension Installer uses basename(file, '.ocmod.zip') as folder & PHP namespace
    // under extension/<code>/, so the archive stem MUST stay alphanumeric ("ocaudit").
    $installJsonPath = $root . '/adapters/oc4/install.json';
    if (!is_file($installJsonPath) || !is_readable($installJsonPath)) {
        throw new RuntimeException('Missing or unreadable adapters/oc4/install.json');
    }

    $rawJson = file_get_contents($installJsonPath);
    if ($rawJson === false) {
        throw new RuntimeException('Failed to read adapters/oc4/install.json');
    }

    $installMeta = json_decode($rawJson, true);
    if (!is_array($installMeta)) {
        throw new RuntimeException('Invalid JSON in adapters/oc4/install.json');
    }

    if (!isset($installMeta['code']) || $installMeta['code'] !== 'ocaudit') {
        throw new RuntimeException('adapters/oc4/install.json "code" must be "ocaudit" to match ocaudit.ocmod.zip');
    }

    foreach (['name', 'author', 'link', 'version'] as $requiredField) {
        if (
            !isset($installMeta[$requiredField])
            || !is_string($installMeta[$requiredField])
            || trim($installMeta[$requiredField]) === ''
        ) {
            throw new RuntimeException(
                'adapters/oc4/install.json "' . $requiredField . '" must be a non-empty string'
            );
        }
    }

    $pluginVersion = trim((string) \OCAudit\Core\EnvironmentContext::PLUGIN_VERSION);
    if ($pluginVersion === '') {
        throw new RuntimeException('EnvironmentContext::PLUGIN_VERSION must not be empty');
    }
    $installMeta['version'] = $pluginVersion;

    $encodedMeta = json_encode($installMeta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    if (!is_string($encodedMeta)) {
        throw new RuntimeException('Failed to encode adapters/oc4/install.json');
    }

    $entries = [];
    collectStringEntry($entries, 'install.json', $encodedMeta . "\n");
    collectDirectoryEntries($entries, $root . '/adapters/oc4/admin', 'admin');
    collectDirectoryEntries($entries, $root . '/core', 'system/library/ocaudit');
    collectUiAssets($entries, $root, 'admin/view/javascript/ocaudit');

    return writeZipArchive($distDir . '/ocaudit.ocmod.zip', $entries);
}

function printUsage(): void
{
    echo "Usage: php build.php [--skip-ui-build] [all | oc15 | oc23 | oc3 | oc4 ...]\n";
}

try {
    $root = __DIR__;
    $distDir = $root . '/dist';
    $allTargets = ['oc15', 'oc23', 'oc3', 'oc4'];
    $rawArgs = isset($_SERVER['argv']) && is_array($_SERVER['argv']) ? array_slice($_SERVER['argv'], 1) : [];

    $skipUiBuild = false;
    $targetArgs = [];
    foreach ($rawArgs as $arg) {
        if ($arg === '-h' || $arg === '--help') {
            printUsage();
            exit(0);
        }
        if ($arg === '--skip-ui-build') {
            $skipUiBuild = true;
            continue;
        }
        if (strncmp($arg, '-', 1) === 0) {
            fwrite(STDERR, "[build] Unknown option: {$arg}\n");
            printUsage();
            exit(1);
        }
        $targetArgs[] = $arg;
    }

    // Validate and deduplicate requested targets before writing anything to dist/.
    $targets = [];
    if ($targetArgs === []) {
        $targets = $allTargets;
    } else {
        $seen = [];
        foreach ($targetArgs as $arg) {
            if ($arg === 'all') {
                foreach ($allTargets as $t) {
                    if (!isset($seen[$t])) {
                        $seen[$t] = true;
                        $targets[] = $t;
                    }
                }
                continue;
            }
            if (!in_array($arg, $allTargets, true)) {
                fwrite(STDERR, "[build] Unknown target: {$arg} (supported: oc15, oc23, oc3, oc4, all)\n");
                exit(1);
            }
            if (!isset($seen[$arg])) {
                $seen[$arg] = true;
                $targets[] = $arg;
            }
        }
    }

    if (!is_dir($distDir) && !@mkdir($distDir, 0755, true) && !is_dir($distDir)) {
        throw new RuntimeException('Failed to create output directory: ' . $distDir);
    }

    if ($skipUiBuild) {
        echo "[build] Skipping UI bundle (--skip-ui-build); packaging existing ui/ocaudit-app.js\n";
    } else {
        buildUiBundle($root);
    }

    foreach ($targets as $target) {
        switch ($target) {
            case 'oc15':
                $res = buildOc15($root, $distDir);
                echo "[build] Built OC 1.5.x package: {$res['path']} ({$res['files']} files, {$res['size']} bytes)\n";
                break;
            case 'oc23':
                $res = buildOc23($root, $distDir);
                echo "[build] Built OC 2.3.x package: {$res['path']} ({$res['files']} files, {$res['size']} bytes)\n";
                break;
            case 'oc3':
                $res = buildOc3($root, $distDir);
                echo "[build] Built OC 3.0.x package: {$res['path']} ({$res['files']} files, {$res['size']} bytes)\n";
                break;
            case 'oc4':
                $res = buildOc4($root, $distDir);
                echo "[build] Built OC 4.x package:   {$res['path']} ({$res['files']} files, {$res['size']} bytes)\n";
                break;
        }
    }
} catch (Throwable $e) {
    fwrite(STDERR, '[build] ERROR: ' . $e->getMessage() . "\n");
    exit(1);
}
