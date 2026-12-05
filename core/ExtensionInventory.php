<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Discovers installed OpenCart extensions across all OpenCart generations:
 * - OC 1.5.x: oc_extension (type, code) + vqmod/xml
 * - OC 2.x & 3.x: oc_extension + oc_modification + vqmod/xml
 * - OC 4.0 & 4.1: oc_extension (extension/vendor, type, code) + oc_extension_install (version)
 *
 * Uses cached tableExists/columnExists schema introspection so zero SQL warnings occur on any OC version.
 */
final class ExtensionInventory
{
    private const VQMOD_HEADER_READ_BYTES = 8192;

    /** @var EnvironmentContext */
    private $ctx;

    public function __construct(EnvironmentContext $ctx)
    {
        $this->ctx = $ctx;
    }

    /**
     * Discovers installed extensions, OCMOD rows, and VQMod XML scripts across OC 1.5–4.1.
     *
     * @return array<int, array<string, mixed>>
     */
    public function discover(): array
    {
        $items = [];
        $prefix = str_replace('`', '``', $this->ctx->dbPrefix);
        $oc4InstallVersions = [];
        $oc4InstallPriority = [];

        // 0. OpenCart 4.x extension_install metadata (OC 3.x has this table with only filename/date_added, so verify OC 4 columns)
        if (
            $this->ctx->columnExists('extension_install', 'name')
            && $this->ctx->columnExists('extension_install', 'code')
            && $this->ctx->columnExists('extension_install', 'version')
        ) {
            $hasId = $this->ctx->columnExists('extension_install', 'extension_install_id');
            $hasAuthor = $this->ctx->columnExists('extension_install', 'author');
            $hasStatus = $this->ctx->columnExists('extension_install', 'status');
            $idExpr = $hasId ? '`extension_install_id`' : '0 AS `extension_install_id`';
            $authorExpr = $hasAuthor ? '`author`' : "'' AS `author`";
            $statusExpr = $hasStatus ? '`status`' : '1 AS `status`';

            try {
                $installRows = $this->ctx->query(
                    "SELECT {$idExpr}, `name`, `code`, `version`, {$authorExpr}, {$statusExpr} FROM `{$prefix}extension_install` ORDER BY `name`"
                );
                foreach ($installRows as $row) {
                    $code = trim((string) ($row['code'] ?? ''));
                    if ($code === '') {
                        continue;
                    }
                    $rawVer = trim((string) ($row['version'] ?? ''));
                    $ver = $rawVer !== '' ? $rawVer : null;
                    $isEnabled = !empty($row['status']);
                    $installId = isset($row['extension_install_id']) && is_numeric($row['extension_install_id'])
                        ? (int) $row['extension_install_id']
                        : 0;
                    if ($ver !== null) {
                        $codeKey = strtolower($code);
                        $shouldUpdate = false;
                        if (!isset($oc4InstallVersions[$codeKey])) {
                            $shouldUpdate = true;
                        } else {
                            $prevEnabled = $oc4InstallPriority[$codeKey]['enabled'];
                            $prevId = $oc4InstallPriority[$codeKey]['id'];
                            if ($isEnabled && !$prevEnabled) {
                                // Always prioritize enabled (status = 1) rows over disabled rows
                                $shouldUpdate = true;
                            } elseif ($isEnabled === $prevEnabled) {
                                if ($installId > $prevId) {
                                    $shouldUpdate = true;
                                } elseif ($installId === $prevId && version_compare($ver, $oc4InstallVersions[$codeKey], '>')) {
                                    $shouldUpdate = true;
                                }
                            }
                        }
                        if ($shouldUpdate) {
                            $oc4InstallVersions[$codeKey] = $ver;
                            $oc4InstallPriority[$codeKey] = [
                                'enabled' => $isEnabled,
                                'id'      => $installId,
                            ];
                        }
                    }
                    $name = trim((string) ($row['name'] ?? ''));
                    $items[] = [
                        'source'  => 'oc4_install',
                        'type'    => 'package',
                        'vendor'  => $code,
                        'code'    => $code,
                        'name'    => $name !== '' ? $name : $code,
                        'author'  => trim((string) ($row['author'] ?? '')),
                        'version' => $ver,
                        'status'  => $isEnabled ? 'enabled' : 'disabled',
                    ];
                }
            } catch (\Throwable $e) {
                // Skip gracefully on custom schemas
            }
        }

        // 1. Registered OpenCart extensions (OC 4.x adds vendor `extension` column; OC 1.5–3.x only have `type` and `code`)
        if (
            $this->ctx->tableExists('extension')
            && $this->ctx->columnExists('extension', 'type')
            && $this->ctx->columnExists('extension', 'code')
        ) {
            if ($this->ctx->columnExists('extension', 'extension')) {
                try {
                    $rows = $this->ctx->query("SELECT `extension`, `type`, `code` FROM `{$prefix}extension` ORDER BY `extension`, `type`, `code`");
                    foreach ($rows as $row) {
                        $vendor = trim((string) ($row['extension'] ?? ''));
                        $type = trim((string) ($row['type'] ?? ''));
                        $code = trim((string) ($row['code'] ?? ''));
                        if ($code === '') {
                            continue;
                        }
                        if ($type === '') {
                            $type = 'module';
                        }
                        $ver = $vendor !== '' ? ($oc4InstallVersions[strtolower($vendor)] ?? null) : null;
                        $items[] = [
                            'source'  => 'db_extension',
                            'vendor'  => $vendor !== '' ? $vendor : null,
                            'type'    => $type,
                            'code'    => $code,
                            'name'    => ($vendor !== '' ? $vendor . '/' : '') . ucfirst($type) . ': ' . $code,
                            'version' => $ver,
                            'status'  => 'installed',
                        ];
                    }
                } catch (\Throwable $e) {
                    // Skip gracefully
                }
            } else {
                try {
                    $rows = $this->ctx->query("SELECT `type`, `code` FROM `{$prefix}extension` ORDER BY `type`, `code`");
                    foreach ($rows as $row) {
                        $type = trim((string) ($row['type'] ?? ''));
                        $code = trim((string) ($row['code'] ?? ''));
                        if ($code === '') {
                            continue;
                        }
                        if ($type === '') {
                            $type = 'module';
                        }
                        $items[] = [
                            'source'  => 'db_extension',
                            'vendor'  => null,
                            'type'    => $type,
                            'code'    => $code,
                            'name'    => ucfirst($type) . ': ' . $code,
                            'version' => null,
                            'status'  => 'installed',
                        ];
                    }
                } catch (\Throwable $e) {
                    // Skip gracefully
                }
            }
        }

        // 2. OCMOD modifications (oc_modification exists in OC 2.x, 3.x, and OC 4.1+)
        if ($this->ctx->tableExists('modification') && $this->ctx->columnExists('modification', 'name')) {
            $hasCode = $this->ctx->columnExists('modification', 'code');
            $hasAuthor = $this->ctx->columnExists('modification', 'author');
            $hasVersion = $this->ctx->columnExists('modification', 'version');
            $hasStatus = $this->ctx->columnExists('modification', 'status');

            $codeExpr = $hasCode ? '`code`' : "'' AS `code`";
            $authorExpr = $hasAuthor ? '`author`' : "'' AS `author`";
            $versionExpr = $hasVersion ? '`version`' : "'' AS `version`";
            $statusExpr = $hasStatus ? '`status`' : '1 AS `status`';

            try {
                $mods = $this->ctx->query(
                    "SELECT `name`, {$codeExpr}, {$authorExpr}, {$versionExpr}, {$statusExpr} FROM `{$prefix}modification` ORDER BY `name`"
                );
                foreach ($mods as $mod) {
                    $name = trim((string) ($mod['name'] ?? ''));
                    $rawVer = trim((string) ($mod['version'] ?? ''));
                    $items[] = [
                        'source'  => 'ocmod',
                        'vendor'  => null,
                        'type'    => 'modification',
                        'code'    => trim((string) ($mod['code'] ?? '')),
                        'name'    => $name !== '' ? $name : 'Unnamed OCMOD',
                        'author'  => trim((string) ($mod['author'] ?? '')),
                        'version' => $rawVer !== '' ? $rawVer : null,
                        'status'  => !empty($mod['status']) ? 'enabled' : 'disabled',
                    ];
                }
            } catch (\Throwable $e) {
                // Skip gracefully
            }
        }

        // 3. VQMod XML files (common in legacy OC 1.5 / 2.x / 3.x stores)
        // Use scandir() instead of glob() so paths containing "[" or "]" on shared hosts still resolve reliably.
        // Fail closed if store root cannot be resolved or VQMod directory/file escapes store root.
        $vqmodDir = $this->ctx->dirRoot . 'vqmod/xml';
        $realRoot = @realpath($this->ctx->dirRoot);
        $realVqmodDir = ($realRoot !== false && !@is_link($vqmodDir) && @is_dir($vqmodDir) && @is_readable($vqmodDir))
            ? @realpath($vqmodDir)
            : false;

        if (
            $realRoot !== false
            && $realVqmodDir !== false
            && EnvironmentContext::isPathWithin($realVqmodDir, $realRoot)
        ) {
            $entries = @scandir($realVqmodDir);
            if (is_array($entries)) {
                sort($entries, SORT_STRING);
                foreach ($entries as $base) {
                    if ($base === '.' || $base === '..' || strtolower(substr($base, -4)) !== '.xml') {
                        continue;
                    }
                    $xmlFile = $realVqmodDir . DIRECTORY_SEPARATOR . $base;
                    if (@is_link($xmlFile) || !@is_file($xmlFile)) {
                        continue;
                    }
                    $realFile = @realpath($xmlFile);
                    if ($realFile === false || !EnvironmentContext::isPathWithin($realFile, $realRoot)) {
                        continue;
                    }

                    $version = null;
                    $content = @file_get_contents($realFile, false, null, 0, self::VQMOD_HEADER_READ_BYTES);
                    if (
                        is_string($content)
                        && preg_match('/<version>\s*(?:<!\[CDATA\[\s*([^\r\n\]]{1,64}?)\s*\]\]>|([^<\r\n]{1,64}?))\s*<\/version>/i', $content, $m) === 1
                    ) {
                        $rawMatch = $m[1] !== '' ? $m[1] : ($m[2] ?? '');
                        $trimmedVer = trim($rawMatch);
                        if ($trimmedVer !== '') {
                            $version = $trimmedVer;
                        }
                    }

                    $items[] = [
                        'source'  => 'vqmod',
                        'vendor'  => null,
                        'type'    => 'vqmod',
                        'code'    => $base,
                        'name'    => 'VQMod: ' . $base,
                        'version' => $version,
                        'status'  => 'enabled',
                    ];
                }
            }
        }

        return $items;
    }
}
