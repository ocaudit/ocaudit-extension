<?php
declare(strict_types=1);

namespace OCAudit\Core;

/**
 * Collects strictly allowlisted, anonymized security facts across OpenCart 1.5.x, 2.x, 3.x, and 4.x.
 *
 * Privacy & Security Guarantee:
 * - Emits ONLY booleans, integers, normalized version strings, and predefined enum tags.
 * - NEVER transmits customer emails, IP addresses, passwords, API keys, SMTP secrets, or PHP source code.
 * - Every version-specific DB query fails gracefully when tables/columns differ across OC 1.5–4.1.
 */
final class StoreFactsCollector
{
    private const EXECUTABLE_EXTENSIONS = [
        'php', 'phtml', 'phar', 'php2', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phtm', 'phps',
        'shtml', 'cgi', 'pl', 'py', 'sh', 'exe', 'jsp', 'asp', 'aspx', 'htaccess', 'user.ini',
    ];

    private const ROGUE_PHP_EXTENSIONS = [
        'php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht',
    ];

    private const SVG_EXTENSIONS = ['svg', 'svgz'];
    private const HTML_EXTENSIONS = ['html', 'htm', 'xhtml', 'xml'];

    private const SENSITIVE_PUBLIC_FILES = [
        'phpinfo.php',
        'info.php',
        'test.php',
        'adminer.php',
        'backup.sql',
        'dump.sql',
        'database.sql',
        '.env',
        '.git/HEAD',
    ];

    private const MAX_FACT_STRING_BYTES = 160;
    private const MAX_FACT_ARRAY_ITEMS = 50;
    private const MAX_SOURCE_READ_BYTES = 131072;
    private const MAX_THEME_CODE_BYTES = 262144;
    private const MAX_THEME_DB_CHUNK_CHARS = 65536;
    private const THEME_DB_BATCH_SIZE = 25;
    private const MAX_THEME_DB_INSPECT_ROWS = 250;
    private const MAX_WALK_VISITED_ENTRIES = 15000;
    private const MAX_UPLOAD_DIR_VISITED_ENTRIES = 5000;
    private const MAX_WEBSHELL_DIR_VISITED_ENTRIES = 10000;
    private const MAX_WALK_CHECKED_FILES = 1500;
    private const MAX_WEBSHELL_DIR_CHECKED_FILES = 500;
    private const MAX_WALK_WALL_SECONDS = 3.5;

    /** @var EnvironmentContext */
    private $ctx;

    public function __construct(EnvironmentContext $ctx)
    {
        $this->ctx = $ctx;
    }

    /**
     * Collects all canonical security facts supported by the current store environment.
     *
     * @return array<string, bool|int|string|array<int, string>>
     */
    public function collect(): array
    {
        $facts = [];

        $branch = substr($this->ctx->getOpenCartBranch(), 0, self::MAX_FACT_STRING_BYTES);
        $major = (int) explode('.', ltrim(trim($this->ctx->opencartVersion), 'vV'))[0];
        $prefix = $this->escapeIdentifier($this->ctx->dbPrefix);

        // --- 1. OpenCart Core & Architecture (oc.*) ---
        $facts['oc.branch'] = $branch;
        $facts['oc.major'] = $major;
        $facts['oc.uses_twig'] = $major >= 3;
        $facts['oc.vqmod_installed'] = @is_dir($this->ctx->dirRoot . 'vqmod');
        $facts['oc.ocmod_enabled_count'] = $this->ctx->tableExists('modification')
            ? ($this->ctx->columnExists('modification', 'status')
                ? $this->safeCountQuery("SELECT COUNT(*) AS cnt FROM `{$prefix}modification` WHERE status = 1")
                : $this->safeCountQuery("SELECT COUNT(*) AS cnt FROM `{$prefix}modification`"))
            : 0;
        // OC 2.0-2.2 created oc_event without a status column; only filter by status when present
        $facts['oc.event_enabled_count'] = $this->ctx->tableExists('event')
            ? ($this->ctx->columnExists('event', 'status')
                ? $this->safeCountQuery("SELECT COUNT(*) AS cnt FROM `{$prefix}event` WHERE status = 1")
                : $this->safeCountQuery("SELECT COUNT(*) AS cnt FROM `{$prefix}event`"))
            : 0;
        $facts['oc.maintenance_mode'] = $this->toBool($this->ctx->getSetting('config_maintenance', false));

        if ($major >= 3 && $this->ctx->tableExists('theme') && $this->ctx->columnExists('theme', 'code')) {
            $themeStats = $this->inspectThemeDbOverrides();
            $facts['oc.theme_db_override_count'] = $themeStats['total'];
            $facts['oc.theme_db_suspicious_count'] = $themeStats['suspicious'];
        }

        // --- 2. Authentication, Login Throttling & Credential Stuffing (auth.*) ---
        $loginAttemptsSetting = $this->ctx->getSetting('config_login_attempts', null);
        if (is_scalar($loginAttemptsSetting) && trim((string) $loginAttemptsSetting) !== '') {
            $facts['auth.login_attempts_limit'] = max(0, (int) $loginAttemptsSetting);
        } elseif ($major >= 2) {
            $facts['auth.login_attempts_limit'] = 0;
        }

        $facts['auth.customer_login_ip_throttled'] = $this->detectCustomerLoginIpThrottling();
        $facts['auth.admin_login_ip_throttled'] = $this->detectAdminLoginIpThrottling();

        $captchaProvider = substr(strtolower(trim($this->getStringSetting('config_captcha', ''))), 0, self::MAX_FACT_STRING_BYTES);
        $captchaPages = $this->normalizeSettingList($this->ctx->getSetting('config_captcha_page', []));
        if ($major >= 2) {
            $facts['auth.captcha_provider'] = $captchaProvider;
            $facts['auth.captcha_pages'] = $captchaPages;
        }
        $facts['auth.login_captcha_enabled'] = $this->detectCustomerLoginCaptcha($captchaProvider, $captchaPages, $major);

        // OC 4.x removed config_password and gates admin password reset on config_mail_engine
        if ($major >= 4) {
            $facts['auth.admin_forgot_password_enabled'] = trim($this->getStringSetting('config_mail_engine', '')) !== '';
        } else {
            $facts['auth.admin_forgot_password_enabled'] = $this->toBool($this->ctx->getSetting('config_password', true));
        }
        $facts['auth.bcrypt_passwords_supported'] = $this->detectBcryptSupport();

        $this->collectUserPasswordAndAccountFacts($facts);
        $this->collectCredentialStuffingFacts($facts);

        // --- 3. Database & OpenCart API Security (db.*, api.*) ---
        $facts['db.prefix_default'] = ($this->ctx->dbPrefix === 'oc_' || $this->ctx->dbPrefix === '');
        $this->collectDatabaseFacts($facts);
        $this->collectApiFacts($facts);

        // --- 4. Upload, Encryption, Session & Settings (upload.*, config.*, session.*) ---
        $this->collectUploadFacts($facts);

        if ($major <= 3) {
            $encKey = $this->getStringSetting('config_encryption', '');
            $facts['config.encryption_key_weak'] = strlen(trim($encKey)) < 32;

            $ftpPass = $this->getStringSetting('config_ftp_password', '');
            $ftpStatus = $this->toBool($this->ctx->getSetting('config_ftp_status', false));
            $facts['config.ftp_credentials_stored'] = ($ftpStatus || trim($ftpPass) !== '');
        }

        $rawDisplayErrors = (string) ini_get('display_errors');
        $phpDisplayErrors = filter_var($rawDisplayErrors, FILTER_VALIDATE_BOOLEAN)
            || strtolower(trim($rawDisplayErrors)) === 'stdout';
        $ocDisplayErrors = $this->toBool($this->ctx->getSetting('config_error_display', false));
        $facts['config.error_display_enabled'] = ($phpDisplayErrors || $ocDisplayErrors);

        $logsDir = (defined('DIR_LOGS') && is_string(constant('DIR_LOGS')) && trim((string) constant('DIR_LOGS')) !== '')
            ? (string) constant('DIR_LOGS')
            : ($this->ctx->dirStorage . 'logs');
        $facts['config.error_log_inside_webroot'] = $this->isPathInsideWebRoot($logsDir);

        $urlHttps = stripos($this->ctx->storeUrl, 'https://') === 0;
        $rawHttpCatalog = (defined('HTTP_CATALOG') && is_scalar(constant('HTTP_CATALOG')))
            ? trim((string) constant('HTTP_CATALOG'))
            : '';
        $httpCatalogHttps = $rawHttpCatalog !== '' && stripos($rawHttpCatalog, 'https://') === 0;
        if ($major >= 4) {
            // OC 4.x uses HTTP_CATALOG exclusively (no separate HTTPS_CATALOG or config_secure)
            $facts['config.https_enabled'] = $urlHttps;
        } elseif ($major === 3) {
            // OC 3.0 drives non-SSL storefront links from HTTP_SERVER (mirrored by HTTP_CATALOG)
            $facts['config.https_enabled'] = $rawHttpCatalog !== ''
                ? ($urlHttps && $httpCatalogHttps)
                : $urlHttps;
        } elseif ($httpCatalogHttps) {
            $facts['config.https_enabled'] = $urlHttps;
        } else {
            // OC 1.5/2.x with plain HTTP_CATALOG require config_secure = 1 to enforce SSL links
            $configSecure = $this->toBool($this->ctx->getSetting('config_secure', false));
            $facts['config.https_enabled'] = ($urlHttps && $configSecure);
        }

        $this->collectSessionCookieFacts($facts, $urlHttps);

        // --- 5. Filesystem & PHP Runtime Hardening (fs.*, runtime.*) ---
        $facts['fs.install_dir_exists'] = @is_dir($this->ctx->dirRoot . 'install');
        $facts['fs.storage_inside_webroot'] = $this->isPathInsideWebRoot($this->ctx->dirStorage);

        $adminFolder = basename(rtrim($this->ctx->dirAdmin, '/\\'));
        $facts['fs.admin_folder_default'] = (strtolower($adminFolder) === 'admin');
        $facts['fs.config_writable'] = $this->detectWritableConfigs();
        $facts['fs.htaccess_present'] = @is_file($this->ctx->dirRoot . '.htaccess');
        $facts['fs.exposed_sensitive_files'] = $this->detectExposedSensitiveFiles();

        $facts['runtime.php_version'] = substr($this->ctx->phpVersion, 0, self::MAX_FACT_STRING_BYTES);
        $facts['runtime.expose_php'] = filter_var(ini_get('expose_php'), FILTER_VALIDATE_BOOLEAN);
        $facts['runtime.allow_url_include'] = filter_var(ini_get('allow_url_include'), FILTER_VALIDATE_BOOLEAN);

        // --- 6. Core Skimmer & Malware Telemetry Counters (integer counts only; zero source code sent) ---
        $facts['core.skimmer_indicator_count'] = $this->countCoreSkimmerIndicators();
        $facts['malware.rogue_php_in_uploads_count'] = $this->countRoguePhpInUploads();
        $facts['malware.webshell_pattern_count'] = $this->countRecentWebshellPatterns();

        return $facts;
    }

    /**
     * Checks whether storefront customer login enforces per-IP rate limiting (instead of email-only throttling).
     * Inspects OCMOD/VQMod compiled copies, core files, and active oc_event pre-hooks. Never transmits source code.
     */
    private function detectCustomerLoginIpThrottling(): bool
    {
        $modelCode = $this->readCoreOrModifiedFile('catalog/model/account/customer.php');
        $controllerCode = $this->readCoreOrModifiedFile('catalog/controller/account/login.php');

        // Check if getLoginAttempts() filters by IP / REMOTE_ADDR / OC 4.x oc_get_ip()
        $body = $modelCode !== '' ? $this->extractMethodBody($modelCode, 'getLoginAttempts') : '';
        if ($body !== '' && preg_match('/(?:`ip`|\bip)\s*=|\b(?:REMOTE_ADDR|oc_get_ip|getLoginAttemptsByIp|getTotalLoginAttemptsByIp)\b/i', $body) === 1) {
            return true;
        }

        if ($controllerCode !== '' && preg_match('/\b(getLoginAttemptsByIp|getTotalLoginAttemptsByIp|ip_login_attempts|rate_limit|throttle|brute_force|fail2ban)\b/i', $controllerCode) === 1) {
            return true;
        }

        // Check OC 2.3/3.x/4.x active event hooks intercepting customer login before execution
        // (OC 4.0.0-4.0.1 used "|" method separators; OC 4.0.2+ switched to ".")
        if ($this->hasActiveLoginSecurityEvent(
            [
                'catalog/controller/account/login/before',
                'catalog/controller/account/login.login/before',
                'catalog/controller/account/login|login/before',
                'catalog/model/account/customer/getloginattempts/before',
                'catalog/model/account/customer.getloginattempts/before',
                'catalog/model/account/customer|getloginattempts/before',
            ],
            '/(?:rate[_-]?limit|throttl|brute[_-]?force|fail2ban|ip[_-]?(?:block|ban|limit|throttl|lock)|login[_-]?(?:limit|lockout|throttl|block)|firewall|\bwaf\b|lockout)/i'
        )) {
            return true;
        }

        return false;
    }

    /**
     * Checks whether CAPTCHA protection is actively enforced on the storefront customer login flow
     * (via config_captcha_page + enabled captcha provider status, OCMOD/VQMod controller integration,
     * or an active OC 3/4 login event hook).
     *
     * @param array<int, string> $captchaPages
     */
    private function detectCustomerLoginCaptcha(string $captchaProvider, array $captchaPages, int $major): bool
    {
        if (
            $captchaProvider !== ''
            && preg_match('/^[a-z0-9_-]{1,64}\z/', $captchaProvider) === 1
            && in_array('login', $captchaPages, true)
        ) {
            $captchaEnabled = $this->toBool($this->ctx->getSetting('captcha_' . $captchaProvider . '_status', false));
            if (!$captchaEnabled && $major <= 2) {
                $captchaEnabled = $this->toBool($this->ctx->getSetting($captchaProvider . '_status', false));
            }
            if ($captchaEnabled) {
                return true;
            }
        }

        $controllerCode = $this->readCoreOrModifiedFile('catalog/controller/account/login.php');
        if ($controllerCode !== '' && preg_match('/(extension\/captcha|captcha\/[a-z0-9_]+|g-recaptcha-response|cf-turnstile-response|h-captcha-response)/i', $controllerCode) === 1) {
            return true;
        }

        if ($this->hasActiveLoginSecurityEvent(
            [
                'catalog/controller/account/login/before',
                'catalog/controller/account/login.login/before',
                'catalog/controller/account/login|login/before',
            ],
            '/(captcha|recaptcha|turnstile|hcaptcha)/i'
        )) {
            return true;
        }

        return false;
    }

    /**
     * Checks whether admin login enforces per-IP rate limiting (instead of username-only throttling).
     */
    private function detectAdminLoginIpThrottling(): bool
    {
        $modelCode = $this->readCoreOrModifiedFile('admin/model/user/user.php');
        $controllerCode = $this->readCoreOrModifiedFile('admin/controller/common/login.php');

        $body = $modelCode !== '' ? $this->extractMethodBody($modelCode, 'getLoginAttempts') : '';
        if ($body !== '' && preg_match('/(?:`ip`|\bip)\s*=|\b(?:REMOTE_ADDR|oc_get_ip|getLoginAttemptsByIp|getTotalLoginAttemptsByIp)\b/i', $body) === 1) {
            return true;
        }

        if ($controllerCode !== '' && preg_match('/\b(getLoginAttemptsByIp|getTotalLoginAttemptsByIp|ip_login_attempts|rate_limit|throttle|brute_force)\b/i', $controllerCode) === 1) {
            return true;
        }

        if ($this->hasActiveLoginSecurityEvent(
            [
                'admin/controller/common/login/before',
                'admin/controller/common/login.login/before',
                'admin/controller/common/login|login/before',
                'admin/model/user/user/getloginattempts/before',
                'admin/model/user/user.getloginattempts/before',
                'admin/model/user/user|getloginattempts/before',
            ],
            '/(?:rate[_-]?limit|throttl|brute[_-]?force|fail2ban|ip[_-]?(?:block|ban|limit|throttl|lock)|login[_-]?(?:limit|lockout|throttl|block)|firewall|\bwaf\b|lockout|\b(?:2fa|mfa|totp|two[_-]?factor)\b)/i'
        )) {
            return true;
        }

        return false;
    }

    /**
     * Strips PHP single-line (// and #) and block (/* ... *\/) comments while preserving string literals
     * so apostrophes or braces inside comments cannot desynchronize brace/paren scanners.
     */
    private function stripPhpComments(string $code): string
    {
        if (function_exists('token_get_all')) {
            $prepended = false;
            $src = $code;
            if (stripos($src, '<?') === false) {
                $src = "<?php\n" . $src;
                $prepended = true;
            }
            $tokens = @token_get_all($src);
            if (is_array($tokens)) {
                $out = '';
                foreach ($tokens as $idx => $tok) {
                    if (is_array($tok)) {
                        $id = $tok[0];
                        $text = $tok[1];
                        if ($prepended && $idx === 0 && $id === T_OPEN_TAG) {
                            continue;
                        }
                        if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
                            $out .= strpos($text, "\n") !== false ? "\n" : ' ';
                            continue;
                        }
                        $out .= $text;
                    } else {
                        $out .= $tok;
                    }
                }
                return $out;
            }
        }

        // Fallback comment stripper when ext-tokenizer is unavailable
        $len = strlen($code);
        $out = '';
        $inQuote = null;
        for ($i = 0; $i < $len; $i++) {
            $ch = $code[$i];
            if ($inQuote !== null) {
                $out .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $out .= $code[++$i];
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === '\'' || $ch === '"') {
                $inQuote = $ch;
                $out .= $ch;
            } elseif ($ch === '/' && $i + 1 < $len && $code[$i + 1] === '/') {
                $nl = strpos($code, "\n", $i + 2);
                if ($nl === false) {
                    break;
                }
                $out .= "\n";
                $i = $nl;
            } elseif ($ch === '#' && ($i + 1 >= $len || $code[$i + 1] !== '[')) {
                $nl = strpos($code, "\n", $i + 1);
                if ($nl === false) {
                    break;
                }
                $out .= "\n";
                $i = $nl;
            } elseif ($ch === '/' && $i + 1 < $len && $code[$i + 1] === '*') {
                $end = strpos($code, '*/', $i + 2);
                if ($end === false) {
                    break;
                }
                $out .= strpos(substr($code, $i, $end - $i), "\n") !== false ? "\n" : ' ';
                $i = $end + 1;
            } else {
                $out .= $ch;
            }
        }

        return $out;
    }

    /**
     * Extracts up to 4 KiB of a PHP method body using comment-stripped balanced brace scanning
     * so nested if/else blocks or comment apostrophes do not truncate or desynchronize parsing.
     */
    private function extractMethodBody(string $code, string $methodName): string
    {
        $cleanCode = $this->stripPhpComments($code);
        $sigPattern = '/\bfunction\s+' . preg_quote($methodName, '/') . '\s*\([^)]*\)\s*(?::\s*[a-zA-Z0-9_\\\\|?]+\s*)?\{/i';
        if (preg_match($sigPattern, $cleanCode, $m, PREG_OFFSET_CAPTURE) !== 1) {
            return '';
        }

        $start = (int) $m[0][1] + strlen($m[0][0]);
        $maxEnd = min(strlen($cleanCode), $start + 4096);
        $depth = 1;
        $inQuote = null;
        $i = $start;

        while ($i < $maxEnd && $depth > 0) {
            $ch = $cleanCode[$i];
            if ($inQuote !== null) {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $inQuote) {
                    $inQuote = null;
                }
            } else {
                if ($ch === '\'' || $ch === '"') {
                    $inQuote = $ch;
                } elseif ($ch === '{') {
                    $depth++;
                } elseif ($ch === '}') {
                    $depth--;
                }
            }
            $i++;
        }

        $end = $depth === 0 ? $i - 1 : $maxEnd;
        return substr($cleanCode, $start, max(0, $end - $start));
    }

    /**
     * Checks oc_event for enabled login hooks whose code or action matches a security-control pattern.
     *
     * @param array<int, string> $triggers
     */
    private function hasActiveLoginSecurityEvent(array $triggers, string $pattern): bool
    {
        if (
            !$this->ctx->tableExists('event')
            || !$this->ctx->columnExists('event', 'trigger')
            || !$this->ctx->columnExists('event', 'action')
        ) {
            return false;
        }
        $prefix = $this->escapeIdentifier($this->ctx->dbPrefix);
        $hasStatus = $this->ctx->columnExists('event', 'status');
        $hasCode = $this->ctx->columnExists('event', 'code');
        $codeExpr = $hasCode ? '`code`' : "'' AS `code`";
        $whereStatus = $hasStatus ? 'status = 1 AND ' : '';
        $normalizedTriggers = array_map('strtolower', $triggers);

        try {
            $rows = $this->ctx->query(
                "SELECT {$codeExpr}, `trigger`, `action` FROM `{$prefix}event` WHERE {$whereStatus}LOWER(`trigger`) LIKE '%login%'"
            );
            foreach ($rows as $row) {
                $trig = strtolower(trim((string) ($row['trigger'] ?? '')));
                if (!in_array($trig, $normalizedTriggers, true)) {
                    continue;
                }
                $haystack = (string) ($row['code'] ?? '') . ' ' . (string) ($row['action'] ?? '');
                if (@preg_match($pattern, $haystack) === 1) {
                    return true;
                }
            }
        } catch (\Throwable $e) {
            // oc_event absent on OC 1.5
        }
        return false;
    }

    /**
     * Checks whether OpenCart core supports password_verify() (bcrypt/argon2) for admin/customer auth.
     */
    private function detectBcryptSupport(): bool
    {
        $candidates = [
            'system/library/cart/user.php',
            'system/library/user.php',
        ];

        foreach ($candidates as $rel) {
            $code = $this->readCoreOrModifiedFile($rel);
            if ($code !== '' && stripos($code, 'password_verify(') !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Reads VQMod / OCMOD-compiled copy when available, otherwise the base store file.
     * Supports canonical "admin/..." prefix mapped onto the store's actual $ctx->dirAdmin folder
     * and caps reads to $maxBytes to stay safe on shared hosting.
     */
    private function readCoreOrModifiedFile(string $canonicalRel, int $maxBytes = self::MAX_SOURCE_READ_BYTES): string
    {
        // 1. VQMod cache (OC 1.5 / 2.x / 3.x) — check both OCMOD-wrapped and direct cache filenames
        $vqCacheDir = $this->ctx->dirRoot . 'vqmod/vqcache/';
        if (@is_dir($vqCacheDir)) {
            $adminFolder = basename(rtrim($this->ctx->dirAdmin, '/\\'));
            $actualRel = strncmp($canonicalRel, 'admin/', 6) === 0
                ? $adminFolder . '/' . substr($canonicalRel, 6)
                : $canonicalRel;
            $vqCandidates = [
                $vqCacheDir . 'vq2-system_storage_modification_' . str_replace('/', '_', $canonicalRel),
                $vqCacheDir . 'vq2-' . str_replace('/', '_', $actualRel),
                $vqCacheDir . 'vq2-' . str_replace('/', '_', $canonicalRel),
            ];
            foreach ($vqCandidates as $vqFile) {
                if (!@is_link($vqFile) && @is_file($vqFile)) {
                    $content = @file_get_contents($vqFile, false, null, 0, $maxBytes);
                    if (is_string($content)) {
                        return $content;
                    }
                }
            }
        }

        // 2. OCMOD compiled copy (OC 2.x/3.x storage/modification/ and OC 4.1 extension/ocmod/)
        $ocmodCandidates = [
            $this->ctx->dirStorage . 'modification/' . $canonicalRel,
            $this->ctx->dirRoot . 'extension/ocmod/' . $canonicalRel,
        ];
        foreach ($ocmodCandidates as $modPath) {
            if (!@is_link($modPath) && @is_file($modPath)) {
                $content = @file_get_contents($modPath, false, null, 0, $maxBytes);
                if (is_string($content)) {
                    return $content;
                }
            }
        }

        // 3. Base store file
        if (strncmp($canonicalRel, 'admin/', 6) === 0) {
            $realPath = $this->ctx->dirAdmin . substr($canonicalRel, 6);
        } elseif (strncmp($canonicalRel, 'catalog/', 8) === 0) {
            $realPath = $this->ctx->dirCatalog . substr($canonicalRel, 8);
        } elseif (strncmp($canonicalRel, 'system/', 7) === 0) {
            $realPath = $this->ctx->dirSystem . substr($canonicalRel, 7);
        } else {
            $realPath = $this->ctx->dirRoot . $canonicalRel;
        }

        if (@is_link($realPath) || !@is_file($realPath)) {
            return '';
        }

        $content = @file_get_contents($realPath, false, null, 0, $maxBytes);
        return is_string($content) ? $content : '';
    }

    /**
     * Collects aggregate admin/customer password hash hygiene counts without ever reading hash values.
     *
     * @param array<string, bool|int|string|array<int, string>> $facts
     */
    private function collectUserPasswordAndAccountFacts(array &$facts): void
    {
        $prefix = $this->escapeIdentifier($this->ctx->dbPrefix);

        if ($this->ctx->tableExists('user') && $this->ctx->columnExists('user', 'status')) {
            try {
                $rows = $this->ctx->query(
                    "SELECT COUNT(*) AS cnt FROM `{$prefix}user` WHERE status = 1"
                );
                $facts['auth.active_admin_count'] = (int) ($rows[0]['cnt'] ?? 0);

                if ($this->ctx->columnExists('user', 'username')) {
                    $defRows = $this->ctx->query(
                        "SELECT COUNT(*) AS cnt FROM `{$prefix}user` WHERE status = 1 AND LOWER(username) IN ('admin', 'administrator', 'root', 'test', 'demo')"
                    );
                    $facts['auth.default_admin_username_active'] = ((int) ($defRows[0]['cnt'] ?? 0)) > 0;
                }

                if ($this->ctx->columnExists('user', 'password')) {
                    // Detect legacy unsalted MD5 (32-char) vs SHA-1 (40-char) hashes without reading hash values;
                    // bcrypt/argon2 hashes always start with "$" (e.g. $2y$, $argon2id$)
                    $hashRows = $this->ctx->query(
                        "SELECT
                            SUM(CASE WHEN CHAR_LENGTH(password) = 32 AND password NOT LIKE '\$%' THEN 1 ELSE 0 END) AS md5_cnt,
                            SUM(CASE WHEN CHAR_LENGTH(password) = 40 AND password NOT LIKE '\$%' THEN 1 ELSE 0 END) AS sha1_cnt
                         FROM `{$prefix}user` WHERE status = 1"
                    );
                    $facts['auth.legacy_md5_admin_hashes'] = (int) ($hashRows[0]['md5_cnt'] ?? 0);
                    $facts['auth.legacy_sha1_admin_hashes'] = (int) ($hashRows[0]['sha1_cnt'] ?? 0);
                }
            } catch (\Throwable $e) {
                // Skip gracefully on custom schemas
            }
        }

        if (
            $this->ctx->tableExists('customer')
            && $this->ctx->columnExists('customer', 'status')
            && $this->ctx->columnExists('customer', 'password')
        ) {
            try {
                $custRows = $this->ctx->query(
                    "SELECT COUNT(*) AS cnt FROM `{$prefix}customer` WHERE status = 1 AND CHAR_LENGTH(password) = 32 AND password NOT LIKE '\$%'"
                );
                $facts['auth.legacy_md5_customer_hashes'] = (int) ($custRows[0]['cnt'] ?? 0);
            } catch (\Throwable $e) {
                // Skip gracefully
            }
        }
    }

    /**
     * Computes anonymized credential stuffing indicators from oc_customer_login.
     * Zero IP addresses or email addresses ever leave the store — only aggregate integer maxima.
     *
     * @param array<string, bool|int|string|array<int, string>> $facts
     */
    private function collectCredentialStuffingFacts(array &$facts): void
    {
        if (
            !$this->ctx->tableExists('customer_login')
            || !$this->ctx->columnExists('customer_login', 'email')
            || !$this->ctx->columnExists('customer_login', 'ip')
            || !$this->ctx->columnExists('customer_login', 'date_modified')
            || !$this->ctx->columnExists('customer_login', 'total')
        ) {
            return;
        }

        $prefix = $this->escapeIdentifier($this->ctx->dbPrefix);
        $now = time();
        // OpenCart writes oc_customer_login.date_modified with PHP date('Y-m-d H:i:s'),
        // so compare against PHP date() cutoffs in a single scan to avoid OC 2.x DB timezone skew
        $cutoff1h = date('Y-m-d H:i:s', $now - 3600);
        $cutoff24h = date('Y-m-d H:i:s', $now - 86400);

        try {
            // Only count oc_customer_login here: OC 4.x oc_user_login records successful admin logins, not failures
            $rows = $this->ctx->query(
                "SELECT
                    COALESCE(MAX(CASE WHEN t.ip IS NOT NULL AND t.ip <> '' THEN t.distinct_emails_1h ELSE 0 END), 0) AS max_emails_1h,
                    COALESCE(MAX(CASE WHEN t.ip IS NOT NULL AND t.ip <> '' THEN t.distinct_emails_24h ELSE 0 END), 0) AS max_emails_24h,
                    COALESCE(SUM(t.total_attempts_24h), 0) AS total_attempts_24h
                 FROM (
                    SELECT
                        ip,
                        COUNT(DISTINCT CASE WHEN date_modified >= '{$cutoff1h}' THEN LOWER(email) ELSE NULL END) AS distinct_emails_1h,
                        COUNT(DISTINCT LOWER(email)) AS distinct_emails_24h,
                        SUM(total) AS total_attempts_24h
                    FROM `{$prefix}customer_login`
                    WHERE date_modified >= '{$cutoff24h}'
                    GROUP BY ip
                 ) AS t"
            );
            $facts['auth.stuffing_max_distinct_emails_per_ip_1h'] = (int) ($rows[0]['max_emails_1h'] ?? 0);
            $facts['auth.stuffing_max_distinct_emails_per_ip_24h'] = (int) ($rows[0]['max_emails_24h'] ?? 0);
            $facts['auth.recent_failed_logins_24h'] = (int) ($rows[0]['total_attempts_24h'] ?? 0);
        } catch (\Throwable $e) {
            // Skip gracefully
        }
    }

    /**
     * Collects database engine/version and checks for overly permissive DB account grants.
     *
     * @param array<string, bool|int|string|array<int, string>> $facts
     */
    private function collectDatabaseFacts(array &$facts): void
    {
        try {
            $verRows = $this->ctx->query('SELECT VERSION() AS ver');
            $rawVer = (string) ($verRows[0]['ver'] ?? '');
            if ($rawVer !== '') {
                $facts['db.engine'] = stripos($rawVer, 'mariadb') !== false ? 'mariadb' : 'mysql';
                if (preg_match('/^([0-9]+\.[0-9]+(?:\.[0-9]+)?)/', $rawVer, $m) === 1) {
                    $facts['db.server_version'] = substr($m[1], 0, 64);
                }
            }
        } catch (\Throwable $e) {
            // Ignore
        }

        try {
            $userRows = $this->ctx->query('SELECT CURRENT_USER() AS cur_user');
            $curUser = strtolower((string) ($userRows[0]['cur_user'] ?? ''));
            $userName = trim(explode('@', $curUser)[0] ?? '', "'\"` ");
            if ($userName !== '') {
                $facts['db.user_is_root'] = in_array($userName, ['root', 'admin', 'mariadb.sys'], true);
            }
        } catch (\Throwable $e) {
            // Ignore
        }

        try {
            $grantRows = $this->ctx->query('SHOW GRANTS FOR CURRENT_USER()');
            $hasDangerousPriv = false;
            foreach ($grantRows as $row) {
                if (!is_array($row) || $row === []) {
                    continue;
                }
                $grantStr = (string) reset($row);
                // Parse the privilege clause before ON <target> so DB names like `file` or user `super` cannot false-positive
                if (preg_match('/^GRANT\s+(.+?)\s+ON\s+([^\s]+)\s+TO\b/i', $grantStr, $gm) === 1) {
                    $privs = $gm[1];
                    $target = trim($gm[2], '`"\'');
                    if (
                        preg_match('/\b(?:FILE|SUPER)\b/i', $privs) === 1
                        || (stripos($privs, 'ALL PRIVILEGES') !== false && $target === '*.*')
                    ) {
                        $hasDangerousPriv = true;
                        break;
                    }
                }
            }
            $facts['db.user_has_file_priv'] = $hasDangerousPriv;
        } catch (\Throwable $e) {
            // Ignore if restricted
        }
    }

    /**
     * Collects OpenCart REST API account counts, weak-key counts, and missing IP allowlist counts.
     *
     * @param array<string, bool|int|string|array<int, string>> $facts
     */
    private function collectApiFacts(array &$facts): void
    {
        if (!$this->ctx->tableExists('api') || !$this->ctx->columnExists('api', 'status')) {
            return;
        }

        $prefix = $this->escapeIdentifier($this->ctx->dbPrefix);

        try {
            $activeRows = $this->ctx->query("SELECT COUNT(*) AS cnt FROM `{$prefix}api` WHERE status = 1");
            $facts['api.active_accounts_count'] = (int) ($activeRows[0]['cnt'] ?? 0);

            // OC 2.0 used username/password; OC 2.1+ introduced the `key` column
            if ($this->ctx->columnExists('api', 'key')) {
                $weakRows = $this->ctx->query(
                    "SELECT COUNT(*) AS cnt FROM `{$prefix}api` WHERE status = 1 AND COALESCE(CHAR_LENGTH(TRIM(`key`)), 0) < 64"
                );
                $facts['api.weak_keys_count'] = (int) ($weakRows[0]['cnt'] ?? 0);
            }

            // oc_api_ip exists on OC 2.1+ / 3.x / 4.x
            if (
                $this->ctx->tableExists('api_ip')
                && $this->ctx->columnExists('api', 'api_id')
                && $this->ctx->columnExists('api_ip', 'api_id')
                && $this->ctx->columnExists('api_ip', 'ip')
                && $this->ctx->columnExists('api_ip', 'api_ip_id')
            ) {
                $unrestricted = $this->ctx->query(
                    "SELECT COUNT(*) AS cnt
                     FROM `{$prefix}api` a
                     LEFT JOIN `{$prefix}api_ip` i
                       ON i.api_id = a.api_id
                      AND i.ip <> ''
                      AND i.ip <> '*'
                      AND i.ip <> '0.0.0.0'
                      AND i.ip <> '0.0.0.0/0'
                      AND i.ip <> '::'
                     WHERE a.status = 1 AND i.api_ip_id IS NULL"
                );
                $facts['api.accounts_without_ip_allowlist'] = (int) ($unrestricted[0]['cnt'] ?? 0);
            }
        } catch (\Throwable $e) {
            // Skip gracefully
        }
    }

    /**
     * Checks allowed upload extensions across all OpenCart generations:
     * - OC 2.x–4.x: config_file_ext_allowed
     * - OC 1.5.5–1.5.6: config_file_extension_allowed
     * - OC 1.5.0–1.5.4: config_upload_allowed
     *
     * @param array<string, bool|int|string|array<int, string>> $facts
     */
    private function collectUploadFacts(array &$facts): void
    {
        $rawSetting = '';
        foreach (['config_file_ext_allowed', 'config_file_extension_allowed', 'config_upload_allowed'] as $settingKey) {
            $candidate = $this->ctx->getSetting($settingKey, null);
            if (is_array($candidate) && $candidate !== []) {
                $rawSetting = $candidate;
                break;
            }
            if (is_scalar($candidate) && trim((string) $candidate) !== '') {
                $rawSetting = (string) $candidate;
                break;
            }
        }

        if (is_array($rawSetting)) {
            $parts = [];
            foreach ($rawSetting as $item) {
                if (is_scalar($item)) {
                    $parts[] = strtolower((string) $item);
                }
            }
        } elseif (is_scalar($rawSetting)) {
            $parts = preg_split('/[\r\n,\s]+/', strtolower((string) $rawSetting)) ?: [];
        } else {
            $parts = [];
        }

        $allowed = [];
        foreach ($parts as $p) {
            $clean = ltrim(trim($p), '.');
            if ($clean !== '') {
                $allowed[$clean] = true;
            }
        }

        $execHits = array_values(array_intersect(array_keys($allowed), self::EXECUTABLE_EXTENSIONS));
        $svgHits = array_values(array_intersect(array_keys($allowed), self::SVG_EXTENSIONS));
        $htmlHits = array_values(array_intersect(array_keys($allowed), self::HTML_EXTENSIONS));

        $facts['upload.allows_executable_ext'] = $execHits !== [];
        $facts['upload.allows_svg'] = $svgHits !== [];
        $facts['upload.allows_html'] = $htmlHits !== [];
        $facts['upload.dangerous_extensions'] = array_slice(
            array_values(array_unique(array_merge($execHits, $svgHits, $htmlHits))),
            0,
            self::MAX_FACT_ARRAY_ITEMS
        );
    }

    /**
     * Accurately determines effective OCSESSID cookie attributes (HttpOnly, SameSite, Secure).
     *
     * OpenCart 2.2–4.x calls setcookie() manually in system/library/session.php, system/framework.php,
     * catalog/controller/startup/session.php, and admin/controller/startup/session.php, which overrides
     * php.ini session.cookie_* defaults. Therefore we inspect actual core/OCMOD/VQMod code AND .htaccess
     * Header rules rather than blindly trusting php.ini.
     *
     * @param array<string, bool|int|string|array<int, string>> $facts
     */
    private function collectSessionCookieFacts(array &$facts, bool $urlHttps): void
    {
        $phpHttpOnly = filter_var(ini_get('session.cookie_httponly'), FILTER_VALIDATE_BOOLEAN);
        $phpSecure = filter_var(ini_get('session.cookie_secure'), FILTER_VALIDATE_BOOLEAN);
        $phpSameSite = $this->normalizeSameSite((string) ini_get('session.cookie_samesite'));
        $ocSameSite = $this->resolveConfiguredSameSite();

        $htaccess = $this->inspectHtaccessCookieHeaders();

        $sessionFiles = [
            'system/framework.php',
            'system/library/session.php',
            'catalog/controller/startup/session.php',
            'admin/controller/startup/session.php',
        ];
        $sessionCalls = [];
        foreach ($sessionFiles as $rel) {
            $code = $this->readCoreOrModifiedFile($rel);
            if ($code === '') {
                continue;
            }
            foreach ($this->extractSessionSetCookieCalls($code) as $call) {
                $sessionCalls[] = $call;
            }
        }

        if ($sessionCalls === []) {
            // OC 1.5 / 2.0–2.1 (or custom setups using PHP native session_start()) rely on php.ini directly
            $effectiveHttpOnly = $phpHttpOnly;
            $effectiveSecure = $phpSecure;
            $effectiveSameSite = $ocSameSite !== '' ? $ocSameSite : $phpSameSite;
        } else {
            $effectiveHttpOnly = true;
            $effectiveSecure = true;
            $sameSites = [];

            foreach ($sessionCalls as $call) {
                $parsed = $this->analyzeSetCookieCall(
                    $call['args'],
                    $call['context'],
                    $phpHttpOnly,
                    $phpSecure,
                    $phpSameSite,
                    $ocSameSite,
                    $urlHttps
                );

                if (!$parsed['httponly']) {
                    $effectiveHttpOnly = false;
                }
                if (!$parsed['secure']) {
                    $effectiveSecure = false;
                }
                $sameSites[] = $parsed['samesite'];
            }

            // Use the weakest SameSite emitted across active session cookie calls (empty < None < Lax < Strict)
            $effectiveSameSite = $this->pickWeakestSameSite($sameSites);
        }

        // Apache .htaccess Header edit Set-Cookie rewrites PHP Set-Cookie headers at the web-server layer
        $facts['session.cookie_httponly'] = ($effectiveHttpOnly || $htaccess['httponly']);
        $facts['session.cookie_secure'] = ($effectiveSecure || $htaccess['secure']);
        $facts['session.samesite'] = $htaccess['samesite'] !== '' ? $htaccess['samesite'] : $effectiveSameSite;
    }

    /**
     * Reads OC 4.x config_session_samesite without falling back to system/config/default.php,
     * because OC 4 startup/session.php passes config_session_samesite directly (emitting no SameSite when empty/unset).
     */
    private function resolveConfiguredSameSite(): string
    {
        return $this->normalizeSameSite($this->getStringSetting('config_session_samesite', ''));
    }

    /**
     * Inspects root .htaccess non-commented Header directives that add HttpOnly / SameSite / Secure to Set-Cookie.
     * Parses only the replacement/value argument so negative-lookahead regex patterns cannot false-positive.
     *
     * @return array{httponly: bool, secure: bool, samesite: string}
     */
    private function inspectHtaccessCookieHeaders(): array
    {
        $result = ['httponly' => false, 'secure' => false, 'samesite' => ''];
        $path = $this->ctx->dirRoot . '.htaccess';
        if (@is_link($path) || !@is_file($path)) {
            return $result;
        }

        $raw = @file_get_contents($path, false, null, 0, 65536);
        if (!is_string($raw) || $raw === '') {
            return $result;
        }

        $lines = preg_split('/\r\n|\r|\n/', $raw) ?: [];
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || $trimmed[0] === '#') {
                continue;
            }
            if (preg_match('/^Header\s+(?:(?:always|onsuccess)\s+)?(edit\*?|append|add|set|merge)\s+["\']?Set-Cookie["\']?\s+(.*)$/i', $trimmed, $m) === 1) {
                $action = strtolower($m[1]);
                $args = $this->tokenizeApacheArgs($m[2]);
                // edit / edit* syntax: <regex> <replacement> [condition]
                // append / add / set / merge syntax: <value> [condition]
                $targetValue = ($action === 'edit' || $action === 'edit*')
                    ? ($args[1] ?? '')
                    : ($args[0] ?? '');
                if ($targetValue === '') {
                    continue;
                }
                if (preg_match('/\bHttpOnly\b/i', $targetValue) === 1) {
                    $result['httponly'] = true;
                }
                if (preg_match('/\bSecure\b/i', $targetValue) === 1) {
                    $result['secure'] = true;
                }
                if (preg_match('/\bSameSite\s*=\s*(Strict|Lax|None)\b/i', $targetValue, $sm) === 1) {
                    $result['samesite'] = $this->normalizeSameSite($sm[1]);
                }
            }
        }

        return $result;
    }

    /**
     * Splits an Apache directive argument tail into whitespace-separated tokens, respecting single/double quotes.
     *
     * @return array<int, string>
     */
    private function tokenizeApacheArgs(string $str): array
    {
        $tokens = [];
        $len = strlen($str);
        $i = 0;

        while ($i < $len) {
            while ($i < $len && ($str[$i] === ' ' || $str[$i] === "\t")) {
                $i++;
            }
            if ($i >= $len) {
                break;
            }

            $buf = '';
            if ($str[$i] === '"' || $str[$i] === '\'') {
                $quote = $str[$i++];
                while ($i < $len && $str[$i] !== $quote) {
                    if ($str[$i] === '\\' && $i + 1 < $len) {
                        $i++;
                    }
                    $buf .= $str[$i++];
                }
                if ($i < $len && $str[$i] === $quote) {
                    $i++;
                }
            } else {
                while ($i < $len && $str[$i] !== ' ' && $str[$i] !== "\t") {
                    $buf .= $str[$i++];
                }
            }
            $tokens[] = $buf;
        }

        return $tokens;
    }

    /**
     * Extracts all setcookie(...) calls in PHP source that issue the OpenCart session cookie,
     * paired with up to 800 bytes of preceding context (for OC 4.x $option = [...] variables).
     * Strips PHP comments first so commented-out calls or comment apostrophes cannot cause false parses.
     *
     * @return array<int, array{args: string, context: string}>
     */
    private function extractSessionSetCookieCalls(string $code): array
    {
        $cleanCode = $this->stripPhpComments($code);
        $calls = [];
        $len = strlen($cleanCode);
        $offset = 0;

        while (preg_match('/\bsetcookie\s*\(/i', $cleanCode, $m, PREG_OFFSET_CAPTURE, $offset) === 1) {
            $matchStr = $m[0][0];
            $matchPos = (int) $m[0][1];
            $openParenPos = $matchPos + strlen($matchStr) - 1;

            // Walk balanced parentheses while respecting quoted strings
            $depth = 1;
            $i = $openParenPos + 1;
            $inQuote = null;
            while ($i < $len && $depth > 0) {
                $ch = $cleanCode[$i];
                if ($inQuote !== null) {
                    if ($ch === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($ch === $inQuote) {
                        $inQuote = null;
                    }
                } else {
                    if ($ch === '\'' || $ch === '"') {
                        $inQuote = $ch;
                    } elseif ($ch === '(') {
                        $depth++;
                    } elseif ($ch === ')') {
                        $depth--;
                    }
                }
                $i++;
            }

            if ($depth !== 0) {
                break;
            }

            $argsStr = substr($cleanCode, $openParenPos + 1, ($i - 1) - ($openParenPos + 1));
            $offset = $i;

            // Match OC 3/4 session_name / session->getId() AND OC 2.3 system/library/session.php $this->session_id
            if (preg_match('/session_name|session\s*->\s*getId\s*\(|\$this\s*->\s*session_id\b/i', $argsStr) === 1) {
                $ctxStart = max(0, $matchPos - 800);
                $calls[] = [
                    'args'    => $argsStr,
                    'context' => substr($cleanCode, $ctxStart, $matchPos - $ctxStart),
                ];
            }
        }

        return $calls;
    }

    /**
     * Analyzes a single PHP setcookie(...) argument list (both PHP 7.3+ options-array and positional 5/6/7-arg forms).
     *
     * @return array{httponly: bool, secure: bool, samesite: string}
     */
    private function analyzeSetCookieCall(
        string $argsStr,
        string $precedingContext,
        bool $phpHttpOnly,
        bool $phpSecure,
        string $phpSameSite,
        string $ocSameSite,
        bool $urlHttps
    ): array {
        $topArgs = $this->splitTopLevelArgs($argsStr);
        $argCount = count($topArgs);

        // Form A: PHP 7.3+ setcookie($name, $value, $optionsArrayOrVar)
        if ($argCount === 3) {
            $optExpr = trim($topArgs[2]);
            $optBody = '';
            if (preg_match('/^\[([\s\S]*)\]$/', $optExpr, $im)) {
                $optBody = $im[1];
            } elseif (preg_match('/^array\s*\(([\s\S]*)\)$/i', $optExpr, $im)) {
                $optBody = $im[1];
            } elseif (preg_match('/^\$([a-zA-Z_][a-zA-Z0-9_]*)$/', $optExpr, $vm)) {
                $varName = preg_quote($vm[1], '/');
                if (preg_match_all('/\$' . $varName . '\s*=\s*(?:\[([\s\S]*?)\]|array\s*\(([\s\S]*?)\))\s*;/i', $precedingContext, $am)) {
                    $lastIdx = count($am[0]) - 1;
                    $optBody = $am[1][$lastIdx] !== '' ? $am[1][$lastIdx] : $am[2][$lastIdx];
                }
            }

            if ($optBody !== '') {
                $httpOnly = false;
                if (preg_match('/[\'"]httponly[\'"]\s*=>\s*([^,\r\n\]]+)/i', $optBody, $hm)) {
                    $val = trim($hm[1]);
                    if (stripos($val, 'session.cookie_httponly') !== false) {
                        $httpOnly = $phpHttpOnly;
                    } elseif (preg_match('/^(?:true|1)$/i', $val)) {
                        $httpOnly = true;
                    }
                }

                $secure = false;
                if (preg_match('/[\'"]secure[\'"]\s*=>\s*([^,\r\n\]]+)/i', $optBody, $sm)) {
                    $val = trim($sm[1]);
                    if (stripos($val, 'session.cookie_secure') !== false) {
                        $secure = $phpSecure;
                    } elseif (preg_match('/^(?:true|1)$/i', $val)) {
                        $secure = true;
                    } elseif (stripos($val, 'HTTPS') !== false) {
                        $secure = $urlHttps;
                    }
                }

                $sameSite = '';
                if (preg_match('/[\'"]samesite[\'"]\s*=>\s*([^,\r\n\]]+)/i', $optBody, $ssm)) {
                    $val = trim($ssm[1]);
                    if (preg_match('/^[\'"](Strict|Lax|None)[\'"]$/i', $val, $lm)) {
                        $sameSite = $this->normalizeSameSite($lm[1]);
                    } elseif (stripos($val, 'session_samesite') !== false) {
                        $sameSite = $ocSameSite;
                    } elseif (stripos($val, 'session.cookie_samesite') !== false) {
                        $sameSite = $phpSameSite;
                    }
                }

                return ['httponly' => $httpOnly, 'secure' => $secure, 'samesite' => $sameSite];
            }
        }

        // Form B: Classic positional setcookie($name, $val, $exp, $path, $domain, $secure, $httponly)
        $httpOnly = false;
        if ($argCount >= 7) {
            $arg7 = trim($topArgs[6]);
            if (stripos($arg7, 'session.cookie_httponly') !== false) {
                $httpOnly = $phpHttpOnly;
            } elseif (preg_match('/^(?:true|1)$/i', $arg7)) {
                $httpOnly = true;
            }
        }

        $secure = false;
        if ($argCount >= 6) {
            $arg6 = trim($topArgs[5]);
            if (stripos($arg6, 'session.cookie_secure') !== false) {
                $secure = $phpSecure;
            } elseif (preg_match('/^(?:true|1)$/i', $arg6)) {
                $secure = true;
            } elseif (stripos($arg6, 'HTTPS') !== false) {
                $secure = $urlHttps;
            }
        }

        $sameSite = '';
        if ($argCount >= 4 && preg_match('/samesite\s*=\s*(Strict|Lax|None)/i', $topArgs[3], $pm)) {
            $sameSite = $this->normalizeSameSite($pm[1]);
        }

        return ['httponly' => $httpOnly, 'secure' => $secure, 'samesite' => $sameSite];
    }

    /**
     * Splits a PHP function argument string on top-level commas (outside nested (), [], and strings).
     *
     * @return array<int, string>
     */
    private function splitTopLevelArgs(string $argsStr): array
    {
        $args = [];
        $buf = '';
        $parenDepth = 0;
        $bracketDepth = 0;
        $inQuote = null;
        $len = strlen($argsStr);

        for ($i = 0; $i < $len; $i++) {
            $ch = $argsStr[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $argsStr[++$i];
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === '\'' || $ch === '"') {
                $inQuote = $ch;
                $buf .= $ch;
            } elseif ($ch === '(') {
                $parenDepth++;
                $buf .= $ch;
            } elseif ($ch === ')') {
                $parenDepth = max(0, $parenDepth - 1);
                $buf .= $ch;
            } elseif ($ch === '[') {
                $bracketDepth++;
                $buf .= $ch;
            } elseif ($ch === ']') {
                $bracketDepth = max(0, $bracketDepth - 1);
                $buf .= $ch;
            } elseif ($ch === ',' && $parenDepth === 0 && $bracketDepth === 0) {
                $args[] = trim($buf);
                $buf = '';
            } else {
                $buf .= $ch;
            }
        }

        if (trim($buf) !== '') {
            $args[] = trim($buf);
        }

        return $args;
    }

    private function normalizeSameSite(string $raw): string
    {
        $low = strtolower(trim($raw));
        if ($low === 'strict') {
            return 'Strict';
        }
        if ($low === 'lax') {
            return 'Lax';
        }
        if ($low === 'none') {
            return 'None';
        }
        return '';
    }

    /**
     * @param array<int, string> $values
     */
    private function pickWeakestSameSite(array $values): string
    {
        if ($values === []) {
            return '';
        }
        $rank = ['' => 0, 'None' => 1, 'Lax' => 2, 'Strict' => 3];
        $weakest = 'Strict';
        foreach ($values as $v) {
            $norm = $this->normalizeSameSite($v);
            if (($rank[$norm] ?? 0) < ($rank[$weakest] ?? 0)) {
                $weakest = $norm;
            }
        }
        return $weakest;
    }

    /**
     * Inspects OC 3.x/4.x oc_theme DB overrides locally for Twig SSTI or JS skimmer indicators.
     * Uses SELECT COUNT(*) for exact total, filters status = 1 when available (OC 4.1+),
     * and inspects rows in bounded chunks with LEFT(code, 65536) to avoid memory exhaustion.
     *
     * @return array{total: int, suspicious: int}
     */
    private function inspectThemeDbOverrides(): array
    {
        $prefix = $this->escapeIdentifier($this->ctx->dbPrefix);
        $hasStatus = $this->ctx->columnExists('theme', 'status');
        $hasThemeId = $this->ctx->columnExists('theme', 'theme_id');
        $whereClause = $hasStatus ? ' WHERE status = 1' : '';
        $orderClause = $hasThemeId ? ' ORDER BY theme_id ASC' : '';
        $maxChars = self::MAX_THEME_DB_CHUNK_CHARS;
        $pattern = '/_self\.env|registerUndefinedFilterCallback|getFilter\s*\(|->\s*call_user_func|\|\s*(?:filter|map|reduce|sort)\s*\(\s*[\'"](?:system|exec|passthru|shell_exec)|\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(|document\.createElement\s*\(\s*[\'"]script[\'"]\s*\).{0,300}(?:fromCharCode|atob)/is';

        try {
            $countRows = $this->ctx->query("SELECT COUNT(*) AS cnt FROM `{$prefix}theme`{$whereClause}");
            $total = (int) ($countRows[0]['cnt'] ?? 0);
            if ($total <= 0) {
                return ['total' => 0, 'suspicious' => 0];
            }

            $suspicious = 0;
            $inspected = 0;
            $limitMax = min($total, self::MAX_THEME_DB_INSPECT_ROWS);

            while ($inspected < $limitMax) {
                $batchSize = min(self::THEME_DB_BATCH_SIZE, $limitMax - $inspected);
                $rows = $this->ctx->query(
                    "SELECT LEFT(code, {$maxChars}) AS code FROM `{$prefix}theme`{$whereClause}{$orderClause} LIMIT {$batchSize} OFFSET {$inspected}"
                );
                if ($rows === []) {
                    break;
                }
                foreach ($rows as $row) {
                    $code = (string) ($row['code'] ?? '');
                    if ($code !== '' && @preg_match($pattern, $code) === 1) {
                        $suspicious++;
                    }
                }
                $fetched = count($rows);
                $inspected += $fetched;
                if ($fetched < $batchSize) {
                    break;
                }
            }

            return ['total' => $total, 'suspicious' => $suspicious];
        } catch (\Throwable $e) {
            return ['total' => 0, 'suspicious' => 0];
        }
    }

    private function detectWritableConfigs(): bool
    {
        // Use dirAdmin directly so custom or relocated admin folders are always checked accurately
        foreach ([$this->ctx->dirRoot . 'config.php', $this->ctx->dirAdmin . 'config.php'] as $path) {
            if (@is_file($path)) {
                $perms = @fileperms($path);
                $isWorldWritable = is_int($perms) && (($perms & 0x0002) !== 0);
                if ($isWorldWritable || @is_writable($path)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @return array<int, string>
     */
    private function detectExposedSensitiveFiles(): array
    {
        $hits = [];
        foreach (self::SENSITIVE_PUBLIC_FILES as $rel) {
            $resolved = $this->ctx->resolveSafePath($rel);
            if ($resolved !== null) {
                $hits[] = $rel;
            }
        }
        return $hits;
    }

    private function isPathInsideWebRoot(string $path): bool
    {
        $realRoot = @realpath($this->ctx->dirRoot);
        $realTarget = @realpath($path);
        if ($realRoot === false || $realTarget === false) {
            // Fallback lexical check when target directory does not exist yet (collapses ".." segments safely)
            $normRoot = $this->normalizeLexicalPath($this->ctx->dirRoot);
            $normTarget = $this->normalizeLexicalPath($path);
            if ($normRoot === '' || $normTarget === '') {
                return false;
            }
            return EnvironmentContext::isPathWithin($normTarget, $normRoot);
        }
        return EnvironmentContext::isPathWithin($realTarget, $realRoot);
    }

    /**
     * Escapes backticks in a MySQL/MariaDB identifier prefix as defense-in-depth.
     */
    private function escapeIdentifier(string $identifier): string
    {
        return str_replace('`', '``', $identifier);
    }

    /**
     * Collapses "." and ".." segments lexically so non-existent paths using "../storage/" do not falsely appear inside webroot.
     */
    private function normalizeLexicalPath(string $path): string
    {
        $norm = str_replace('\\', '/', $path);
        $prefix = '';
        if (preg_match('/^([a-zA-Z]:\/|\/)/', $norm, $m) === 1) {
            $prefix = $m[1];
            $norm = substr($norm, strlen($prefix));
        }

        $stack = [];
        foreach (explode('/', $norm) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($stack);
            } else {
                $stack[] = $seg;
            }
        }

        return $prefix . implode('/', $stack);
    }

    private function safeCountQuery(string $sql): int
    {
        try {
            $rows = $this->ctx->query($sql);
            return (int) ($rows[0]['cnt'] ?? 0);
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Safely reads a scalar setting as string without triggering PHP Array-to-string warnings on serialized rows.
     */
    private function getStringSetting(string $key, string $default = ''): string
    {
        $val = $this->ctx->getSetting($key, $default);
        return is_scalar($val) ? (string) $val : $default;
    }

    /**
     * @param mixed $raw
     */
    private function toBool($raw): bool
    {
        if (is_bool($raw)) {
            return $raw;
        }
        if (is_numeric($raw)) {
            return ((int) $raw) !== 0;
        }
        if (is_string($raw)) {
            $low = strtolower(trim($raw));
            return $low === '1' || $low === 'true' || $low === 'yes' || $low === 'on';
        }
        return false;
    }

    /**
     * Normalizes serialized JSON/array/delimited OpenCart settings to bounded lowercase string lists
     * matching server StoreFactsSchema limits (max 50 items, max 160 bytes each).
     *
     * @param mixed $raw
     * @return array<int, string>
     */
    private function normalizeSettingList($raw): array
    {
        if (is_string($raw)) {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                $raw = $decoded;
            } else {
                $raw = preg_split('/[\r\n,\s]+/', $raw) ?: [];
            }
        }
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $item) {
            if (!is_scalar($item)) {
                continue;
            }
            $val = substr(strtolower(trim((string) $item)), 0, self::MAX_FACT_STRING_BYTES);
            if ($val !== '') {
                $out[] = $val;
            }
        }
        return array_slice(array_values(array_unique($out)), 0, self::MAX_FACT_ARRAY_ITEMS);
    }

    /**
     * Resolves active storefront theme directory names across OC 1.5–4.x (in addition to "default"),
     * strictly sanitized to safe single path segments.
     *
     * @return array<int, string>
     */
    private function resolveActiveThemeDirs(): array
    {
        $rawCandidates = [];
        $configTheme = trim($this->getStringSetting('config_theme', ''));
        if ($configTheme !== '') {
            $rawCandidates[] = $configTheme;
            if (stripos($configTheme, 'theme_') === 0) {
                $rawCandidates[] = substr($configTheme, 6);
            }
            $themeSpecificDir = trim($this->getStringSetting('theme_' . $configTheme . '_directory', ''));
            if ($themeSpecificDir !== '') {
                $rawCandidates[] = $themeSpecificDir;
            }
            $directDir = trim($this->getStringSetting($configTheme . '_directory', ''));
            if ($directDir !== '') {
                $rawCandidates[] = $directDir;
            }
        }

        $defaultThemeDir = trim($this->getStringSetting('theme_default_directory', ''));
        if ($defaultThemeDir !== '') {
            $rawCandidates[] = $defaultThemeDir;
        }

        $configTemplate = trim($this->getStringSetting('config_template', ''));
        if ($configTemplate !== '') {
            $rawCandidates[] = $configTemplate;
        }

        $rawCandidates[] = 'default';

        $themes = [];
        foreach ($rawCandidates as $cand) {
            $clean = trim($cand);
            if (preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $clean) === 1) {
                $themes[$clean] = true;
            }
        }

        return array_keys($themes);
    }

    /**
     * Counts high-signal Magecart/JS skimmer or obfuscated PHP eval patterns in core bootstrap,
     * checkout, common JS, and active/default theme files across OC 1.5–4.x,
     * reading via readCoreOrModifiedFile() so OCMOD/VQMod-injected skimmers are detected.
     */
    private function countCoreSkimmerIndicators(): int
    {
        $targets = [
            'index.php',
            'system/framework.php',
            'catalog/controller/checkout/checkout.php',
            'catalog/controller/checkout/confirm.php',
            'catalog/view/javascript/common.js',
            'catalog/view/template/common/footer.twig',
            'catalog/view/template/common/header.twig',
            'catalog/view/template/checkout/checkout.twig',
            'catalog/view/template/checkout/confirm.twig',
        ];

        foreach ($this->resolveActiveThemeDirs() as $themeDir) {
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/common/footer.twig';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/common/header.twig';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/common/footer.tpl';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/common/header.tpl';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/checkout/checkout.twig';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/checkout/confirm.twig';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/checkout/checkout.tpl';
            $targets[] = 'catalog/view/theme/' . $themeDir . '/template/checkout/confirm.tpl';

            if ($themeDir !== 'default' && @is_dir($this->ctx->dirRoot . 'extension/' . $themeDir)) {
                $targets[] = 'extension/' . $themeDir . '/catalog/view/template/common/footer.twig';
                $targets[] = 'extension/' . $themeDir . '/catalog/view/template/common/header.twig';
                $targets[] = 'extension/' . $themeDir . '/catalog/view/template/checkout/checkout.twig';
                $targets[] = 'extension/' . $themeDir . '/catalog/view/template/checkout/confirm.twig';
            }
        }

        $targets = array_values(array_unique($targets));
        $patterns = [
            '/eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
            '/\b(?:eval|Function)\s*\(\s*(?:atob|unescape|String\.fromCharCode)\s*\(/i',
            '/document\.createElement\s*\(\s*[\'"]script[\'"]\s*\).{0,400}(?:fromCharCode|atob\s*\()/is',
        ];

        $hits = 0;
        foreach ($targets as $rel) {
            $content = $this->readCoreOrModifiedFile($rel, self::MAX_THEME_CODE_BYTES);
            if ($content === '') {
                continue;
            }
            foreach ($patterns as $regex) {
                if (@preg_match($regex, $content) === 1) {
                    $hits++;
                    break;
                }
            }
        }
        return $hits;
    }

    /**
     * Counts executable PHP/phtml/phar scripts inside storage/upload/, OC 1.5 download/, and image/
     * (including image/cache/), with per-directory budgets, visited-entry caps, and a wall-clock deadline.
     */
    private function countRoguePhpInUploads(): int
    {
        // Scan upload directories BEFORE image/ so large product image trees never starve upload checks
        $scanSpecs = [
            [
                'dir'        => $this->ctx->dirStorage . 'upload/',
                'maxChecked' => self::MAX_WALK_CHECKED_FILES,
                'maxVisited' => self::MAX_UPLOAD_DIR_VISITED_ENTRIES,
                'seconds'    => 1.0,
            ],
            [
                'dir'        => $this->ctx->dirRoot . 'download/',
                'maxChecked' => self::MAX_WALK_CHECKED_FILES,
                'maxVisited' => self::MAX_UPLOAD_DIR_VISITED_ENTRIES,
                'seconds'    => 1.0,
            ],
            [
                'dir'        => $this->ctx->dirImage,
                'maxChecked' => self::MAX_WALK_CHECKED_FILES,
                'maxVisited' => self::MAX_WALK_VISITED_ENTRIES,
                'seconds'    => 1.5,
            ],
        ];

        $overallDeadline = microtime(true) + self::MAX_WALK_WALL_SECONDS;
        $scannedRealDirs = [];
        $hits = 0;

        foreach ($scanSpecs as $spec) {
            $dir = $spec['dir'];
            if (microtime(true) >= $overallDeadline) {
                break;
            }
            if (@is_link($dir) || !@is_dir($dir) || !@is_readable($dir)) {
                continue;
            }
            $realDir = @realpath($dir);
            if ($realDir === false || isset($scannedRealDirs[$realDir])) {
                continue;
            }
            $scannedRealDirs[$realDir] = true;

            $dirChecked = 0;
            $dirVisited = 0;
            $dirDeadline = min($overallDeadline, microtime(true) + $spec['seconds']);

            try {
                // CATCH_GET_CHILD ensures a single unreadable subdirectory does not abort scanning sibling folders;
                // intentionally do NOT skip image/cache/ because stock OpenCart .htaccess does not block PHP there
                $it = new \RecursiveIteratorIterator(
                    new \RecursiveCallbackFilterIterator(
                        new \RecursiveDirectoryIterator($realDir, \FilesystemIterator::SKIP_DOTS),
                        static function (\SplFileInfo $current): bool {
                            if ($current->isLink()) {
                                return false;
                            }
                            if ($current->isDir()) {
                                $name = strtolower($current->getFilename());
                                return $name !== 'vendor' && $name !== 'node_modules';
                            }
                            return true;
                        }
                    ),
                    \RecursiveIteratorIterator::LEAVES_ONLY,
                    \RecursiveIteratorIterator::CATCH_GET_CHILD
                );
                foreach ($it as $file) {
                    if ($dirChecked >= $spec['maxChecked'] || $dirVisited >= $spec['maxVisited']) {
                        break;
                    }
                    $dirVisited++;
                    if (($dirVisited & 63) === 0 && microtime(true) >= $dirDeadline) {
                        break;
                    }
                    if (!$file instanceof \SplFileInfo || $file->isLink() || !$file->isFile()) {
                        continue;
                    }
                    $dirChecked++;
                    if (in_array(strtolower($file->getExtension()), self::ROGUE_PHP_EXTENSIONS, true)) {
                        $hits++;
                    }
                }
            } catch (\Throwable $e) {
                // Skip unreadable directories
            }
        }
        return $hits;
    }

    /**
     * Counts recently modified PHP/phtml/phar files across admin/, OC 4 extension/, and catalog/
     * matching high-signal web-shell obfuscation or superglobal execution patterns,
     * with independent per-directory budgets and wall-clock deadline caps.
     */
    private function countRecentWebshellPatterns(): int
    {
        $sinceTs = time() - (30 * 86400);
        $pattern = '/(?:\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(|(?<!->)(?<!::)\b(?:eval|assert|system|passthru|exec|shell_exec)\s*\(\s*(?:@\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\b)/i';

        $scanSpecs = [
            [
                'dir'        => $this->ctx->dirAdmin,
                'maxChecked' => self::MAX_WEBSHELL_DIR_CHECKED_FILES,
                'maxVisited' => self::MAX_WEBSHELL_DIR_VISITED_ENTRIES,
                'seconds'    => 1.2,
            ],
            [
                'dir'        => $this->ctx->dirRoot . 'extension/',
                'maxChecked' => self::MAX_WEBSHELL_DIR_CHECKED_FILES,
                'maxVisited' => self::MAX_WEBSHELL_DIR_VISITED_ENTRIES,
                'seconds'    => 1.2,
            ],
            [
                'dir'        => $this->ctx->dirCatalog,
                'maxChecked' => self::MAX_WEBSHELL_DIR_CHECKED_FILES,
                'maxVisited' => self::MAX_WEBSHELL_DIR_VISITED_ENTRIES,
                'seconds'    => 1.2,
            ],
        ];

        $overallDeadline = microtime(true) + self::MAX_WALK_WALL_SECONDS;
        $scannedRealDirs = [];
        $hits = 0;

        foreach ($scanSpecs as $spec) {
            $dir = $spec['dir'];
            if (microtime(true) >= $overallDeadline) {
                break;
            }
            if (@is_link($dir) || !@is_dir($dir) || !@is_readable($dir)) {
                continue;
            }
            $realDir = @realpath($dir);
            if ($realDir === false || isset($scannedRealDirs[$realDir])) {
                continue;
            }
            $scannedRealDirs[$realDir] = true;

            $dirChecked = 0;
            $dirVisited = 0;
            $dirDeadline = min($overallDeadline, microtime(true) + $spec['seconds']);
            $realDirPrefixLen = strlen(rtrim($realDir, '/\\')) + 1;

            try {
                $it = new \RecursiveIteratorIterator(
                    new \RecursiveCallbackFilterIterator(
                        new \RecursiveDirectoryIterator($realDir, \FilesystemIterator::SKIP_DOTS),
                        static function (\SplFileInfo $current): bool {
                            if ($current->isLink()) {
                                return false;
                            }
                            if ($current->isDir()) {
                                $name = strtolower($current->getFilename());
                                return $name !== 'cache'
                                    && $name !== 'vendor'
                                    && $name !== 'node_modules'
                                    && strpos($name, 'ocaudit') === false;
                            }
                            return true;
                        }
                    ),
                    \RecursiveIteratorIterator::LEAVES_ONLY,
                    \RecursiveIteratorIterator::CATCH_GET_CHILD
                );
                foreach ($it as $file) {
                    if ($dirChecked >= $spec['maxChecked'] || $dirVisited >= $spec['maxVisited']) {
                        break;
                    }
                    $dirVisited++;
                    if (($dirVisited & 63) === 0 && microtime(true) >= $dirDeadline) {
                        break;
                    }
                    if (!$file instanceof \SplFileInfo || $file->isLink() || !$file->isFile()) {
                        continue;
                    }
                    if (!in_array(strtolower($file->getExtension()), self::ROGUE_PHP_EXTENSIONS, true)) {
                        continue;
                    }
                    $path = $file->getPathname();
                    // Check only the portion relative to $realDir so stores hosted under a path containing "ocaudit" still scan
                    $relFromDir = substr($path, $realDirPrefixLen);
                    if (is_string($relFromDir) && stripos($relFromDir, 'ocaudit') !== false) {
                        continue;
                    }
                    // Use @filemtime() instead of SplFileInfo::getMTime() so mid-scan file deletion never aborts iteration
                    $mtime = @filemtime($path);
                    if (!is_int($mtime) || $mtime < $sinceTs) {
                        continue;
                    }
                    $dirChecked++;
                    if (microtime(true) >= $dirDeadline) {
                        break;
                    }
                    $content = @file_get_contents($path, false, null, 0, self::MAX_SOURCE_READ_BYTES);
                    if (is_string($content) && @preg_match($pattern, $content) === 1) {
                        $hits++;
                    }
                }
            } catch (\Throwable $e) {
                // Skip unreadable directories
            }
        }
        return $hits;
    }
}
