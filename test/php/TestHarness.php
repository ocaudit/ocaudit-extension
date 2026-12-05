<?php
declare(strict_types=1);

namespace OCAudit\Tests;

use OCAudit\Core\EnvironmentContext;

/**
 * Zero-dependency PHP 7.1-8.5 test harness for OCAudit extension unit & integration tests.
 */
final class AssertionFailure extends \RuntimeException
{
}

final class TestRunner
{
    /** @var int */
    private $passed = 0;

    /** @var int */
    private $failed = 0;

    /** @var array<int, array<string, string>> */
    private $failures = [];

    /** @var string */
    private $currentSuite = '';

    public function suite(string $name): void
    {
        $this->currentSuite = $name;
        echo "\n=== " . $name . " ===\n";
    }

    public function test(string $name, callable $fn): void
    {
        try {
            $fn($this);
            $this->passed++;
            echo "  [PASS] " . $name . "\n";
        } catch (\Throwable $e) {
            $this->failed++;
            $label = ($this->currentSuite !== '' ? ($this->currentSuite . ' :: ') : '') . $name;
            $location = $e->getFile() . ':' . (string) $e->getLine();
            $this->failures[] = [
                'test'     => $label,
                'message'  => $e->getMessage(),
                'location' => $location,
                'class'    => get_class($e),
            ];
            echo "  [FAIL] " . $name . "\n";
            echo "         " . get_class($e) . ': ' . $e->getMessage() . ' (' . $location . ")\n";
        }
    }

    public function assertTrue($value, string $msg = ''): void
    {
        if ($value !== true) {
            $this->fail($msg !== '' ? $msg : ('Expected true, got ' . $this->export($value)));
        }
    }

    public function assertFalse($value, string $msg = ''): void
    {
        if ($value !== false) {
            $this->fail($msg !== '' ? $msg : ('Expected false, got ' . $this->export($value)));
        }
    }

    public function assertSame($expected, $actual, string $msg = ''): void
    {
        if ($expected !== $actual) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected ' . $this->export($expected) . ', got ' . $this->export($actual));
        }
    }

    public function assertNotSame($unexpected, $actual, string $msg = ''): void
    {
        if ($unexpected === $actual) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Did not expect ' . $this->export($actual));
        }
    }

    public function assertEquals($expected, $actual, string $msg = ''): void
    {
        if ($expected != $actual) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected == ' . $this->export($expected) . ', got ' . $this->export($actual));
        }
    }

    public function assertContains(string $needle, string $haystack, string $msg = ''): void
    {
        if (strpos($haystack, $needle) === false) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected string to contain ' . $this->export($needle) . '; actual=' . $this->export($haystack));
        }
    }

    public function assertNotContains(string $needle, string $haystack, string $msg = ''): void
    {
        if (strpos($haystack, $needle) !== false) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected string NOT to contain ' . $this->export($needle));
        }
    }

    public function assertArrayHasKey($key, array $arr, string $msg = ''): void
    {
        if (!array_key_exists($key, $arr)) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Missing expected array key ' . $this->export($key));
        }
    }

    public function assertArrayNotHasKey($key, array $arr, string $msg = ''): void
    {
        if (array_key_exists($key, $arr)) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Unexpected array key ' . $this->export($key));
        }
    }

    public function assertGreaterThan($min, $actual, string $msg = ''): void
    {
        if (!($actual > $min)) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected value > ' . $this->export($min) . ', got ' . $this->export($actual));
        }
    }

    public function assertLessThanOrEqual($max, $actual, string $msg = ''): void
    {
        if (!($actual <= $max)) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected value <= ' . $this->export($max) . ', got ' . $this->export($actual));
        }
    }

    public function assertRegex(string $pattern, string $subject, string $msg = ''): void
    {
        if (preg_match($pattern, $subject) !== 1) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Pattern ' . $pattern . ' did not match subject');
        }
    }

    public function assertNotRegex(string $pattern, string $subject, string $msg = ''): void
    {
        if (preg_match($pattern, $subject) === 1) {
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Pattern ' . $pattern . ' unexpectedly matched subject');
        }
    }

    public function assertThrows(string $expectedClass, callable $fn, string $msg = ''): \Throwable
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            if ($e instanceof $expectedClass) {
                return $e;
            }
            $prefix = $msg !== '' ? ($msg . ': ') : '';
            $this->fail($prefix . 'Expected exception ' . $expectedClass . ', got ' . get_class($e) . ': ' . $e->getMessage());
        }
        $prefix = $msg !== '' ? ($msg . ': ') : '';
        $this->fail($prefix . 'Expected exception ' . $expectedClass . ', but none was thrown');
        throw new AssertionFailure('unreachable');
    }

    public function fail(string $msg): void
    {
        throw new AssertionFailure($msg);
    }

    public function summary(): int
    {
        $total = $this->passed + $this->failed;
        echo "\n------------------------------------------------------------\n";
        echo sprintf("PHP Test Summary (PHP %s): %d passed, %d failed, %d total\n", PHP_VERSION, $this->passed, $this->failed, $total);
        if ($this->failures !== []) {
            echo "\nFailures:\n";
            foreach ($this->failures as $idx => $f) {
                echo sprintf("  %d) %s\n     %s: %s (%s)\n", $idx + 1, $f['test'], $f['class'], $f['message'], $f['location']);
            }
        }
        echo "------------------------------------------------------------\n";

        return ($this->failed === 0 && $this->passed > 0) ? 0 : 1;
    }

    private function export($value): string
    {
        if (is_string($value)) {
            if (strlen($value) > 160) {
                return var_export(substr($value, 0, 160) . '...', true);
            }
            return var_export($value, true);
        }
        if (is_array($value)) {
            $json = @json_encode($value);
            if (is_string($json)) {
                return strlen($json) > 200 ? (substr($json, 0, 200) . '...') : $json;
            }
            return 'array(' . count($value) . ')';
        }
        if (is_object($value)) {
            return get_class($value);
        }
        return var_export($value, true);
    }
}

final class TempWorkspace
{
    /** @var string */
    public $root;

    /** @var array<int, string> */
    private static $registeredRoots = [];

    /** @var bool */
    private static $shutdownRegistered = false;

    public function __construct(string $prefix = 'ocaudit_test_')
    {
        $base = rtrim(sys_get_temp_dir(), '/\\');
        $suffix = (string) getmypid() . '_' . bin2hex(random_bytes(6));
        $dir = $base . DIRECTORY_SEPARATOR . $prefix . $suffix;
        if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new \RuntimeException('Failed to create temp workspace: ' . $dir);
        }
        $real = @realpath($dir);
        $this->root = is_string($real) ? $real : $dir;

        self::$registeredRoots[] = $this->root;
        if (!self::$shutdownRegistered) {
            self::$shutdownRegistered = true;
            register_shutdown_function(function (): void {
                foreach (self::$registeredRoots as $r) {
                    if (is_string($r) && $r !== '' && is_dir($r)) {
                        self::removeTree($r);
                    }
                }
            });
        }
    }

    public function path(string $rel = ''): string
    {
        $rel = ltrim(str_replace('\\', '/', $rel), '/');
        if ($rel === '') {
            return $this->root;
        }
        return $this->root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
    }

    public function mkdir(string $rel, int $mode = 0755): string
    {
        $full = $this->path($rel);
        if (!is_dir($full) && !@mkdir($full, $mode, true) && !is_dir($full)) {
            throw new \RuntimeException('Failed to mkdir: ' . $full);
        }
        return $full;
    }

    public function writeFile(string $rel, string $content, ?int $mtime = null): string
    {
        $full = $this->path($rel);
        $dir = dirname($full);
        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new \RuntimeException('Failed to create parent dir: ' . $dir);
        }
        if (file_put_contents($full, $content) === false) {
            throw new \RuntimeException('Failed to write file: ' . $full);
        }
        if ($mtime !== null) {
            @touch($full, $mtime);
        }
        return $full;
    }

    /**
     * Creates a minimal realistic OpenCart store directory tree and returns path config for EnvironmentContext.
     *
     * @return array<string, string>
     */
    public function createStoreSkeleton(string $ocVersion = '3.0.4.0'): array
    {
        $this->mkdir('admin');
        $this->mkdir('catalog');
        $this->mkdir('system');
        $this->mkdir('system/library');
        $this->mkdir('system/storage/cache');
        $this->mkdir('system/storage/logs');
        $this->mkdir('system/storage/upload');
        $this->mkdir('system/storage/modification');
        $this->mkdir('image');

        if (version_compare($ocVersion, '2.0.0.0', '<')) {
            $this->mkdir('download');
            $this->mkdir('system/cache');
            $this->mkdir('system/logs');
        }
        if (version_compare($ocVersion, '4.0.0.0', '>=')) {
            $this->mkdir('extension');
        }

        $sep = '/';
        $root = rtrim(str_replace('\\', '/', $this->root), '/') . $sep;

        return [
            'opencart_version' => $ocVersion,
            'dir_root'         => $root,
            'dir_admin'        => $root . 'admin/',
            'dir_catalog'      => $root . 'catalog/',
            'dir_system'       => $root . 'system/',
            'dir_storage'      => version_compare($ocVersion, '2.0.0.0', '<')
                ? ($root . 'system/')
                : ($root . 'system/storage/'),
            'dir_image'        => $root . 'image/',
            'store_url'        => 'https://shop.example.test/',
            'db_prefix'        => 'oc_',
        ];
    }

    public function cleanup(): void
    {
        if (is_dir($this->root)) {
            self::removeTree($this->root);
        }
    }

    public static function removeTree(string $dir): void
    {
        if (is_link($dir) || is_file($dir)) {
            @unlink($dir);
            return;
        }
        if (!is_dir($dir)) {
            return;
        }
        @chmod($dir, 0700);
        $items = @scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $child = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_link($child) || !is_dir($child)) {
                    @chmod($child, 0600);
                    @unlink($child);
                } else {
                    self::removeTree($child);
                }
            }
        }
        @rmdir($dir);
    }
}

final class MockDb
{
    /** @var array<string, array<int, string>> */
    private $tables = [];

    /** @var array<int, callable> */
    private $handlers = [];

    /** @var array<int, string> */
    public $queries = [];

    /**
     * @param array<string, array<int, string>> $tables Map of tableName => column names
     */
    public function __construct(array $tables = [])
    {
        $this->tables = $tables;
    }

    /**
     * @param array<int, string> $columns
     */
    public function addTable(string $name, array $columns = []): void
    {
        $this->tables[$name] = $columns;
    }

    /**
     * Adds a handler: function(string $sql): ?array. Return null to fall through.
     */
    public function addHandler(callable $handler): void
    {
        $this->handlers[] = $handler;
    }

    /**
     * Adds a regex-matched query stub returning fixed rows (or callable($matches, $sql): array).
     *
     * @param array<int, array<string, mixed>>|callable $result
     */
    public function onMatch(string $regex, $result): void
    {
        $this->handlers[] = function (string $sql) use ($regex, $result): ?array {
            $m = [];
            if (preg_match($regex, $sql, $m) === 1) {
                if (is_callable($result)) {
                    $out = $result($m, $sql);
                    return is_array($out) ? $out : [];
                }
                return is_array($result) ? $result : [];
            }
            return null;
        };
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function query(string $sql): array
    {
        $this->queries[] = $sql;
        $trimmedSql = trim($sql);

        // Built-in SHOW TABLES (bare) and SHOW TABLES LIKE '...' run before custom SELECT handlers
        if (strcasecmp($trimmedSql, 'SHOW TABLES') === 0) {
            $rows = [];
            foreach ($this->tables as $tableName => $cols) {
                $rows[] = ['Tables_in_test' => $tableName];
            }
            return $rows;
        }

        $m = [];
        if (preg_match("/^SHOW\s+TABLES\s+LIKE\s+'([^']+)'/i", $trimmedSql, $m) === 1) {
            $pattern = str_replace(['\\_', '\\%'], ['_', '%'], $m[1]);
            $rows = [];
            foreach ($this->tables as $tableName => $cols) {
                if (strcasecmp($tableName, $pattern) === 0) {
                    $rows[] = ['Tables_in_test' => $tableName];
                }
            }
            return $rows;
        }

        // Built-in SHOW COLUMNS FROM `table` LIKE 'col' OR SHOW COLUMNS FROM `table`
        if (preg_match("/^SHOW\s+COLUMNS\s+FROM\s+`?([^`\s]+)`?(?:\s+LIKE\s+'([^']+)')?/i", $trimmedSql, $m) === 1) {
            $tableName = $m[1];
            $colPattern = isset($m[2]) ? str_replace(['\\_', '\\%'], ['_', '%'], $m[2]) : null;
            if (!isset($this->tables[$tableName])) {
                return [];
            }
            $rows = [];
            foreach ($this->tables[$tableName] as $col) {
                if ($colPattern === null || strcasecmp($col, $colPattern) === 0) {
                    $rows[] = ['Field' => $col];
                }
            }
            return $rows;
        }

        // Custom handlers for SELECT / query stubs
        foreach ($this->handlers as $handler) {
            $res = $handler($sql);
            if ($res !== null) {
                return $res;
            }
        }

        return [];
    }

    public function asCallable(): callable
    {
        $db = $this;
        return function (string $sql) use ($db): array {
            return $db->query($sql);
        };
    }
}

final class MockSettings
{
    /** @var array<string, mixed> */
    private $data = [];

    /** @var array<int, array<string, mixed>> */
    public $saveCalls = [];

    /**
     * @param array<string, mixed> $initial
     */
    public function __construct(array $initial = [])
    {
        $this->data = $initial;
    }

    public function get(string $key, $default = null)
    {
        return array_key_exists($key, $this->data) ? $this->data[$key] : $default;
    }

    public function set(string $key, $value): void
    {
        $this->data[$key] = $value;
    }

    /**
     * Simulates OpenCart editSetting() behavior: replaces all keys with the module prefix.
     *
     * @param array<string, mixed> $values
     */
    public function save(array $values): void
    {
        $this->saveCalls[] = $values;
        foreach ($values as $k => $v) {
            $this->data[(string) $k] = $v;
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function all(): array
    {
        return $this->data;
    }
}

/**
 * Helper utilities shared across test cases.
 */
final class TestHelper
{
    /**
     * Builds an EnvironmentContext backed by TempWorkspace, MockDb, and MockSettings.
     *
     * @param array<string, mixed> $overrides
     */
    public static function makeContext(
        TempWorkspace $ws,
        string $ocVersion = '3.0.4.0',
        ?MockDb $db = null,
        ?MockSettings $settings = null,
        array $overrides = []
    ): EnvironmentContext {
        $config = $ws->createStoreSkeleton($ocVersion);
        $db = $db !== null ? $db : new MockDb();
        $settings = $settings !== null ? $settings : new MockSettings();

        $config['db_query'] = $db->asCallable();
        $config['get_setting'] = function (string $key, $default = null) use ($settings) {
            return $settings->get($key, $default);
        };
        $config['save_settings'] = function (array $values) use ($settings): void {
            $settings->save($values);
        };

        foreach ($overrides as $k => $v) {
            $config[$k] = $v;
        }

        return new EnvironmentContext($config);
    }

    /**
     * Invokes a private or protected instance method cleanly across PHP 7.1-8.5 without PHP 8.5 deprecation warnings.
     *
     * @param object $obj
     * @param array<int, mixed> $args
     * @return mixed
     */
    public static function callPrivate($obj, string $method, array $args = [])
    {
        $ref = new \ReflectionMethod($obj, $method);
        if (PHP_VERSION_ID < 80100) {
            $ref->setAccessible(true);
        }
        return $ref->invokeArgs($obj, $args);
    }

    /**
     * Invokes a private or protected static method cleanly across PHP 7.1-8.5 without PHP 8.5 deprecation warnings.
     *
     * @param array<int, mixed> $args
     * @return mixed
     */
    public static function callPrivateStatic(string $class, string $method, array $args = [])
    {
        $ref = new \ReflectionMethod($class, $method);
        if (PHP_VERSION_ID < 80100) {
            $ref->setAccessible(true);
        }
        return $ref->invokeArgs(null, $args);
    }

    /**
     * Checks whether the current OS supports POSIX permissions and symlinks reliably.
     */
    public static function isPosix(): bool
    {
        return DIRECTORY_SEPARATOR === '/';
    }

    /**
     * Returns octal permission bits (e.g. 0600, 0700) for a file/dir, or null on error.
     */
    public static function filePerms(string $path): ?int
    {
        clearstatcache(true, $path);
        $perms = @fileperms($path);
        if ($perms === false) {
            return null;
        }
        return $perms & 0777;
    }
}

/**
 * Ephemeral local HTTP server (php -S 127.0.0.1:<port>) for offline end-to-end tests of
 * ApiClient, AuditEngine, and AjaxDispatcher without hitting any external network.
 */
final class LoopbackApiServer
{
    /** @var TempWorkspace */
    private $ws;
    /** @var resource|null */
    private $proc = null;
    /** @var string */
    public $baseUrl = '';
    /** @var string */
    private $configFile = '';
    /** @var string */
    private $logFile = '';
    /** @var string|false */
    private $prevEnv = false;

    public function __construct()
    {
        $this->ws = new TempWorkspace('oca_mock_api_');
        $this->configFile = $this->ws->path('routes.json');
        $this->logFile = $this->ws->path('requests.jsonl');
        file_put_contents($this->configFile, '{}');
        file_put_contents($this->logFile, '');

        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            throw new \RuntimeException('Failed to allocate loopback port: ' . (string) $errstr);
        }
        $addr = stream_socket_get_name($sock, false);
        fclose($sock);
        if (!is_string($addr) || strpos($addr, ':') === false) {
            throw new \RuntimeException('Failed to read loopback port');
        }
        $port = (int) substr($addr, strrpos($addr, ':') + 1);
        $this->baseUrl = 'http://127.0.0.1:' . $port;

        $routerCode = <<<'PHP'
<?php
declare(strict_types=1);
$cfgFile = getenv('OCA_MOCK_CFG') ?: '';
$logFile = getenv('OCA_MOCK_LOG') ?: '';
$method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
$uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/';
$path = parse_url($uri, PHP_URL_PATH);
$path = is_string($path) ? $path : '/';
$body = file_get_contents('php://input');

if ($logFile !== '') {
    $entry = json_encode([
        'method' => $method,
        'path'   => $path,
        'uri'    => $uri,
        'body'   => is_string($body) ? $body : '',
    ]);
    if (is_string($entry)) {
        file_put_contents($logFile, $entry . "\n", FILE_APPEND | LOCK_EX);
    }
}

$routes = [];
if ($cfgFile !== '' && is_file($cfgFile)) {
    $decoded = json_decode((string) file_get_contents($cfgFile), true);
    if (is_array($decoded)) {
        $routes = $decoded;
    }
}

$key = $method . ' ' . $path;
$resp = isset($routes[$key]) ? $routes[$key] : (isset($routes[$path]) ? $routes[$path] : null);
if (!is_array($resp)) {
    http_response_code(404);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'MOCK_NOT_FOUND', 'message' => 'No mock route for ' . $key]);
    exit;
}

$status = isset($resp['status']) ? (int) $resp['status'] : 200;
http_response_code($status);
header('Content-Type: application/json');
if (isset($resp['raw']) && is_string($resp['raw'])) {
    echo $resp['raw'];
} else {
    echo json_encode(isset($resp['json']) ? $resp['json'] : []);
}
PHP;
        $routerPath = $this->ws->writeFile('router.php', $routerCode);

        $phpBin = defined('PHP_BINARY') && PHP_BINARY !== '' ? PHP_BINARY : 'php';
        $cmd = escapeshellarg($phpBin) . ' -S 127.0.0.1:' . $port . ' ' . escapeshellarg($routerPath);
        $nullDev = DIRECTORY_SEPARATOR === '\\' ? 'NUL' : '/dev/null';
        $descriptors = [
            0 => ['file', $nullDev, 'r'],
            1 => ['file', $nullDev, 'w'],
            2 => ['file', $nullDev, 'w'],
        ];
        $env = $_ENV;
        foreach (['PATH', 'SystemRoot', 'TEMP', 'TMP', 'TMPDIR', 'HOME'] as $envKey) {
            $val = getenv($envKey);
            if ($val !== false) {
                $env[$envKey] = $val;
            }
        }
        $env['OCA_MOCK_CFG'] = $this->configFile;
        $env['OCA_MOCK_LOG'] = $this->logFile;

        $proc = @proc_open($cmd, $descriptors, $pipes, $this->ws->root, $env);
        if (!is_resource($proc)) {
            throw new \RuntimeException('Failed to start loopback PHP test server.');
        }
        $this->proc = $proc;

        $self = $this;
        register_shutdown_function(function () use ($self): void {
            $self->stop();
        });

        // Wait up to 3s for TCP listener to accept connections
        $deadline = microtime(true) + 3.0;
        $ready = false;
        while (microtime(true) < $deadline) {
            $conn = @fsockopen('127.0.0.1', $port, $e1, $e2, 0.2);
            if (is_resource($conn)) {
                fclose($conn);
                $ready = true;
                break;
            }
            usleep(25000);
        }
        if (!$ready) {
            $this->stop();
            throw new \RuntimeException('Loopback PHP test server failed to bind on port ' . $port);
        }

        $this->prevEnv = getenv('OCAUDIT_API_URL');
        putenv('OCAUDIT_API_URL=' . $this->baseUrl);
    }

    /**
     * @param array<string, array<string, mixed>> $routes Map of "METHOD /path" or "/path" => ['status' => int, 'json' => array]
     */
    public function setRoutes(array $routes): void
    {
        file_put_contents($this->configFile, (string) json_encode($routes));
        file_put_contents($this->logFile, '');
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getRequests(): array
    {
        if (!is_file($this->logFile)) {
            return [];
        }
        $lines = file($this->logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }
        $out = [];
        foreach ($lines as $line) {
            $decoded = json_decode($line, true);
            if (is_array($decoded)) {
                $out[] = $decoded;
            }
        }
        return $out;
    }

    public function stop(): void
    {
        if ($this->prevEnv !== false) {
            putenv('OCAUDIT_API_URL=' . $this->prevEnv);
        } else {
            putenv('OCAUDIT_API_URL');
        }
        $this->prevEnv = false;

        if (is_resource($this->proc)) {
            @proc_terminate($this->proc);
            usleep(20000);
            $status = @proc_get_status($this->proc);
            if (is_array($status) && !empty($status['running'])) {
                @proc_terminate($this->proc, 9);
            }
            @proc_close($this->proc);
            $this->proc = null;
        }
        $this->ws->cleanup();
    }
}
