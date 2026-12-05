<?php
declare(strict_types=1);

if (defined('OCAUDIT_CORE_AUTOLOADER_REGISTERED')) {
    return;
}
define('OCAUDIT_CORE_AUTOLOADER_REGISTERED', true);

/**
 * PSR-4 autoloader for OCAudit\Core\* classes.
 * Strictly validates class identifiers so untrusted class_exists()/unserialize() probes cannot traverse paths.
 */
spl_autoload_register(static function (string $class): void {
    $class = ltrim($class, '\\');
    $prefix = 'OCAudit\\Core\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    if ($relative === '' || preg_match('/^[A-Za-z_][A-Za-z0-9_]*(\\\\[A-Za-z_][A-Za-z0-9_]*)*\z/', $relative) !== 1) {
        return;
    }

    $file = __DIR__ . '/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});
