<?php
/**
 * Thin OpenCart 1.5.x Admin Module Adapter for OCAudit.
 * Zero core edits — accessible under Extensions -> Modules -> OCAudit.
 * Kept PHP 5.3-parseable so legacy hosts render the PHP 7.1+ notice instead of a parse error.
 */
class ControllerModuleOcaudit extends Controller {
	const ROUTE = 'module/ocaudit';
	const MAX_BODY_BYTES = 10485760;

	public function index() {
		if (!$this->user || !$this->user->isLogged() || !isset($this->session->data['token'])) {
			$this->redirect($this->url->link('common/login', '', 'SSL'));
			return;
		}
		if (!$this->user->hasPermission('access', self::ROUTE)) {
			$this->redirect($this->url->link('error/permission', 'token=' . $this->session->data['token'], 'SSL'));
			return;
		}

		$this->language->load(self::ROUTE);
		$this->document->setTitle($this->language->get('heading_title'));

		$token = (string) $this->session->data['token'];
		$this->data['heading_title'] = (string) $this->language->get('heading_title');
		$this->data['breadcrumbs'] = array(
			array(
				'text'      => (string) $this->language->get('text_home'),
				'href'      => $this->rawUrl('common/home', 'token=' . $token),
				'separator' => false
			),
			array(
				'text'      => (string) $this->language->get('text_module'),
				'href'      => $this->rawUrl('extension/module', 'token=' . $token),
				'separator' => ' :: '
			),
			array(
				'text'      => (string) $this->language->get('heading_title'),
				'href'      => $this->rawUrl(self::ROUTE, 'token=' . $token),
				'separator' => ' :: '
			)
		);
		$this->data['cancel'] = $this->rawUrl('extension/module', 'token=' . $token);
		$this->data['button_cancel'] = (string) $this->language->get('button_cancel');

		if (version_compare(PHP_VERSION, '7.1.0', '<')) {
			$this->data['php_error'] = 'OCAudit requires PHP 7.1 or newer (current server runtime: PHP ' . PHP_VERSION . ').';
			$this->template = self::ROUTE . '.tpl';
			$this->children = array('common/header', 'common/footer');
			$this->response->setOutput($this->render());
			return;
		}

		$autoload = DIR_SYSTEM . 'library/ocaudit/autoload.php';
		if (is_file($autoload)) {
			require_once $autoload;
		}
		$storedKey = trim((string) $this->config->get('ocaudit_api_key'));
		$pluginVersion = class_exists('\OCAudit\Core\EnvironmentContext')
			? \OCAudit\Core\EnvironmentContext::PLUGIN_VERSION
			: '0.0.0';

		$assetMtime = max(
			(int) @filemtime(DIR_APPLICATION . 'view/javascript/ocaudit/ocaudit-app.js'),
			(int) @filemtime(DIR_APPLICATION . 'view/javascript/ocaudit/ocaudit-app.css')
		);
		$assetVersion = $pluginVersion . ($assetMtime > 0 ? '-' . $assetMtime : '');

		$this->document->addStyle('view/javascript/ocaudit/ocaudit-app.css?v=' . rawurlencode($assetVersion), 'stylesheet', 'all');

		$this->data['php_error'] = '';
		$this->data['ajax_url'] = $this->rawUrl(self::ROUTE . '/ajax', 'token=' . $token);
		$this->data['oc_version'] = (string) VERSION;
		$this->data['php_version'] = PHP_VERSION;
		$this->data['plugin_version'] = $pluginVersion;
		$this->data['asset_version'] = $assetVersion;
		$this->data['has_api_key'] = $storedKey !== '' ? '1' : '0';
		$this->data['key_prefix'] = $storedKey !== '' ? substr($storedKey, 0, 17) : '';

		$this->template = self::ROUTE . '.tpl';
		$this->children = array(
			'common/header',
			'common/footer'
		);

		$this->response->setOutput($this->render());
	}

	public function ajax() {
		ob_start();

		if (!$this->hasValidAjaxAccess()) {
			$this->sendJson(array(
				'ok'      => false,
				'error'   => 'FORBIDDEN',
				'message' => 'You do not have permission to access OCAudit.'
			), 403);
			return;
		}

		if (version_compare(PHP_VERSION, '7.1.0', '<')) {
			$this->sendJson(array(
				'ok'      => false,
				'error'   => 'PHP_VERSION_UNSUPPORTED',
				'message' => 'OCAudit requires PHP 7.1 or newer (current: ' . PHP_VERSION . ').'
			), 500);
			return;
		}

		$action = isset($this->request->get['action']) && is_string($this->request->get['action']) ? $this->request->get['action'] : '';
		if (
			(isset($_SERVER['CONTENT_LENGTH']) && (int) $_SERVER['CONTENT_LENGTH'] > self::MAX_BODY_BYTES)
			|| (isset($this->request->server['CONTENT_LENGTH']) && (int) $this->request->server['CONTENT_LENGTH'] > self::MAX_BODY_BYTES)
		) {
			$this->sendJson(array(
				'ok'      => false,
				'error'   => 'PAYLOAD_TOO_LARGE',
				'message' => 'Request payload exceeds maximum allowed size.'
			), 413);
			return;
		}
		$rawBody = file_get_contents('php://input', false, null, 0, self::MAX_BODY_BYTES + 1);
		if (is_string($rawBody) && strlen($rawBody) > self::MAX_BODY_BYTES) {
			$this->sendJson(array(
				'ok'      => false,
				'error'   => 'PAYLOAD_TOO_LARGE',
				'message' => 'Request payload exceeds maximum allowed size.'
			), 413);
			return;
		}

		$body = array();
		if (is_string($rawBody) && trim($rawBody) !== '') {
			$decoded = json_decode($rawBody, true);
			if (!is_array($decoded)) {
				$this->sendJson(array(
					'ok'      => false,
					'error'   => 'INVALID_JSON',
					'message' => 'Request body must be valid JSON.'
				), 400);
				return;
			}
			$body = $decoded;
		}

		try {
			$ctx = $this->createContext();
			$api = new \OCAudit\Core\ApiClient($ctx);
			$engine = new \OCAudit\Core\AuditEngine($ctx, $api);
			$dispatcher = new \OCAudit\Core\AjaxDispatcher($ctx, $api, $engine, 'ocaudit_');

			$result = $dispatcher->handle(
				$action,
				isset($this->request->server['REQUEST_METHOD']) && is_string($this->request->server['REQUEST_METHOD']) ? $this->request->server['REQUEST_METHOD'] : 'GET',
				is_array($this->request->get) ? $this->request->get : array(),
				$body,
				(bool) $this->user->hasPermission('modify', self::ROUTE)
			);

			$this->sendJson($result['payload'], (int) $result['status']);
		} catch (\Throwable $e) {
			$this->logAjaxException($action, $e);
			$this->sendJson(array(
				'ok'      => false,
				'error'   => 'INTERNAL_ERROR',
				'message' => 'An unexpected error occurred while processing the request.'
			), 500);
		}
	}

	public function install() {
		if ($this->isDirectLifecycleRoute() || !$this->canManageExtension()) {
			return;
		}

		$this->load->model('setting/setting');
		$settings = $this->model_setting_setting->getSetting('ocaudit');
		if (!is_array($settings)) {
			$settings = array();
		}
		$settings['ocaudit_status'] = 1;
		$this->model_setting_setting->editSetting('ocaudit', $settings);
	}

	public function uninstall() {
		if ($this->isDirectLifecycleRoute() || !$this->canManageExtension()) {
			return;
		}

		$this->load->model('setting/setting');
		$this->model_setting_setting->deleteSetting('ocaudit');

		if (version_compare(PHP_VERSION, '7.1.0', '>=') && is_file(DIR_SYSTEM . 'library/ocaudit/autoload.php')) {
			try {
				$ctx = $this->createContext();
				$api = new \OCAudit\Core\ApiClient($ctx);
				$engine = new \OCAudit\Core\AuditEngine($ctx, $api);
				$engine->clearLastReport();
				$ctx->deleteCacheFile('ocaudit_update_check.json');
			} catch (\Throwable $e) {
				// Best-effort cache cleanup on uninstall
			}
		}
	}

	private function hasValidAjaxAccess() {
		if (!$this->user || !$this->user->isLogged() || !$this->user->hasPermission('access', self::ROUTE)) {
			return false;
		}
		$sessionToken = isset($this->session->data['token']) && is_string($this->session->data['token']) ? $this->session->data['token'] : '';
		$requestToken = isset($this->request->get['token']) && is_string($this->request->get['token']) ? $this->request->get['token'] : '';
		if ($sessionToken === '' || $requestToken === '') {
			return false;
		}
		return function_exists('hash_equals')
			? hash_equals($sessionToken, $requestToken)
			: ($sessionToken === $requestToken);
	}

	private function canManageExtension() {
		return $this->user
			&& $this->user->isLogged()
			&& $this->user->hasPermission('modify', 'extension/module');
	}

	private function isDirectLifecycleRoute() {
		if (!$this->request || !isset($this->request->get['route']) || !is_string($this->request->get['route'])) {
			return false;
		}
		$route = strtolower((string) preg_replace('/[^a-zA-Z0-9_\/]/', '', $this->request->get['route']));
		$route = trim((string) preg_replace('#/+#', '/', $route), '/');
		$prefix = strtolower(self::ROUTE) . '/';
		if (strpos($route, $prefix) !== 0) {
			return false;
		}
		$method = substr($route, strlen($prefix));
		return $method === 'install'
			|| $method === 'uninstall'
			|| strpos($method, 'install/') === 0
			|| strpos($method, 'uninstall/') === 0;
	}

	private function logAjaxException($action, $e) {
		try {
			if (!$this->registry || !$this->registry->has('log') || !is_object($this->log) || !method_exists($this->log, 'write')) {
				return;
			}
			$safeAction = (string) preg_replace('/[^a-zA-Z0-9_.-]/', '', (string) $action);
			$message = str_replace(array("\r", "\n"), ' ', (string) $e->getMessage());
			$message = (string) preg_replace(
				array(
					'/\boca_[A-Za-z0-9_-]{8,}\b/',
					'/\b(Bearer\s+)[A-Za-z0-9._~+\/-]+=*/i',
					'/([?&](?:token|user_token|api_key|status_token|key|secret)=)[^&\s]+/i',
					'#(https?://)[^/@\s]+:[^/@\s]+@#i'
				),
				array(
					'[REDACTED_KEY]',
					'$1[REDACTED]',
					'$1[REDACTED]',
					'$1[REDACTED]@'
				),
				$message
			);
			if (strlen($message) > 500) {
				$message = substr($message, 0, 500) . '...';
			}
			$this->log->write(sprintf(
				'OCAudit AJAX error [%s] %s: %s (%s:%d)',
				$safeAction !== '' ? $safeAction : 'unknown',
				get_class($e),
				$message,
				basename((string) $e->getFile()),
				(int) $e->getLine()
			));
		} catch (\Throwable $ignored) {
			// Never let logging failures mask the 500 JSON response.
		}
	}

	/**
	 * Decodes Url::link()'s pre-encoded &amp; separators so templates can uniformly escape with htmlspecialchars().
	 */
	private function rawUrl($route, $args = '') {
		return str_replace('&amp;', '&', $this->url->link($route, $args, 'SSL'));
	}

	private function sendJson($payload, $status = 200) {
		while (ob_get_level() > 0) {
			if (!@ob_end_clean()) {
				break;
			}
		}

		$statusCode = (int) $status;
		if ($statusCode < 100 || $statusCode > 599) {
			$statusCode = 200;
		}

		if (class_exists('\OCAudit\Core\EnvironmentContext', false) && method_exists('\OCAudit\Core\EnvironmentContext', 'encodeJson')) {
			$json = \OCAudit\Core\EnvironmentContext::encodeJson($payload);
		} else {
			$flags = defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0;
			$encoded = json_encode($payload, $flags);
			$json = is_string($encoded) ? $encoded : null;
		}
		if (!is_string($json)) {
			$statusCode = 500;
			$json = '{"ok":false,"error":"JSON_ENCODE_ERROR","message":"Failed to encode JSON response."}';
		}

		if (!headers_sent()) {
			if (function_exists('http_response_code')) {
				http_response_code($statusCode);
			} elseif ($statusCode !== 200) {
				$this->response->addHeader('Status: ' . $statusCode);
			}
		}

		$this->response->addHeader('Content-Type: application/json; charset=utf-8');
		$this->response->addHeader('X-Content-Type-Options: nosniff');
		$this->response->addHeader('Cache-Control: no-store, no-cache, must-revalidate');
		$this->response->addHeader('Pragma: no-cache');
		$this->response->setOutput($json);
	}

	private function createContext() {
		$autoload = DIR_SYSTEM . 'library/ocaudit/autoload.php';
		if (!is_file($autoload)) {
			throw new \RuntimeException('OCAudit core autoloader is missing.');
		}
		require_once $autoload;

		$storeUrl = defined('HTTPS_CATALOG') && HTTPS_CATALOG ? HTTPS_CATALOG : (defined('HTTP_CATALOG') ? HTTP_CATALOG : '');
		$db = $this->db;
		$config = $this->config;
		$self = $this;

		return new \OCAudit\Core\EnvironmentContext(array(
			'opencart_version' => VERSION,
			'dir_root'         => dirname(rtrim(DIR_SYSTEM, '/\\')) . '/',
			'dir_admin'        => DIR_APPLICATION,
			'dir_catalog'      => DIR_CATALOG,
			'dir_system'       => DIR_SYSTEM,
			// OC 1.5 stores cache/ and logs/ directly inside system/ (no system/storage/ directory).
			'dir_storage'      => DIR_SYSTEM,
			'dir_image'        => DIR_IMAGE,
			'store_url'        => $storeUrl,
			'db_prefix'        => DB_PREFIX,
			'db_query'         => function ($sql) use ($db) {
				$result = $db->query($sql);
				return (is_object($result) && isset($result->rows) && is_array($result->rows)) ? $result->rows : array();
			},
			'get_setting'      => function ($key, $default = null) use ($config) {
				$val = $config->get($key);
				return $val !== null ? $val : $default;
			},
			// OC 1.5 editSetting() writes under `group` = 'ocaudit' and only uses PHP serialize() for array values;
			// AjaxDispatcher persists scalars/JSON strings so serialized remains 0.
			'save_settings'    => function ($values) use ($self, $config) {
				$self->load->model('setting/setting');
				$self->model_setting_setting->editSetting('ocaudit', $values);
				foreach ($values as $k => $v) {
					$config->set($k, $v);
				}
			}
		));
	}
}
