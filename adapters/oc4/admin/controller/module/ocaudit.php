<?php
namespace Opencart\Admin\Controller\Extension\Ocaudit\Module;

/**
 * Thin OpenCart 4.x (4.0.x & 4.1.x) Admin Module Adapter for OCAudit.
 * All security scanning, packaging, checkout, and update logic lives in
 * extension/ocaudit/system/library/ocaudit/.
 */
class Ocaudit extends \Opencart\System\Engine\Controller {
	private const ROUTE = 'extension/ocaudit/module/ocaudit';
	private const EVENT_CODE = 'ocaudit_admin_menu';
	private const MAX_BODY_BYTES = 10485760;

	/**
	 * Native OpenCart 4 event hook (admin/view/common/column_left/before).
	 * Defaults prevent ArgumentCountError if invoked directly and accept 3 (OC 4.0) or 4 (OC 4.1) args.
	 */
	public function eventColumnLeft(string &$route = '', array &$args = [], string &$code = ''): void {
		if (!$this->registry->has('user') || !$this->user->isLogged() || !$this->user->hasPermission('access', self::ROUTE)) {
			return;
		}
		if (!$this->registry->has('session') || !isset($this->session->data['user_token']) || !isset($args['menus']) || !is_array($args['menus'])) {
			return;
		}

		foreach ($args['menus'] as $existing) {
			if (isset($existing['id']) && $existing['id'] === 'menu-ocaudit') {
				return;
			}
		}

		// Core common/column_left.twig outputs menu.href unescaped (autoescape=false), so keep Url::link()'s &amp; encoding.
		$menuItem = [
			'id'       => 'menu-ocaudit',
			'icon'     => 'fa-solid fa-shield-halved',
			'name'     => 'OCAudit',
			'href'     => $this->url->link(self::ROUTE, 'user_token=' . $this->session->data['user_token']),
			'children' => []
		];

		array_splice($args['menus'], 1, 0, [$menuItem]);
	}

	public function index(): void {
		if (!$this->registry->has('user') || !$this->user->isLogged() || !$this->registry->has('session') || !isset($this->session->data['user_token'])) {
			$this->response->redirect($this->url->link('common/login', '', true));
			return;
		}
		if (!$this->user->hasPermission('access', self::ROUTE)) {
			$this->response->redirect($this->url->link('error/permission', 'user_token=' . $this->session->data['user_token'], true));
			return;
		}

		$this->load->language(self::ROUTE);
		$this->document->setTitle($this->language->get('heading_title'));

		$autoload = DIR_EXTENSION . 'ocaudit/system/library/ocaudit/autoload.php';
		if (is_file($autoload)) {
			require_once $autoload;
		}
		$storedKey = trim((string) $this->config->get('module_ocaudit_api_key'));
		$pluginVersion = class_exists('\OCAudit\Core\EnvironmentContext')
			? \OCAudit\Core\EnvironmentContext::PLUGIN_VERSION
			: '0.0.0';
		$userToken = (string) $this->session->data['user_token'];

		// Load bundled FontAwesome v4 shims if present so shared fa-* classes render identically under FA 6.
		foreach ([
			'view/stylesheet/fonts/fontawesome/css/v4-shims.min.css',
			'view/stylesheet/fontawesome/css/v4-shims.min.css',
			'view/stylesheet/font-awesome/css/v4-shims.min.css'
		] as $shimPath) {
			if (is_file(DIR_APPLICATION . $shimPath)) {
				$this->document->addStyle($shimPath, 'stylesheet', 'all');
				break;
			}
		}
		$assetMtime = max(
			(int) @filemtime(DIR_EXTENSION . 'ocaudit/admin/view/javascript/ocaudit/ocaudit-app.js'),
			(int) @filemtime(DIR_EXTENSION . 'ocaudit/admin/view/javascript/ocaudit/ocaudit-app.css')
		);
		$assetVersion = $pluginVersion . ($assetMtime > 0 ? '-' . $assetMtime : '');
		$this->document->addStyle(
			'../extension/ocaudit/admin/view/javascript/ocaudit/ocaudit-app.css?v=' . rawurlencode($assetVersion),
			'stylesheet',
			'all'
		);

		$data['heading_title'] = (string) $this->language->get('heading_title');
		$data['breadcrumbs'] = [
			[
				'text' => (string) $this->language->get('text_home'),
				'href' => $this->rawUrl('common/dashboard', 'user_token=' . $userToken)
			],
			[
				'text' => (string) $this->language->get('text_extension'),
				'href' => $this->rawUrl('marketplace/extension', 'user_token=' . $userToken . '&type=module')
			],
			[
				'text' => (string) $this->language->get('heading_title'),
				'href' => $this->rawUrl(self::ROUTE, 'user_token=' . $userToken)
			]
		];

		$sep = $this->getRouteSeparator();
		$data['ajax_url'] = $this->rawUrl(self::ROUTE . $sep . 'ajax', 'user_token=' . $userToken);
		$data['oc_version'] = (string) VERSION;
		$data['php_version'] = PHP_VERSION;
		$data['plugin_version'] = $pluginVersion;
		$data['asset_version'] = $assetVersion;
		$data['has_api_key'] = $storedKey !== '' ? '1' : '0';
		$data['key_prefix'] = $storedKey !== '' ? substr($storedKey, 0, 17) : '';

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view(self::ROUTE, $data));
	}

	public function ajax(): void {
		ob_start();

		if (!$this->hasValidAjaxAccess()) {
			$this->sendJson([
				'ok'      => false,
				'error'   => 'FORBIDDEN',
				'message' => 'You do not have permission to access OCAudit.'
			], 403);
			return;
		}

		$action = isset($this->request->get['action']) && is_string($this->request->get['action']) ? $this->request->get['action'] : '';
		if (
			(isset($_SERVER['CONTENT_LENGTH']) && (int) $_SERVER['CONTENT_LENGTH'] > self::MAX_BODY_BYTES)
			|| (isset($this->request->server['CONTENT_LENGTH']) && (int) $this->request->server['CONTENT_LENGTH'] > self::MAX_BODY_BYTES)
		) {
			$this->sendJson([
				'ok'      => false,
				'error'   => 'PAYLOAD_TOO_LARGE',
				'message' => 'Request payload exceeds maximum allowed size.'
			], 413);
			return;
		}
		$rawBody = file_get_contents('php://input', false, null, 0, self::MAX_BODY_BYTES + 1);
		if (is_string($rawBody) && strlen($rawBody) > self::MAX_BODY_BYTES) {
			$this->sendJson([
				'ok'      => false,
				'error'   => 'PAYLOAD_TOO_LARGE',
				'message' => 'Request payload exceeds maximum allowed size.'
			], 413);
			return;
		}

		$body = [];
		if (is_string($rawBody) && trim($rawBody) !== '') {
			$decoded = json_decode($rawBody, true);
			if (!is_array($decoded)) {
				$this->sendJson([
					'ok'      => false,
					'error'   => 'INVALID_JSON',
					'message' => 'Request body must be valid JSON.'
				], 400);
				return;
			}
			$body = $decoded;
		}

		try {
			$ctx = $this->createContext();
			$api = new \OCAudit\Core\ApiClient($ctx);
			$engine = new \OCAudit\Core\AuditEngine($ctx, $api);
			$dispatcher = new \OCAudit\Core\AjaxDispatcher($ctx, $api, $engine, 'module_ocaudit_');

			$result = $dispatcher->handle(
				$action,
				isset($this->request->server['REQUEST_METHOD']) && is_string($this->request->server['REQUEST_METHOD']) ? $this->request->server['REQUEST_METHOD'] : 'GET',
				is_array($this->request->get) ? $this->request->get : [],
				$body,
				(bool) $this->user->hasPermission('modify', self::ROUTE)
			);

			$this->sendJson($result['payload'], (int) $result['status']);
		} catch (\Throwable $e) {
			$this->logAjaxException($action, $e);
			$this->sendJson([
				'ok'      => false,
				'error'   => 'INTERNAL_ERROR',
				'message' => 'An unexpected error occurred while processing the request.'
			], 500);
		}
	}

	public function install(): void {
		if ($this->isDirectLifecycleRoute() || !$this->canManageExtension()) {
			return;
		}

		$this->load->model('setting/setting');
		$settings = $this->model_setting_setting->getSetting('module_ocaudit');
		if (!is_array($settings)) {
			$settings = [];
		}
		$settings['module_ocaudit_status'] = 1;
		$this->model_setting_setting->editSetting('module_ocaudit', $settings);

		$this->load->model('setting/event');
		$this->model_setting_event->deleteEventByCode(self::EVENT_CODE);

		$action = self::ROUTE . $this->getRouteSeparator() . 'eventColumnLeft';

		// $this->model_setting_event is an Engine\Proxy wrapper with only __call(), so reflect on the concrete
		// Model class to distinguish OC 4.0.1+/4.1.x addEvent(array $data) from OC 4.0.0.0 positional args.
		$useArraySignature = version_compare(VERSION, '4.0.1.0', '>=');
		$eventModelClass = '\\Opencart\\Admin\\Model\\Setting\\Event';
		if (class_exists($eventModelClass) && method_exists($eventModelClass, 'addEvent')) {
			$ref = new \ReflectionMethod($eventModelClass, 'addEvent');
			$useArraySignature = ($ref->getNumberOfParameters() === 1);
		}

		if ($useArraySignature) {
			$this->model_setting_event->addEvent([
				'code'        => self::EVENT_CODE,
				'description' => 'Add OCAudit link to admin sidebar',
				'trigger'     => 'admin/view/common/column_left/before',
				'action'      => $action,
				'status'      => 1,
				'sort_order'  => 0
			]);
		} else {
			$this->model_setting_event->addEvent(
				self::EVENT_CODE,
				'Add OCAudit link to admin sidebar',
				'admin/view/common/column_left/before',
				$action,
				true,
				0
			);
		}
	}

	public function uninstall(): void {
		if ($this->isDirectLifecycleRoute() || !$this->canManageExtension()) {
			return;
		}

		$this->load->model('setting/event');
		$this->model_setting_event->deleteEventByCode(self::EVENT_CODE);

		$this->load->model('setting/setting');
		$this->model_setting_setting->deleteSetting('module_ocaudit');

		if (is_file(DIR_EXTENSION . 'ocaudit/system/library/ocaudit/autoload.php')) {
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

	private function hasValidAjaxAccess(): bool {
		if (!$this->registry->has('user') || !$this->user->isLogged() || !$this->user->hasPermission('access', self::ROUTE)) {
			return false;
		}
		if (!$this->registry->has('session') || !$this->registry->has('request')) {
			return false;
		}
		$sessionToken = isset($this->session->data['user_token']) && is_string($this->session->data['user_token']) ? $this->session->data['user_token'] : '';
		$requestToken = isset($this->request->get['user_token']) && is_string($this->request->get['user_token']) ? $this->request->get['user_token'] : '';
		if ($sessionToken === '' || $requestToken === '') {
			return false;
		}
		return hash_equals($sessionToken, $requestToken);
	}

	private function canManageExtension(): bool {
		return $this->registry->has('user')
			&& $this->user->isLogged()
			&& $this->user->hasPermission('modify', 'extension/module');
	}

	private function isDirectLifecycleRoute(): bool {
		if (!$this->registry->has('request') || !isset($this->request->get['route']) || !is_string($this->request->get['route'])) {
			return false;
		}
		$route = strtolower((string) preg_replace('/[^a-zA-Z0-9_|\/\.]/', '', $this->request->get['route']));
		$route = trim((string) preg_replace('#/+#', '/', $route), '/');
		$base = strtolower(self::ROUTE);
		if (strpos($route, $base) !== 0) {
			return false;
		}
		$sep = substr($route, strlen($base), 1);
		if ($sep !== '.' && $sep !== '|' && $sep !== '/') {
			return false;
		}
		$method = substr($route, strlen($base) + 1);
		return $method === 'install'
			|| $method === 'uninstall'
			|| strpos($method, 'install/') === 0
			|| strpos($method, 'uninstall/') === 0
			|| strpos($method, 'install.') === 0
			|| strpos($method, 'uninstall.') === 0
			|| strpos($method, 'install|') === 0
			|| strpos($method, 'uninstall|') === 0;
	}

	private function logAjaxException(string $action, \Throwable $e): void {
		try {
			if (!$this->registry->has('log') || !is_object($this->log) || !method_exists($this->log, 'write')) {
				return;
			}
			$safeAction = (string) preg_replace('/[^a-zA-Z0-9_.-]/', '', $action);
			$message = str_replace(["\r", "\n"], ' ', $e->getMessage());
			$message = (string) preg_replace(
				[
					'/\boca_[A-Za-z0-9_-]{8,}\b/',
					'/\b(Bearer\s+)[A-Za-z0-9._~+\/-]+=*/i',
					'/([?&](?:token|user_token|api_key|status_token|key|secret)=)[^&\s]+/i',
					'#(https?://)[^/@\s]+:[^/@\s]+@#i'
				],
				[
					'[REDACTED_KEY]',
					'$1[REDACTED]',
					'$1[REDACTED]',
					'$1[REDACTED]@'
				],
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
				basename($e->getFile()),
				$e->getLine()
			));
		} catch (\Throwable $ignored) {
			// Never let logging failures mask the 500 JSON response.
		}
	}

	/**
	 * OpenCart 4.0.2.0 changed the method separator from '|' to '.'.
	 */
	private function getRouteSeparator(): string {
		return version_compare(VERSION, '4.0.2.0', '>=') ? '.' : '|';
	}

	/**
	 * Returns raw unescaped URL so Twig |e encodes query separators once without double-escaping.
	 */
	private function rawUrl(string $route, string $args = ''): string {
		return str_replace('&amp;', '&', $this->url->link($route, $args, true));
	}

	private function sendJson(array $payload, int $status = 200): void {
		while (ob_get_level() > 0) {
			if (!@ob_end_clean()) {
				break;
			}
		}

		$statusCode = ($status >= 100 && $status <= 599) ? $status : 200;
		if (class_exists('\OCAudit\Core\EnvironmentContext', false) && method_exists('\OCAudit\Core\EnvironmentContext', 'encodeJson')) {
			$json = \OCAudit\Core\EnvironmentContext::encodeJson($payload);
		} else {
			$encoded = json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE);
			$json = is_string($encoded) ? $encoded : null;
		}
		if (!is_string($json)) {
			$statusCode = 500;
			$json = '{"ok":false,"error":"JSON_ENCODE_ERROR","message":"Failed to encode JSON response."}';
		}

		if (!headers_sent()) {
			http_response_code($statusCode);
		}

		$this->response->addHeader('Content-Type: application/json; charset=utf-8');
		$this->response->addHeader('X-Content-Type-Options: nosniff');
		$this->response->addHeader('Cache-Control: no-store, no-cache, must-revalidate');
		$this->response->addHeader('Pragma: no-cache');
		$this->response->setOutput($json);
	}

	private function createContext(): \OCAudit\Core\EnvironmentContext {
		$autoload = DIR_EXTENSION . 'ocaudit/system/library/ocaudit/autoload.php';
		if (!is_file($autoload)) {
			throw new \RuntimeException('OCAudit core autoloader is missing.');
		}
		require_once $autoload;

		$storeUrl = defined('HTTPS_CATALOG') && HTTPS_CATALOG
			? HTTPS_CATALOG
			: (defined('HTTP_CATALOG') ? HTTP_CATALOG : '');
		$db = $this->db;
		$config = $this->config;
		$self = $this;

		return new \OCAudit\Core\EnvironmentContext([
			'opencart_version' => VERSION,
			'dir_root'         => defined('DIR_OPENCART') ? DIR_OPENCART : dirname(rtrim(DIR_SYSTEM, '/\\')) . '/',
			'dir_admin'        => DIR_APPLICATION,
			'dir_catalog'      => DIR_CATALOG,
			'dir_system'       => DIR_SYSTEM,
			'dir_storage'      => defined('DIR_STORAGE') ? DIR_STORAGE : DIR_SYSTEM . 'storage/',
			'dir_image'        => DIR_IMAGE,
			'store_url'        => $storeUrl,
			'db_prefix'        => DB_PREFIX,
			'db_query'         => function (string $sql) use ($db): array {
				$result = $db->query($sql);
				return (is_object($result) && isset($result->rows) && is_array($result->rows)) ? $result->rows : [];
			},
			'get_setting'      => function (string $key, $default = null) use ($config) {
				$val = $config->get($key);
				return $val !== null ? $val : $default;
			},
			'save_settings'    => function (array $values) use ($self, $config): void {
				$self->load->model('setting/setting');
				$self->model_setting_setting->editSetting('module_ocaudit', $values);
				foreach ($values as $k => $v) {
					$config->set($k, $v);
				}
			}
		]);
	}
}
