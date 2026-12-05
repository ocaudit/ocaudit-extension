<?php echo $header; ?><?php echo $column_left; ?>
<div id="content">
  <div class="page-header">
    <div class="container-fluid">
      <h1><?php echo htmlspecialchars((string) $heading_title, ENT_QUOTES, 'UTF-8'); ?></h1>
      <ul class="breadcrumb">
        <?php foreach ($breadcrumbs as $breadcrumb) { ?>
        <li><a href="<?php echo htmlspecialchars((string) $breadcrumb['href'], ENT_QUOTES, 'UTF-8'); ?>"><?php echo htmlspecialchars((string) $breadcrumb['text'], ENT_QUOTES, 'UTF-8'); ?></a></li>
        <?php } ?>
      </ul>
    </div>
  </div>
  <div class="container-fluid">
    <?php if (!empty($php_error)) { ?>
    <div class="alert alert-danger"><i class="fa fa-exclamation-circle"></i> <?php echo htmlspecialchars((string) $php_error, ENT_QUOTES, 'UTF-8'); ?></div>
    <?php } else { ?>
    <div
      id="ocaudit-root"
      data-ui-theme="bs3"
      data-ajax-url="<?php echo htmlspecialchars((string) $ajax_url, ENT_QUOTES, 'UTF-8'); ?>"
      data-oc-version="<?php echo htmlspecialchars((string) $oc_version, ENT_QUOTES, 'UTF-8'); ?>"
      data-php-version="<?php echo htmlspecialchars((string) $php_version, ENT_QUOTES, 'UTF-8'); ?>"
      data-plugin-version="<?php echo htmlspecialchars((string) $plugin_version, ENT_QUOTES, 'UTF-8'); ?>"
      data-has-api-key="<?php echo htmlspecialchars((string) $has_api_key, ENT_QUOTES, 'UTF-8'); ?>"
      data-key-prefix="<?php echo htmlspecialchars((string) $key_prefix, ENT_QUOTES, 'UTF-8'); ?>"
    ></div>
    <script src="view/javascript/ocaudit/ocaudit-app.js?v=<?php echo rawurlencode((string) (!empty($asset_version) ? $asset_version : $plugin_version)); ?>"></script>
    <?php } ?>
  </div>
</div>
<?php echo $footer; ?>
