<?php echo $header; ?>
<div id="content">
  <div class="breadcrumb">
    <?php foreach ($breadcrumbs as $breadcrumb) { ?>
    <?php if (!empty($breadcrumb['separator'])) { echo htmlspecialchars((string) $breadcrumb['separator'], ENT_QUOTES, 'UTF-8'); } ?><a href="<?php echo htmlspecialchars((string) $breadcrumb['href'], ENT_QUOTES, 'UTF-8'); ?>"><?php echo htmlspecialchars((string) $breadcrumb['text'], ENT_QUOTES, 'UTF-8'); ?></a>
    <?php } ?>
  </div>
  <div class="box">
    <div class="heading">
      <h1><img src="view/image/module.png" alt="" /> <?php echo htmlspecialchars((string) $heading_title, ENT_QUOTES, 'UTF-8'); ?></h1>
      <div class="buttons"><a href="<?php echo htmlspecialchars((string) $cancel, ENT_QUOTES, 'UTF-8'); ?>" class="button"><?php echo htmlspecialchars((string) $button_cancel, ENT_QUOTES, 'UTF-8'); ?></a></div>
    </div>
    <div class="content">
      <?php if (!empty($php_error)) { ?>
      <div class="warning"><?php echo htmlspecialchars((string) $php_error, ENT_QUOTES, 'UTF-8'); ?></div>
      <?php } else { ?>
      <div
        id="ocaudit-root"
        data-ui-theme="oc15"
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
</div>
<?php echo $footer; ?>
