<?php
/**
 * Интерфейс настроек и отчётности модуля защиты входа.
 */
include_once(dirname(__FILE__) . '/../../lib/auth_guard.php');
include_once(dirname(__FILE__) . '/../../lib/auth_tokens.php');
include_once(dirname(__FILE__) . '/../../lib/auth_oauth.php');
include_once(dirname(__FILE__) . '/../../lib/access_control_api.php');

class access_control extends module
{
    function __construct()
    {
        $this->name = 'access_control';
        $this->title = 'Защита входа';
        $this->module_category = 'Система';
    }

    function run()
    {
        global $mode;
        $out = array();

        if ($mode == 'save') {
            $config = auth_guard_config();
            $config['enabled'] = !empty($_POST['enabled']) ? 1 : 0;
            $config['max_failures'] = isset($_POST['max_failures']) ? (int)$_POST['max_failures'] : 5;
            $config['lockout_seconds'] = isset($_POST['lockout_seconds']) ? (int)$_POST['lockout_seconds'] : 900;
            $config['allowlist'] = $this->parse_list(isset($_POST['allowlist']) ? $_POST['allowlist'] : '');
            $config['trusted_proxies'] = $this->parse_list(isset($_POST['trusted_proxies']) ? $_POST['trusted_proxies'] : '');
            $config['totp_enabled'] = !empty($_POST['totp_enabled']) ? 1 : 0;
            $config['google_enabled'] = !empty($_POST['google_enabled']) ? 1 : 0;
            $config['google_client_id'] = isset($_POST['google_client_id']) ? trim($_POST['google_client_id']) : '';
            $config['google_client_secret'] = isset($_POST['google_client_secret']) ? trim($_POST['google_client_secret']) : '';
            $config['google_redirect_uri'] = isset($_POST['google_redirect_uri']) ? trim($_POST['google_redirect_uri']) : '';
            $config['google_allowed_domain'] = isset($_POST['google_allowed_domain']) ? trim($_POST['google_allowed_domain']) : '';
            $config['google_allowed_emails'] = $this->parse_list(isset($_POST['google_allowed_emails']) ? $_POST['google_allowed_emails'] : '');
            auth_guard_save_config($config);
            $out['SAVED'] = 1;
        }

        if ($mode == 'unblock' && !empty($_GET['ip'])) {
            auth_guard_unblock_ip(trim($_GET['ip']));
            $out['UNBLOCKED'] = 1;
        }

        if ($mode == 'token_new' && !empty($_POST['login'])) {
            $login = trim($_POST['login']);
            $secret = auth_tokens_generate_secret();
            $backups = auth_tokens_generate_backup_codes();
            auth_tokens_set_user($login, $secret, $backups);
            $out['NEW_LOGIN'] = $login;
            $out['NEW_SECRET'] = $secret;
            $out['NEW_URI'] = auth_tokens_uri($secret, $login);
            $out['NEW_BACKUP'] = implode("\n", $backups);
        }

        if ($mode == 'token_delete' && !empty($_GET['login'])) {
            auth_tokens_delete_user(trim($_GET['login']));
            $out['TOKEN_DELETED'] = 1;
        }

        $config = auth_guard_config();
        $out['ENABLED'] = $config['enabled'] ? 1 : 0;
        $out['MAX_FAILURES'] = $config['max_failures'];
        $out['LOCKOUT_SECONDS'] = $config['lockout_seconds'];
        $out['ALLOWLIST'] = implode("\n", $config['allowlist']);
        $out['TRUSTED_PROXIES'] = implode("\n", $config['trusted_proxies']);
        $out['TOTP_ENABLED'] = $config['totp_enabled'] ? 1 : 0;
        $out['GOOGLE_ENABLED'] = $config['google_enabled'] ? 1 : 0;
        $out['GOOGLE_CLIENT_ID'] = $config['google_client_id'];
        $out['GOOGLE_CLIENT_SECRET'] = $config['google_client_secret'];
        $out['GOOGLE_REDIRECT_URI'] = $config['google_redirect_uri'];
        $out['GOOGLE_ALLOWED_DOMAIN'] = $config['google_allowed_domain'];
        $out['GOOGLE_ALLOWED_EMAILS'] = implode("\n", $config['google_allowed_emails']);
        $out['TOKENS'] = array();
        foreach (auth_tokens_load() as $login => $info) {
            $out['TOKENS'][] = array(
                'LOGIN' => $login,
                'CREATED' => date('Y-m-d H:i:s', isset($info['created']) ? (int)$info['created'] : 0),
                'BACKUP_COUNT' => isset($info['backup']) ? count($info['backup']) : 0,
            );
        }
        $out['TOTAL_TOKENS'] = count($out['TOKENS']);
        $out['GOOGLE_URL'] = auth_oauth_authorization_url();
        $out['EVENTS'] = auth_guard_events(50);
        $out['BLOCKED'] = auth_guard_blocked_ips();
        $out['TOTAL_EVENTS'] = count($out['EVENTS']);
        $out['TOTAL_BLOCKED'] = count($out['BLOCKED']);
        $out['LOG_PATH'] = 'cms/access_control/' . $config['log_file'];

        $this->data = $out;
        $parser = new parser(DIR_TEMPLATES . 'access_control/access_control.html', $this->data, $this);
        $this->result = $parser->result;
    }

    function parse_list($value)
    {
        $items = preg_split('/[\s,;]+/', trim((string)$value), -1, PREG_SPLIT_NO_EMPTY);
        return array_values(array_unique($items));
    }
}
