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
            foreach (array_keys(auth_oauth_providers()) as $provider) {
                $prefix = 'oauth_' . $provider . '_';
                $config[$provider . '_enabled'] = !empty($_POST[$prefix . 'enabled']) ? 1 : 0;
                $config[$provider . '_client_id'] = isset($_POST[$prefix . 'client_id']) ? trim($_POST[$prefix . 'client_id']) : '';
                $config[$provider . '_client_secret'] = isset($_POST[$prefix . 'client_secret']) ? trim($_POST[$prefix . 'client_secret']) : '';
                $config[$provider . '_allowed_domain'] = isset($_POST[$prefix . 'allowed_domain']) ? trim($_POST[$prefix . 'allowed_domain']) : '';
                $config[$provider . '_allowed_emails'] = $this->parse_list(isset($_POST[$prefix . 'allowed_emails']) ? $_POST[$prefix . 'allowed_emails'] : '');
                if ($provider === 'google') {
                    $config['google_redirect_uri'] = isset($_POST['oauth_google_redirect_uri']) ? trim($_POST['oauth_google_redirect_uri']) : '';
                }
            }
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
        $out['PROVIDERS'] = array();
        foreach (auth_oauth_providers() as $name => $meta) {
            $providerConfig = auth_oauth_provider_config($name);
            $out['PROVIDERS'][] = array(
                'NAME' => $name,
                'TITLE' => $meta['title'],
                'ENABLED' => $providerConfig['enabled'] ? 1 : 0,
                'CLIENT_ID' => $providerConfig['client_id'],
                'CLIENT_SECRET' => $providerConfig['client_secret'],
                'REDIRECT_URI' => $name === 'google' ? $config['google_redirect_uri'] : auth_oauth_redirect_uri($name, $providerConfig),
                'ALLOWED_DOMAIN' => $providerConfig['allowed_domain'],
                'ALLOWED_EMAILS' => implode("\n", $providerConfig['allowed_emails']),
            );
        }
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
