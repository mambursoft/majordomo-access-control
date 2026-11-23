<?php
/**
 * Защита входа: ограничение попыток, списки адресов, журнал для fail2ban.
 * Работает только с локальными файлами, без внешних сервисов.
 */

function auth_guard_base_path()
{
    return ROOT . 'cms' . DIRECTORY_SEPARATOR . 'access_control' . DIRECTORY_SEPARATOR;
}

function auth_guard_default_config()
{
    return array(
        'enabled' => 1,
        'max_failures' => 5,
        'lockout_seconds' => 900,
        'allowlist' => array(),
        'trusted_proxies' => array(),
        'log_file' => 'auth.log',
        'totp_enabled' => 0,
        'google_enabled' => 0,
        'google_client_id' => '',
        'google_client_secret' => '',
        'google_redirect_uri' => '',
        'google_allowed_domain' => '',
        'google_allowed_emails' => array(),
        'github_enabled' => 0,
        'github_client_id' => '',
        'github_client_secret' => '',
        'github_allowed_domain' => '',
        'github_allowed_emails' => array(),
        'facebook_enabled' => 0,
        'facebook_client_id' => '',
        'facebook_client_secret' => '',
        'facebook_allowed_domain' => '',
        'facebook_allowed_emails' => array(),
        'microsoft_enabled' => 0,
        'microsoft_client_id' => '',
        'microsoft_client_secret' => '',
        'microsoft_allowed_domain' => '',
        'microsoft_allowed_emails' => array(),
        'gitlab_enabled' => 0,
        'gitlab_client_id' => '',
        'gitlab_client_secret' => '',
        'gitlab_allowed_domain' => '',
        'gitlab_allowed_emails' => array(),
        'apple_enabled' => 0,
        'apple_client_id' => '',
        'apple_team_id' => '',
        'apple_key_id' => '',
        'apple_private_key' => '',
        'apple_redirect_uri' => '',
        'apple_allowed_domain' => '',
        'apple_allowed_emails' => array(),
        'telegram_bot_token' => '',
        'email_from' => '',
        'twofa_ttl' => 300,
        'voice_enabled' => 0,
        'voice_terminal' => '',
        'voice_start_hour' => 7,
        'voice_end_hour' => 22,
        'voice_max_per_hour' => 3,
        'voice_private_only' => 1,
    );
}

function auth_guard_config()
{
    $config = auth_guard_default_config();
    $file = auth_guard_base_path() . 'config.json';
    if (is_file($file)) {
        $saved = json_decode(@file_get_contents($file), true);
        if (is_array($saved)) {
            foreach ($config as $key => $value) {
                if (array_key_exists($key, $saved)) {
                    $config[$key] = $saved[$key];
                }
            }
        }
    }
    return $config;
}

function auth_guard_save_config($config)
{
    $defaults = auth_guard_default_config();
    $clean = array();
    foreach ($defaults as $key => $default) {
        $clean[$key] = isset($config[$key]) ? $config[$key] : $default;
    }
    $clean['enabled'] = empty($clean['enabled']) ? 0 : 1;
    $clean['totp_enabled'] = empty($clean['totp_enabled']) ? 0 : 1;
    foreach (array('google_enabled', 'github_enabled', 'facebook_enabled', 'microsoft_enabled', 'gitlab_enabled', 'apple_enabled', 'voice_enabled', 'voice_private_only') as $flag) {
        $clean[$flag] = empty($clean[$flag]) ? 0 : 1;
    }
    $clean['max_failures'] = max(1, (int)$clean['max_failures']);
    $clean['lockout_seconds'] = max(1, (int)$clean['lockout_seconds']);
    foreach (array('allowlist', 'trusted_proxies', 'google_allowed_emails', 'github_allowed_emails', 'facebook_allowed_emails', 'microsoft_allowed_emails', 'gitlab_allowed_emails', 'apple_allowed_emails') as $list) {
        $clean[$list] = is_array($clean[$list]) ? array_values(array_unique($clean[$list])) : array();
    }
    auth_guard_ensure_dir();
    file_put_contents(auth_guard_base_path() . 'config.json', json_encode($clean, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
    return $clean;
}

function auth_guard_ensure_dir()
{
    $dir = auth_guard_base_path();
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
}

function auth_guard_load_state()
{
    $file = auth_guard_base_path() . 'state.json';
    if (!is_file($file)) {
        return array();
    }
    $state = json_decode(@file_get_contents($file), true);
    return is_array($state) ? $state : array();
}

function auth_guard_save_state($state)
{
    auth_guard_ensure_dir();
    file_put_contents(auth_guard_base_path() . 'state.json', json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function auth_guard_client_ip($config)
{
    $remote = isset($_SERVER['REMOTE_ADDR']) ? trim($_SERVER['REMOTE_ADDR']) : '';
    if (!empty($config['trusted_proxies']) && in_array($remote, $config['trusted_proxies']) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        $candidate = trim($parts[0]);
        if (filter_var($candidate, FILTER_VALIDATE_IP)) {
            return $candidate;
        }
    }
    return $remote;
}

function auth_guard_log($event, $ip, $login = '')
{
    $config = auth_guard_config();
    auth_guard_ensure_dir();
    $login = preg_replace('/[^A-Za-z0-9_@.\-]/', '', (string)$login);
    $line = date('c') . ' ' . $event . ' ip=' . $ip . ' login=' . $login . "\n";
    file_put_contents(auth_guard_base_path() . $config['log_file'], $line, FILE_APPEND | LOCK_EX);
}

function auth_guard_is_allowed_ip($ip, $allowlist)
{
    if (empty($allowlist)) {
        return true;
    }
    foreach ($allowlist as $range) {
        $range = trim($range);
        if ($range === '') {
            continue;
        }
        if ($range === $ip) {
            return true;
        }
        if (substr($range, -1) === '*' && strpos($ip, substr($range, 0, -1)) === 0) {
            return true;
        }
    }
    return false;
}

function auth_guard_check($login = '')
{
    $config = auth_guard_config();
    if (empty($config['enabled'])) {
        return true;
    }

    $ip = auth_guard_client_ip($config);
    if (!auth_guard_is_allowed_ip($ip, $config['allowlist'])) {
        auth_guard_log('DENY', $ip, $login);
        return false;
    }

    $state = auth_guard_load_state();
    $now = time();
    if (!empty($state[$ip]['blocked_until']) && (int)$state[$ip]['blocked_until'] > $now) {
        auth_guard_log('BLOCKED', $ip, $login);
        return false;
    }

    return true;
}

function auth_guard_failure($login = '')
{
    $config = auth_guard_config();
    if (empty($config['enabled'])) {
        return;
    }

    $ip = auth_guard_client_ip($config);
    $state = auth_guard_load_state();
    $now = time();

    if (empty($state[$ip]) || (!empty($state[$ip]['blocked_until']) && (int)$state[$ip]['blocked_until'] <= $now)) {
        $state[$ip] = array('failures' => 0, 'first' => $now, 'blocked_until' => 0);
    }
    $state[$ip]['failures'] = (int)$state[$ip]['failures'] + 1;
    $state[$ip]['last'] = $now;

    auth_guard_log('FAIL', $ip, $login);
    if ($state[$ip]['failures'] >= (int)$config['max_failures']) {
        $state[$ip]['blocked_until'] = $now + (int)$config['lockout_seconds'];
        auth_guard_log('LOCK', $ip, $login);
    }
    auth_guard_save_state($state);
}

function auth_guard_success($login = '')
{
    $config = auth_guard_config();
    $ip = auth_guard_client_ip($config);
    $state = auth_guard_load_state();
    unset($state[$ip]);
    auth_guard_save_state($state);
    auth_guard_log('OK', $ip, $login);
}

function auth_guard_events($limit = 50)
{
    $config = auth_guard_config();
    $file = auth_guard_base_path() . $config['log_file'];
    if (!is_file($file)) {
        return array();
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!$lines) {
        return array();
    }
    $events = array();
    foreach (array_reverse($lines) as $line) {
        if (preg_match('/^(\S+)\s+(FAIL|LOCK|BLOCKED|DENY|OK)\s+ip=(\S+)\s+login=(\S+)/', $line, $m)) {
            $events[] = array('TIME' => $m[1], 'EVENT' => $m[2], 'IP' => $m[3], 'LOGIN' => $m[4]);
        }
        if (count($events) >= $limit) {
            break;
        }
    }
    return $events;
}

function auth_guard_blocked_ips()
{
    $state = auth_guard_load_state();
    $now = time();
    $blocked = array();
    foreach ($state as $ip => $info) {
        if (!empty($info['blocked_until']) && (int)$info['blocked_until'] > $now) {
            $blocked[] = array(
                'IP' => $ip,
                'FAILURES' => isset($info['failures']) ? (int)$info['failures'] : 0,
                'UNTIL' => date('Y-m-d H:i:s', (int)$info['blocked_until']),
            );
        }
    }
    return $blocked;
}

function auth_guard_unblock_ip($ip)
{
    $state = auth_guard_load_state();
    unset($state[$ip]);
    auth_guard_save_state($state);
    auth_guard_log('UNBLOCK', $ip, '');
}
