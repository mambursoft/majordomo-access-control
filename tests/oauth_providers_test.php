<?php
// Smoke-тест URL авторизации всех OAuth-провайдеров (без сетевых запросов).
define('ROOT', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'majordomo-oauth-test' . DIRECTORY_SEPARATOR);
include dirname(__FILE__) . '/../src/lib/auth_guard.php';
include dirname(__FILE__) . '/../src/lib/auth_oauth.php';

$_SERVER['HTTP_HOST'] = 'example.com';
$_SESSION = array();

$config = auth_guard_config();
foreach (array_keys(auth_oauth_providers()) as $provider) {
    $config[$provider . '_enabled'] = 1;
    $config[$provider . '_client_id'] = 'client-' . $provider;
    $config[$provider . '_client_secret'] = 'secret';
    $config[$provider . '_allowed_domain'] = 'example.com';
}
auth_guard_save_config($config);

foreach (auth_oauth_providers() as $provider => $meta) {
    $url = auth_oauth_authorization_url($provider);
    $ok = strpos($url, $meta['authorize']) === 0
        && strpos($url, 'client_id=client-' . $provider) !== false
        && strpos($url, 'state=') !== false;
    if ($provider !== 'google') {
        $ok = $ok && strpos($url, 'provider%3D' . $provider) !== false;
    }
    echo $provider . '=' . ($ok ? 'OK' : 'FAIL') . "\n";
}

$disabled = auth_guard_config();
$disabled['github_enabled'] = 0;
auth_guard_save_config($disabled);
echo 'disabled=' . (auth_oauth_authorization_url('github') === '' ? 'OK' : 'FAIL') . "\n";
