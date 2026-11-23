<?php
// Smoke-тест голосового MFA: приватная сеть, дневное окно, лимит запросов.
define('ROOT', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'majordomo-voice-test' . DIRECTORY_SEPARATOR);
$_SERVER['REMOTE_ADDR'] = '192.168.1.10';
@unlink(ROOT . 'cms' . DIRECTORY_SEPARATOR . 'access_control' . DIRECTORY_SEPARATOR . 'config.json');
@unlink(ROOT . 'cms' . DIRECTORY_SEPARATOR . 'access_control' . DIRECTORY_SEPARATOR . 'codes.json');
function sayTo($phrase, $level = 0, $destination = '') { }
include dirname(__FILE__) . '/../src/lib/auth_guard.php';
include dirname(__FILE__) . '/../src/lib/auth_2fa.php';

$config = auth_guard_config();
$config['voice_enabled'] = 1;
$config['voice_private_only'] = 1;
$config['voice_start_hour'] = 0;
$config['voice_end_hour'] = 23;
$config['voice_max_per_hour'] = 2;
$config['voice_terminal'] = 'terminal_kitchen';
auth_guard_save_config($config);

$results = array();
$results['private_ip'] = auth_2fa_is_private_ip('192.168.1.10');
$results['public_ip_rejected'] = !auth_2fa_is_private_ip('8.8.8.8');
$results['allowed_initial'] = auth_2fa_voice_allowed('192.168.1.10') === '';
$results['first_send'] = auth_2fa_send_voice('123456', '192.168.1.10') === '';
$results['second_send'] = auth_2fa_send_voice('654321', '192.168.1.10') === '';
$results['limit_reached'] = strpos(auth_2fa_send_voice('111111', '192.168.1.10'), 'лимит') !== false;
$results['external_ip_blocked'] = strpos(auth_2fa_voice_allowed('8.8.8.8'), 'частной') !== false;

foreach ($results as $name => $value) {
    echo $name . '=' . ($value ? 'OK' : 'FAIL') . "\n";
}
