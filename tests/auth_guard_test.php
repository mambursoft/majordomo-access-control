<?php
// Простой smoke-тест защиты входа. Запуск: php tests/auth_guard_test.php
define('ROOT', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'majordomo-auth-test' . DIRECTORY_SEPARATOR);
include dirname(__FILE__) . '/../src/lib/auth_guard.php';

$_SERVER['REMOTE_ADDR'] = '1.2.3.4';
auth_guard_save_config(array('max_failures' => 2, 'lockout_seconds' => 60));

$checks = array();
$checks['initial'] = auth_guard_check('user');
auth_guard_failure('user');
$checks['after_first_failure'] = auth_guard_check('user');
auth_guard_failure('user');
$checks['after_second_failure'] = auth_guard_check('user');
$checks['blocked_count'] = count(auth_guard_blocked_ips());
$checks['events_count'] = count(auth_guard_events());
auth_guard_unblock_ip('1.2.3.4');
$checks['after_unblock'] = auth_guard_check('user');

foreach ($checks as $name => $value) {
    echo $name . '=' . (is_bool($value) ? ($value ? 'ALLOW' : 'DENY') : $value) . "\n";
}
