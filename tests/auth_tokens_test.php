<?php
// Smoke-тест TOTP и резервных кодов. Запуск: php tests/auth_tokens_test.php
define('ROOT', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'majordomo-tokens-test' . DIRECTORY_SEPARATOR);
include dirname(__FILE__) . '/../src/lib/auth_guard.php';
include dirname(__FILE__) . '/../src/lib/auth_tokens.php';

$secret = auth_tokens_generate_secret();
$code = auth_tokens_totp($secret);
$backups = auth_tokens_generate_backup_codes(4);
auth_tokens_set_user('tester', $secret, $backups);

$results = array();
$results['code_length'] = strlen($code);
$results['valid_code'] = auth_tokens_verify($secret, $code);
$results['wrong_code'] = auth_tokens_verify($secret, '000000');
$results['backup_ok'] = auth_tokens_verify_backup('tester', $backups[0]);
$results['backup_wrong'] = auth_tokens_verify_backup('tester', 'WRONG-CODE');
$results['uri_prefix'] = strpos(auth_tokens_uri($secret, 'tester'), 'otpauth://totp/') === 0;

foreach ($results as $name => $value) {
    echo $name . '=' . (is_bool($value) ? ($value ? 'OK' : 'FAIL') : $value) . "\n";
}
