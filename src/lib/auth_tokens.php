<?php
/**
 * TOTP-токены (RFC 6238) и резервные коды без внешних зависимостей.
 */

function auth_tokens_base32_encode($binary)
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($binary) as $char) {
        $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 5) as $chunk) {
        $out .= $alphabet[bindec(str_pad($chunk, 5, '0'))];
    }
    return $out;
}

function auth_tokens_base32_decode($secret)
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', (string)$secret));
    $bits = '';
    foreach (str_split($secret) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) {
            continue;
        }
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $binary = '';
    foreach (str_split($bits, 8) as $chunk) {
        if (strlen($chunk) === 8) {
            $binary .= chr(bindec($chunk));
        }
    }
    return $binary;
}

function auth_tokens_generate_secret($bytes = 20)
{
    return auth_tokens_base32_encode(random_bytes($bytes));
}

function auth_tokens_totp($secret, $time = null, $digits = 6, $period = 30)
{
    if ($time === null) {
        $time = time();
    }
    $counter = (int)floor($time / $period);
    $message = pack('N2', ($counter >> 32) & 0xFFFFFFFF, $counter & 0xFFFFFFFF);
    $hash = hash_hmac('sha1', $message, auth_tokens_base32_decode($secret), true);
    $offset = ord($hash[19]) & 0x0F;
    $value = unpack('N', substr($hash, $offset, 4));
    $code = ($value[1] & 0x7FFFFFFF) % (int)pow(10, $digits);
    return str_pad((string)$code, $digits, '0', STR_PAD_LEFT);
}

function auth_tokens_verify($secret, $code, $window = 1)
{
    $code = preg_replace('/\D/', '', (string)$code);
    if (strlen($code) !== 6) {
        return false;
    }
    $now = time();
    for ($offset = -abs($window); $offset <= abs($window); $offset++) {
        $expected = auth_tokens_totp($secret, $now + ($offset * 30));
        if (hash_equals($expected, $code)) {
            return true;
        }
    }
    return false;
}

function auth_tokens_uri($secret, $login, $issuer = 'MajorDoMo')
{
    $label = rawurlencode($issuer . ':' . $login);
    return 'otpauth://totp/' . $label . '?secret=' . rawurlencode($secret)
        . '&issuer=' . rawurlencode($issuer) . '&algorithm=SHA1&digits=6&period=30';
}

function auth_tokens_users_file()
{
    return ROOT . 'cms' . DIRECTORY_SEPARATOR . 'access_control' . DIRECTORY_SEPARATOR . 'users.json';
}

function auth_tokens_load()
{
    $file = auth_tokens_users_file();
    if (!is_file($file)) {
        return array();
    }
    $data = json_decode(@file_get_contents($file), true);
    return is_array($data) ? $data : array();
}

function auth_tokens_save($users)
{
    $dir = dirname(auth_tokens_users_file());
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    file_put_contents(auth_tokens_users_file(), json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function auth_tokens_get_user($login)
{
    $users = auth_tokens_load();
    return isset($users[$login]) ? $users[$login] : array();
}

function auth_tokens_set_user($login, $secret, $backupCodes = array())
{
    $users = auth_tokens_load();
    $users[$login] = array(
        'secret' => $secret,
        'created' => time(),
        'backup' => array(),
    );
    foreach ($backupCodes as $code) {
        $users[$login]['backup'][] = password_hash($code, PASSWORD_DEFAULT);
    }
    auth_tokens_save($users);
}

function auth_tokens_delete_user($login)
{
    $users = auth_tokens_load();
    unset($users[$login]);
    auth_tokens_save($users);
}

function auth_tokens_generate_backup_codes($count = 8)
{
    $codes = array();
    for ($i = 0; $i < $count; $i++) {
        $codes[] = strtoupper(bin2hex(random_bytes(5)));
    }
    return $codes;
}

function auth_tokens_verify_backup($login, $code)
{
    $user = auth_tokens_get_user($login);
    if (empty($user['backup'])) {
        return false;
    }
    foreach ($user['backup'] as $hash) {
        if (password_verify((string)$code, $hash)) {
            return true;
        }
    }
    return false;
}

function auth_tokens_is_required($login, $code)
{
    $config = auth_guard_config();
    if (empty($config['totp_enabled'])) {
        return false;
    }
    $user = auth_tokens_get_user($login);
    if (empty($user['secret'])) {
        return false;
    }
    if (auth_tokens_verify($user['secret'], $code) || auth_tokens_verify_backup($login, $code)) {
        return false;
    }
    return true;
}
