<?php
/**
 * Двухфакторная аутентификация через Telegram и email.
 */
include_once(dirname(__FILE__) . '/auth_tokens.php');

function auth_2fa_codes_file()
{
    return ROOT . 'cms' . DIRECTORY_SEPARATOR . 'access_control' . DIRECTORY_SEPARATOR . 'codes.json';
}

function auth_2fa_load_codes()
{
    $file = auth_2fa_codes_file();
    if (!is_file($file)) {
        return array();
    }
    $data = json_decode(@file_get_contents($file), true);
    return is_array($data) ? $data : array();
}

function auth_2fa_save_codes($codes)
{
    $dir = dirname(auth_2fa_codes_file());
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    file_put_contents(auth_2fa_codes_file(), json_encode($codes, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function auth_2fa_set_user($login, $method, $chat = '')
{
    $users = auth_tokens_load();
    if (!isset($users[$login])) {
        $users[$login] = array('secret' => '', 'created' => time(), 'backup' => array());
    }
    $users[$login]['twofa'] = in_array($method, array('', 'totp', 'telegram', 'email', 'voice')) ? $method : '';
    $users[$login]['telegram_chat'] = trim((string)$chat);
    auth_tokens_save($users);
}

function auth_2fa_user($login)
{
    $user = auth_tokens_get_user($login);
    return array(
        'method' => isset($user['twofa']) ? $user['twofa'] : '',
        'chat' => isset($user['telegram_chat']) ? $user['telegram_chat'] : '',
    );
}

function auth_2fa_http_post($url, $payload)
{
    if (!function_exists('curl_init')) {
        return 'Требуется расширение curl';
    }
    $curl = curl_init($url);
    curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($curl, CURLOPT_TIMEOUT, 15);
    curl_setopt($curl, CURLOPT_POST, true);
    curl_setopt($curl, CURLOPT_POSTFIELDS, json_encode($payload, JSON_UNESCAPED_UNICODE));
    curl_setopt($curl, CURLOPT_HTTPHEADER, array('Content-Type: application/json'));
    $body = curl_exec($curl);
    $error = curl_error($curl);
    curl_close($curl);
    if ($body === false) {
        return 'Ошибка Telegram: ' . $error;
    }
    $data = json_decode($body, true);
    if (is_array($data) && empty($data['ok'])) {
        return 'Ошибка Telegram: ' . (isset($data['description']) ? $data['description'] : 'unknown');
    }
    return '';
}

function auth_2fa_is_private_ip($ip)
{
    $ip = trim((string)$ip);
    if ($ip === '') {
        return false;
    }
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return true;
    }
    return false;
}

function auth_2fa_voice_allowed($ip)
{
    $config = auth_guard_config();
    if (empty($config['voice_enabled'])) {
        return 'Голосовой MFA отключён';
    }
    if (!empty($config['voice_private_only']) && !auth_2fa_is_private_ip($ip)) {
        return 'Голосовой MFA доступен только из частной сети';
    }
    $hour = (int)date('H');
    $start = (int)$config['voice_start_hour'];
    $end = (int)$config['voice_end_hour'];
    if ($end > $start) {
        $inWindow = $hour >= $start && $hour < $end;
    } else {
        $inWindow = $hour >= $start || $hour < $end;
    }
    if (!$inWindow) {
        return 'Голосовой MFA недоступен в ночное время';
    }
    $codes = auth_2fa_load_codes();
    $log = isset($codes['_voice_log'][$ip]) ? $codes['_voice_log'][$ip] : array();
    $fresh = array();
    foreach ($log as $timestamp) {
        if ((int)$timestamp > time() - 3600) {
            $fresh[] = (int)$timestamp;
        }
    }
    if (count($fresh) >= max(1, (int)$config['voice_max_per_hour'])) {
        return 'Превышен лимит голосовых запросов в час';
    }
    return '';
}

function auth_2fa_send_voice($text, $ip)
{
    $config = auth_guard_config();
    $error = auth_2fa_voice_allowed($ip);
    if ($error !== '') {
        return $error;
    }
    if (!function_exists('sayTo') && !function_exists('say')) {
        return 'Функция озвучивания ядра недоступна';
    }
    $spoken = '';
    foreach (str_split(preg_replace('/\D/', '', $text)) as $digit) {
        $spoken .= $digit . ' ';
    }
    $phrase = 'Код подтверждения: ' . trim($spoken);
    if (!empty($config['voice_terminal']) && function_exists('sayTo')) {
        sayTo($phrase, 0, $config['voice_terminal']);
    } elseif (function_exists('say')) {
        say($phrase);
    } else {
        sayTo($phrase, 0, '');
    }
    $codes = auth_2fa_load_codes();
    if (!isset($codes['_voice_log'])) {
        $codes['_voice_log'] = array();
    }
    if (!isset($codes['_voice_log'][$ip])) {
        $codes['_voice_log'][$ip] = array();
    }
    $codes['_voice_log'][$ip][] = time();
    auth_2fa_save_codes($codes);
    return '';
}

function auth_2fa_send_code($login)
{
    $config = auth_guard_config();
    $info = auth_2fa_user($login);
    $method = $info['method'];
    if (!in_array($method, array('telegram', 'email', 'voice'))) {
        return 'Для пользователя не выбран способ 2FA';
    }
    if ($method === 'voice') {
        $voiceError = auth_2fa_voice_allowed(auth_guard_client_ip($config));
        if ($voiceError !== '') {
            return $voiceError;
        }
    }

    $code = str_pad((string)random_int(100000, 999999), 6, '0', STR_PAD_LEFT);
    $codes = auth_2fa_load_codes();
    $codes[$login] = array(
        'hash' => password_hash($code, PASSWORD_DEFAULT),
        'expires' => time() + max(60, (int)$config['twofa_ttl']),
    );
    auth_2fa_save_codes($codes);

    $text = 'Код подтверждения MajorDoMo: ' . $code;
    if ($method === 'telegram') {
        if (empty($config['telegram_bot_token']) || $info['chat'] === '') {
            return 'Не задан токен бота или chat ID';
        }
        $error = auth_2fa_http_post(
            'https://api.telegram.org/bot' . $config['telegram_bot_token'] . '/sendMessage',
            array('chat_id' => $info['chat'], 'text' => $text)
        );
        return $error === '' ? 'Код отправлен в Telegram' : $error;
    }

    if ($method === 'voice') {
        $error = auth_2fa_send_voice($code, auth_guard_client_ip($config));
        return $error === '' ? 'Код озвучен в терминале' : $error;
    }

    $user = SQLSelectOne("SELECT EMAIL FROM admin_users WHERE LOGIN='" . DBSafe($login) . "'");
    $email = !empty($user['EMAIL']) ? $user['EMAIL'] : '';
    if ($email === '') {
        return 'У пользователя не задан email';
    }
    $from = !empty($config['email_from']) ? $config['email_from'] : 'majordomo@' . (isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : 'localhost');
    $headers = 'From: ' . $from . "\r\n" . 'Content-Type: text/plain; charset=UTF-8' . "\r\n";
    $sent = @mail($email, 'Код подтверждения MajorDoMo', $text, $headers);
    return $sent ? 'Код отправлен на email' : 'Не удалось отправить письмо';
}

function auth_2fa_verify_code($login, $code)
{
    $codes = auth_2fa_load_codes();
    if (empty($codes[$login]) || (int)$codes[$login]['expires'] < time()) {
        return false;
    }
    $ok = password_verify((string)$code, $codes[$login]['hash']);
    if ($ok) {
        unset($codes[$login]);
        auth_2fa_save_codes($codes);
    }
    return $ok;
}

function auth_2fa_required($login)
{
    $info = auth_2fa_user($login);
    return in_array($info['method'], array('telegram', 'email', 'voice'));
}
