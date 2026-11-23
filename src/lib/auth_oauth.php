<?php
/**
 * Опциональная аутентификация через Google OAuth 2.0.
 * Отключена по умолчанию: DMZ-установки работают без интернета.
 */

function auth_oauth_config()
{
    return auth_guard_config();
}

function auth_oauth_redirect_uri($config)
{
    if (!empty($config['google_redirect_uri'])) {
        return $config['google_redirect_uri'];
    }
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : 'localhost';
    return $scheme . '://' . $host . '/auth_oauth.php';
}

function auth_oauth_authorization_url()
{
    $config = auth_oauth_config();
    if (empty($config['google_enabled']) || empty($config['google_client_id'])) {
        return '';
    }
    if (empty($_SESSION)) {
        return '';
    }
    $state = bin2hex(random_bytes(16));
    $_SESSION['auth_oauth_state'] = $state;
    $params = array(
        'client_id' => $config['google_client_id'],
        'redirect_uri' => auth_oauth_redirect_uri($config),
        'response_type' => 'code',
        'scope' => 'openid email profile',
        'state' => $state,
        'prompt' => 'select_account',
    );
    return 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query($params);
}

function auth_oauth_request($url, $post = null, $headers = array())
{
    if (function_exists('curl_init')) {
        $curl = curl_init($url);
        curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($curl, CURLOPT_TIMEOUT, 15);
        curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true);
        if ($post !== null) {
            curl_setopt($curl, CURLOPT_POST, true);
            curl_setopt($curl, CURLOPT_POSTFIELDS, http_build_query($post));
        }
        if ($headers) {
            curl_setopt($curl, CURLOPT_HTTPHEADER, $headers);
        }
        $body = curl_exec($curl);
        curl_close($curl);
        return $body === false ? '' : $body;
    }
    $options = array('http' => array('timeout' => 15));
    if ($post !== null) {
        $options['http']['method'] = 'POST';
        $options['http']['header'] = "Content-Type: application/x-www-form-urlencoded\r\n";
        $options['http']['content'] = http_build_query($post);
    }
    if ($headers) {
        $options['http']['header'] = implode("\r\n", $headers) . "\r\n";
    }
    $body = @file_get_contents($url, false, stream_context_create($options));
    return $body === false ? '' : $body;
}

function auth_oauth_exchange_code($code, $config)
{
    $response = auth_oauth_request('https://oauth2.googleapis.com/token', array(
        'code' => $code,
        'client_id' => $config['google_client_id'],
        'client_secret' => $config['google_client_secret'],
        'redirect_uri' => auth_oauth_redirect_uri($config),
        'grant_type' => 'authorization_code',
    ));
    $data = json_decode($response, true);
    return !empty($data['access_token']) ? $data['access_token'] : '';
}

function auth_oauth_userinfo($accessToken)
{
    $response = auth_oauth_request('https://www.googleapis.com/oauth2/v3/userinfo', null, array(
        'Authorization: Bearer ' . $accessToken,
    ));
    $data = json_decode($response, true);
    return is_array($data) ? $data : array();
}

function auth_oauth_email_allowed($email, $verified, $config)
{
    $email = strtolower(trim((string)$email));
    if ($email === '' || empty($verified)) {
        return false;
    }
    if (!empty($config['google_allowed_emails'])) {
        foreach ($config['google_allowed_emails'] as $allowed) {
            if (strtolower(trim($allowed)) === $email) {
                return true;
            }
        }
        return false;
    }
    if (!empty($config['google_allowed_domain'])) {
        $domain = substr($email, strrpos($email, '@') + 1);
        return strtolower($domain) === strtolower(trim($config['google_allowed_domain']));
    }
    return false;
}

function auth_oauth_find_user($email)
{
    $email = DBSafe(strtolower(trim($email)));
    return SQLSelectOne("SELECT * FROM admin_users WHERE LOWER(EMAIL)='" . $email . "' OR LOWER(LOGIN)='" . $email . "'");
}

function auth_oauth_complete($user)
{
    global $session;
    if (empty($user['ID']) || !is_object($session)) {
        return false;
    }
    $session->data['AUTHORIZED'] = 1;
    $session->data['USER_NAME'] = $user['LOGIN'];
    $session->data['USER_LEVEL'] = $user['PRIVATE'];
    $session->data['USER_ID'] = $user['ID'];
    if (function_exists('session_regenerate_id')) {
        @session_regenerate_id(true);
    }
    if (function_exists('auth_guard_success')) {
        auth_guard_success($user['LOGIN']);
    }
    $session->save();
    return true;
}

function auth_oauth_handle_callback()
{
    global $session;
    $config = auth_oauth_config();
    if (empty($config['google_enabled'])) {
        return array('error' => 'Вход через Google отключён');
    }
    $state = isset($_GET['state']) ? (string)$_GET['state'] : '';
    $expected = isset($_SESSION['auth_oauth_state']) ? (string)$_SESSION['auth_oauth_state'] : '';
    if ($state === '' || $expected === '' || !hash_equals($expected, $state)) {
        return array('error' => 'Неверное состояние OAuth (CSRF)');
    }
    unset($_SESSION['auth_oauth_state']);
    if (empty($_GET['code'])) {
        return array('error' => 'Код авторизации не получен');
    }
    $token = auth_oauth_exchange_code((string)$_GET['code'], $config);
    if ($token === '') {
        return array('error' => 'Не удалось получить токен доступа');
    }
    $info = auth_oauth_userinfo($token);
    $email = isset($info['email']) ? $info['email'] : '';
    $verified = !empty($info['email_verified']);
    if (!auth_oauth_email_allowed($email, $verified, $config)) {
        return array('error' => 'Адрес почты не разрешён для входа');
    }
    $user = auth_oauth_find_user($email);
    if (empty($user['ID'])) {
        return array('error' => 'Пользователь MajorDoMo с такой почтой не найден');
    }
    return array('user' => $user);
}
