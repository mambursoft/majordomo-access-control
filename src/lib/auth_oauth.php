<?php
/**
 * Опциональная аутентификация через популярные OAuth-провайдеры.
 * Все провайдеры выключены по умолчанию: DMZ-установки работают без интернета.
 */

function auth_oauth_providers()
{
    return array(
        'google' => array(
            'title' => 'Google',
            'authorize' => 'https://accounts.google.com/o/oauth2/v2/auth',
            'token' => 'https://oauth2.googleapis.com/token',
            'userinfo' => 'https://www.googleapis.com/oauth2/v3/userinfo',
            'scope' => 'openid email profile',
            'extra' => array('prompt' => 'select_account'),
        ),
        'github' => array(
            'title' => 'GitHub',
            'authorize' => 'https://github.com/login/oauth/authorize',
            'token' => 'https://github.com/login/oauth/access_token',
            'userinfo' => 'https://api.github.com/user',
            'scope' => 'read:user user:email',
            'extra' => array('allow_signup' => 'false'),
        ),
        'facebook' => array(
            'title' => 'Facebook',
            'authorize' => 'https://www.facebook.com/v19.0/dialog/oauth',
            'token' => 'https://graph.facebook.com/v19.0/oauth/access_token',
            'userinfo' => 'https://graph.facebook.com/me?fields=id,name,email',
            'scope' => 'email',
            'extra' => array(),
        ),
        'microsoft' => array(
            'title' => 'Microsoft',
            'authorize' => 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
            'token' => 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
            'userinfo' => 'https://graph.microsoft.com/oidc/userinfo',
            'scope' => 'openid email profile',
            'extra' => array('prompt' => 'select_account'),
        ),
        'gitlab' => array(
            'title' => 'GitLab',
            'authorize' => 'https://gitlab.com/oauth/authorize',
            'token' => 'https://gitlab.com/oauth/token',
            'userinfo' => 'https://gitlab.com/api/v4/user',
            'scope' => 'read_user',
            'extra' => array(),
        ),
        'apple' => array(
            'title' => 'Apple',
            'authorize' => 'https://appleid.apple.com/auth/authorize',
            'token' => 'https://appleid.apple.com/auth/token',
            'userinfo' => '',
            'scope' => 'name email',
            'extra' => array('response_mode' => 'form_post'),
            'format' => 'apple',
        ),
    );
}

function auth_oauth_provider($provider)
{
    $providers = auth_oauth_providers();
    return isset($providers[$provider]) ? $providers[$provider] : array();
}

function auth_oauth_base64url($data)
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function auth_oauth_apple_client_secret($config)
{
    if (empty($config['apple_team_id']) || empty($config['apple_key_id']) || empty($config['apple_client_id']) || empty($config['apple_private_key'])) {
        return '';
    }
    if (!function_exists('openssl_sign')) {
        return '';
    }
    $header = array('alg' => 'ES256', 'kid' => $config['apple_key_id'], 'typ' => 'JWT');
    $now = time();
    $payload = array(
        'iss' => $config['apple_team_id'],
        'iat' => $now,
        'exp' => $now + 3600,
        'aud' => 'https://appleid.apple.com',
        'sub' => $config['apple_client_id'],
    );
    $signingInput = auth_oauth_base64url(json_encode($header)) . '.' . auth_oauth_base64url(json_encode($payload));
    $key = openssl_pkey_get_private($config['apple_private_key']);
    if (!$key) {
        return '';
    }
    $signature = '';
    if (!openssl_sign($signingInput, $signature, $key, OPENSSL_ALGO_SHA256)) {
        return '';
    }
    return $signingInput . '.' . auth_oauth_base64url($signature);
}

function auth_oauth_provider_config($provider)
{
    $config = auth_guard_config();
    $result = array('enabled' => 0, 'client_id' => '', 'client_secret' => '', 'allowed_domain' => '', 'allowed_emails' => array());
    if ($provider === 'apple') {
        $result['enabled'] = $config['apple_enabled'];
        $result['client_id'] = $config['apple_client_id'];
        $result['client_secret'] = auth_oauth_apple_client_secret($config);
        $result['redirect_uri'] = $config['apple_redirect_uri'];
        $result['allowed_domain'] = $config['apple_allowed_domain'];
        $result['allowed_emails'] = $config['apple_allowed_emails'];
        return $result;
    }
    if ($provider === 'google') {
        // Обратная совместимость с первыми версиями модуля.
        $result['enabled'] = $config['google_enabled'];
        $result['client_id'] = $config['google_client_id'];
        $result['client_secret'] = $config['google_client_secret'];
        $result['redirect_uri'] = $config['google_redirect_uri'];
        $result['allowed_domain'] = $config['google_allowed_domain'];
        $result['allowed_emails'] = $config['google_allowed_emails'];
        return $result;
    }
    foreach (array('enabled', 'client_id', 'client_secret', 'allowed_domain', 'allowed_emails') as $key) {
        $configKey = $provider . '_' . $key;
        if (array_key_exists($configKey, $config)) {
            $result[$key] = $config[$configKey];
        }
    }
    $result['redirect_uri'] = '';
    return $result;
}

function auth_oauth_redirect_uri($provider = 'google', $config = null)
{
    if ($config === null) {
        $config = auth_oauth_provider_config($provider);
    }
    if (!empty($config['redirect_uri'])) {
        return $config['redirect_uri'];
    }
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : 'localhost';
    $url = $scheme . '://' . $host . '/auth_oauth.php';
    if ($provider !== 'google') {
        $url .= '?provider=' . rawurlencode($provider);
    }
    return $url;
}

function auth_oauth_authorization_url($provider = 'google')
{
    $meta = auth_oauth_provider($provider);
    $config = auth_oauth_provider_config($provider);
    if (!$meta || empty($config['enabled']) || empty($config['client_id']) || !isset($_SESSION)) {
        return '';
    }
    $state = bin2hex(random_bytes(16));
    if (!isset($_SESSION['auth_oauth_state']) || !is_array($_SESSION['auth_oauth_state'])) {
        $_SESSION['auth_oauth_state'] = array();
    }
    $_SESSION['auth_oauth_state'][$provider] = $state;

    $params = array(
        'client_id' => $config['client_id'],
        'redirect_uri' => auth_oauth_redirect_uri($provider, $config),
        'response_type' => 'code',
        'scope' => $meta['scope'],
        'state' => $state,
    );
    foreach ($meta['extra'] as $key => $value) {
        $params[$key] = $value;
    }
    return $meta['authorize'] . '?' . http_build_query($params);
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

function auth_oauth_token_data($code, $config, $provider)
{
    $meta = auth_oauth_provider($provider);
    $headers = array('Accept: application/json', 'User-Agent: MajorDoMo');
    $response = auth_oauth_request($meta['token'], array(
        'code' => $code,
        'client_id' => $config['client_id'],
        'client_secret' => $config['client_secret'],
        'redirect_uri' => auth_oauth_redirect_uri($provider, $config),
        'grant_type' => 'authorization_code',
    ), $headers);
    $data = json_decode($response, true);
    if (!is_array($data)) {
        $data = array();
        parse_str($response, $data);
    }
    return $data;
}

function auth_oauth_exchange_code($code, $config, $provider)
{
    $data = auth_oauth_token_data($code, $config, $provider);
    return !empty($data['access_token']) ? $data['access_token'] : '';
}

function auth_oauth_parse_id_token($token)
{
    $parts = explode('.', (string)$token);
    if (count($parts) < 2) {
        return array();
    }
    $json = base64_decode(strtr($parts[1], '-_', '+/'));
    $claims = json_decode($json, true);
    return is_array($claims) ? $claims : array();
}

function auth_oauth_userinfo($accessToken, $provider)
{
    $meta = auth_oauth_provider($provider);
    $headers = array('Accept: application/json', 'User-Agent: MajorDoMo', 'Authorization: Bearer ' . $accessToken);
    $response = auth_oauth_request($meta['userinfo'], null, $headers);
    $data = json_decode($response, true);
    if (!is_array($data)) {
        $data = array();
    }

    if ($provider === 'github' && empty($data['email'])) {
        $emails = json_decode(auth_oauth_request('https://api.github.com/user/emails', null, $headers), true);
        if (is_array($emails)) {
            foreach ($emails as $item) {
                if (!empty($item['primary']) && !empty($item['verified']) && !empty($item['email'])) {
                    $data['email'] = $item['email'];
                    $data['email_verified'] = true;
                    break;
                }
            }
        }
    }
    return $data;
}

function auth_oauth_email_allowed($email, $verified, $config, $provider = 'google')
{
    $email = strtolower(trim((string)$email));
    if ($email === '') {
        return false;
    }
    // GitHub/GitLab/Microsoft/Facebook не всегда возвращают явный флаг подтверждения.
    if ($provider === 'google' && empty($verified)) {
        return false;
    }
    if ($provider === 'github' && isset($verified) && empty($verified)) {
        return false;
    }
    if (!empty($config['allowed_emails'])) {
        foreach ($config['allowed_emails'] as $allowed) {
            if (strtolower(trim($allowed)) === $email) {
                return true;
            }
        }
        return false;
    }
    if (!empty($config['allowed_domain'])) {
        $domain = substr($email, strrpos($email, '@') + 1);
        return strtolower($domain) === strtolower(trim($config['allowed_domain']));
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
    $provider = isset($_GET['provider']) ? (string)$_GET['provider'] : 'google';
    $meta = auth_oauth_provider($provider);
    if (!$meta) {
        return array('error' => 'Неизвестный провайдер OAuth');
    }
    $config = auth_oauth_provider_config($provider);
    if (empty($config['enabled'])) {
        return array('error' => 'Вход через ' . $meta['title'] . ' отключён');
    }
    $state = isset($_GET['state']) ? (string)$_GET['state'] : (isset($_POST['state']) ? (string)$_POST['state'] : '');
    $expected = isset($_SESSION['auth_oauth_state'][$provider]) ? (string)$_SESSION['auth_oauth_state'][$provider] : '';
    if ($state === '' || $expected === '' || !hash_equals($expected, $state)) {
        return array('error' => 'Неверное состояние OAuth (CSRF)');
    }
    unset($_SESSION['auth_oauth_state'][$provider]);
    $code = isset($_GET['code']) ? (string)$_GET['code'] : (isset($_POST['code']) ? (string)$_POST['code'] : '');
    if ($code === '') {
        return array('error' => 'Код авторизации не получен');
    }
    $tokenData = auth_oauth_token_data($code, $config, $provider);
    if (empty($tokenData['access_token']) && empty($tokenData['id_token'])) {
        return array('error' => 'Не удалось получить токен доступа');
    }
    if ($provider === 'apple') {
        $claims = auth_oauth_parse_id_token(isset($tokenData['id_token']) ? $tokenData['id_token'] : '');
        $aud = isset($claims['aud']) ? $claims['aud'] : '';
        if ($aud !== $config['client_id']) {
            return array('error' => 'Неверная аудитория токена Apple');
        }
        if (!empty($claims['exp']) && (int)$claims['exp'] < time()) {
            return array('error' => 'Токен Apple истёк');
        }
        $info = $claims;
        if (!empty($tokenData['user'])) {
            $profile = json_decode($tokenData['user'], true);
            if (is_array($profile)) {
                $info = array_merge($info, $profile);
            }
        }
    } else {
        $info = auth_oauth_userinfo($tokenData['access_token'], $provider);
    }
    $email = isset($info['email']) ? $info['email'] : '';
    $verified = !empty($info['email_verified']);
    if (!auth_oauth_email_allowed($email, $verified, $config, $provider)) {
        return array('error' => 'Адрес почты не разрешён для входа');
    }
    $user = auth_oauth_find_user($email);
    if (empty($user['ID'])) {
        return array('error' => 'Пользователь MajorDoMo с такой почтой не найден');
    }
    return array('user' => $user);
}
