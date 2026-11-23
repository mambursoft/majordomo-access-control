<?php
/**
 * Точка приёма callback от Google OAuth 2.0.
 * Скопируйте файл в корень MajorDoMo.
 */
include_once('./config.php');
include_once('./lib/loader.php');

$session = new session('prj');

include_once(ROOT . 'lib/auth_guard.php');
include_once(ROOT . 'lib/auth_oauth.php');

$result = auth_oauth_handle_callback();
if (!empty($result['user'])) {
    auth_oauth_complete($result['user']);
    header('Location: ' . ROOTHTML);
    exit;
}

http_response_code(403);
echo '<h1>Ошибка входа через Google</h1><p>' . htmlspecialchars(isset($result['error']) ? $result['error'] : 'Неизвестная ошибка', ENT_QUOTES, 'UTF-8') . '</p>';
echo '<p><a href="' . htmlspecialchars(ROOTHTML, ENT_QUOTES, 'UTF-8') . '">Вернуться на главную</a></p>';
