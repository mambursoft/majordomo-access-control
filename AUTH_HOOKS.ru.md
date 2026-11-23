# Подключение защиты к входу в панель

Модуль не меняет ядро автоматически. Внесите три небольших вызова в
`modules/control_access/control_access.class.php`.

## 1. Подключите библиотеку

В начале файла после `<?php`:

```php
include_once(dirname(__FILE__) . '/../../lib/auth_guard.php');
```

Для версии из этого репозитория скопируйте `src/lib/auth_guard.php` в
`lib/auth_guard.php` ядра (или в каталог установленного дополнения).

## 2. Проверка перед проверкой пароля

В ветке `if ($this->mode == "check")` перед запросом к `admin_users`:

```php
if (!auth_guard_check($login)) {
    $out['ERRMESS'] = 'Доступ временно заблокирован';
} else {
```

Закрывающую фигурную скобку `}` поставьте после блока обработки неудачного
входа — чтобы при заблокированном адресе не выполнялся запрос к БД.

## 3. Учёт успеха и неудачи

В условии `if (!isset($user['ID']))`:

```php
auth_guard_failure($login);
$out['ERRMESS'] = 'Wrong username and/or password';
```

В ветке успешной авторизации перед `$session->data['AUTHORIZED'] = 1;`:

```php
auth_guard_success($login);
session_regenerate_id(true);
```

`session_regenerate_id(true)` защищает от фиксации сессии при прямом доступе
к панели из интернета.

## 4. Интерфейс

Скопируйте:

- `src/modules/access_control/access_control.class.php` → `modules/access_control/access_control.class.php`;
- `src/templates/access_control/access_control.html` → `templates/access_control/access_control.html`.

После установки дополнения в `project_modules` откройте
`?action=access_control` — там настройки, список заблокированных IP и журнал
последних 50 событий с кнопкой разблокировки.

## 5. fail2ban

Скопируйте конфиги из `fail2ban/` и поправьте `logpath` под реальный путь
установки. Фильтр реагирует на строки `FAIL`, `LOCK`, `BLOCKED`, `DENY`.

## 6. TOTP-токены (второй фактор)

Пароль остаётся основным способом входа — токен добавляется вторым фактором.

Скопируйте `src/lib/auth_tokens.php` в `lib/auth_tokens.php`, подключите его
в `control_access.class.php` и после успешной проверки пароля, до записи
`AUTHORIZED`, добавьте:

```php
include_once(ROOT . 'lib/auth_tokens.php');
$otpCode = isset($_POST['otp']) ? trim($_POST['otp']) : '';
if (auth_tokens_is_required($login, $otpCode)) {
    $out['ERRMESS'] = 'Неверный или отсутствующий код подтверждения';
} else {
    $session->data['AUTHORIZED'] = 1;
}
```

В шаблон входа `templates/control_access/control_access.html` добавьте поле:

```html
<label>Код из приложения-аутентификатора</label>
<input type="text" name="otp" class="form-control" autocomplete="one-time-code">
```

Секреты и резервные коды создаются в интерфейсе `?action=access_control`.
Формат URI совместим с Google Authenticator, Authy и FreeOTP.

## 7. Вход через OAuth-провайдеров (опционально)

Поддерживаются Google, GitHub, Facebook, Microsoft, GitLab и Apple (Sign in with
Apple). Все провайдеры отключены по умолчанию, чтобы не требовать интернет в DMZ.
Для Apple дополнительно нужны Team ID, Key ID и содержимое приватного ключа
`.p8`: модуль сам собирает client_secret в формате JWT (ES256) и проверяет
`aud`, `exp` и адрес почты из id_token.

1. Скопируйте `src/lib/auth_oauth.php` в `lib/auth_oauth.php`, а
   `src/auth_oauth.php` — в корень сайта.
2. В настройках модуля для нужного провайдера укажите Client ID, Client Secret,
   домен или список адресов почты. Для Google также можно задать Redirect URI
   (по умолчанию `/auth_oauth.php`), для остальных —
   `/auth_oauth.php?provider=github` и т.п.
3. В кабинете провайдера создайте OAuth-клиент и добавьте тот же Redirect URI.
4. Кнопку на форме входа можно вывести так:

```php
include_once(ROOT . 'lib/auth_oauth.php');
foreach (auth_oauth_providers() as $name => $meta) {
    $oauthUrl = auth_oauth_authorization_url($name);
    if ($oauthUrl) {
        echo '<a class="btn btn-default" href="' . htmlspecialchars($oauthUrl, ENT_QUOTES, 'UTF-8') . '">Войти через ' . htmlspecialchars($meta['title'], ENT_QUOTES, 'UTF-8') . '</a>';
    }
}
```

Пользователь находится по `EMAIL` или `LOGIN` в `admin_users`; новые записи
автоматически не создаются. Callback проверяет `state`, `email_verified`,
разрешённый домен/адрес и затем открывает обычную сессию панели.

## 8. Второй фактор: Telegram, email и голос

Скопируйте `src/lib/auth_2fa.php` в `lib/auth_2fa.php` и подключите его в
`control_access.class.php`. В интерфейсе `?action=access_control` на вкладке
«Двухфакторная» задайте:

- токен Telegram-бота и chat ID пользователя;
- адрес отправителя для email;
- время жизни кода;
- для голосового MFA — терминал, дневной интервал (часы), лимит запросов в час
  и требование частной сети.

Голосовой MFA дополнительно проверяет, что IP входит в частный диапазон, что текущий
час попадает в разрешённое окно, и что лимит запросов за последний час не
исчерпан. Код озвучивается функцией ядра `sayTo()`/`say()` по цифрам.

В форме входа после пароля проверьте необходимость второго фактора:

```php
include_once(ROOT . 'lib/auth_2fa.php');
$code = isset($_POST['otp']) ? trim($_POST['otp']) : '';
if (auth_2fa_required($login)) {
    if (!auth_2fa_verify_code($login, $code)) {
        $out['ERRMESS'] = 'Неверный или просроченный код подтверждения';
    }
} elseif (auth_tokens_is_required($login, $code)) {
    $out['ERRMESS'] = 'Неверный код TOTP';
}
```

Кнопка «Тест кода» в интерфейсе отправляет код выбранным каналом без изменения
сессии.
