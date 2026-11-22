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
