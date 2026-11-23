<?php
/**
 * Интерфейс настроек и отчётности модуля защиты входа.
 */
include_once(dirname(__FILE__) . '/../../lib/auth_guard.php');
include_once(dirname(__FILE__) . '/../../lib/auth_tokens.php');
include_once(dirname(__FILE__) . '/../../lib/auth_oauth.php');
include_once(dirname(__FILE__) . '/../../lib/auth_2fa.php');
include_once(dirname(__FILE__) . '/../../lib/access_control_api.php');

class access_control extends module
{
    function __construct()
    {
        $this->name = 'access_control';
        $this->title = 'Защита входа';
        $this->module_category = 'Система';
    }

    function run()
    {
        global $mode;
        $out = array();

        if ($mode == 'save') {
            $config = auth_guard_config();
            $config['enabled'] = !empty($_POST['enabled']) ? 1 : 0;
            $config['max_failures'] = isset($_POST['max_failures']) ? (int)$_POST['max_failures'] : 5;
            $config['lockout_seconds'] = isset($_POST['lockout_seconds']) ? (int)$_POST['lockout_seconds'] : 900;
            $config['allowlist'] = $this->parse_list(isset($_POST['allowlist']) ? $_POST['allowlist'] : '');
            $config['trusted_proxies'] = $this->parse_list(isset($_POST['trusted_proxies']) ? $_POST['trusted_proxies'] : '');
            $config['totp_enabled'] = !empty($_POST['totp_enabled']) ? 1 : 0;
            foreach (array_keys(auth_oauth_providers()) as $provider) {
                $prefix = 'oauth_' . $provider . '_';
                $config[$provider . '_enabled'] = !empty($_POST[$prefix . 'enabled']) ? 1 : 0;
                $config[$provider . '_client_id'] = isset($_POST[$prefix . 'client_id']) ? trim($_POST[$prefix . 'client_id']) : '';
                $config[$provider . '_client_secret'] = isset($_POST[$prefix . 'client_secret']) ? trim($_POST[$prefix . 'client_secret']) : '';
                $config[$provider . '_allowed_domain'] = isset($_POST[$prefix . 'allowed_domain']) ? trim($_POST[$prefix . 'allowed_domain']) : '';
                $config[$provider . '_allowed_emails'] = $this->parse_list(isset($_POST[$prefix . 'allowed_emails']) ? $_POST[$prefix . 'allowed_emails'] : '');
                if ($provider === 'google') {
                    $config['google_redirect_uri'] = isset($_POST['oauth_google_redirect_uri']) ? trim($_POST['oauth_google_redirect_uri']) : '';
                }
            }
            $config['apple_team_id'] = isset($_POST['apple_team_id']) ? trim($_POST['apple_team_id']) : '';
            $config['apple_key_id'] = isset($_POST['apple_key_id']) ? trim($_POST['apple_key_id']) : '';
            $config['apple_private_key'] = isset($_POST['apple_private_key']) ? trim($_POST['apple_private_key']) : '';
            $config['apple_redirect_uri'] = isset($_POST['apple_redirect_uri']) ? trim($_POST['apple_redirect_uri']) : '';
            auth_guard_save_config($config);
            $out['SAVED'] = 1;
        }

        if ($mode == 'twofa_save') {
            $config = auth_guard_config();
            $config['telegram_bot_token'] = isset($_POST['telegram_bot_token']) ? trim($_POST['telegram_bot_token']) : '';
            $config['email_from'] = isset($_POST['email_from']) ? trim($_POST['email_from']) : '';
            $config['twofa_ttl'] = isset($_POST['twofa_ttl']) ? (int)$_POST['twofa_ttl'] : 300;
            $config['voice_enabled'] = !empty($_POST['voice_enabled']) ? 1 : 0;
            $config['voice_private_only'] = !empty($_POST['voice_private_only']) ? 1 : 0;
            $config['voice_terminal'] = isset($_POST['voice_terminal']) ? trim($_POST['voice_terminal']) : '';
            $config['voice_start_hour'] = isset($_POST['voice_start_hour']) ? (int)$_POST['voice_start_hour'] : 7;
            $config['voice_end_hour'] = isset($_POST['voice_end_hour']) ? (int)$_POST['voice_end_hour'] : 22;
            $config['voice_max_per_hour'] = isset($_POST['voice_max_per_hour']) ? (int)$_POST['voice_max_per_hour'] : 3;
            auth_guard_save_config($config);
            $out['SAVED_2FA'] = 1;
        }

        if ($mode == 'twofa_set' && !empty($_POST['login'])) {
            auth_2fa_set_user(trim($_POST['login']), isset($_POST['method']) ? $_POST['method'] : '', isset($_POST['chat']) ? $_POST['chat'] : '');
            $out['TWOFA_SET'] = 1;
        }

        if ($mode == 'twofa_test' && !empty($_POST['login'])) {
            $out['TWOFA_TEST'] = auth_2fa_send_code(trim($_POST['login']));
        }

        if ($mode == 'unblock' && !empty($_GET['ip'])) {
            auth_guard_unblock_ip(trim($_GET['ip']));
            $out['UNBLOCKED'] = 1;
        }

        if ($mode == 'token_new' && !empty($_POST['login'])) {
            $login = trim($_POST['login']);
            $secret = auth_tokens_generate_secret();
            $backups = auth_tokens_generate_backup_codes();
            auth_tokens_set_user($login, $secret, $backups);
            $out['NEW_LOGIN'] = $login;
            $out['NEW_SECRET'] = $secret;
            $out['NEW_URI'] = auth_tokens_uri($secret, $login);
            $out['NEW_BACKUP'] = implode("\n", $backups);
        }

        if ($mode == 'token_delete' && !empty($_GET['login'])) {
            auth_tokens_delete_user(trim($_GET['login']));
            $out['TOKEN_DELETED'] = 1;
        }

        $config = auth_guard_config();
        $out['ENABLED'] = $config['enabled'] ? 1 : 0;
        $out['MAX_FAILURES'] = $config['max_failures'];
        $out['LOCKOUT_SECONDS'] = $config['lockout_seconds'];
        $out['ALLOWLIST'] = implode("\n", $config['allowlist']);
        $out['TRUSTED_PROXIES'] = implode("\n", $config['trusted_proxies']);
        $out['TOTP_ENABLED'] = $config['totp_enabled'] ? 1 : 0;
        $out['PROVIDERS'] = array();
        foreach (auth_oauth_providers() as $name => $meta) {
            $providerConfig = auth_oauth_provider_config($name);
            $out['PROVIDERS'][] = array(
                'NAME' => $name,
                'TITLE' => $meta['title'],
                'ENABLED' => $providerConfig['enabled'] ? 1 : 0,
                'CLIENT_ID' => $providerConfig['client_id'],
                'CLIENT_SECRET' => $providerConfig['client_secret'],
                'REDIRECT_URI' => $name === 'google' ? $config['google_redirect_uri'] : auth_oauth_redirect_uri($name, $providerConfig),
                'ALLOWED_DOMAIN' => $providerConfig['allowed_domain'],
                'ALLOWED_EMAILS' => implode("\n", $providerConfig['allowed_emails']),
            );
        }
        $out['APPLE_TEAM_ID'] = $config['apple_team_id'];
        $out['APPLE_KEY_ID'] = $config['apple_key_id'];
        $out['APPLE_PRIVATE_KEY'] = $config['apple_private_key'];
        $out['APPLE_REDIRECT_URI'] = $config['apple_redirect_uri'];

        $out['TELEGRAM_BOT_TOKEN'] = $config['telegram_bot_token'];
        $out['EMAIL_FROM'] = $config['email_from'];
        $out['TWOFA_TTL'] = $config['twofa_ttl'];
        $out['VOICE_ENABLED'] = $config['voice_enabled'] ? 1 : 0;
        $out['VOICE_PRIVATE_ONLY'] = $config['voice_private_only'] ? 1 : 0;
        $out['VOICE_TERMINAL'] = $config['voice_terminal'];
        $out['VOICE_START_HOUR'] = $config['voice_start_hour'];
        $out['VOICE_END_HOUR'] = $config['voice_end_hour'];
        $out['VOICE_MAX_PER_HOUR'] = $config['voice_max_per_hour'];

        $out['TOKENS'] = array();
        foreach (auth_tokens_load() as $login => $info) {
            $out['TOKENS'][] = array(
                'LOGIN' => $login,
                'CREATED' => date('Y-m-d H:i:s', isset($info['created']) ? (int)$info['created'] : 0),
                'BACKUP_COUNT' => isset($info['backup']) ? count($info['backup']) : 0,
                'METHOD' => isset($info['twofa']) ? $info['twofa'] : '',
                'CHAT' => isset($info['telegram_chat']) ? $info['telegram_chat'] : '',
            );
        }
        $out['TOTAL_TOKENS'] = count($out['TOKENS']);
        $out['GOOGLE_URL'] = auth_oauth_authorization_url();
        $out['EVENTS'] = auth_guard_events(50);
        $out['BLOCKED'] = auth_guard_blocked_ips();
        $out['TOTAL_EVENTS'] = count($out['EVENTS']);
        $out['TOTAL_BLOCKED'] = count($out['BLOCKED']);
        $out['LOG_PATH'] = 'cms/access_control/' . $config['log_file'];

        $tab = isset($_GET['tab']) ? (string)$_GET['tab'] : 'settings';
        $out['SHOW_SETTINGS'] = $tab === 'settings' ? 1 : 0;
        $out['SHOW_PROVIDERS'] = $tab === 'providers' ? 1 : 0;
        $out['SHOW_2FA'] = $tab === '2fa' ? 1 : 0;
        $out['SHOW_MANUAL'] = $tab === 'manual' ? 1 : 0;
        $manualLang = isset($_GET['manual_lang']) ? (string)$_GET['manual_lang'] : 'ru';
        $out['MANUAL_EN'] = strpos($manualLang . $tab, 'en') !== false ? 1 : 0;
        $out['MANUAL_RU'] = $out['MANUAL_EN'] ? 0 : 1;
        $out['MANUAL_UK'] = strpos($manualLang . $tab, 'uk') !== false ? 1 : 0;
        $out['MANUAL_HTML'] = $this->manual($manualLang);

        $this->data = $out;
        $parser = new parser(DIR_TEMPLATES . 'access_control/access_control.html', $this->data, $this);
        $this->result = $parser->result;
    }

    function manual($lang)
    {
        if ($lang === 'en') {
            return <<<'HTML'
<h3>Installation</h3>
<ol>
<li>Copy <code>src/lib/</code> into <code>lib/</code> and <code>src/modules/access_control/</code> into <code>modules/</code>.</li>
<li>Copy <code>src/templates/access_control/</code> into <code>templates/</code>.</li>
<li>Apply the hooks from <code>AUTH_HOOKS.ru.md</code> to <code>control_access</code>.</li>
<li>Open <code>?action=access_control</code> and enable the required sections.</li>
</ol>
<h3>Login protection</h3>
<p>IP allowlist, failed-attempt lockout, trusted proxies and session ID regeneration protect direct internet access. Events are written to <code>cms/access_control/auth.log</code> in a fail2ban-compatible format.</p>
<h3>OAuth providers</h3>
<p>Google, GitHub, Facebook, Microsoft, GitLab and Apple can be enabled optionally. All are disabled by default for offline DMZ installations. Apple requires Team ID, Key ID and the private <code>.p8</code> key.</p>
<h3>Two-factor authentication</h3>
<p>TOTP works with Google Authenticator/Authy. Telegram and email deliver one-time codes. Voice MFA speaks the code through a terminal only for private networks, only in the allowed daytime window and with an hourly limit.</p>
HTML;
        }
        if ($lang === 'uk') {
            return <<<'HTML'
<h3>Встановлення</h3>
<ol>
<li>Скопіюйте <code>src/lib/</code> у <code>lib/</code>, а <code>src/modules/access_control/</code> у <code>modules/</code>.</li>
<li>Скопіюйте <code>src/templates/access_control/</code> у <code>templates/</code>.</li>
<li>Застосуйте точки вставки з <code>AUTH_HOOKS.ru.md</code> у <code>control_access</code>.</li>
<li>Відкрийте <code>?action=access_control</code> і увімкніть потрібні розділи.</li>
</ol>
<h3>Захист входу</h3>
<p>Список дозволених IP, блокування після невдалих спроб, довірені проксі та зміна ID сесії захищають прямий доступ з інтернету. Події пишуться у <code>cms/access_control/auth.log</code> у форматі для fail2ban.</p>
<h3>Провайдери OAuth</h3>
<p>Google, GitHub, Facebook, Microsoft, GitLab та Apple вмикаються опційно. Усі вимкнені за замовчуванням для автономних DMZ-інсталяцій. Для Apple потрібні Team ID, Key ID і приватний ключ <code>.p8</code>.</p>
<h3>Двофакторна авторизація</h3>
<p>TOTP працює з Google Authenticator/Authy. Telegram і email надсилають одноразові коди. Голосовий MFA озвучує код у терміналі лише для приватних мереж, лише у дозволений денний проміжок і з обмеженням на годину.</p>
HTML;
        }
        return <<<'HTML'
<h3>Установка</h3>
<ol>
<li>Скопируйте <code>src/lib/</code> в <code>lib/</code>, а <code>src/modules/access_control/</code> в <code>modules/</code>.</li>
<li>Скопируйте <code>src/templates/access_control/</code> в <code>templates/</code>.</li>
<li>Примените точки вставки из <code>AUTH_HOOKS.ru.md</code> в <code>control_access</code>.</li>
<li>Откройте <code>?action=access_control</code> и включите нужные разделы.</li>
</ol>
<h3>Защита входа</h3>
<p>Список разрешённых IP, блокировка после неудачных попыток, доверенные прокси и смена ID сессии защищают прямой доступ из интернета. События пишутся в <code>cms/access_control/auth.log</code> в формате для fail2ban.</p>
<h3>Провайдеры OAuth</h3>
<p>Google, GitHub, Facebook, Microsoft, GitLab и Apple включаются опционально. Все отключены по умолчанию для автономных DMZ-установок. Для Apple нужны Team ID, Key ID и приватный ключ <code>.p8</code>.</p>
<h3>Двухфакторная аутентификация</h3>
<p>TOTP работает с Google Authenticator/Authy. Telegram и email доставляют одноразовые коды. Голосовой MFA озвучивает код в терминале только для частных сетей, только в разрешённый дневной интервал и с лимитом в час.</p>
HTML;
    }

    function parse_list($value)
    {
        $items = preg_split('/[\s,;]+/', trim((string)$value), -1, PREG_SPLIT_NO_EMPTY);
        return array_values(array_unique($items));
    }
}
