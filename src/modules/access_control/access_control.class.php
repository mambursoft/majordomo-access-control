<?php
/**
 * Интерфейс настроек и отчётности модуля защиты входа.
 */
include_once(dirname(__FILE__) . '/../../lib/auth_guard.php');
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
            auth_guard_save_config($config);
            $out['SAVED'] = 1;
        }

        if ($mode == 'unblock' && !empty($_GET['ip'])) {
            auth_guard_unblock_ip(trim($_GET['ip']));
            $out['UNBLOCKED'] = 1;
        }

        $config = auth_guard_config();
        $out['ENABLED'] = $config['enabled'] ? 1 : 0;
        $out['MAX_FAILURES'] = $config['max_failures'];
        $out['LOCKOUT_SECONDS'] = $config['lockout_seconds'];
        $out['ALLOWLIST'] = implode("\n", $config['allowlist']);
        $out['TRUSTED_PROXIES'] = implode("\n", $config['trusted_proxies']);
        $out['EVENTS'] = auth_guard_events(50);
        $out['BLOCKED'] = auth_guard_blocked_ips();
        $out['TOTAL_EVENTS'] = count($out['EVENTS']);
        $out['TOTAL_BLOCKED'] = count($out['BLOCKED']);
        $out['LOG_PATH'] = 'cms/access_control/' . $config['log_file'];

        $this->data = $out;
        $parser = new parser(DIR_TEMPLATES . 'access_control/access_control.html', $this->data, $this);
        $this->result = $parser->result;
    }

    function parse_list($value)
    {
        $items = preg_split('/[\s,;]+/', trim((string)$value), -1, PREG_SPLIT_NO_EMPTY);
        return array_values(array_unique($items));
    }
}
