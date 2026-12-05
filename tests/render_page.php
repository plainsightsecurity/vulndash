<?php
declare(strict_types=1);

// Renders one public page in-process, the way Apache would, for
// tests/pages.php. Usage: php tests/render_page.php <page.php> <query> <role> [post-body]
// With a post-body (URL-encoded, csrf_token added automatically) the request
// is a POST, for tests that drive a form handler.
// role: admin | client | client_uninstall | client_mfa_prompt | as_client | anon. Any PHP warning/notice/deprecation is printed
// as a "PHPERR:" line so the caller can fail on it.

[$_, $page, $query, $role, $postBody] = $argv + [null, '', '', 'anon', null];

error_reporting(E_ALL);
ini_set('display_errors', '0');
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    if (error_reporting() & $no) {
        fwrite(STDOUT, "\nPHPERR: $msg in " . basename($file) . ":$line\n");
    }
    return true;
});
register_shutdown_function(static function (): void {
    $e = error_get_last();
    if ($e !== null && in_array($e['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
        fwrite(STDOUT, "\nPHPERR: FATAL {$e['message']} in " . basename($e['file']) . ":{$e['line']}\n");
    }
});

$_SERVER['REQUEST_METHOD'] = $postBody !== null ? 'POST' : 'GET';
if ($postBody !== null) {
    parse_str($postBody, $_POST);
    $_POST['csrf_token'] = str_repeat('a', 64);
}
$_SERVER['REQUEST_URI'] = '/' . preg_replace('/\.php$/', '', $page) . ($query !== '' ? "?$query" : '');
$_SERVER['HTTP_HOST'] = 'dashboard.test';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
parse_str($query, $_GET);

require __DIR__ . '/../src/bootstrap.php';

$_SESSION = ['csrf_token' => str_repeat('a', 64)];
if ($role === 'admin') {
    $_SESSION += ['user_id' => 1, 'username' => 'admin', 'is_admin' => true, 'tag_ids' => [], 'last_activity' => time()];
} elseif ($role === 'client') {
    $_SESSION += ['user_id' => 2, 'username' => 'client', 'is_admin' => false, 'tag_ids' => [1], 'last_activity' => time()];
} elseif ($role === 'client_uninstall') {
    // Client whose session says it may uninstall agents (the handlers also
    // re-check users.can_uninstall_agents in the database).
    $_SESSION += ['user_id' => 2, 'username' => 'client', 'is_admin' => false, 'tag_ids' => [1], 'last_activity' => time(),
                  'can_uninstall' => true];
} elseif ($role === 'client_mfa_prompt') {
    // Client on the first page after a password-only sign-in (Auth::attemptLogin()).
    $_SESSION += ['user_id' => 2, 'username' => 'client', 'is_admin' => false, 'tag_ids' => [1], 'last_activity' => time(),
                  'mfa_prompt' => true];
} elseif ($role === 'as_client') {
    // Admin (user 1) viewing as client (user 2) - see Auth::startImpersonation().
    $_SESSION += ['user_id' => 2, 'username' => 'client', 'is_admin' => false, 'tag_ids' => [1], 'last_activity' => time(),
                  'impersonator' => ['user_id' => 1, 'username' => 'admin', 'session_epoch' => 0, 'view_tag_id' => null,
                                     'show_hidden' => null, 'started_at' => time()]];
}

// The previous sign-in the dashboard's "since you last signed in" banner
// counts from (Auth::finalizeLogin() sets it on a real sign-in).
if (getenv('VD_PREVIOUS_LOGIN') !== false && isset($_SESSION['user_id'])) {
    $_SESSION['previous_login_at'] = (string)getenv('VD_PREVIOUS_LOGIN');
}

chdir(dirname(__DIR__ . '/../public/' . $page));
require __DIR__ . '/../public/' . $page;
