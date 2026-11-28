<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/bootstrap.php';

use VulnDash\Lib\Auth;
use VulnDash\Lib\Config;
use VulnDash\Lib\Helpers;

// Signing out takes a POST with the session's CSRF token (the account menu's
// "Log out" is a small form - src/views/header.php). Until 2026-11-28 a plain
// GET signed you out, so any other site could log users out by linking or
// embedding /logout. A GET, or a POST without a valid token, now shows this
// page's confirm button instead of doing it; nobody signed in goes straight
// to the login page.
if (empty($_SESSION['user_id'])) {
    header('Location: /login');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && Helpers::verifyCsrf($_POST['csrf_token'] ?? null)) {
    Auth::logout();
    header('Location: /login');
    exit;
}

$csrfToken = Helpers::csrfToken();
$appName = Config::get('app.name') ?? 'Vulnerability Management Dashboard';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <script>
    // Same no-flash theme init as src/views/header.php (this page has its own
    // standalone <head>, like login.php).
    (function () {
        try {
            var stored = window.localStorage.getItem('vulndash-theme');
            document.documentElement.setAttribute('data-theme', stored === 'light' ? 'light' : 'dark');
        } catch (e) {
            document.documentElement.setAttribute('data-theme', 'dark');
        }
    })();
    </script>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Log out - <?= htmlspecialchars($appName) ?></title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css">
</head>
<body class="login-body">
<main class="login-wrap">
    <form class="login-card" method="post" action="/logout">
        <div class="login-brand">
            <span class="brand-mark" aria-hidden="true"></span>
            <span><?= htmlspecialchars($appName) ?></span>
        </div>
        <p class="page-subtitle" style="margin: 0;">
            Log out of <?= htmlspecialchars((string)$_SESSION['username']) ?>?
        </p>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
        <button type="submit" class="btn btn-primary btn-block">Log out</button>
        <a class="btn btn-secondary btn-block" href="/dashboard" style="margin-top: 0.5rem;">Stay signed in</a>
    </form>
</main>
</body>
</html>
