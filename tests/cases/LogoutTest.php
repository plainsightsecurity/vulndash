<?php
declare(strict_types=1);

// Logout (public/logout.php): only a POST with the session's CSRF token signs
// out; a plain GET (a link or image on another site) shows a confirm button.
// render_page() adds the matching csrf_token to every POST.

test('a GET to /logout asks first and does not sign out', function () {
    seed_estate();
    $out = render_page('logout.php', '', 'client');
    ok(!str_contains($out, 'PHPERR'), $out);
    ok(str_contains($out, 'Log out of client?') && str_contains($out, 'name="csrf_token"'), 'confirm form shown');
    eq(array_column(audit_rows(), 0), [], 'nothing logged out');
});

test('a POST with the CSRF token signs out', function () {
    seed_estate();
    $out = render_page('logout.php', '', 'client', '');
    ok(!str_contains($out, 'PHPERR') && !str_contains($out, 'Log out of'), $out);
    eq(array_column(audit_rows(), 0), ['auth.logout']);
});

test('the account menu logs out with a form, not a link', function () {
    seed_estate();
    $out = render_page('dashboard.php', '', 'client');
    ok(str_contains($out, '<form method="post" action="/logout" class="account-menu-logout-form">'), 'form');
    ok(!str_contains($out, 'href="/logout"'), 'no GET link left');
});

test('signing in issues a new CSRF token, so one from before sign-in stops working', function () {
    seed_estate();
    $_SESSION = [];
    $_SERVER['REMOTE_ADDR'] = '10.2.2.2';
    $before = \VulnDash\Lib\Helpers::csrfToken();
    eq(\VulnDash\Lib\Auth::attemptLogin('client', 'pw-123456789'), \VulnDash\Lib\Auth::RESULT_SUCCESS);
    ok(!\VulnDash\Lib\Helpers::verifyCsrf($before), 'pre-login token rejected');
    ok(\VulnDash\Lib\Helpers::csrfToken() !== $before, 'fresh token issued');
    unset($_SERVER['REMOTE_ADDR']);
});
