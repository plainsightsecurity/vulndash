<?php
declare(strict_types=1);

// "MFA is not enabled" prompt: offered once on the first page after a
// password-only sign-in (Auth::attemptLogin() sets it, src/views/header.php
// shows it via Auth::takeMfaPrompt()). Yes goes to /mfa; No just closes it.

use VulnDash\Lib\Auth;
use VulnDash\Lib\Database;

test('a password-only sign-in queues the prompt, once', function () {
    seed_estate();
    $_SERVER['REMOTE_ADDR'] = '10.3.3.3';
    eq(Auth::attemptLogin('client', 'pw-123456789'), Auth::RESULT_SUCCESS);
    ok(Auth::takeMfaPrompt(), 'shown on the first page');
    ok(!Auth::takeMfaPrompt(), 'not again on the next');
    unset($_SERVER['REMOTE_ADDR']);
});

test('an account with MFA is never prompted', function () {
    seed_estate();
    Database::getConnection()->exec('UPDATE users SET mfa_enabled = 1 WHERE id = 2');
    $_SERVER['REMOTE_ADDR'] = '10.3.3.4';
    eq(Auth::attemptLogin('client', 'pw-123456789'), Auth::RESULT_MFA_REQUIRED);
    ok(!Auth::takeMfaPrompt(), 'no prompt');
    unset($_SERVER['REMOTE_ADDR']);
});

test('a failed sign-in queues nothing', function () {
    seed_estate();
    $_SERVER['REMOTE_ADDR'] = '10.3.3.5';
    eq(Auth::attemptLogin('client', 'wrong-password'), Auth::RESULT_FAILED);
    ok(!Auth::takeMfaPrompt(), 'no prompt');
    unset($_SERVER['REMOTE_ADDR']);
});

test('not shown while viewing as someone', function () {
    $_SESSION = ['mfa_prompt' => true, 'impersonator' => ['user_id' => 1]];
    ok(!Auth::takeMfaPrompt(), 'hidden during view-as');
    ok(!isset($_SESSION['mfa_prompt']), 'and cleared');
});

test('the dashboard renders the prompt with Yes to /mfa and No to close', function () {
    seed_estate();
    $out = render_page('dashboard.php', '', 'client_mfa_prompt');
    ok(!str_contains($out, 'PHPERR'), $out);
    ok(str_contains($out, 'id="mfaPromptDialog"'), 'dialog present');
    ok(str_contains($out, '<a href="/mfa" class="btn btn-primary">Yes</a>'), 'Yes goes to /mfa');
    ok(str_contains($out, 'data-mfa-prompt-close>No</button>'), 'No closes');
});

test('the dashboard has no prompt without a fresh password-only sign-in', function () {
    seed_estate();
    $out = render_page('dashboard.php', '', 'client');
    ok(!str_contains($out, 'PHPERR'), $out);
    ok(!str_contains($out, 'mfaPromptDialog'), 'no dialog');
});
