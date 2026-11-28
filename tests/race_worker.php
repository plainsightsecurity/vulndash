<?php
declare(strict_types=1);

// One worker for tests/cases/LockoutRaceTest.php: makes a single sign-in or
// two-factor attempt in its own PHP process (own database connection), the
// way parallel HTTP requests would. Waits until the start time given, so all
// workers fire together. Prints the result.
//   php race_worker.php <start-unix-float> login <username> <password> <ip>
//   php race_worker.php <start-unix-float> mfa <user-id> <code>

require __DIR__ . '/../src/bootstrap.php';

[, $start, $mode] = $argv;
$_SESSION = [];
$wait = (float)$start - microtime(true);
if ($wait > 0) {
    usleep((int)($wait * 1_000_000));
}

if ($mode === 'login') {
    $_SERVER['REMOTE_ADDR'] = $argv[5];
    echo \VulnDash\Lib\Auth::attemptLogin($argv[3], $argv[4]), "\n";
} else {
    echo \VulnDash\Lib\MfaService::verifyLoginCode((int)$argv[3], $argv[4]), "\n";
}
