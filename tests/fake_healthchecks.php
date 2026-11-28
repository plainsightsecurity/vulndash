<?php
// Fake Healthchecks.io for tests/cases/HealthchecksTest.php, run with
// `php -S` (router script). Appends each request as one JSON line to the
// file in FAKE_HC_LOG and answers like the real service: 200 to pings, and to
// the Management API 201 for a new slug or 200 for one it has seen before.
$log = getenv('FAKE_HC_LOG');
$body = file_get_contents('php://input');
$entry = ['method' => $_SERVER['REQUEST_METHOD'], 'uri' => $_SERVER['REQUEST_URI'], 'body' => $body,
          'api_key' => $_SERVER['HTTP_X_API_KEY'] ?? null];
$seen = array_map(fn ($l) => json_decode($l, true), array_filter(explode("\n", (string)@file_get_contents($log))));
file_put_contents($log, json_encode($entry) . "\n", FILE_APPEND);

if (str_starts_with($_SERVER['REQUEST_URI'], '/api/v3/checks/')) {
    $slug = json_decode($body, true)['slug'] ?? '';
    $known = array_filter($seen, fn ($e) => str_starts_with($e['uri'], '/api/') && (json_decode($e['body'], true)['slug'] ?? null) === $slug);
    http_response_code($known === [] ? 201 : 200);
    echo json_encode(['slug' => $slug]);
    return true;
}
echo 'OK';
return true;
