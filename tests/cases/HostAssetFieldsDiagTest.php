<?php
declare(strict_types=1);

// scripts/diagnose_hostasset_fields.php: picks a host per OS family, makes
// one unfiltered Host Asset search, shows the wanted fields and the whole
// record with lists collapsed, saves the raw response, and writes nothing
// but the API call log. Runs against a stand-in Qualys server.

use VulnDash\Lib\Database;

/** Runs the diagnostic once against a fake QPS answering $responseXml. Returns [exit, output, request log, saved files]. */
function run_hostasset_diag(string $responseXml, array $args = []): array
{
    $dir = sys_get_temp_dir() . '/vdfakeha' . bin2hex(random_bytes(4));
    mkdir($dir);
    mkdir("$dir/out");
    file_put_contents("$dir/response.xml", $responseXml);
    file_put_contents("$dir/router.php", <<<'PHP'
<?php
file_put_contents(__DIR__ . '/requests.log', $_SERVER['REQUEST_URI'] . ' ' . file_get_contents('php://input') . "\n", FILE_APPEND);
header('Content-Type: application/xml');
readfile(__DIR__ . '/response.xml');
PHP);
    $port = 20000 + random_int(0, 9999);
    $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$dir/router.php"], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $p);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100000);
    }
    $cfg = require __DIR__ . '/../config.test.php';
    $cfg['qualys']['api_base_url'] = "http://127.0.0.1:$port";
    file_put_contents("$dir/config.php", '<?php return ' . var_export($cfg, true) . ';');

    try {
        $proc = proc_open(array_merge([PHP_BINARY, __DIR__ . '/../../scripts/diagnose_hostasset_fields.php', "--out-dir=$dir/out"], $args),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['VULNDASH_CONFIG' => "$dir/config.php"] + getenv());
        $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        $exit = proc_close($proc);
        $requests = array_values(array_filter(explode("\n", (string)@file_get_contents("$dir/requests.log"))));
        $saved = array_map(static fn($f) => [basename($f), fileperms($f) & 0777, file_get_contents($f)], glob("$dir/out/*"));
    } finally {
        proc_terminate($server);
        proc_close($server);
        array_map('unlink', glob("$dir/out/*"));
        rmdir("$dir/out");
        array_map('unlink', glob("$dir/*"));
        rmdir($dir);
    }
    return [$exit, $output, $requests, $saved];
}

const HA_RESPONSE = '<?xml version="1.0" encoding="UTF-8"?><ServiceResponse><responseCode>SUCCESS</responseCode><count>1</count><hasMoreRecords>false</hasMoreRecords><data>'
    . '<HostAsset><id>121387156</id><name>WIN-01</name><os>Windows 11 Pro</os><qwebHostId>7001</qwebHostId>'
    . '<lastLoggedOnUser>CORP\\jsmith</lastLoggedOnUser><manufacturer>Dell Inc.</manufacturer><model>Latitude 5420</model>'
    . '<totalMemory>16384</totalMemory><biosDescription>Dell Inc. 1.31.0</biosDescription>'
    . '<processor><list><HostAssetProcessor><name>Intel(R) Core(TM) i5-1145G7</name><speed>2611</speed></HostAssetProcessor></list></processor>'
    . '<software><list><HostAssetSoftware><name>7-Zip</name><version>23.01</version></HostAssetSoftware><HostAssetSoftware><name>Git</name><version>2.45</version></HostAssetSoftware></list></software>'
    . '<openPort><list><HostAssetOpenPort><port>445</port></HostAssetOpenPort></list></openPort>'
    . '</HostAsset></data></ServiceResponse>';

test('picks one host per OS family, makes one unfiltered search, and shows the wanted fields', function () {
    $pdo = Database::getConnection();
    $pdo->exec("INSERT INTO assets (qualys_host_id, hostname, os, tracking_method, last_scan_date) VALUES
        (7001, 'win-01', 'Windows 11 Pro', 'AGENT', '2026-11-30 10:00:00'),
        (7002, 'win-02', 'Windows 10 Pro', 'AGENT', '2026-11-29 10:00:00'),
        (7003, 'zorinos', 'Ubuntu Linux 24.04.5', 'AGENT', '2026-11-30 10:00:00'),
        (7004, 'scanner', 'Ubuntu Linux 22.04', 'IP', '2026-11-30 11:00:00')");
    [$exit, $out, $requests, $saved] = run_hostasset_diag(HA_RESPONSE);
    eq($exit, 0, $out);
    eq(count($requests), 1, 'one call');
    ok(str_contains($requests[0], '/qps/rest/2.0/search/am/hostasset ') && !str_contains($requests[0], 'fields='), 'unfiltered: ' . $requests[0]);
    ok(str_contains($requests[0], '<Criteria field="qwebHostId" operator="IN">7001,7003</Criteria>'), 'newest Windows + Linux agent host, no macOS: ' . $requests[0]);
    ok(str_contains($out, 'No active macOS agent host found - skipped.'), 'says macOS was skipped');

    foreach (['lastLoggedOnUser: CORP\\jsmith', 'manufacturer: Dell Inc.', 'model: Latitude 5420', 'totalMemory: 16384',
              'biosDescription: Dell Inc. 1.31.0', 'processor.list.HostAssetProcessor.name: Intel(R) Core(TM) i5-1145G7'] as $line) {
        ok(str_contains($out, $line), "field of interest: {$line}\n{$out}");
    }
    ok(str_contains($out, '* name: WIN-01'), 'unsynced section marked');
    ok(str_contains($out, '  lastLoggedOnUser:'), 'a section the sync now asks for is not marked');
    ok(str_contains($out, '  software:'), 'synced section not marked');
    ok(str_contains($out, 'HostAssetSoftware x 2 (first shown)'), 'list collapsed');
    ok(!str_contains($out, 'Git'), 'only the first list entry printed');
    ok(str_contains($out, 'at 10,000 hosts'), 'scaling estimate');

    eq(count($saved), 1, 'raw response saved');
    eq($saved[0][1], 0600, 'saved 0600');
    eq($saved[0][2], HA_RESPONSE, 'saved verbatim');
    eq((int)$pdo->query('SELECT COUNT(*) FROM qualys_api_call_log')->fetchColumn(), 1, 'call logged');
});

test('--host-id is used as given, and a Qualys error fails loudly', function () {
    [$exit, $out, $requests] = run_hostasset_diag(
        '<?xml version="1.0" encoding="UTF-8"?><ServiceResponse><responseCode>INVALID_REQUEST</responseCode><responseErrorDetails><errorMessage>simulated</errorMessage></responseErrorDetails></ServiceResponse>',
        ['--host-id=42318343,41661168']
    );
    eq($exit, 1, $out);
    ok(str_contains($requests[0], 'operator="IN">42318343,41661168<'), 'ids as given');
    ok(str_contains($out, 'INVALID_REQUEST') && str_contains($out, 'simulated'), 'error shown: ' . $out);
});
