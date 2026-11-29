<?php
declare(strict_types=1);

// The Host-List-only asset fields (last boot, Qualys first found, serial,
// hardware UUID): reconcile_asset_inventory.php stores them for every host
// its Host List pull returns - including hosts it already wrote from the
// detection pull - and a payload that doesn't carry them (the detection
// sync's, or a Host List response missing one) never clears them. Runs the
// real script against a stand-in Qualys server (PHP's built-in server).

use VulnDash\Lib\Database;
use VulnDash\Lib\HostSyncWriter;
use VulnDash\Lib\TagScopeClassifier;

/**
 * Runs reconcile_asset_inventory.php --confirm once against a fake Qualys
 * whose Host List returns $hostListXml (the <HOST> elements). The detection
 * pull always returns host 6001 with one detection; 6002 is in the Host
 * List only, i.e. a zero-detection host.
 */
function run_reconcile_with_host_list(string $hostListXml): string
{
    $dir = sys_get_temp_dir() . '/vdfakeq' . bin2hex(random_bytes(4));
    mkdir($dir);
    file_put_contents("$dir/hostlist.xml", $hostListXml);
    file_put_contents("$dir/router.php", <<<'PHP'
<?php
header('Content-Type: text/xml');
if (str_contains($_SERVER['REQUEST_URI'], '/vm/detection/')) {
    $root = 'HOST_LIST_VM_DETECTION_OUTPUT';
    $hosts = '<HOST><ID>6001</ID><IP>10.0.0.61</IP><TRACKING_METHOD>AGENT</TRACKING_METHOD>'
           . '<DNS_DATA><HOSTNAME>with-findings</HOSTNAME></DNS_DATA><OS>Rocky Linux 9.9</OS>'
           . '<LAST_VM_SCANNED_DATE>2026-11-29T18:17:19Z</LAST_VM_SCANNED_DATE>'
           . '<DETECTION_LIST><DETECTION><QID>105146</QID><TYPE>Confirmed</TYPE><STATUS>Active</STATUS></DETECTION></DETECTION_LIST>'
           . '</HOST>';
} else {
    $root = 'HOST_LIST_OUTPUT';
    $hosts = file_get_contents(__DIR__ . '/hostlist.xml');
}
echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?><{$root}><RESPONSE><DATETIME>2026-11-29T18:30:00Z</DATETIME><HOST_LIST>{$hosts}</HOST_LIST></RESPONSE></{$root}>";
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
        $proc = proc_open([PHP_BINARY, __DIR__ . '/../../scripts/reconcile_asset_inventory.php', '--confirm'],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['VULNDASH_CONFIG' => "$dir/config.php"] + getenv());
        $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        proc_close($proc);
    } finally {
        proc_terminate($server);
        proc_close($server);
        array_map('unlink', glob("$dir/*"));
        rmdir($dir);
    }
    return $output;
}

function host_list_fields(int $qualysHostId): array|false
{
    $stmt = Database::getConnection()->prepare(
        'SELECT last_boot, qualys_first_found, serial_number, hardware_uuid FROM assets WHERE qualys_host_id = ?'
    );
    $stmt->execute([$qualysHostId]);
    return $stmt->fetch(\PDO::FETCH_ASSOC);
}

const FULL_HOST_LIST = '<HOST><ID>6001</ID><IP>10.0.0.61</IP><TRACKING_METHOD>Cloud Agent</TRACKING_METHOD>'
    . '<DNS_DATA><HOSTNAME>with-findings</HOSTNAME></DNS_DATA><OS>Rocky Linux 9.9</OS>'
    . '<LAST_BOOT>2026-11-23T09:50:02Z</LAST_BOOT><SERIAL_NUMBER><![CDATA[565459688]]></SERIAL_NUMBER>'
    . '<HARDWARE_UUID>26d7cca7-35be-443d-9912-c0f0aa31d905</HARDWARE_UUID><FIRST_FOUND_DATE>2026-10-19T12:46:18Z</FIRST_FOUND_DATE>'
    . '</HOST>'
    . '<HOST><ID>6002</ID><IP>10.0.0.62</IP><TRACKING_METHOD>Cloud Agent</TRACKING_METHOD>'
    . '<DNS_DATA><HOSTNAME>no-findings</HOSTNAME></DNS_DATA><OS>Windows 11 Pro</OS>'
    . '<LAST_BOOT>2026-11-28T07:00:00Z</LAST_BOOT><SERIAL_NUMBER>ABC123</SERIAL_NUMBER>'
    . '<HARDWARE_UUID>0f1e2d3c-0000-1111-2222-333344445555</HARDWARE_UUID><FIRST_FOUND_DATE>2026-11-01T10:00:00Z</FIRST_FOUND_DATE>'
    . '</HOST>';

test('reconcile stores the Host List fields for hosts with and without detections', function () {
    $out = run_reconcile_with_host_list(FULL_HOST_LIST);
    eq(host_list_fields(6001), [
        'last_boot' => '2026-11-23 09:50:02', 'qualys_first_found' => '2026-10-19 12:46:18',
        'serial_number' => '565459688', 'hardware_uuid' => '26d7cca7-35be-443d-9912-c0f0aa31d905',
    ], 'host already written from the detection pull' . "\n" . $out);
    eq(host_list_fields(6002), [
        'last_boot' => '2026-11-28 07:00:00', 'qualys_first_found' => '2026-11-01 10:00:00',
        'serial_number' => 'ABC123', 'hardware_uuid' => '0f1e2d3c-0000-1111-2222-333344445555',
    ], 'zero-detection host');
    ok(str_contains($out, 'from the Host List for 1 host(s) already written from the detection pull'), 'logs the count');
});

test('a later Host List response missing a field leaves the stored value, and updates the rest', function () {
    run_reconcile_with_host_list(FULL_HOST_LIST);
    run_reconcile_with_host_list(str_replace(
        ['<SERIAL_NUMBER><![CDATA[565459688]]></SERIAL_NUMBER>', '2026-11-23T09:50:02Z'],
        ['<SERIAL_NUMBER></SERIAL_NUMBER>', '2026-11-29T20:00:00Z'],
        FULL_HOST_LIST
    ));
    $fields = host_list_fields(6001);
    eq($fields['serial_number'], '565459688', 'empty serial kept the stored one');
    eq($fields['last_boot'], '2026-11-29 20:00:00', 'new last boot replaced the old');
});

test('a detection-sync payload never touches the Host List fields', function () {
    run_reconcile_with_host_list(FULL_HOST_LIST);
    $pdo = Database::getConnection();
    $writer = new HostSyncWriter($pdo, new TagScopeClassifier($pdo, fn(array $ids): array => []));
    // Shaped like QualysApiClient::parseHostDetectionFile()'s output: no 'host_list' key.
    $writer->upsertAssetAndTags([
        'id' => 6001, 'asset_id' => null, 'hostname' => 'with-findings', 'ip' => '10.0.0.61', 'dns' => null,
        'os' => 'Rocky Linux 9.9', 'tracking_method' => 'AGENT', 'last_scan_date' => '2026-11-29 21:00:00',
        'tags' => [], 'detections' => [],
    ]);
    eq(host_list_fields(6001)['serial_number'], '565459688', 'unchanged');
    eq(host_list_fields(6001)['last_boot'], '2026-11-23 09:50:02', 'unchanged');
});
