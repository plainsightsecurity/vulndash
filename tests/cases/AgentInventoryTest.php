<?php
declare(strict_types=1);

// The nightly agent inventory sync (scripts/sync_agent_inventory.php): paging
// through the Host Asset search, what it stores, what it leaves alone, and
// how it fails. Runs the real script against a stand-in Qualys server (PHP's
// built-in server) that serves pages from files the test writes.

use VulnDash\Lib\Database;
use VulnDash\Lib\HostSyncWriter;
use VulnDash\Lib\TagScopeClassifier;

/**
 * Runs the sync once. $pages are the HostAsset XML strings for each page, in
 * order; every page but the last says hasMoreRecords with lastId = that
 * page's last host id. $errorPage (1-based) answers that page with an error
 * response instead. Returns [exit code, output, request log lines].
 */
function run_inventory_sync(array $pages, ?int $errorPage = null, array $args = []): array
{
    $dir = sys_get_temp_dir() . '/vdfakeinv' . bin2hex(random_bytes(4));
    mkdir($dir);
    foreach ($pages as $i => $xml) {
        $n = $i + 1;
        if ($n === $errorPage) {
            $body = '<responseCode>INVALID_REQUEST</responseCode><responseErrorDetails><errorMessage>simulated failure</errorMessage></responseErrorDetails>';
        } else {
            preg_match_all('#<HostAsset><id>(\d+)</id>#', $xml, $m);
            $more = $n < count($pages);
            $body = '<responseCode>SUCCESS</responseCode><count>' . count($m[1]) . '</count><hasMoreRecords>' . ($more ? 'true' : 'false') . '</hasMoreRecords>'
                . ($more ? '<lastId>' . end($m[1]) . '</lastId>' : '') . '<data>' . $xml . '</data>';
        }
        file_put_contents("$dir/page$n.xml", '<?xml version="1.0" encoding="UTF-8"?><ServiceResponse>' . $body . '</ServiceResponse>');
    }
    file_put_contents("$dir/router.php", <<<'PHP'
<?php
$n = (int)@file_get_contents(__DIR__ . '/count') + 1;
file_put_contents(__DIR__ . '/count', (string)$n);
file_put_contents(__DIR__ . '/requests.log', $_SERVER['REQUEST_URI'] . ' ' . file_get_contents('php://input') . "\n", FILE_APPEND);
header('Content-Type: application/xml');
readfile(__DIR__ . "/page$n.xml");
PHP);
    $port = 20000 + random_int(0, 9999);
    $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$dir/router.php"], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $p);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100000);
    }

    $cfg = require __DIR__ . '/../config.test.php';
    $cfg['qualys']['api_base_url'] = "http://127.0.0.1:$port";
    $cfg['qualys']['inventory_page_size'] = 2;
    file_put_contents("$dir/config.php", '<?php return ' . var_export($cfg, true) . ';');

    try {
        $proc = proc_open(array_merge([PHP_BINARY, __DIR__ . '/../../scripts/sync_agent_inventory.php'], $args),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['VULNDASH_CONFIG' => "$dir/config.php"] + getenv());
        $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        $exit = proc_close($proc);
        $requests = array_values(array_filter(explode("\n", (string)@file_get_contents("$dir/requests.log"))));
    } finally {
        proc_terminate($server);
        proc_close($server);
        array_map('unlink', glob("$dir/*"));
        rmdir($dir);
    }
    return [$exit, $output, $requests];
}

function inv_host(int $assetId, int $qwebId, ?array $software, ?array $accounts, string $version = '7.0.0.69', string $names = ''): string
{
    $xml = "<HostAsset><id>{$assetId}</id><qwebHostId>{$qwebId}</qwebHostId>{$names}"
        . "<agentInfo><agentVersion>{$version}</agentVersion><status>STATUS_ACTIVE</status><lastCheckedIn>2026-11-29T19:07:24Z</lastCheckedIn></agentInfo>";
    if ($accounts !== null) {
        $xml .= '<account><list>' . implode('', array_map(static fn($u) => "<HostAssetAccount><username>{$u}</username></HostAssetAccount>", $accounts)) . '</list></account>';
    }
    if ($software !== null) {
        $xml .= '<software><list>' . implode('', array_map(static fn($s) => "<HostAssetSoftware><name>{$s[0]}</name><version>{$s[1]}</version></HostAssetSoftware>", $software)) . '</list></software>';
    }
    return $xml . '</HostAsset>';
}

function seed_inventory_assets(): void
{
    Database::getConnection()->exec("INSERT INTO assets (id, qualys_host_id, hostname) VALUES (1, 5001, 'win-01'), (2, 5002, 'linux-01')");
}

function software_of(int $assetId): array
{
    $stmt = Database::getConnection()->prepare('SELECT st.name, s.version FROM asset_software s JOIN software_titles st ON st.id = s.software_title_id WHERE s.asset_id = ? ORDER BY st.name, s.version');
    $stmt->execute([$assetId]);
    return array_map(static fn($r) => $r['name'] . ' ' . $r['version'], $stmt->fetchAll());
}

function accounts_of(int $assetId): array
{
    $stmt = Database::getConnection()->prepare('SELECT username FROM asset_accounts WHERE asset_id = ? ORDER BY username');
    $stmt->execute([$assetId]);
    return $stmt->fetchAll(\PDO::FETCH_COLUMN);
}

test('pages through the search and stores agent details, software and accounts', function () {
    seed_inventory_assets();
    [$exit, $out, $requests] = run_inventory_sync([
        inv_host(101, 5001, [['OpenSSL', '3.0.13'], ['7zip', '23.01'], ['7zip', '23.01']], ['Administrator', 'Guest'])
            . inv_host(102, 5002, [['openssh-server', '9.6p1']], ['root']),
        inv_host(103, 9999, [['Unknown', '1']], ['x']),   // not a host this app stores
    ]);
    eq($exit, 0, "exit\n$out");
    eq(count($requests), 2, 'two pages, two calls');
    ok(str_contains($requests[0], '/qps/rest/2.0/search/am/hostasset?fields=id,qwebHostId,agentInfo.agentVersion,'), 'leaf-path fields with plain commas: ' . $requests[0]);
    ok(str_contains($requests[0], '<Criteria field="tagName" operator="EQUALS">Cloud Agent</Criteria>'), 'scoped to the agent tag');
    ok(!str_contains($requests[0], 'field="id"'), 'first page has no cursor');
    ok(str_contains($requests[1], '<Criteria field="id" operator="GREATER">102</Criteria>'), 'second page continues after lastId');
    ok(str_contains($requests[1], '<limitResults>2</limitResults>'), 'page size from config');

    eq(software_of(1), ['7zip 23.01', 'OpenSSL 3.0.13'], 'duplicate entry folded');
    eq(accounts_of(1), ['Administrator', 'Guest']);
    eq(software_of(2), ['openssh-server 9.6p1']);
    $a = Database::getConnection()->query('SELECT agent_version, agent_status, agent_last_checked_in, inventory_refreshed_at FROM assets WHERE id = 1')->fetch();
    eq([$a['agent_version'], $a['agent_status'], $a['agent_last_checked_in']], ['7.0.0.69', 'STATUS_ACTIVE', '2026-11-29 19:07:24'], 'agent details (UTC)');
    ok($a['inventory_refreshed_at'] !== null, 'refresh time stamped');

    $log = Database::getConnection()->query("SELECT status, records_processed FROM sync_log WHERE sync_type = 'agent_inventory'")->fetch();
    eq([$log['status'], (int)$log['records_processed']], ['success', 2], 'sync_log: two hosts stored, unknown one skipped');
    ok(str_contains($out, 'stored 2, skipped 1'), 'summary line');
});

test('a later run replaces software and accounts, keeps a section Qualys did not send, and prunes unused titles', function () {
    seed_inventory_assets();
    run_inventory_sync([inv_host(101, 5001, [['OpenSSL', '3.0.13'], ['Notepad++', '8.6']], ['Administrator']) . inv_host(102, 5002, [['openssh-server', '9.6p1']], ['root'])]);
    run_inventory_sync([inv_host(101, 5001, [['OpenSSL', '3.0.15']], ['Administrator', 'svc-backup'], '7.1.0.10') . inv_host(102, 5002, null, ['root', 'deploy'])]);

    eq(software_of(1), ['OpenSSL 3.0.15'], 'replaced, not merged');
    eq(accounts_of(1), ['Administrator', 'svc-backup']);
    eq(software_of(2), ['openssh-server 9.6p1'], 'no software section sent - previous list kept');
    eq(accounts_of(2), ['deploy', 'root'], 'accounts still replaced');
    eq(Database::getConnection()->query('SELECT agent_version FROM assets WHERE id = 1')->fetchColumn(), '7.1.0.10');
    eq((int)Database::getConnection()->query("SELECT COUNT(*) FROM software_titles WHERE name = 'Notepad++'")->fetchColumn(), 0, 'unused title pruned');
});

test('a failed page marks the run failed and keeps what was already stored', function () {
    seed_inventory_assets();
    run_inventory_sync([inv_host(101, 5001, [['OpenSSL', '3.0.13']], ['Administrator']) . inv_host(102, 5002, [['openssh-server', '9.6p1']], ['root'])]);
    [$exit, $out] = run_inventory_sync([
        inv_host(101, 5001, [['OpenSSL', '3.0.15']], ['Administrator']) . inv_host(102, 5002, [['openssh-server', '9.7p1']], ['root']),
        'unused',
    ], 2);
    eq($exit, 1, "exit\n$out");
    ok(str_contains($out, 'INVALID_REQUEST: simulated failure'), 'reason in output');
    eq(software_of(1), ['OpenSSL 3.0.15'], 'first page still written');
    $log = Database::getConnection()->query("SELECT status, error_message FROM sync_log WHERE sync_type = 'agent_inventory' ORDER BY id DESC LIMIT 1")->fetch();
    eq($log['status'], 'failed');
    ok(str_contains((string)$log['error_message'], 'simulated failure'), 'error recorded');
});

test('--dry-run fetches but writes nothing', function () {
    seed_inventory_assets();
    [$exit, $out] = run_inventory_sync([inv_host(101, 5001, [['OpenSSL', '3.0.13']], ['Administrator'])], null, ['--dry-run']);
    eq($exit, 0, $out);
    eq(software_of(1), []);
    eq((int)Database::getConnection()->query("SELECT COUNT(*) FROM sync_log WHERE sync_type = 'agent_inventory'")->fetchColumn(), 0, 'no sync_log row');
    ok(str_contains($out, 'Dry run - nothing written'), 'says so');
});

test('the agent\'s name corrects the case of the stored hostname and DNS name, and the host syncs keep it', function () {
    $pdo = Database::getConnection();
    // As the VM APIs leave them: lowercased. Host 2's agent reports a different name altogether.
    $pdo->exec("INSERT INTO assets (id, qualys_host_id, hostname, dns_name) VALUES (1, 5001, 'zorinos', 'zorinos'), (2, 5002, 'linux-01', NULL)");
    [$exit, $out, $requests] = run_inventory_sync([
        inv_host(101, 5001, null, null, '7.0.0.69', '<dnsHostName>ZorinOS</dnsHostName><fqdn>ZorinOS</fqdn>')
            . inv_host(102, 5002, null, null, '7.0.0.69', '<dnsHostName>DESKTOP-7Q2</dnsHostName><fqdn>DESKTOP-7Q2.corp.local</fqdn>'),
    ]);
    eq($exit, 0, $out);
    ok(str_contains($requests[0], ',dnsHostName,fqdn,'), 'names requested: ' . $requests[0]);
    $names = fn(int $id) => $pdo->query("SELECT hostname, dns_name FROM assets WHERE id = {$id}")->fetch(\PDO::FETCH_NUM);
    eq($names(1), ['ZorinOS', 'ZorinOS'], 'case corrected');
    eq($names(2), ['linux-01', null], 'a different name is not the agent sync\'s to change');

    // A host sync bringing the lowercase name again keeps the corrected case...
    $writer = new HostSyncWriter($pdo, new TagScopeClassifier($pdo, fn(array $ids): array => []));
    $hostSync = fn(?string $name) => $writer->upsertAssetAndTags([
        'id' => 5001, 'asset_id' => null, 'hostname' => $name, 'ip' => '10.0.2.15', 'dns' => $name,
        'os' => 'Ubuntu Linux 24.04.5', 'tracking_method' => 'Cloud Agent', 'last_scan_date' => null, 'tags' => [], 'detections' => [],
    ]);
    $hostSync('zorinos');
    eq($names(1), ['ZorinOS', 'ZorinOS'], 'same name in lowercase - kept');
    // ...but a renamed host takes the new name.
    $hostSync('zorin-lab');
    eq($names(1), ['zorin-lab', 'zorin-lab'], 'renamed - replaced');

    // The short hostname takes its case from the first label of the FQDN
    // when dnsHostName doesn't match (live: empty, or the full name).
    $pdo->exec("INSERT INTO assets (id, qualys_host_id, hostname, dns_name) VALUES (3, 5003, 'desktop-bfh2tpa', 'desktop-bfh2tpa.numbermill.local'), (4, 5004, 'desktop-5j7c5uk', 'desktop-5j7c5uk')");
    run_inventory_sync([
        inv_host(103, 5003, null, null, '7.0.0.69', '<dnsHostName>DESKTOP-BFH2TPA.Numbermill.local</dnsHostName><fqdn>DESKTOP-BFH2TPA.Numbermill.local</fqdn>')
            . inv_host(104, 5004, null, null, '7.0.0.69', '<fqdn>DESKTOP-5J7C5UK</fqdn>'),
    ]);
    eq($names(3), ['DESKTOP-BFH2TPA', 'DESKTOP-BFH2TPA.Numbermill.local'], 'short name from the dnsHostName/FQDN label');
    eq($names(4), ['DESKTOP-5J7C5UK', 'DESKTOP-5J7C5UK'], 'no dnsHostName - short name from the FQDN');

    // Live (2026-11-30): dnsHostName lowercase once the VM data is in,
    // fqdn in the machine's case. The lowercase one must not win, on a
    // fresh host or on one already corrected.
    $pdo->exec("INSERT INTO assets (id, qualys_host_id, hostname, dns_name) VALUES (5, 5005, 'zorinos', 'zorinos'), (6, 5006, 'nm-dc01', 'nm-dc01.numbermill.local')");
    $lowerDnsHostname = fn() => run_inventory_sync([
        inv_host(105, 5005, null, null, '7.0.0.69', '<dnsHostName>zorinos</dnsHostName><fqdn>ZorinOS</fqdn>')
            . inv_host(106, 5006, null, null, '7.0.0.69', '<dnsHostName>nm-dc01.numbermill.local</dnsHostName><fqdn>NM-DC01.Numbermill.local</fqdn>'),
    ]);
    $lowerDnsHostname();
    eq($names(5), ['ZorinOS', 'ZorinOS'], 'fqdn wins over a lowercase dnsHostName');
    eq($names(6), ['NM-DC01', 'NM-DC01.Numbermill.local'], 'short name from the fqdn label');
    $lowerDnsHostname();
    eq($names(5), ['ZorinOS', 'ZorinOS'], 'a second run keeps the corrected case');

    // A run without the name fields leaves the stored names alone.
    run_inventory_sync([inv_host(101, 5001, null, null)]);
    eq($names(1), ['zorin-lab', 'zorin-lab'], 'no agent name - unchanged');
});

test('stores the logged-on user and hardware fields, and a run without them keeps them', function () {
    seed_inventory_assets();
    $machine = '<lastLoggedOnUser>HORIZON\\chris.crowson</lastLoggedOnUser><manufacturer>Dell Inc.</manufacturer><model>OptiPlex_3000</model>'
        . '<totalMemory>16073</totalMemory><biosDescription>Dell Inc. 1.44.0</biosDescription><processor><list>'
        . str_repeat('<HostAssetProcessor><name>12th Gen Intel(R) Core(TM) i5-12500</name></HostAssetProcessor>', 12)
        . '</list></processor>';
    [$exit, $out, $requests] = run_inventory_sync([inv_host(101, 5001, null, null, '7.0.0.69', $machine)]);
    eq($exit, 0, $out);
    ok(str_contains($requests[0], ',lastLoggedOnUser,manufacturer,model,totalMemory,biosDescription,processor.list.HostAssetProcessor.name,'), 'fields requested: ' . $requests[0]);
    $row = fn() => Database::getConnection()->query('SELECT last_logged_on_user, manufacturer, model, cpu_name, cpu_count, total_memory_mb, bios_description FROM assets WHERE id = 1')->fetch(\PDO::FETCH_NUM);
    eq($row(), ['HORIZON\\chris.crowson', 'Dell Inc.', 'OptiPlex_3000', '12th Gen Intel(R) Core(TM) i5-12500', 12, 16073, 'Dell Inc. 1.44.0']);

    run_inventory_sync([inv_host(101, 5001, null, null)]);
    eq($row(), ['HORIZON\\chris.crowson', 'Dell Inc.', 'OptiPlex_3000', '12th Gen Intel(R) Core(TM) i5-12500', 12, 16073, 'Dell Inc. 1.44.0'], 'not sent - kept');
});

test('stores each host\'s MAC addresses once, and keeps them when Qualys sends no interfaces', function () {
    seed_inventory_assets();
    $ifs = '<networkInterface><list>'
        . '<HostAssetInterface><interfaceName>Ethernet</interfaceName><macAddress>3c:7c:3f:11:22:33</macAddress><address>10.0.0.5</address></HostAssetInterface>'
        . '<HostAssetInterface><interfaceName>Ethernet</interfaceName><macAddress>3C:7C:3F:11:22:33</macAddress><address>fe80::1</address></HostAssetInterface>'
        . '<HostAssetInterface><interfaceName>Loopback</interfaceName><macAddress></macAddress></HostAssetInterface>'
        . '<HostAssetInterface><interfaceName>vEthernet (WSL)</interfaceName><macAddress>00-15-5D-AA-BB-CC</macAddress></HostAssetInterface>'
        . '</list></networkInterface>';
    [$exit, $out, $requests] = run_inventory_sync([inv_host(101, 5001, [], [], '7.0.0.69', $ifs) . inv_host(102, 5002, [], [])], null, ['--dry-run']);
    eq($exit, 0, $out);
    ok(str_contains($out, '2 MAC address(es) on 1 host(s)'), 'dry run reports what Qualys sent: ' . $out);
    ok(str_contains($requests[0], 'networkInterface.list.HostAssetInterface.macAddress,networkInterface.list.HostAssetInterface.interfaceName'), 'fields asked for');
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM asset_mac_addresses')->fetchColumn(), 0, 'dry run writes nothing');

    run_inventory_sync([inv_host(101, 5001, [], [], '7.0.0.69', $ifs)]);
    $macs = Database::getConnection()->query('SELECT mac, interface_name FROM asset_mac_addresses WHERE asset_id = 1 ORDER BY mac')->fetchAll(\PDO::FETCH_NUM);
    eq($macs, [['00155DAABBCC', 'vEthernet (WSL)'], ['3C7C3F112233', 'Ethernet']], 'normalised, one row per MAC, virtual ones stored too');

    run_inventory_sync([inv_host(101, 5001, [], [])]);
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM asset_mac_addresses WHERE asset_id = 1')->fetchColumn(), 2, 'no networkInterface section - kept');

    run_inventory_sync([inv_host(101, 5001, [], [], '7.0.0.69', '<networkInterface><list></list></networkInterface>')]);
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM asset_mac_addresses WHERE asset_id = 1')->fetchColumn(), 0, 'empty section - replaced with nothing');
});
