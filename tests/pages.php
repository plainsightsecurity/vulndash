<?php
declare(strict_types=1);

// Smoke-tests every page as an admin and as a client against the standard
// seeded estate: each must render without a PHP warning, notice or fatal,
// admin-only pages must refuse a client, and nothing from another tenant
// (host-b) or from untagged assets (host-untagged) may appear in a client's
// pages or exports.

require __DIR__ . '/lib.php';

reset_db();
seed_estate();

// Agent inventory (Agent / Software / Accounts tabs of an asset's page) for
// host-a, plus a package only host-b has, which must never reach a client.
$pdo = \VulnDash\Lib\Database::getConnection();
$pdo->exec("INSERT INTO software_titles (id, name) VALUES (1, 'OpenSSL'), (2, '7zip'), (3, 'b-only-package')");
$pdo->exec("INSERT INTO asset_software (asset_id, software_title_id, version) VALUES (1, 1, '3.0.13'), (1, 2, '23.01'), (2, 3, '1.0')");
$pdo->exec("INSERT INTO asset_accounts (asset_id, username) VALUES (1, 'Administrator'), (2, 'b-only-account')");
$pdo->exec("UPDATE assets SET agent_version = '7.0.0.69', agent_status = 'STATUS_ACTIVE', agent_last_checked_in = '2026-11-29 19:07:24', inventory_refreshed_at = NOW(), last_logged_on_user = 'CORP\\\\jsmith', manufacturer = 'Dell Inc.', model = 'OptiPlex_3000', cpu_name = '12th Gen Intel(R) Core(TM) i5-12500', cpu_count = 12, total_memory_mb = 16073, bios_description = 'Dell Inc. 1.44.0' WHERE id = 1");

const OTHER_TENANTS = ['host-b', 'host-untagged'];

// [role, page, query, expect, mustContain[], mustNotContain[]]
// expect: html (complete page), 403, empty (redirect / no body), pdf, csv
$cases = [
    ['anon',   'login.php',              '',                  'html',  ['password'], []],
    ['anon',   'dashboard.php',          '',                  'empty', [], []],
    ['admin',  'dashboard.php',          '',                  'html',  [], []],
    ['admin',  'assets.php',             '',                  'html',  ['host-a', 'host-b', 'host-untagged'], []],
    ['admin',  'assets.php',             'stale=1',           'html',  [], []],
    ['admin',  'vulnerabilities.php',    '',                  'html',  ['host-b', 'aria-current="page">Vulnerabilities</a>', 'href="/admin/users"', 'title="12.00% chance of exploitation'], []],
    ['admin',  'vulnerabilities.php',    'severity=5&ce_plus_only=1&kev=1&min_epss=0.5', 'html', ['host-a'], ['host-b']],
    ['admin',  'vulnerability_detail.php', 'id=3',            'html',  ['host-b'], []],
    ['admin',  'reports.php',            'kev=1&min_epss=0.1', 'html', ['Known exploited (CISA KEV) only'], []],
    ['admin',  'report_pdf.php',         '',                  'pdf',   [], []],
    ['admin',  'report_csv.php',         '',                  'csv',   ['host-untagged'], []],
    ['admin',  'trends.php',             '',                  'html',  [], []],
    ['admin',  'top_fixes.php',          '',                  'html',  ['Fixing the top 4', 'Critical remote code execution', 'title="97.00% chance of exploitation', 'title="0.03% chance of exploitation'], []],
    ['admin',  'top_fixes.php',          'view_tag=2&limit=50', 'html', ['High severity flaw'], ['Critical remote code execution']],
    ['admin',  'top_fixes.php',          '',                  'html',  ['<option value="10" selected>Top 10</option>', '<option value="25" >Top 25</option>'], []],
    ['admin',  'search.php',             'q=host',            'html',  [], []],
    ['admin',  'ce_readiness.php',       '',                  'html',  [], []],
    ['admin',  'preferences.php',        '',                  'html',  [], []],
    ['admin',  'mfa.php',                '',                  'html',  [], []],
    ['admin',  'password.php',           '',                  'html',  [], []],
    ['admin',  'admin/users.php',        '',                  'html',  ['client'], []],
    ['admin',  'admin/api_usage.php',    '',                  'html',  [], []],
    ['admin',  'admin/uninstalls.php',   '',                  'html',  ['No uninstall requests yet.', 'href="/admin/uninstalls"'], []],
    ['admin',  'admin/agent_setup.php',  '',                  'html',  ['Agent Setup'], []],
    ['admin',  'guide.php',              '',                  'html',  ['id="admin-users"', 'id="admin-audit"', 'id="admin-api"', 'Custom remediation', 'Uninstalling the agent', 'id="admin-uninstalls"', 'Email delivery', 'href="/guide"'], []],
    ['client', 'dashboard.php',          '',                  'html',  [], OTHER_TENANTS],
    ['client', 'assets.php',             '',                  'html',  ['host-a', 'aria-current="page">Assets</a>'], array_merge(OTHER_TENANTS, ['href="/admin/users"', 'href="/admin/api_usage"'])],
    // Search matches the last logged-on user, backslash included.
    ['client', 'assets.php',             'q=jsmith',          'html',  ['host-a', '1 asset'], OTHER_TENANTS],
    ['client', 'assets.php',             'q=CORP%5Cjsm',      'html',  ['host-a'], OTHER_TENANTS],
    ['client', 'vulnerabilities.php',    '',                  'html',  ['host-a'], OTHER_TENANTS],
    ['client', 'vulnerabilities.php',    'view_tag=2',        'html',  [], OTHER_TENANTS],
    ['client', 'vulnerability_detail.php', 'id=1',            'html',  ['host-a', 'title="97.00% chance of exploitation'], []],
    ['client', 'vulnerability_detail.php', 'id=3',            'any',   [], OTHER_TENANTS],
    ['client', 'reports.php',            '',                  'html',  [], OTHER_TENANTS],
    ['client', 'report_csv.php',         '',                  'csv',   ['host-a'], OTHER_TENANTS],
    ['client', 'report_pdf.php',         '',                  'pdf',   [], []],
    ['client', 'trends.php',             '',                  'html',  [], OTHER_TENANTS],
    ['client', 'top_fixes.php',          '',                  'html',  ['Critical remote code execution'], ['High severity flaw', 'Low banner disclosure']],
    ['client', 'top_fixes.php',          'view_tag=2',        'html',  [], ['High severity flaw', 'Low banner disclosure']],
    ['client', 'search.php',             'q=host',            'html',  [], OTHER_TENANTS],
    ['client', 'ce_readiness.php',       '',                  'html',  [], OTHER_TENANTS],
    ['client', 'preferences.php',        '',                  'html',  ['Exploited-vulnerability alerts'], []],
    // Client with no uninstall grant and no activation ID on its tag: the guide
    // must leave out every admin section and both agent sections.
    ['client', 'guide.php',              '',                  'html',  ['id="dashboard"', 'Scanning on demand', 'Possible duplicates', 'contact Plainsight Security', 'the last user to log on, manufacturer, model, processor, memory and BIOS', 'aria-current="page">User guide</a>'], array_merge(OTHER_TENANTS, ['id="admin-', 'href="#admin-', 'guide-admin-note', 'href="/admin/users"', '>Manage Users<', 'Uninstall', 'Install agent', 'Custom remediation', 'sync status'])],
    ['client', 'admin/users.php',        '',                  '403',   [], []],
    // Admin viewing as client: the client's scope exactly, plus the banner.
    ['admin',  'admin/users.php',        '',                  'html',  ['action="/admin/impersonate"', '>View as</button>'], []],
    ['client', 'dashboard.php',          '',                  'html',  [], ['impersonation-bar', 'Return to admin']],
    ['as_client', 'dashboard.php',       '',                  'html',  ['Viewing as <strong>client</strong>', 'audited as admin', 'Return to admin'], OTHER_TENANTS],
    ['as_client', 'assets.php',          '',                  'html',  ['host-a'], array_merge(OTHER_TENANTS, ['href="/admin/users"'])],
    ['as_client', 'vulnerabilities.php', '',                  'html',  ['host-a'], OTHER_TENANTS],
    ['as_client', 'vulnerability_detail.php', 'id=3',         'any',   [], OTHER_TENANTS],
    ['as_client', 'report_csv.php',      '',                  'csv',   ['host-a'], OTHER_TENANTS],
    ['as_client', 'search.php',          'q=host',            'html',  [], OTHER_TENANTS],
    ['as_client', 'preferences.php',     '',                  'html',  ['Return to admin'], []],
    ['as_client', 'admin/users.php',     '',                  '403',   [], []],
    // Asset page tabs (2026-11-29): Overview by default, inventory tabs on ?tab=.
    ['client', 'vulnerabilities.php',    'asset_id=1',        'html',  ['aria-current="page">Overview', 'Software <span class="tab-count">2</span>', 'Accounts <span class="tab-count">1</span>', 'Critical remote code execution'], OTHER_TENANTS],
    ['client', 'vulnerabilities.php',    'asset_id=1&tab=agent', 'html', ['7.0.0.69', '<dd>Active</dd>', 'Agent inventory last refreshed', 'CORP\\jsmith', 'OptiPlex_3000', '12th Gen Intel(R) Core(TM) i5-12500 (12 logical)', '15.7 GB', 'Dell Inc. 1.44.0'], OTHER_TENANTS],
    ['client', 'vulnerabilities.php',    'asset_id=1&tab=software', 'html', ['OpenSSL', '3.0.13', '7zip', '2 packages'], array_merge(OTHER_TENANTS, ['b-only-package', 'Critical remote code execution'])],
    ['client', 'vulnerabilities.php',    'asset_id=1&tab=software&q=ssl&sort=version&dir=desc', 'html', ['OpenSSL', '1 package matching'], ['7zip', 'b-only-package']],
    ['client', 'vulnerabilities.php',    'asset_id=1&tab=accounts', 'html', ['Administrator'], array_merge(OTHER_TENANTS, ['b-only-account'])],
    ['client', 'vulnerabilities.php',    'asset_id=1&tab=nonsense', 'html', ['aria-current="page">Overview'], OTHER_TENANTS],
    ['client', 'vulnerabilities.php',    'asset_id=2&tab=software', 'any', [], array_merge(OTHER_TENANTS, ['b-only-package'])],
    ['client', 'vulnerabilities.php',    'asset_id=2&tab=accounts', 'any', [], array_merge(OTHER_TENANTS, ['b-only-account'])],
    ['admin',  'vulnerabilities.php',    'asset_id=3&tab=software', 'html', ['Not collected yet', 'No software recorded'], []],
    ['admin',  'vulnerabilities.php',    'asset_id=2&tab=accounts', 'html', ['b-only-account'], []],
    ['client', 'admin/api_usage.php',    '',                  '403',   [], []],
    ['client', 'admin/uninstalls.php',   '',                  '403',   [], []],
    ['client', 'admin/agent_setup.php',  '',                  '403',   [], []],
];

$pass = 0;
$failed = [];
foreach ($cases as [$role, $page, $query, $expect, $must, $mustNot]) {
    $label = "$role  $page" . ($query !== '' ? "?$query" : '');
    $cmd = [PHP_BINARY, __DIR__ . '/render_page.php', $page, $query, $role];
    $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    proc_close($proc);

    $problems = [];
    if (preg_match_all('/^PHPERR: .*$/m', $out, $m)) {
        $problems = array_merge($problems, array_unique($m[0]));
    }
    if (trim($err) !== '') {
        $problems[] = 'stderr: ' . trim(substr($err, 0, 300));
    }
    switch ($expect) {
        case 'html':
            if (!str_contains($out, '</html>')) $problems[] = 'no complete HTML page';
            if (str_contains($out, '403 Forbidden')) $problems[] = 'got 403';
            break;
        case '403':
            if (!str_contains($out, '403 Forbidden')) $problems[] = 'expected 403 Forbidden';
            break;
        case 'empty':
            if (trim($out) !== '') $problems[] = 'expected no body (redirect)';
            break;
        case 'pdf':
            if (!str_starts_with($out, '%PDF')) $problems[] = 'not a PDF';
            break;
        case 'csv':
            if (!str_starts_with($out, "\xEF\xBB\xBFHostname,")) $problems[] = 'not the CSV export';
            break;
    }
    foreach ($must as $s) {
        if (!str_contains($out, $s)) $problems[] = "missing '$s'";
    }
    foreach ($mustNot as $s) {
        if (str_contains($out, $s)) $problems[] = "LEAK: contains '$s'";
    }

    if ($problems === []) {
        echo "  ok    $label\n";
        $pass++;
    } else {
        echo "  FAIL  $label\n        " . implode("\n        ", $problems) . "\n";
        $failed[] = $label;
    }
}

echo "\n$pass passed, " . count($failed) . " failed\n";
exit($failed === [] ? 0 : 1);
