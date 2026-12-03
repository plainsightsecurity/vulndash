<?php
declare(strict_types=1);

// UK date fields: native <input type="date"> follows the browser's locale
// (mm/dd/yyyy on a US-English browser), so the shared footer loads
// public/assets/js/uk-date.js to show every date field as dd/mm/yyyy.
// The field itself still posts ISO YYYY-MM-DD, which the handlers expect.
// Displayed dates (Helpers::displayDateTime() and friends) are dd/mm/yyyy too;
// CSV exports and sorting keep ISO / raw DATETIME values.

test('pages with date fields load the UK date script', function () {
    seed_estate();
    foreach (['ce_readiness.php', 'admin/users.php', 'admin/audit_log.php'] as $page) {
        $html = render_page($page, '', 'admin');
        ok(str_contains($html, 'type="date"'), "$page has a date field");
        ok((bool)preg_match('#<script src="/assets/js/uk-date\.js\?v=\d+"></script>#', $html), "$page loads uk-date.js");
    }
});

test('the UK date script parses dd/mm/yyyy and rejects impossible dates', function () {
    $js = (string)file_get_contents(__DIR__ . '/../../public/assets/js/uk-date.js');
    ok(str_contains($js, "placeholder = 'dd/mm/yyyy'"), 'placeholder is dd/mm/yyyy');
    ok(str_contains($js, 'Date.UTC(y, mo, 0)'), 'checks the day against the month length');
});

test('dates on screen are shown day first, converted to UK time', function () {
    eq(\VulnDash\Lib\Helpers::displayQualysDateTime('2026-07-03 08:21:19'), '03/07/2026 09:21:19 BST', 'Qualys UTC in summer');
    eq(\VulnDash\Lib\Helpers::displayQualysDateTime('2026-12-03 08:21:19'), '03/12/2026 08:21:19 GMT', 'Qualys UTC in winter');
    eq(\VulnDash\Lib\Helpers::displayDateTime('2026-12-03 22:58:00'), '03/12/2026 22:58:00 GMT', 'local time');
    eq(\VulnDash\Lib\Helpers::displayDateTime(null), '—');
});
