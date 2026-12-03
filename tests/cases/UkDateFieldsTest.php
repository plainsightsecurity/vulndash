<?php
declare(strict_types=1);

// UK date fields: native <input type="date"> follows the browser's locale
// (mm/dd/yyyy on a US-English browser), so the shared footer loads
// public/assets/js/uk-date.js to show every date field as dd/mm/yyyy.
// The field itself still posts ISO YYYY-MM-DD, which the handlers expect.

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
