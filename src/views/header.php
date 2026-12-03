<?php
declare(strict_types=1);

/**
 * Shared header for logged-in pages. Expects $pageTitle to be set by the
 * including script. Assumes bootstrap.php has already run (session started,
 * autoloader registered).
 */

use VulnDash\Lib\AccessExpiry;
use VulnDash\Lib\Auth;
use VulnDash\Lib\Config;
use VulnDash\Lib\Helpers;
use VulnDash\Lib\UserRepository;

require_once __DIR__ . '/access_until.php';

$appName = Config::get('app.name') ?? 'Vulnerability Management Dashboard';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <script>
    // Applies the person's stored light/dark preference before anything
    // paints, so there's no flash of the wrong theme on load. Defaults to
    // dark (this app's original/only look) if nothing's stored yet, or if
    // localStorage isn't available at all (private browsing, etc).
    (function () {
        try {
            var stored = window.localStorage.getItem('vulndash-theme');
            document.documentElement.setAttribute('data-theme', stored === 'light' ? 'light' : 'dark');
        } catch (e) {
            document.documentElement.setAttribute('data-theme', 'dark');
        }
    })();
    </script>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="icon" href="/favicon.ico" sizes="any">
    <title><?= isset($pageTitle) ? htmlspecialchars($pageTitle) . ' - ' : '' ?><?= htmlspecialchars($appName) ?></title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css?v=<?= @filemtime(__DIR__ . '/../../public/assets/css/style.css') ?: time() ?>">
</head>
<body>
<header class="site-header">
    <div class="site-header-inner">
        <a class="brand" href="/dashboard">
            <img class="brand-logo" src="/assets/img/nexus-logo.png?v=<?= @filemtime(__DIR__ . '/../../public/assets/img/nexus-logo.png') ?: time() ?>" alt="" aria-hidden="true">
            <span class="brand-name"><?= htmlspecialchars($appName) ?></span>
        </a>
        <?php if (!empty($_SESSION['user_id'])): ?>
        <button type="button" class="nav-toggle" id="navToggle" aria-label="Open menu" aria-expanded="false" aria-controls="siteNav">
            <svg class="icon-menu" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="3" y1="6" x2="21" y2="6"></line><line x1="3" y1="12" x2="21" y2="12"></line><line x1="3" y1="18" x2="21" y2="18"></line></svg>
            <svg class="icon-close" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
        </button>
        <?php
        // Main nav: the data views only. Admin tools live in the account menu
        // (below) so the bar fits on one line at laptop widths instead of
        // wrapping two-word links onto two lines.
        //
        // The current page's link gets aria-current="page", styled as an
        // underline that sits outside the text (style.css), so marking it
        // never changes any link's width and the bar doesn't shift between
        // pages. Pages reached from a list count as part of it.
        $navLinks = [
            '/dashboard'       => 'Dashboard',
            '/trends'          => 'Trends',
            '/ce_readiness'    => 'CE+ Readiness',
            '/assets'          => 'Assets',
            '/vulnerabilities' => 'Vulnerabilities',
            '/top_fixes'       => 'Top fixes',
            '/reports'         => 'Reports',
        ];
        $navPath = preg_replace('/\.php$/', '', rtrim((string)parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH), '/')) ?: '/dashboard';
        $navPath = [
            '/vulnerability_detail' => '/vulnerabilities',
            '/report_pdf'           => '/reports',
            '/report_csv'           => '/reports',
            '/duplicates'           => '/assets',
            '/index'                => '/dashboard',
        ][$navPath] ?? $navPath;
        $accountLinks = [
            '/preferences' => 'Preferences',
            '/password'    => 'Password',
            '/mfa'         => 'Security',
            '/guide'       => 'User guide',
        ];
        $adminLinks = !empty($_SESSION['is_admin'])
            ? ['/admin/users' => 'Manage Users', '/admin/organisations' => 'Organisations', '/admin/agent_setup' => 'Agent Setup', '/admin/uninstalls' => 'Agent Uninstalls', '/admin/audit_log' => 'Audit Log', '/admin/api_usage' => 'API Usage']
            : (!empty($_SESSION['is_org_admin']) ? ['/org/users' => 'My organisation'] : []);
        $inAccountMenu = isset($accountLinks[$navPath]) || isset($adminLinks[$navPath]);
        ?>
        <nav class="site-nav" id="siteNav">
            <?php foreach ($navLinks as $href => $label): ?>
            <a href="<?= $href ?>"<?= $navPath === $href ? ' aria-current="page"' : '' ?>><?= $label ?></a>
            <?php endforeach; ?>
            <!-- Account menu. The per-user, non-navigational items (Preferences,
                 Password, Security, Log out) used to sit inline in the nav row,
                 which had grown to ~11 items. Collapsing them behind the user
                 chip keeps the top-level bar to the data views (+ admin tools)
                 and reads as more finished.

                 It's a click disclosure at every width, not a hover menu: on
                 desktop the panel floats below the chip; inside the mobile
                 hamburger dropdown (see the "Mobile nav" block in style.css)
                 the same panel renders as an indented sub-list under the chip.
                 One behaviour, one bit of JS (see footer.php), works at both.
                 The chip is a real <button> so it's keyboard-focusable and
                 announces its expanded state; the theme toggle stays a
                 separate control to its right, unchanged. -->
            <!-- Search (public/search.php). An icon link rather than an inline
                 box: the nav row is already full at desktop widths. In the
                 mobile dropdown it gets a text label instead (style.css). -->
            <a href="/search" class="nav-search" aria-label="Search CVEs, QIDs, hosts" title="Search CVEs, QIDs, hosts">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                <span class="nav-search-label">Search</span>
            </a>
            <div class="account-menu">
                <button type="button" class="user-chip user-chip-button<?= $inAccountMenu ? ' is-current' : '' ?>" id="accountMenuToggle" aria-haspopup="true" aria-expanded="false" aria-controls="accountMenu">
                    <span class="user-chip-name"><?= htmlspecialchars($_SESSION['username']) ?></span>
                    <?php if (!empty($_SESSION['is_admin'])): ?><span class="user-chip-role">admin</span><?php endif; ?>
                    <svg class="icon-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>
                </button>
                <div class="account-menu-panel" id="accountMenu" hidden>
                    <?php if ($adminLinks !== []): ?>
                    <span class="account-menu-heading"><?= !empty($_SESSION['is_admin']) ? 'Admin' : 'Organisation' ?></span>
                    <?php foreach ($adminLinks as $href => $label): ?>
                    <a href="<?= $href ?>"<?= $navPath === $href ? ' aria-current="page"' : '' ?>><?= $label ?></a>
                    <?php endforeach; ?>
                    <span class="account-menu-heading">Account</span>
                    <?php endif; ?>
                    <?php foreach ($accountLinks as $href => $label): ?>
                    <a href="<?= $href ?>"<?= $navPath === $href ? ' aria-current="page"' : '' ?>><?= $label ?></a>
                    <?php endforeach; ?>
                    <?php // A form, not a link: logout.php only signs out on a POST with the CSRF token. ?>
                    <form method="post" action="/logout" class="account-menu-logout-form">
                        <input type="hidden" name="csrf_token" value="<?= Helpers::e(Helpers::csrfToken()) ?>">
                        <button type="submit" class="account-menu-logout">Log out</button>
                    </form>
                </div>
            </div>
            <button type="button" class="theme-toggle" id="themeToggle" aria-label="Toggle light and dark mode" title="Toggle light and dark mode">
                <svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle><line x1="12" y1="2" x2="12" y2="4"></line><line x1="12" y1="20" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"></line><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="4" y2="12"></line><line x1="20" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"></line><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"></line></svg>
                <svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>
            </button>
        </nav>
        <?php endif; ?>
    </div>
</header>
<?php if ($viewingAs = Auth::impersonator()): ?>
<div class="impersonation-bar" role="status">
    <div class="impersonation-bar-inner">
        <span>Viewing as <strong><?= Helpers::e($_SESSION['username'] ?? '') ?></strong> - anything you do here acts on their account and is audited as <?= Helpers::e($viewingAs['username']) ?>.</span>
        <form method="post" action="/admin/impersonate">
            <input type="hidden" name="action" value="stop">
            <input type="hidden" name="csrf_token" value="<?= Helpers::e(Helpers::csrfToken()) ?>">
            <button type="submit" class="btn btn-sm btn-secondary">Return to admin</button>
        </form>
    </div>
</div>
<?php endif; ?>
<?php
// Tag access end dates (AccessExpiry): a client is told when a tag they see
// is in its last 30 days, or has ended (for 30 days after, or for as long as
// they have nothing left to see). Admins viewing as a client see the same.
$accessNotices = [];
if (!Auth::isAdmin() && !empty($_SESSION['user_id'])) {
    $hasLiveTags = Auth::tagIds() !== [];
    foreach (UserRepository::getDatedTags((int)$_SESSION['user_id']) as $datedTag) {
        $n = AccessExpiry::notice((string)$datedTag['name'], (string)$datedTag['expires_on'], $hasLiveTags);
        if ($n !== null) {
            $accessNotices[] = $n;
        }
    }
}
?>
<?php if ($accessNotices !== []): ?>
<div class="access-ending-bar" role="status">
    <div class="impersonation-bar-inner"><div><?php foreach ($accessNotices as $n): ?><div><?= Helpers::e($n) ?></div><?php endforeach; ?></div></div>
</div>
<?php endif; ?>
<?php if (Auth::takeMfaPrompt()): ?>
<!-- Shown once after a password-only sign-in (Auth::takeMfaPrompt()). No, Esc
     or a backdrop click all just close it, leaving the person on the page they
     signed in to. Without JS (or <dialog>) it stays closed - the prompt is an
     offer, never something that should block getting in. -->
<dialog class="install-dialog mfa-prompt-dialog" id="mfaPromptDialog" aria-labelledby="mfaPromptTitle">
    <h2 id="mfaPromptTitle">Multi-factor authentication is not enabled</h2>
    <p>Your account is protected by a password only. Would you like to enable multi-factor authentication now?</p>
    <div class="mfa-prompt-actions">
        <a href="/mfa" class="btn btn-primary">Yes</a>
        <button type="button" class="btn btn-secondary" data-mfa-prompt-close>No</button>
    </div>
</dialog>
<script>
(function () {
    var dialog = document.getElementById('mfaPromptDialog');
    if (!dialog || typeof dialog.showModal !== 'function') return;
    dialog.querySelector('[data-mfa-prompt-close]').addEventListener('click', function () { dialog.close(); });
    // A click on the backdrop lands on the <dialog> itself.
    dialog.addEventListener('click', function (e) {
        if (e.target === dialog) dialog.close();
    });
    dialog.showModal();
})();
</script>
<?php endif; ?>
<main class="site-main<?= !empty($wideLayout) ? ' site-main-wide' : '' ?>">
<!-- Plainsight Security logo, linking to the company website, at the top of
     every logged-in page. The asset is a dark-on-white JPEG, so it sits on
     its own white "plate" (see .site-logo-plate) to look intentional against
     the dark theme rather than as a bare white rectangle; the plate reads
     fine on the light theme too. width/height are the image's real pixels
     (aspect ratio) so the browser reserves space before it loads - CSS caps
     the displayed height. -->
<a class="site-logo-plate" href="https://plainsightsecurity.co.uk" target="_blank" rel="noopener">
    <img class="site-logo" src="/assets/img/logo-full.jpg" alt="Plainsight Security website" width="980" height="588">
</a>
