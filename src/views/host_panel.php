<?php
/**
 * The Host panel: one asset's details as stored from Qualys. Shared by a
 * finding's page (vulnerability_detail.php) and an asset's own findings page
 * (vulnerabilities.php?asset_id=), so the two can't drift apart. Expects
 * $hostPanel in scope - a row carrying the assets columns below, e.g. from
 * VulnerabilityRepository::getAssetDetail() or getDetectionDetail().
 *
 * Last boot, first seen by Qualys, serial number and hardware UUID come only
 * from the Host List pull the reconcile job makes (see
 * HostSyncWriter::updateHostListFields()), so they show as a dash until
 * reconcile has run once for the host, and for any host Qualys doesn't
 * report them for.
 *
 * Every date here is Qualys-sourced and stored in UTC, hence
 * displayQualysDateTime() throughout.
 *
 * @var array<string, mixed> $hostPanel
 */

use VulnDash\Lib\Helpers;
?>
<div class="panel">
    <h2>Host</h2>
    <dl class="kv-list">
        <dt>Hostname</dt><dd><?= Helpers::e($hostPanel['hostname'] ?: '—') ?></dd>
        <dt>IP address</dt><dd class="mono"><?= Helpers::e($hostPanel['ip_address'] ?: '—') ?></dd>
        <dt>DNS name</dt><dd><?= Helpers::e($hostPanel['dns_name'] ?: '—') ?></dd>
        <dt>Operating system</dt><dd><?= Helpers::e($hostPanel['os'] ?: '—') ?></dd>
        <dt>Qualys host ID</dt><dd class="mono"><?= (int)$hostPanel['qualys_host_id'] ?></dd>
        <dt>Last agent report</dt><dd class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($hostPanel['last_scan_date'] ?? null)) ?></dd>
        <dt>Last boot</dt><dd class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($hostPanel['last_boot'] ?? null)) ?></dd>
        <dt title="When Qualys first saw this host">First seen by Qualys</dt><dd class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($hostPanel['qualys_first_found'] ?? null)) ?></dd>
        <dt>Serial number</dt><dd class="mono"><?= Helpers::e(($hostPanel['serial_number'] ?? null) ?: '—') ?></dd>
        <dt>Hardware UUID</dt><dd class="mono"><?= Helpers::e(($hostPanel['hardware_uuid'] ?? null) ?: '—') ?></dd>
    </dl>
</div>
