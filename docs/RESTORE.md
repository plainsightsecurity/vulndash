# Restoring from the restic backups

The nightly backup (`config/backup/plainsight-backup.sh`, systemd timer about
02:40) stores, encrypted, in one restic repository on the backup Pi:

| What | Path in the backup |
|---|---|
| All MySQL databases (one `mysqldump --all-databases`, gzipped) | `/var/backups/mysql/all-databases.sql.gz` |
| The dashboard (including `src/config/config.php`) | `/var/www/dashboard.plainsightsecurity.co.uk` |
| The CRM / pentest site | `/var/www/html` |
| Server setup: Apache, MySQL, PHP, SSH, fail2ban, Let's Encrypt, systemd timers, logrotate | `/etc` |
| deploy-dashboard, save-dashboard, the backup scripts | `/usr/local/bin` |
| Crontabs (www-data's and root's) | `/var/spool/cron/crontabs` |
| root's home, including the SSH key and alias for the backup Pi | `/root` |
| ZeroTier identity (keeps the server's ZeroTier address) | `/var/lib/zerotier-one` |

Kept: 7 daily, 4 weekly and 6 monthly snapshots, all tagged `nightly`.
The weekly check (`plainsight-backup-check.sh`, Sundays) proves the latest
database dump actually restores.

**You need the repository password to read anything.** It's
`/etc/restic/repo-password` on the server and is deliberately *not* in the
backup. Keep a copy somewhere else (a password manager). If the server is
gone and that copy is gone, the backups can't be opened.

Golden rule: **restore into a temporary folder or a scratch database first,
look at it, then copy across.** Never restore straight over live files.

---

## 1. Set up (every session, as root on the server)

```bash
sudo -i
export RESTIC_REPOSITORY=sftp:backup-offsite:/export/TrainingVideos/pentest_backup
export RESTIC_PASSWORD_FILE=/etc/restic/repo-password
export RESTIC_CACHE_DIR=/var/cache/restic

# Wake the ZeroTier path to the Pi first - an idle link fails the first
# connection with "No route to host".
ssh backup-offsite true || { sleep 10; ssh backup-offsite true; }
```

## 2. Look around

```bash
restic snapshots --tag nightly                       # every snapshot, newest last
restic ls latest /var/www/dashboard.plainsightsecurity.co.uk/src/config
restic find config.php                               # which snapshots have a file
restic diff <older-id> <newer-id>                    # what changed between two
```

`latest` means the newest snapshot. Anywhere it appears below you can use a
snapshot ID from `restic snapshots` instead (e.g. `4f2a9c1e`) to go back
further.

## 3. Get back one file

Print it, or save it somewhere temporary:

```bash
restic dump latest /var/www/dashboard.plainsightsecurity.co.uk/src/config/config.php > /tmp/config.php
diff /tmp/config.php /var/www/dashboard.plainsightsecurity.co.uk/src/config/config.php
```

Then copy it into place and fix the owner:

```bash
cp /tmp/config.php /var/www/dashboard.plainsightsecurity.co.uk/src/config/config.php
chown www-data:www-data /var/www/dashboard.plainsightsecurity.co.uk/src/config/config.php
chmod 640 /var/www/dashboard.plainsightsecurity.co.uk/src/config/config.php
rm /tmp/config.php
```

## 4. Get back a folder

```bash
restic restore latest --tag nightly --target /root/restore --include /var/www/html
ls /root/restore/var/www/html                        # check it
rsync -a --dry-run --delete /root/restore/var/www/html/ /var/www/html/   # see what would change
rsync -a --delete /root/restore/var/www/html/ /var/www/html/             # then do it
rm -rf /root/restore
```

For the **dashboard's code**, git is the better source - it's in GitHub
(`plainsightsecurity/vulndash`). Usually only `src/config/config.php` needs
to come from the backup (section 3).

## 5. Restore one database

The backup holds a single dump of every database. Pull out the one you want
and load it into a **scratch** database to check it first. Replace
`vulndash` with the database you need (the CRM's, for `/var/www/html`).

```bash
DB=vulndash
restic restore latest --tag nightly --target /root/restore --include /var/backups/mysql/all-databases.sql.gz
gunzip -c /root/restore/var/backups/mysql/all-databases.sql.gz \
  | awk -v db="$DB" '/^-- Current Database: `/ { p = ($0 ~ "^-- Current Database: `" db "`") } p' \
  > /root/restore/$DB.sql
grep -c '^CREATE TABLE' /root/restore/$DB.sql        # should be the number of tables, not 0

# Load into a scratch copy. The dump's own CREATE DATABASE / USE lines are
# removed so it can't touch the live database, and the settings mysqldump
# normally sets at the top of the whole file are added back.
mysql -e "DROP DATABASE IF EXISTS ${DB}_restore; CREATE DATABASE ${DB}_restore"
{ printf "SET NAMES utf8mb4;\nSET TIME_ZONE='+00:00';\nSET FOREIGN_KEY_CHECKS=0;\nSET UNIQUE_CHECKS=0;\n"
  sed -e '/^CREATE DATABASE /d' -e '/^USE `/d' -e '/@OLD_/d' /root/restore/$DB.sql
} | mysql ${DB}_restore

mysql -e "SELECT COUNT(*) FROM ${DB}_restore.users; SELECT COUNT(*) FROM ${DB}_restore.host_detections"
```

**To copy a few rows or a table back** (e.g. an account deleted by mistake),
work from `${DB}_restore` with `INSERT ... SELECT` into the live database.

**To replace the whole live database** with the restored one, stop the cron
jobs first so a sync doesn't write half-way through, then load the same file
into the real database:

```bash
systemctl stop cron
{ printf "SET NAMES utf8mb4;\nSET TIME_ZONE='+00:00';\nSET FOREIGN_KEY_CHECKS=0;\nSET UNIQUE_CHECKS=0;\n"
  sed -e '/^CREATE DATABASE /d' -e '/^USE `/d' -e '/@OLD_/d' /root/restore/$DB.sql
} | mysql $DB
systemctl start cron
```

The dump drops and recreates each table, so this replaces the live data
with the backup's. Anything since the backup (about 02:40) is lost: the next
syncs fetch the Qualys data again, but accounts, hides and settings changed
since then are not recoverable.

Tidy up afterwards:

```bash
mysql -e "DROP DATABASE IF EXISTS ${DB}_restore"
rm -rf /root/restore
```

## 6. Rebuilding on a new server

1. **Install** the base: Ubuntu 24.04, `apache2 mysql-server php php-mysql
   php-curl php-xml php-mbstring php-gd restic zerotier-one fail2ban`.
2. **ZeroTier identity first, before ZeroTier ever starts**, so the new
   server gets the old one's ZeroTier address (and the firewall rule, the
   Pi and your own machines keep working):
   restore `/var/lib/zerotier-one` (step 4 method) into place, then
   `systemctl restart zerotier-one`.
3. **Reach the backup Pi.** The SSH key and `backup-offsite` alias were in
   the old server's `/root`, which is inside the backup - so for the first
   connection either copy them from your own machine, or add the new
   server's key to the Pi's `authorized_keys`. Put the repository password
   in `/etc/restic/repo-password` (chmod 600) from your off-server copy.
4. **Restore everything to a folder** and copy across what you need:
   ```bash
   restic restore latest --tag nightly --target /root/restore
   ```
   Then, from `/root/restore`: the two web roots, `/usr/local/bin`, the
   crontabs, and *selected* `/etc` parts - `apache2/sites-available`,
   `mysql/mysql.conf.d/zz-lowmem.cnf`, `letsencrypt`, `fail2ban/jail.local`,
   `ssh/sshd_config.d`, `systemd/system/plainsight-backup*`, `restic/`. Don't
   copy the whole of `/etc` over a fresh install.
5. **Databases:** on a brand-new server you can load the whole dump, which
   also brings back the MySQL users and their passwords:
   ```bash
   gunzip -c /root/restore/var/backups/mysql/all-databases.sql.gz | mysql
   ```
6. `a2ensite`, `systemctl restart apache2 mysql`, point DNS at the new IP,
   and check the dashboard's status panel: syncs, backups and email.

If the server is gone and you only need the data, the same commands work on
any machine with restic installed: set `RESTIC_REPOSITORY` to the Pi (or, on
the Pi itself, to the local path `/export/TrainingVideos/pentest_backup`)
and give it the password.

## 7. Browse a backup like a folder

```bash
apt install fuse3      # once
mkdir -p /mnt/restic && restic mount /mnt/restic &
ls /mnt/restic/snapshots/latest/var/www
fusermount -u /mnt/restic
```
