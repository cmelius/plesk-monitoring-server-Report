#!/bin/bash
# =============================================================================
# plesk-server-report.sh
#
# Hourly health & security report for Plesk servers (Linux, Postfix with Dovecot or Courier).
#
# Focus: outgoing spam from compromised mailboxes or hacked websites, CPU/RAM,
# plus brute-force noise, fail2ban, web errors, successful logins, new PHP files
# in upload folders, failed services, OOM kills, crashing programs, DNS blocklists, Plesk backup
# status – and once a day: pending updates, rarely used kernel modules and expiring certificates.
# Mail sent through Roundcube webmail is analysed separately (its SMTP
# connections come from localhost and are invisible in the mail log).
# Web logs are also scanned for attack patterns, probes for sensitive files, traffic
# peaks and ModSecurity hits; once a day the document roots are searched for exposed
# files (.env, .git, dumps, backups) and recently changed PHP files for webshell code,
# .htaccess/.user.ini for settings that run attacker code. Plesk's own log adds failed
# panel logins and failed certificate renewals; devices with an outdated mail password
# are reported before fail2ban bans their connection.
# Successful logins are annotated with country and network operator (local
# GeoIP database, optional alerts for logins from unexpected countries).
# What an attacker leaves behind is watched too: new SSH keys, accounts with a login
# shell, sudo rights, cron jobs and autostart entries, processes started from /tmp or
# deleted binaries, new listening ports. The script only reads – it changes and blocks nothing
# (the one exception: --self-update, run by hand, replaces the script's own installation).
#
# Only log lines written since the previous run are analysed. The resulting
# plain-text report is stored locally and (optionally) uploaded with rclone to
# any storage backend rclone supports (Google Drive, OneDrive, S3, SFTP, ...)
# and/or mailed to an address – ideally a mailbox on this server (REPORT_MAIL_TO).
#
# Run as root from cron, e.g. hourly:
#   5 * * * * root /usr/local/sbin/plesk-server-report.sh
#
# Options:
#   --no-upload       print the report to stdout; nothing is uploaded or mailed
#   --only CHECK,...  run only these checks right now and print the result; nothing
#                     is uploaded and no state is changed (log offsets, known IPs, …)
#   --json            also write the JSON report for this run (as JSON_REPORT=1); with --only,
#                     --no-upload and --summary the JSON is printed instead of the text
#   --list            list the check names for --only
#   --summary         print the summary of the last SUMMARY_HOURS from the stored reports (runs no checks)
#   --show-state      show what the script remembers (known IPs, countries, log positions)
#                     in readable form; changes nothing
#   --state-readme    print the description of the state files (also kept as README.txt
#                     in the state directory)
#   --pseudonymise FILE  print FILE (e.g. a local report) with the mail addresses
#                     pseudonymised as MASK_MAILBOXES=1 would upload it; uploads nothing
#   --decode [PSEUDONYM ...]  with MASK_MAILBOXES=1: the real address of a pseudonym
#                     (mbx-…@domain); without arguments it reads a text from stdin, e.g. an
#                     AI review, and prints it with the real addresses
#   --test-mail       mail the newest report to REPORT_MAIL_TO now and show from the mail
#                     log whether it was delivered; changes nothing
#   --version         print the version
#   --config FILE     use this configuration file (default: plesk-server-report.conf next to
#                     the script if there is one, else /etc/plesk-server-report.conf)
#   --init-config     write a configuration file with every setting and its default, commented
#                     out (next to the script, or /etc/plesk-server-report.conf when the script is
#                     in /usr/local/sbin or a similar system folder); never overwrites one
#   --print-config    print that template, e.g. to compare it with your configuration
#   --self-update     install the latest 1.x release: download, test, show the changes, ask,
#                     then replace this script (only by hand, as root). The previous versions
#                     are kept next to the script (BACKUP_DIR, SCRIPT_RETENTION). --yes: don't ask.
#                     --self-update --rollback [VERSION]: back to the newest kept version (or
#                     the one named); the version replaced is kept as well.
#                     --self-update --major: switch to version 2 (not available in 1.x yet)
#                     --self-update --edge: the development version, the script of the
#                     newest commit on main (only when its tests on GitHub passed; not a release)
#   --help            show this help
#
# Settings: edit the defaults below or – recommended, survives updates –
# override them in the configuration file (plain bash variable syntax):
# plesk-server-report.conf next to the script if it exists, else /etc/plesk-server-report.conf.
# With the file next to the script, the state is kept next to it too (./state), so one folder
# holds everything. --init-config writes a configuration file with every setting.
#
# Layout: settings → helper functions → one function per check (check_<name>) →
# report/upload → main(). The order of the report is defined in main().
#
# Safety: the script runs with low CPU/IO priority, every external command that can hang
# has a time limit (CMD_TIMEOUT, FIND_TIMEOUT), cron runs are stopped after MAX_RUNTIME,
# at most MAX_LOG_MB of each log is read per run, and an aborted or still running
# previous run is reported as an alert instead of being skipped silently.
#
# License: MIT. No warranty – read the code before running it as root.
# =============================================================================

VERSION=1.24.0

set -uo pipefail
export LC_ALL=C
umask 077   # every file the script creates (state, reports, temporary files) is readable by root only
# cron runs with PATH=/usr/bin:/bin – plesk, postqueue, ip etc. live in /usr/sbin
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ---------------------------------------------------------------- defaults
HOST=$(hostname -f 2>/dev/null || hostname)
STATE_DIR=/var/lib/plesk-server-report   # the script's memory between runs (README.txt there); with the configuration next to the script: ./state
REMOTE="reports:server-reports/${HOST}"  # rclone remote:path – empty = local only
RETENTION_DAYS=7                         # delete remote reports older than x days (0 = never)
UPDATE_CHECK=1                           # daily: ask GitHub for the latest release of this script (one HTTPS request; 0 = off)
BACKUP_DIR=""                            # --self-update keeps the previous versions here; empty: next to the script (backup/ in a one-folder installation, else plesk-server-report-backup/)
SCRIPT_RETENTION=5                       # previous versions kept by --self-update (at least 1, for --rollback)
MASK_MAILBOXES=0                         # 1 = uploaded and mailed reports show mail addresses pseudonymised (mbx-4f2a91@example.com); local reports stay complete, decode with --decode
REPORT_MAIL_TO=""                        # mail reports to this address (several: space-separated); "" = no mails. Recommended: a mailbox on this server – the reports never leave it
REPORT_MAIL="alerts summary"             # what is mailed, one or more words (space-separated): alerts = a report with a new alert right away, summary = summary.txt once a day, all = every report
REPORT_MAIL_HOUR=6                       # the summary mail goes out with the first run from this hour on (server time, 0-23)
REPORT_MAIL_FROM=""                      # sender address of the mails (default: plesk-server-report@<host name>)
LOCAL_KEEP_DAYS=7                        # keep local reports x days (0 = never delete; summary.txt needs at least SUMMARY_HOURS)
SUMMARY=1                                # write summary.txt (all reports of the last SUMMARY_HOURS condensed) and upload it
SUMMARY_HOURS=24
JSON_REPORT=0                            # 1 = also write report-<date>-<time>.json next to every text report (same run, machine-readable, for dashboards); the text reports stay exactly the same
# Limits, so that a hanging command or a huge log can't block the script or fill disk/RAM
MAX_RUNTIME=50                # minutes: an unattended (cron) run is stopped after this – keep it below the cron interval (0 = no limit)
CMD_TIMEOUT=120               # seconds per external command (plesk db, fail2ban-client, postqueue, journalctl, apt-get/dnf, rclone)
FIND_TIMEOUT=600              # seconds per file-system scan of the web folders (find, grep)
IMAP_COUNTRY_KEEP_DAYS=30     # forget a mailbox's foreign country after x days without a login from there (0 = never)
KNOWN_MAIL_IP_DAYS=30         # remember IPs with successful mail logins this long – alert when fail2ban bans one of them
KNOWN_LOGIN_IP_DAYS=90        # forget an SSH/Plesk login IP after x days without a login from it (0 = never)
MAX_LOG_MB=200                # read at most x MB of new lines per log file and run, the newest part (0 = no limit)
VHOST_LOGS=/var/www/vhosts/system        # Plesk per-domain log directories
MAIL_LOG=""                   # default: /var/log/maillog or /var/log/mail.log, else the journal
AUTH_LOG=""                   # SSH logins; default: /var/log/auth.log or /var/log/secure, else the journal
PLESK_PANEL_LOG=/var/log/plesk/httpsd_access_log   # access log of the Plesk panel (port 8443) – panel logins
PLESK_ERROR_LOG=/var/log/plesk/panel.log           # Plesk's own log – failed panel logins, failed certificate renewals
ROUNDCUBE_LOG_DIR=""          # default: /var/log/plesk-roundcube (or /usr/share/psa-roundcube/logs)
BACKUP_LOG_DIR=""             # Plesk backup logs (backup-*/backup.log); default: /var/log/plesk/PMM (or /usr/local/psa/PMM/logs, /opt/psa/PMM/logs)

# Alert thresholds – per run (with an hourly cron job: per hour)
WARN_MAILS_PER_SENDER=150     # recipients per envelope sender
WARN_MAILS_PER_SASL=150       # mails submitted per authenticated mailbox
WARN_MAILS_PER_SCRIPT=100     # mails per system user (PHP mail() / sendmail)
WARN_IPS_PER_MAILBOX=4        # distinct client IPs per authenticated mailbox
WARN_FROM_MISMATCH=10         # mails of a mailbox with a foreign sender domain
WARN_DEFERRED=100             # deferred deliveries
WATCH_RECIPIENT_DOMAINS=""    # space-separated recipient domains whose deliveries matter most (e.g. "invoices.example.com"): every deferral or bounce raises an alert
WARN_BLOCKLIST=1              # mails rejected by remote servers mentioning a blocklist, reputation, spam or rate limiting (mails, not retry attempts)
WARN_FORWARD_REJECT=10        # forwarded mails (SRS sender) rejected per run that raise an alert (mails, not retry attempts), 0 = never
WARN_QUEUE=200                # messages in the Postfix queue
WARN_AUTH_FAIL=300            # failed mail logins (SMTP + IMAP/POP3)
WARN_RC_LOCAL=1               # daily: warning when /etc/rc.local runs commands at boot (deprecated); 0 = only the line in the report
WARN_MAILBOX_PCT=95           # daily: mailbox filled to x % of its size limit; 0 = off (full mailboxes rejecting mail are always reported)
WARN_MAILBOX_UNLIMITED_GB=5   # daily: mailbox without size limit larger than x GB (disk, backups); 0 = off
WARN_DSN=1                    # delivery confirmations (DSN "delivered") sent to other servers – spammers request them to verify addresses; 0 = off
WARN_OLD_PASSWORD=3           # failed logins of one mailbox from an IP with earlier successful mail logins (outdated password on a device?); 0 = off
WARN_LOAD_FACTOR=1.5          # 5-min load > CPU cores × factor
WARN_CPU_USER_PCT=80          # %CPU of a single system user (snapshot)
WARN_MEM_AVAIL_PCT=10         # available RAM below x %
WARN_DISK_PCT=85              # filesystem usage above x %
WARN_5XX_PER_DOMAIN=100       # HTTP 5xx responses per domain
WARN_LOGIN_POSTS=300          # POSTs to wp-login.php/xmlrpc.php per domain
WARN_LOGIN_DETAIL=20          # show login-attack details for domains with at least x POSTs
WARN_LOGIN_BRUTE_FAILS=5      # successful wp-login after at least x failures from the same IP
WARN_PHP_FATAL=20             # PHP fatal errors per domain
WARN_REQ_PER_MIN=600          # peak requests per minute for one domain (load spike / L7 flood)
WARN_DISTRIBUTED_IPS=100      # one URL requested by at least this many different IPs (botnet pattern)
WARN_CERT_DAYS=14             # certificate expires in less than x days
WARN_BACKUP_HOURS=26          # latest Plesk backup older than x hours

# Daily SPF/DKIM/DMARC check of all domains with mail service (needs dig)
MAILAUTH_CHECK=1              # 0 = off
# Daily (Plesk): mail forwarding to other providers – is spam deleted before it is forwarded?
# Plesk forwards spam that the filter only marks or moves; the receiving provider (Gmail,
# Microsoft …) blames this server for it. Also shows the SpamAssassin size limit and the DNS
# blocklist for incoming mail. Forwarding without spam filter → warning, else recommendations
FORWARD_CHECK=1               # 0 = off
MAILAUTH_IGNORE_DOMAINS=""    # space-separated domains to skip
# DNS resolver for these checks. A public resolver shows what the world sees; the local
# one (systemd-resolved, Plesk BIND) may answer from local data, e.g. for the server's
# own hostname or for zones that exist in Plesk but are hosted elsewhere. "" = system resolver
BLOCKLIST_RESOLVER=""         # DNS resolver for blocklist lookups (IP and domain blocklists). Empty: 127.0.0.1 if a
                              # resolver answers there (Plesk: BIND), else the system resolver; "system" forces that
MAILAUTH_RESOLVER="1.1.1.1"     # daily DNS checks: mail authentication, server and domain DNS, HTTPS; "" = system resolver
PAR_JOBS=4                    # daily DNS checks (mail authentication, domain DNS): domains checked at the same time, 1 = one after the other
MAILAUTH_SHOW_ALL=0           # 1 = list every domain, 0 = only domains with findings
DKIM_KEY_DIR=/etc/domainkeys  # Plesk DKIM private keys: <dir>/<domain>/<selector>
DKIM_SELECTOR=default         # Plesk signs with selector "default"
MAILNAMES_DIR=/var/qmail/mailnames   # Plesk mailboxes: <dir>/<domain>/<mailbox>

# Daily server DNS / mail TLS checks
SERVER_DNS_CHECK=1            # PTR (reverse DNS) of the server IP, HELO name, IPv6
CHECK_IPV6=auto               # auto = only if the server has a global IPv6 and Postfix uses it; 1 = always; 0 = never
MAIL_TLS_NAME=""              # host name mail clients connect to (default: server host name)
MAIL_TLS_PORTS="25 465 587 993 995"   # ports whose certificate is checked (25/587 via STARTTLS)
# Daily per-domain DNS checks (all Plesk domains)
DOMAIN_DNS_CHECK=1            # A/AAAA still pointing here, CAA vs. Let's Encrypt, broken DNSSEC, domain blocklists
DOMAIN_BLOCKLISTS="dbl.spamhaus.org multi.surbl.org multi.uribl.com"   # queried via the local resolver (public ones are refused)
HTTPS_CHECK=1                 # daily: HSTS header and http→https redirect on domains with a valid certificate (recommendation, no alert)
XMLRPC_CHECK=1                # daily: is xmlrpc.php of the WordPress sites open or blocked (recommendation, no alert)
# Web attack statistics (hourly) and document-root scans (daily)
ATTACK_STATS=1                # SQLi/traversal/RCE/XSS patterns, sensitive-file probes, peaks, ModSecurity
EXPOSED_FILES_CHECK=1         # daily: .env, .git, SQL dumps, backup archives, config copies in document roots
# regex on the full path of findings to ignore; default: SQL schema/upgrade files shipped with software
EXPOSED_FILES_IGNORE='/wp-content/plugins/[^/]+/(sql|schema|install)/|/include/upgrader/streams/|/install(ation)?/schemas/|/doc/[^/]+\.sql$' 
WEBSHELL_CHECK=1              # daily: recently changed PHP files containing typical backdoor code
WEBSHELL_IGNORE=""            # regex on the full path of findings to ignore
WEBSHELL_FIRST_DAYS=7         # first run: scan PHP files changed within this many days
# a finding in a plugin or theme folder: did it come with an install/update of the whole plugin?
# Yes when at least WEBSHELL_UPDATE_PCT % of its files changed within WEBSHELL_UPDATE_MINUTES of it
# – then a milder alert (warning instead of critical); 0 = off
WEBSHELL_UPDATE_PCT=90
WEBSHELL_UPDATE_MINUTES=10
# Access & persistence (hourly): what an attacker leaves behind. Only reads, changes nothing
PERSISTENCE_CHECK=1           # SSH keys, accounts with a login shell, sudo, cron/autostart, suspicious processes, new listening ports
PERSISTENCE_IGNORE=""         # regex on the text of findings to ignore (e.g. a known tool running from /tmp)

DNSBL_LISTS="zen.spamhaus.org bl.spamcop.net psbl.surriel.com"   # Barracuda: see README (answers registered resolvers only)
WEB_IGNORE_DOMAINS=""         # space-separated domains without web alerts (still listed)
IGNORE_FAILED_UNITS=""        # space-separated systemd units (patterns allowed, e.g. "rc-local.service backup-*") without an alert when failed (still listed)
# Crashes (hourly): programs killed by a fatal signal – segfault & co. in the kernel log, plus the
# lines nginx, Apache and PHP-FPM write when a worker dies. Repeated crashes: an attack on a memory bug?
CRASH_LOGS="/var/log/nginx/error.log /var/log/sw-cp-server/error_log /var/log/apache2/error.log /var/log/httpd/error_log /var/log/plesk-php*-fpm/error.log /var/log/php*-fpm.log /var/log/php-fpm/error.log"   # patterns allowed
IGNORE_CRASHES=""             # space-separated programs (nginx, plesk-panel, apache, php-fpm, or the name in the kernel log) without an alert (still listed)
# Daily: kernel modules of rarely used network protocols – any process can load them by opening a
# socket, and their bugs were the way to root more than once. Loaded → warning, loadable → recommendation
RARE_MODULES="sctp dccp tipc rds"   # "" = check off
WARN_NAMED_IPV6=100           # daily: a hint from this many failed IPv6 lookups of BIND per day on, on a server without IPv6 (no alert), 0 = check off
# Daily: databases (MySQL/MariaDB, PostgreSQL) and the Plesk installer reachable from outside – what
# listens on which address, and what the firewall rules in the kernel allow (iptables, whoever set them;
# without any: the Plesk Firewall's rules). A database open to everyone → warning
FIREWALL_CHECK=1              # 0 = off
WARN_INSTALLER_OPEN=1         # Plesk installer (port 8447) allowed from everywhere: 1 = recommendation, 0 = only the line
# Daily: SSH access of the Plesk system users – a full shell instead of chrooted or Forbidden, and a
# keys file the account can change itself (in its web space). Full shell → warning, unless listed here
SSHUSERS_CHECK=1              # 0 = off
ALLOWED_FULL_SHELL_USERS=""   # system users with a full shell on purpose, separated by spaces
# Daily: PHP versions in use, installed and in service plans, with the end of their security support.
# An alert only when a domain newly uses a version without support (also when its version loses it)
PHP_CHECK=1                   # 0 = off
PHP_EOL=""                    # your own dates, win over all others, e.g. "8.6=2030-12-31 8.7=2031-12-31"
PHP_EOL_ONLINE=1              # fetch the dates from php.net once a day (kept in the state folder); 0 = never
# Known legitimate PHP files inside wp-content/uploads (regex on the full path)
UPLOADS_PHP_IGNORE='/uploads/mailchimp-for-wp/debug-log\.php$'
# PHP files up to this size (bytes) that only block a directory listing – no code ("Silence is
# golden") or only header()/http_response_code()/echo/print/exit/die with plain strings – are
# listed apart, without an alert. 0 = every PHP file raises the alert
UPLOADS_PLACEHOLDER_MAX=512

# GeoIP: country + network operator of IPs from a local DB-IP Lite database
# (downloaded and refreshed monthly by the script). Needs mmdblookup:
#   Debian/Ubuntu: apt install mmdb-bin    RHEL-based: dnf install libmaxminddb (EPEL)
GEOIP=1                       # 0 = off
GEOIP_DIR=""                  # default: $STATE_DIR/geoip
ALLOWED_COUNTRIES=""          # e.g. "DE AT CH": alert on successful logins from other countries ("" = no alerts)
GEO_TRUSTED_ORGS=""           # regex of operators exempt from country alerts, e.g. "Microsoft|Google"
MAIL_TRUSTED_LOGINS=""        # "mailbox=IP[/bits] …": known logins (e.g. an application on a rented server) – no country alert for that pair
GEO_DATACENTER_RE='amazon|google|microsoft|oracle|digitalocean|ovh|hetzner|linode|akamai|vultr|contabo|alibaba|tencent|huawei|leaseweb|scaleway|m247|choopa|hostinger|hostwinds|colocrossing|datacamp|cloudflare|ionos|strato|netcup|hosting|server|cloud|data ?cent'
# -----------------------------------------------------------------------------

CONF_ETC=/etc/plesk-server-report.conf
CONF_NAME=plesk-server-report.conf            # the configuration file next to the script
CONF=$CONF_ETC                                # the one in use, set by find_conf
CONF_CLI=""; CONF_LOCAL=0; CONF_FOUND=0; STATE_NOTE=""
STATE_DIR_DEFAULT=/var/lib/plesk-server-report
STATE_MARK=.plesk-server-report-state         # marks STATE_DIR as this script's own folder
SYS_BIN_RE='^(/usr/local/sbin|/usr/local/bin|/usr/sbin|/usr/bin|/sbin|/bin)$'   # no files written next to the script there

# Check names. Hourly checks analyse the log lines since the previous run, daily checks run once
# a day and are cached in $STATE_DIR/daily.txt.
HOURLY_CHECKS="mail webmail system fail2ban web uploads logins panel persistence services backups"
DAILY_CHECKS="updates kmodules named firewall sshusers php certificates https xmlrpc serverdns mailtls domaindns exposed webshell mailauth mailboxes forwarding rclocal"
# The report is ordered by theme, not by check: each theme has the sections of its hourly checks
# (in this order), then one block with the newest results of its daily checks. The alerts at the
# top are grouped the same way. "certrenew" is the part of the panel check about Let's Encrypt.
# A NEW CHECK MUST BE ADDED TO ONE OF THESE LISTS – tests/themes.bats fails otherwise (at run time
# an unlisted check would land under SYSTEM).
THEMES="MAIL ACCESS WEB SYSTEM"
# shellcheck disable=SC2034  # read by name: ${!v} with v=THEME_<theme>
THEME_MAIL="mail webmail serverdns mailtls mailauth mailboxes forwarding"
# shellcheck disable=SC2034
THEME_ACCESS="logins panel fail2ban persistence firewall sshusers"
# shellcheck disable=SC2034
THEME_WEB="web uploads certrenew certificates https xmlrpc domaindns exposed webshell"
# shellcheck disable=SC2034
THEME_SYSTEM="system services backups updates kmodules named php rclocal"

# =============================================================================
# Helper functions
# =============================================================================

# ---------------------------------------------------------------- report output
alert() { ALERTS+=("$*"); ALERT_CHK+=("$CUR_CHECK $ALERT_DAILY"); }   # hourly alert → STATUS line
dalert() {                                        # daily alert, cached with the daily checks
  echo "$*" >>"${PAR_DALERTS:-$DALERTS}"            # (a job of par_map: its own file first)
  [[ -n ${DJSON:-} ]] && jline A "$CUR_CHECK" >>"${PAR_DJSON:-$DJSON}"
  return 0
}
section() { printf '\n== %s ==\n' "$1" >>"$BODY"; }
out() { printf '%s\n' "$*" >>"$BODY"; }
ignored_domain() { [[ " $WEB_IGNORE_DOMAINS " == *" $1 "* ]]; }
join_comma() { local IFS=$'\n' r; r="$*"; [[ -n $r ]] && printf '%s' "${r//$'\n'/, }" || printf 'none'; }   # join_comma A B … → "A, B" ("none" for nothing)
num_gt() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a>b)}'; }
# state files (offsets, scan stamps, known IPs) are only written in normal runs – not with --only,
# --summary, or when the previous run still holds the lock
can_write_state() { (( ! ONLY_MODE && ! SUMMARY_ONLY && ! LOCKED_OUT )); }
# note TEXT – data problem (missing log, shortened log), shown as " i " line below the STATUS line
note() {
  [[ -n ${TMPD:-} ]] || return 0
  grep -qxF -- "$*" "$TMPD/notes" 2>/dev/null && return 0
  printf '%s\n' "$*" >>"$TMPD/notes"
  jrec N "$CUR_CHECK" "$*"
  return 0
}
# ---------------------------------------------------------------- JSON report (JSON_REPORT=1)
# Collected next to the text, never instead of it: the text report is written exactly as without
# JSON_REPORT. The check of each alert is in ALERT_CHK ("check daily", same index as ALERTS).
# Records in $TMPD/json, one per line, fields separated by tabs:
#   N check text                  a note
#   M name value                  a figure
#   S check daily start end       a section: bytes start..end of the report body (assemble_body);
#                                 daily = 1: the text of a daily check
CUR_CHECK=script; ALERT_DAILY=0; ALERT_CHK=()   # the check that is running; alerts and notes outside a check: "script"
json_on() { (( ${JSON_REPORT:-0} )) && [[ -n ${TMPD:-} ]]; }
# jline FIELD… – one record; tabs and line breaks inside a field become spaces
jline() {
  local a=("$@") IFS=$'\t'
  a=("${a[@]//$'\t'/ }"); a=("${a[@]//$'\n'/ }")
  printf '%s\n' "${a[*]}"
}
jrec() { json_on || return 0; jline "$@" >>"$TMPD/json"; }
# metric NAME VALUE – a figure for the JSON report (graphs over time); plain numbers only
metric() { json_on || return 0; [[ $2 =~ ^-?(0|[1-9][0-9]*)([.][0-9]+)?$ ]] && jrec M "$1" "$2"; return 0; }
fsize() { stat -L -c %s "$1" 2>/dev/null || echo 0; }
# T SECONDS COMMAND… – run an external command with a time limit; a timeout becomes an alert
T() {
  local s=$1 rc c; shift
  timeout --foreground -k 10 "$s" "$@"; rc=$?
  if (( rc == 124 || rc == 137 )) && [[ -n ${TMPD:-} ]]; then
    c="$*"; (( ${#c} > 90 )) && c="${c:0:90}…"
    printf 'command timed out after %ss: %s\n' "$s" "$c" >>"$TMPD/timeouts"
  fi
  return $rc
}
timeouts_seen() { if [[ -f ${TMPD:-}/timeouts ]]; then wc -l <"$TMPD/timeouts"; else echo 0; fi; }
# step NAME – remember what the run is doing (shown if the run hangs or is aborted)
step() {
  STEP=$1
  [[ -n ${RUNFILE:-} ]] && can_write_state && printf '%s\t%s\t%s\t%s\n' "$$" "$RUN_START" "$NOW" "$STEP" >"$RUNFILE"
  return 0
}

# ---------------------------------------------------------------- GeoIP
geo_update() {   # download/refresh the DB-IP Lite databases (monthly)
  local kind f m
  mkdir -p "$GEOIP_DIR"
  for kind in country asn; do
    f="$GEOIP_DIR/dbip-$kind-lite.mmdb"
    [[ -s $f && -z $(find "$f" -mtime +35 2>/dev/null) ]] && continue
    for m in "$(date +%Y-%m)" "$(date -d "$(date +%Y-%m-15) -1 month" +%Y-%m)"; do
      # size limits (the real files: a few MB to some 100 MB unpacked), so that a broken or
      # tampered download can't fill the disk; a database that doesn't answer a lookup is not used
      if curl -fsS --max-time 180 --max-filesize 200000000 -o "$f.gz.tmp" "https://download.db-ip.com/free/dbip-$kind-lite-$m.mmdb.gz" 2>/dev/null &&
         gunzip -c "$f.gz.tmp" 2>/dev/null | head -c 500000001 >"$f.tmp" &&
         (( $(stat -c %s "$f.tmp") <= 500000000 )) &&
         mmdblookup --file "$f.tmp" --ip 1.1.1.1 >/dev/null 2>&1; then
        mv "$f.tmp" "$f"; break
      fi
    done
    rm -f "$f.gz.tmp" "$f.tmp"
  done
}
geo_init() {
  GEOIP_DIR=${GEOIP_DIR:-$STATE_DIR/geoip}
  GEO_CC_DB="$GEOIP_DIR/dbip-country-lite.mmdb"; GEO_ASN_DB="$GEOIP_DIR/dbip-asn-lite.mmdb"
  GEO_OK=0; GEO_NOTE=""
  (( GEOIP )) || return 0
  if command -v mmdblookup >/dev/null; then
    geo_update
    if [[ -s $GEO_CC_DB ]]; then GEO_OK=1
    else GEO_NOTE="GeoIP: no database – download from download.db-ip.com failed"; fi
  else
    GEO_NOTE="GeoIP: off – install mmdblookup (Debian/Ubuntu: apt install mmdb-bin)"
  fi
}
declare -gA GEO_CACHE=()
# geo IP – sets GEO_CC, GEO_ORG and GEO_LABEL ("DE, Deutsche Telekom AG" / "US, Amazon.com [datacenter]")
geo() {
  local ip=$1 v cc="" org=""
  # the server itself (webmail and local scripts connect from localhost) – not a foreign IP
  if [[ $ip == 127.* || $ip == ::1 || ( -n ${PUBIP:-} && $ip == "$PUBIP" ) ]]; then
    GEO_CC=""; GEO_ORG=""; GEO_LABEL="this server"; return 0
  fi
  if [[ -n ${GEO_CACHE[$ip]+x} ]]; then v=${GEO_CACHE[$ip]}
  else
    if (( GEO_OK )) && [[ $ip =~ ^[0-9a-fA-F:.]+$ ]]; then
      cc=$(mmdblookup --file "$GEO_CC_DB" --ip "$ip" country iso_code 2>/dev/null | awk -F'"' 'NF>2{print $2; exit}')
      [[ -s $GEO_ASN_DB ]] && org=$(mmdblookup --file "$GEO_ASN_DB" --ip "$ip" autonomous_system_organization 2>/dev/null | awk -F'"' 'NF>2{print $2; exit}')
    fi
    v="$cc|$org"; GEO_CACHE[$ip]=$v
  fi
  GEO_CC=${v%%|*}; GEO_ORG=${v#*|}; GEO_LABEL=""
  (( GEO_OK )) || return 0
  GEO_LABEL=${GEO_CC:-??}
  [[ -n $GEO_ORG ]] && GEO_LABEL+=", ${GEO_ORG:0:40}"
  if [[ -n $GEO_ORG ]] && grep -qiE "$GEO_DATACENTER_RE" <<<"$GEO_ORG"; then GEO_LABEL+=" [datacenter]"; fi
  return 0
}
# geo_foreign – after geo(): true if country alerts are on and the IP is outside ALLOWED_COUNTRIES
geo_foreign() {
  (( GEO_OK )) && [[ -n $ALLOWED_COUNTRIES && -n $GEO_CC ]] || return 1
  [[ " $ALLOWED_COUNTRIES " == *" $GEO_CC "* ]] && return 1
  if [[ -n $GEO_TRUSTED_ORGS && -n $GEO_ORG ]] && grep -qiE "$GEO_TRUSTED_ORGS" <<<"$GEO_ORG"; then return 1; fi
  return 0
}

# ---------------------------------------------------------------- domains, document roots, logs
# Document roots of all domains: "domain<TAB>path" (Plesk DB, fallback /var/www/vhosts/<domain>/httpdocs)
docroots() {
  if [[ -z ${DOCROOTS_CACHE:-} ]]; then
    command -v plesk >/dev/null &&
      DOCROOTS_CACHE=$(T "$CMD_TIMEOUT" plesk db -Ne "SELECT d.name, h.www_root FROM domains d JOIN hosting h ON h.dom_id = d.id" 2>/dev/null)
    if [[ -z $DOCROOTS_CACHE && -n $VHOST_LOGS && -d $VHOST_LOGS ]]; then
      local d
      for d in "$(dirname "$VHOST_LOGS")"/*/httpdocs; do
        [[ -d $d ]] && DOCROOTS_CACHE+="$(basename "$(dirname "$d")")"$'\t'"$d"$'\n'
      done
    fi
  fi
  printf '%s\n' "$DOCROOTS_CACHE" | grep -v '^$'
}
docroot_of() { docroots | awk -F'\t' -v d="$1" '$1 == d {print $2; exit}'; }
# All Plesk sites plus the server host name (cached)
site_domains() {
  [[ -n ${SITE_DOMAINS_CACHE:-} ]] ||
    SITE_DOMAINS_CACHE=$( { command -v plesk >/dev/null && T "$CMD_TIMEOUT" plesk bin site --list 2>/dev/null; echo "$HOST"; } | sort -u)
  printf '%s\n' "$SITE_DOMAINS_CACHE"
}

# sysuser NAME|UID – "name<TAB>home" of a system user (getent passwd), nothing if unknown
sysuser() { getent passwd "$1" 2>/dev/null | awk -F: 'NR == 1 { print $1 "\t" $6 }'; }
# vhost_site HOME – the Plesk subscription a system user's home belongs to: its main domain
# (/var/www/vhosts/<domain>), with "+N more" when more domains, subdomains or aliases with hosting
# live in the same web space; nothing for users outside the vhosts (root, psaadm, mysql, popuser, …)
vhost_site() {
  local root d n
  [[ -n $VHOST_LOGS ]] || return 0
  root=$(dirname "$VHOST_LOGS")
  [[ $1 == "$root"/* ]] || return 0
  d=${1#"$root"/}; d=${d%%/*}
  case $d in ""|system|default|fs|fs-passwd|chroot|.skel) return 0 ;; esac
  n=$(docroots | awk -F'\t' -v p="$root/$d/" -v d="$d" 'index($2, p) == 1 && $1 != d' | wc -l)
  if (( n > 0 )); then echo "$d +$n more"; else echo "$d"; fi
}
# pid_owner PID [NAME] – the owner of a running process, for top's lines (top cuts user names
# after 8 characters, "sweet-e+"): sets PO_NAME to the full user name (NAME if the process is gone)
# and PO_SITE to its subscription (vhost_site); cached per UID
PROC_DIR=/proc
declare -gA PO_CACHE=()
pid_owner() {
  local uid u h
  PO_NAME=${2:-?}; PO_SITE=""
  uid=$(stat -c %u "$PROC_DIR/$1" 2>/dev/null) || return 0
  if [[ -z ${PO_CACHE[$uid]+x} ]]; then
    IFS=$'\t' read -r u h <<<"$(sysuser "$uid")"
    PO_CACHE[$uid]="${u:-$PO_NAME}"$'\t'"$(vhost_site "$h")"
  fi
  IFS=$'\t' read -r PO_NAME PO_SITE <<<"${PO_CACHE[$uid]}"
  return 0
}

# script_of PID COMMAND – which script an interpreter (python3, perl, php, a shell, …) runs: its path, or
# "-m module"; nothing for other programs. Only this one word: the other arguments and inline code
# (-c, -e, -r) may contain passwords. The process chooses its own arguments, so only a plain path counts.
script_of() {
  local a i skip=0 args=() lang=$2
  [[ $lang =~ ^(python|perl|php|ruby|node|bash|dash|sh)[0-9.]*$ ]] || return 0
  lang=${BASH_REMATCH[1]}
  mapfile -d '' -n 20 args < <(T "$CMD_TIMEOUT" head -c 4096 "$PROC_DIR/$1/cmdline" 2>/dev/null)
  for (( i = 1; i < ${#args[@]}; i++ )); do
    a=${args[i]}
    (( skip )) && { skip=0; continue; }
    case $lang:$a in
      python:-m) [[ ${args[i+1]:-} =~ ^[A-Za-z0-9_.]{1,80}$ ]] && printf '%s' "-m ${args[i+1]}"; return 0 ;;
      python:-[WX]|php:-[cdz]|perl:-I|ruby:-[Ir]|node:-r|*sh:-[oO]) skip=1; continue ;;   # the next word belongs to the option
      python:-[!-]*c*|python:-c*|*sh:-[!-]*c*|*sh:-c*|perl:-*[eE]*|ruby:-*e*|node:-[ep]*|node:--eval*|node:--print*|php:-[rBRE]*) return 0 ;;   # inline code
      *:-*) continue ;;
    esac
    [[ $a == */* || $a =~ \.(py|pl|php|rb|js|sh)$ ]] && [[ $a =~ ^[A-Za-z0-9._/+-]+$ ]] || return 0
    (( ${#a} > 80 )) && a="…${a: -79}"
    printf '%s' "$a"; return 0
  done
  return 0
}

# rotated_file FILE INODE – the rotated copy of FILE that still has INODE (renaming keeps the inode):
# FILE.1 (Debian logrotate), FILE.processed (Plesk's mail log, any distribution), FILE-20261106 (dateext, RHEL)
rotated_file() {
  local c
  for c in "$1".* "$1"-*; do
    [[ -f $c && -r $c && $c != *.gz && $c != *.xz && $c != *.bz2 && $c != *.zst ]] || continue
    [[ $(stat -c %i "$c" 2>/dev/null) == "$2" ]] && { printf '%s\n' "$c"; return 0; }
  done
  return 1
}

# Log lines are partly written by attackers (login names, addresses, URLs, user agents).
# log_clean turns tabs into spaces and drops other control characters (terminal escape
# sequences), so a log line can neither shift the tab-separated fields the checks pass
# on nor reach the report as anything but text.
log_clean() { LC_ALL=C tr '\t' ' ' | LC_ALL=C tr -d '\000-\010\013-\037\177'; }

# Print only the lines appended to a log file since the previous run.
# Handles log rotation: the rest of the rotated file is read as well, found by its inode
# whatever it is called now (FILE.1, FILE.processed, FILE-date).
# At most MAX_LOG_MB are read (the newest part); more is reported as a note.
new_lines() { _new_lines "$@" | log_clean; }
_new_lines() {
  local f=$1 key st ino size off=0 oino="" ooff=0 rest=0 rsize rf="" max=$(( MAX_LOG_MB * 1048576 ))
  [[ -r $f ]] || return 0
  key=$(printf '%s' "$f" | md5sum | cut -c1-16)
  st="$STATE_DIR/offsets/$key"
  ino=$(stat -c %i "$f"); size=$(stat -c %s "$f")
  if [[ -f $st ]]; then
    read -r oino ooff _ <"$st"
    if [[ $oino == "$ino" && $ooff -le $size ]]; then
      off=$ooff
    elif rf=$(rotated_file "$f" "$oino"); then
      rsize=$(stat -c %s "$rf"); (( rsize > ooff )) && rest=$(( rsize - ooff ))   # rest of the file before rotation
    fi
  else
    # first run: only the last 20,000 lines to keep it fast
    tail -n 20000 "$f" | head -c "$size"
    can_write_state && echo "$ino $size $f" >"$st"
    return 0
  fi
  if (( max > 0 && rest + size - off > max )); then
    note "log $f: $(( (rest + size - off) / 1048576 )) MB new since the last run – only the newest $MAX_LOG_MB MB analysed (MAX_LOG_MB)"
    if (( size - off >= max )); then rest=0; off=$(( size - max )); else rest=$(( max - (size - off) )); fi
  fi
  (( rest > 0 )) && tail -c "$rest" "$rf"
  tail -c +"$((off + 1))" "$f" | head -c "$((size - off))"
  can_write_state && echo "$ino $size $f" >"$st"
  return 0
}

# ---------------------------------------------------------------- server addresses
detect_pubip() {   # public IPv4 used for outgoing connections → PUBIP
  PUBIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}')
}
is_public_ipv4() {
  [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && ! $1 =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]
}
# IPv6 – only relevant if the server has a global IPv6 and Postfix uses it → PUBIP6 (or empty)
detect_pubip6() {
  local v6proto
  PUBIP6=""
  [[ $CHECK_IPV6 != 0 ]] || return 0
  PUBIP6=$(ip -6 route get 2001:4860:4860::8888 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}')
  # only a real public address counts: not link-local (fe80::/10), ULA (fc00::/7) or loopback,
  # and it must be configured with global scope on an interface
  if [[ -n $PUBIP6 ]]; then
    if [[ ${PUBIP6,,} =~ ^(fe[89ab]|f[cd]|::1$|::$) ]] ||
       ! ip -6 -o addr show scope global 2>/dev/null | grep -qiF -- " ${PUBIP6}/"; then PUBIP6=""; fi
  fi
  v6proto=$(postconf -h inet_protocols 2>/dev/null)
  if [[ $CHECK_IPV6 == auto && ( -z $PUBIP6 || ! $v6proto =~ all|ipv6 ) ]]; then PUBIP6=""; fi
  return 0
}

# ---------------------------------------------------------------- DNS, SPF
DIGQ() { dig +short +time=3 +tries=2 ${MAILAUTH_RESOLVER:+"@$MAILAUTH_RESOLVER"} "$@" 2>/dev/null; }
txt_records() { DIGQ TXT "$1" | sed 's/" "//g; s/"//g'; }          # one TXT record per line
# txt_get NAME – TXT records of NAME (one per line) in TXT_RECS; TXT_FAIL=1 when no answer came
# (timeout, SERVFAIL, REFUSED – after one retry): then "no record" is not known, only "no answer"
txt_get() {
  local o st i
  TXT_RECS=""; TXT_FAIL=1
  for i in 1 2; do
    o=$(dig +noall +comments +answer +time=3 +tries=2 ${MAILAUTH_RESOLVER:+"@$MAILAUTH_RESOLVER"} TXT "$1" 2>/dev/null) || true
    st=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$o" | head -1)
    if [[ $st == NOERROR || $st == NXDOMAIN ]]; then
      TXT_FAIL=0
      TXT_RECS=$(awk '!/^;/ && $4 == "TXT" { for (i = 0; i < 4; i++) sub(/^[^ \t]+[ \t]+/, ""); print }' <<<"$o" | sed 's/" "//g; s/"//g')
      return 0
    fi
  done
  return 0
}
ip2int() { local IFS=. a b c d; read -r a b c d <<<"$1"; echo $(( (a << 24) + (b << 16) + (c << 8) + d )); }
# mail_trusted MAILBOX IP – listed in MAIL_TRUSTED_LOGINS ("mailbox=IP" or "mailbox=NET/BITS", mailbox
# without regard to case): this mailbox is known to log in from there, no country alert for the pair
mail_trusted() {
  local p m n
  [[ -n $MAIL_TRUSTED_LOGINS && -n ${2:-} ]] || return 1
  for p in $MAIL_TRUSTED_LOGINS; do
    [[ $p == *@*=* ]] || continue
    m=${p%%=*}; n=${p#*=}
    [[ ${m,,} == "${1,,}" ]] || continue
    [[ $2 == "$n" ]] && return 0
    [[ $n == */* ]] && in_cidr "$2" "$n" && return 0
  done
  return 1
}
in_cidr() {   # in_cidr IP NET[/BITS] – IPv4 natively, IPv6 via python3
  if [[ $1 == *:* || $2 == *:* ]]; then
    [[ $1 == *:* && $2 == *:* ]] || return 1
    command -v python3 >/dev/null || return 1
    python3 -c 'import ipaddress,sys
try: sys.exit(0 if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2], strict=False) else 1)
except ValueError: sys.exit(1)' "$1" "$2"
    return
  fi
  local net=${2%/*} bits=32 mask
  [[ $2 == */* ]] && bits=${2#*/}
  [[ $net =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && $bits =~ ^[0-9]+$ ]] || return 1
  mask=$(( bits == 0 ? 0 : (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
  (( ($(ip2int "$1") & mask) == ($(ip2int "$net") & mask) ))
}
host_has_ip() {   # host_has_ip HOST IP [BITS] – A for IPv4, AAAA for IPv6
  local a rr=A def=32
  [[ $2 == *:* ]] && { rr=AAAA; def=128; }
  for a in $(DIGQ "$rr" "$1" | grep -E '^[0-9a-fA-F.:]+$'); do in_cidr "$2" "$a/${3:-$def}" && return 0; done
  return 1
}
# spf_eval DOMAIN IP – simplified SPF evaluation (RFC 7208 subset), result in SPF_RES:
#   pass | fail | none | permerror:<reason>; SPF_PLUSALL=1 if the record ends in +all
spf_eval() {
  SPF_LOOKUPS=0; SPF_PLUSALL=0
  _spf "$1" "$2" 0
}
_spf() {
  local d=$1 ip=$2 depth=$3 recs n rec t q m arg bits red="" mxh v6=0
  [[ $ip == *:* ]] && v6=1
  if (( depth > 10 )); then SPF_RES="permerror:loop"; return; fi
  txt_get "$d"
  if (( TXT_FAIL )); then SPF_RES="temperror"; return; fi   # no answer – not "no SPF"
  recs=$(grep -i '^v=spf1' <<<"$TXT_RECS") || true
  n=$(grep -c . <<<"$recs")
  if [[ -z $recs ]]; then SPF_RES=none; (( depth > 0 )) && SPF_RES="permerror:include-without-spf"; return; fi
  if (( n > 1 )); then SPF_RES="permerror:$n-records"; return; fi
  rec=$recs
  for t in $rec; do
    q=+; [[ $t == [-~?+]* ]] && { q=${t:0:1}; t=${t:1}; }
    m=${t%%[:=/]*}; m=${m,,}; arg=""; bits=""
    [[ $t == *:* && $m != ip6 ]] && arg=${t#*:}
    [[ $m == ip6 ]] && arg=${t#ip6:}
    if [[ $m =~ ^(a|mx)$ && $t == */* ]]; then   # a/24 or a:host/24//64 – take the matching family
      local cidrs=${t#*/}; arg=${arg%%/*}
      if (( v6 )); then bits=${cidrs#*/}; [[ $cidrs == */* ]] || bits=""; else bits=${cidrs%%/*}; fi
    fi
    case $m in
      include|a|mx|ptr|exists) SPF_LOOKUPS=$((SPF_LOOKUPS + 1)) ;;
    esac
    if (( SPF_LOOKUPS > 10 )); then SPF_RES="permerror:>10-dns-lookups"; return; fi
    case $m in
      ip4) (( ! v6 )) && [[ $q == + ]] && in_cidr "$ip" "$arg" && { SPF_RES=pass; return; } ;;
      ip6) (( v6 ))   && [[ $q == + ]] && in_cidr "$ip" "$arg" && { SPF_RES=pass; return; } ;;
      a)   [[ $q == + ]] && host_has_ip "${arg:-$d}" "$ip" "$bits" && { SPF_RES=pass; return; } ;;
      mx)  if [[ $q == + ]]; then
             for mxh in $(DIGQ MX "${arg:-$d}" | awk '{print $2}'); do
               host_has_ip "${mxh%.}" "$ip" "$bits" && { SPF_RES=pass; return; }
             done
           fi ;;
      include) _spf "$arg" "$ip" $((depth + 1))
               [[ $SPF_RES == permerror* || $SPF_RES == temperror ]] && return
               [[ $q == + && $SPF_RES == pass ]] && { SPF_RES=pass; return; } ;;
      redirect) red=${t#*=} ;;
      all) if [[ $q == + ]]; then (( depth == 0 )) && SPF_PLUSALL=1; SPF_RES=pass; return; fi
           SPF_RES=fail; return ;;
    esac
  done
  if [[ -n $red ]]; then SPF_LOOKUPS=$((SPF_LOOKUPS + 1)); _spf "$red" "$ip" $((depth + 1)); return; fi
  SPF_RES=fail
}
# Blocklists (Spamhaus, URIBL, …) refuse queries from large shared resolvers – the hosting
# provider's DNS that the system resolver often forwards to. So ask the server's own resolver
# on 127.0.0.1 when one answers there (on Plesk: BIND). bl_lookup NAME → first A record or "".
bl_init() {
  [[ -n ${BL_VIA:-} ]] && return 0
  BL_SERVER=""
  case $BLOCKLIST_RESOLVER in
    system) ;;
    "") command -v dig >/dev/null &&
          dig +time=2 +tries=1 @127.0.0.1 . NS 2>/dev/null | grep -q 'status: NOERROR' && BL_SERVER=127.0.0.1 ;;
    *)  command -v dig >/dev/null && BL_SERVER=$BLOCKLIST_RESOLVER ;;
  esac
  BL_VIA=${BL_SERVER:-system resolver}
}
bl_lookup() {
  bl_init
  if [[ -n $BL_SERVER ]]; then
    dig +short +time=3 +tries=1 @"$BL_SERVER" "$1" A 2>/dev/null | grep -m1 -E '^[0-9]+(\.[0-9]+){3}$'
  else
    getent ahostsv4 "$1" 2>/dev/null | awk 'NR == 1 { print $1 }'
  fi
  return 0
}

dig_status() {   # dig_status NAME TYPE → NOERROR | NXDOMAIN | SERVFAIL | … (via MAILAUTH_RESOLVER)
  dig +time=3 +tries=2 ${MAILAUTH_RESOLVER:+"@$MAILAUTH_RESOLVER"} "$2" "$1" 2>/dev/null |
    sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1
}

# =============================================================================
# Hourly checks (only log lines written since the previous run)
# =============================================================================

# rej_hint KEY [name] – who rejected outgoing mail and how to get the server's IP removed, for the
# keys found in the replies (check_mail). Where the lookup page takes the IP in its address, the
# link carries the server's address (PUBIP), so one click shows the result. Lists and services first; for the big providers whose
# replies carry no removal link, where their sender pages are. Removal is always free.
rej_hint() {
  local n h ip=""
  # only a public address: behind NAT the private one is not what the lists see
  is_public_ipv4 "${PUBIP:-}" && ip=$PUBIP
  case $1 in
    trendmicro) n="Trend Micro ERS"
      h="look the IP up at https://servicecentral.trendmicro.com/en-us/ers/ip-lookup/${ip:+?ip=$ip} – a listing (often the Dial-up User List, DUL, for addresses that look dynamic) is removed there with \"Remove\" (state: static IP, own mail server, PTR); up to 48 h until every receiver sees it" ;;
    spamhaus) n="Spamhaus"
      h="look the IP up at https://check.spamhaus.org/${ip:+results?query=$ip} – it names the list (SBL, XBL, PBL, CSS) and the way to remove it; find the cause first (an infected site, a hijacked mailbox)" ;;
    cloudmark) n="Cloudmark (Proofpoint)"
      h="request a reset at https://csi.cloudmark.com/en/reset${ip:+?ip=$ip} (IP, domain, the exact rejection)" ;;
    proofpoint) n="Proofpoint"
      h="check and request removal at https://www.proofpoint.com/us/ipcheck${ip:+?ip=$ip} (IP, recipient, the exact rejection); follow-up: delist-request@proofpoint.com" ;;
    barracuda) n="Barracuda"
      h="check at https://www.barracudacentral.org/lookups, request removal at https://www.barracudacentral.org/rbl/removal-request (usually done within 12 h)" ;;
    spamcop) n="SpamCop"
      h="SpamCop takes no removal requests – the listing expires about 24 h after the spam reports stop; find out what sent spam" ;;
    ms511) n="Microsoft 365 (5.7.511)"
      h="the delist portal can't help with 5.7.511: forward the whole rejection to delist@microsoft.com (answer within about 48 h)" ;;
    ms365) n="Microsoft 365"
      h="request removal at https://sender.office.com (the IP and one of your addresses, then confirm the mail Microsoft sends)" ;;
    outlook) n="Outlook.com/Hotmail"
      h="request removal at https://sender.office.com; if the block stays, use the form at https://olcsupport.office.com" ;;
    gmx) n="GMX/WEB.DE/IONOS"
      h="the rejection carries a postmaster.gmx.net or postmaster.web.de link with the reason; ask for removal through the postmaster contact form there (needs a static IP, a fitting PTR, no open relay)" ;;
    tonline) n="T-Online"
      h="write to the address named in the rejection (tosa@, tobr@ or toda@rx.t-online.de) with the rejection; T-Online also wants a website with an imprint under the PTR name (https://postmaster.t-online.de)" ;;
    gmail) n="Gmail"
      h="no removal form – Gmail's reputation recovers once the cause stops; check SPF, DKIM and DMARC of the sending domain; Google Postmaster Tools (https://postmaster.google.com) shows the reputation" ;;
    yahoo) n="Yahoo/AOL"
      h="usually temporary (volume or complaints); sender information and support form at https://senders.yahooinc.com" ;;
    apple) n="Apple iCloud"
      h="local policy of Apple, no removal list – check SPF, DKIM and DMARC; postmaster information at https://support.apple.com/en-us/HT204137" ;;
    *) n=$1; h="" ;;
  esac
  if [[ ${2:-} == name ]]; then echo "$n"; else echo "$h"; fi
}

# spf_hint DOMAIN DKIM – the receiver's SPF check of the sender domain failed: that is about the DNS
# record of the domain, not about the reputation of the IP. DOMAIN "-": not named in the reply;
# DKIM 1: the reply says that DKIM did not pass either
spf_hint() {
  local d=$1; [[ $d == - ]] && d="the sender domain"
  echo "Check the SPF record of $d includes this server's IP; if it does and this happened once, it was most likely a temporary DNS error at the receiver – only act if it repeats.$([[ ${2:-} == 1 ]] && echo " DKIM did not pass either: check the DKIM record of the domain too")"
}

# mails_attempts MAILS ATTEMPTS [QUEUE-IDS] [WORD] – "1 mail rejected (16 attempts; queue IDs: 4Ab…)":
# a mail a remote server rejects temporarily is retried for days, each attempt a log line. The queue
# IDs (up to 20) let the summary count a mail retried over several runs once; "+N more" beyond that
mails_attempts() {
  local m=${1:-0} a=${2:-0} q=${3:-} w=${4:-} n ids more="" x
  x="$m mail$( (( m == 1 )) || echo s)${w:+ $w}"
  (( m == 0 )) && { echo 0; return 0; }
  if [[ -n $q ]]; then
    read -ra ids <<<"$q"; n=${#ids[@]}
    (( n > 20 )) && more=" +$(( n - 20 )) more"
    q=$(printf '%s\n' "${ids[@]:0:20}" | paste -sd' ' | sed 's/ /, /g')
  fi
  if (( a > m )) || [[ -n $q ]]; then
    x+=" ($( (( a > m )) && printf '%d attempts' "$a")$( (( a > m )) && [[ -n $q ]] && printf '; ')${q:+queue IDs: $q$more})"
  fi
  echo "$x"
}
check_mail() {   # delivery, senders, mailboxes, login ≠ from, scripts, failed logins, DNS blocklists
  local MAILLOG f last MAILSTATS SENT DEF BOU BL SF DF QUEUE REV BLRES bl r t SAIP n nip who line k c ip ex uid user home
  section "MAIL: delivery & spam filter"
  MAILLOG=""
  for f in ${MAIL_LOG:-/var/log/maillog /var/log/mail.log}; do [[ -r $f ]] && { MAILLOG=$f; break; }; done

  if [[ -n $MAILLOG ]]; then
    new_lines "$MAILLOG" >"$TMP"
  else
    # no log file (no rsyslog): fall back to the journal
    last=$(cat "$STATE_DIR/journal_since" 2>/dev/null || date -d '-1 hour' +%s)
    if command -v journalctl >/dev/null; then
      T "$CMD_TIMEOUT" journalctl --since "@$last" -o short -u postfix\* -u dovecot -u courier\* 2>/dev/null | log_clean |
        if (( MAX_LOG_MB > 0 )); then head -c "$(( MAX_LOG_MB * 1048576 ))"; else cat; fi >"$TMP"
      (( MAX_LOG_MB > 0 && $(stat -c %s "$TMP") >= MAX_LOG_MB * 1048576 )) &&
        note "mail journal: more than $MAX_LOG_MB MB since the last run – only the first $MAX_LOG_MB MB analysed (MAX_LOG_MB)"
    else
      : >"$TMP"
      note "mail: no mail log (/var/log/mail.log, /var/log/maillog) and no journal – mail figures are 0"
    fi
    can_write_state && date +%s >"$STATE_DIR/journal_since"
    MAILLOG="journal"
  fi
  out "Source: $MAILLOG, $(wc -l <"$TMP") new lines"

  MAILSTATS=$(awk -v watch="$WATCH_RECIPIENT_DOMAINS" -v self="$REPORT_MAIL_FROM" -v apo="'" '
    # provider of a delivery: the big mail services by their MX host, others by the MX base domain
    function prov(line,   h, r, n, x) {
      h = ""; if (match(line, /relay=[^[, ]+/)) h = tolower(substr(line, RSTART+6, RLENGTH-6))
      if (h == "" || h == "none") { r = line; if (match(r, /to=<[^>]+>/)) { h = tolower(substr(r, RSTART+4, RLENGTH-5)); sub(/.*@/, "", h) } }
      if (h ~ /(outlook|hotmail)\.(com|de)$|protection\.outlook\.com$/) return "microsoft"
      if (h ~ /(google|googlemail|gmail)\.com$/) return "google"
      if (h ~ /(icloud|me|mac)\.com$/) return "apple icloud"
      if (h ~ /(gmx\.net|gmx\.de|web\.de|ionos\.(de|com)|kundenserver\.de|1and1\.[a-z]+)$/) return "gmx/web.de/ionos"
      if (h ~ /t-online\.de$/) return "t-online"
      if (h ~ /(yahoodns\.net|yahoo\.com|aol\.com)$/) return "yahoo/aol"
      if (h ~ /rzone\.de$|strato\.de$/) return "strato"
      n = split(h, x, "."); return (n >= 2 ? x[n-1] "." x[n] : h)
    }
    function rdom(line,   r) { r = ""; if (match(line, /to=<[^>]+>/)) { r = tolower(substr(line, RSTART+4, RLENGTH-5)); sub(/.*@/, "", r) }; return r }
    function watched(d,   i, n, w) { n = split(watch, w, " "); for (i = 1; i <= n; i++) if (d == tolower(w[i]) || d ~ ("\\." tolower(w[i]) "$")) return tolower(w[i]); return "" }
    function qid(s) { if (match(s, /\]: [0-9A-Za-z]+: /)) return substr(s, RSTART+3, RLENGTH-5); return "" }
    function dom(a) { a=tolower(a); sub(/.*@/, "", a); return a }
    # SPF check failed, from the remote reply (lower case): "spf [example.com] with ip: [192.0.2.1] = did
    # not pass" (Gmail: 5.7.27, with DKIM failed too 5.7.26). 5.7.27 alone is not enough: RFC 7505 uses it
    # for a sender domain that takes no mail. spfdom: the domain named there, "-" if there is none
    function spffail(l) { return (l ~ /spf *\[[^]]*\][^=]*= *did not pass/ || (l ~ /(^|[^0-9.])5\.7\.27([^0-9.]|$)/ && l ~ /spf|gsmtp|google/)) }
    function spfdom(l,   d) { d = ""
      if (match(l, /spf *\[[^]]*\]/)) { d = substr(l, RSTART, RLENGTH - 1); sub(/^spf *\[/, "", d); gsub(/ /, "", d) }
      return (length(d) < 254 && d ~ /^[a-z0-9.-]+\.[a-z0-9-]+$/) ? d : "-" }
    function ipof(s) { if (match(s, /\[[0-9a-fA-F]*[.:][0-9a-fA-F:.]*\]/)) return substr(s, RSTART+1, RLENGTH-2); return "?" }
    # the reports this script mails (REPORT_MAIL_TO) are left out of all mail figures:
    # pickup logs the sender, every later line of that message carries its queue ID
    self != "" && /postfix\/pickup/ && index($0, "from=<" self ">") { q0 = qid($0); if (q0 != "") own[q0] = 1 }
    # … except a failed delivery of such a mail (wrong address, mailbox missing, full): an alert
    self != "" { q0 = qid($0)
      if (q0 != "" && (q0 in own)) {
        if (/ status=(deferred|bounced)/) { ownn++; if (ownx == "") { r = $0; sub(/^.*: to=/, "to=", r); ownx = substr(r, 1, 250) } }
        # Plesk: Postfix logs "status=sent" when it hands the mail to Plesk (relay=plesk_virtual);
        # a missing mailbox is only logged by postfix-local, and the mail is discarded without a bounce
        if (/postfix-local\[[0-9]+\]: [0-9A-Za-z]+: (Unknown user|.*[Qq]uota)/) { ownn++
          if (ownx == "") { r = $0; sub(/^.*postfix-local\[[0-9]+\]: [0-9A-Za-z]+: /, "Plesk: ", r); ownx = substr(r, 1, 250) } }
        next }
      # a mail TO the sender address: a remote server that accepted a report mail and bounced it
      # later (Plesk drops it, as that address has no mailbox) – status line of its delivery
      if (index($0, "to=<" self ">") && / status=/) bnc++ }
    # Successfully authenticated submissions (one line per mail with sasl_username).
    # Note: recent Postfix versions also append sasl_username to FAILED auth warnings.
    /postfix\/.*smtpd.*sasl_username=/ && !/authentication failed/ {
      u=$0; sub(/.*sasl_username=/, "", u); sub(/[ ,].*/, "", u)
      ip=ipof($0); sasl[u]++
      q=qid($0); if (q != "") sq[q]=u
      if (!((u SUBSEP ip) in seen)) { seen[u SUBSEP ip]=1; nip[u]++; ipl[u]=ipl[u] " " ip }
      sic[u SUBSEP ip]++
    }
    # Mails injected locally (PHP mail(), sendmail) – uid = Plesk system user
    /postfix\/pickup.*uid=/ { m=$0; sub(/.*uid=/, "", m); sub(/[ ,].*/, "", m); pick[m]++
                              q=qid($0); if (q != "") pq[q]=1
      # Plesk forwards a mail with an empty sender (a bounce, or spam posing as one) with
      # MAILER-DAEMON@<domain> as the sender – SRS has nothing to rewrite there. Injected by a system
      # user (popuser); a customer account (uid from 1000) is a script on a website
      if (q != "" && m ~ /^[0-9]+$/ && m + 0 < 1000 && index($0, "from=<MAILER-DAEMON@")) nullq[q]=1 }
    # Recipients per envelope sender (all mail, incoming included)
    /postfix\/qmgr.*from=<.*nrcpt=/ {
      f=$0; sub(/.*from=</, "", f); sub(/>.*/, "", f); if (f=="") f="<> (bounce)"
      n=$0; sub(/.*nrcpt=/, "", n); sub(/[^0-9].*/, "", n); rc[f]+=n
      q=qid($0)
      # a sender rewritten with SRS (Plesk forwarding: SRS0=hash=tt=domain=user@this domain) – mail
      # this server forwards, not mail a customer sent
      # (the value: the domain of the original sender, from SRS0=hash=tt=domain=user)
      if (q != "" && f ~ /^SRS[01][=+-]/) { od = f; sub(/^SRS[01][=+-][^=]*=[^=]*=/, "", od); sub(/=.*/, "", od)
        srsq[q] = (od ~ /^[A-Za-z0-9.-]+\.[A-Za-z]+$/) ? tolower(od) : "?" }
      # outgoing only: submitted after a mailbox login or injected by a local script;
      # counted once per message (qmgr logs a message again on every delivery retry)
      if (q != "" && ((q in sq) || (q in pq)) && !(q in oseen)) { oseen[q]=1; orc[f]+=n }
      # sender domain differs from the domain of the authenticated mailbox?
      if (q != "" && (q in sq) && !(q in mdone) && sq[q] ~ /@/ && f ~ /@/ && dom(f) != dom(sq[q])) {
        mdone[q]=1; su=sq[q]; mm[su]++
        if (!((su SUBSEP f) in mms) && mmc[su] < 3) { mms[su SUBSEP f]=1; mmc[su]++; mml[su]=mml[su] " " f }
      }
    }
    # delivery confirmations (DSN NOTIFY=SUCCESS): Postfix creates a new mail to the original sender;
    # sent to another server, they mostly answer spam with a forged sender
    /postfix\/bounce\[/ && / sender delivery status notification: / { c_ = $NF; dsnq[c_] = 1 }
    # a full mailbox here: Plesk rejects with its milter ("4.2.2 Mailbox full"), Dovecot/local delivery
    # logs dsn=4.2.2/5.2.2 or "quota exceeded" – RFC 3463: X.2.2 = mailbox full. Deliveries to other
    # servers (postfix/smtp) are not ours to fix and are left out.
    !/postfix\/smtp\[/ && match($0, /to=<[^>]+>/) && (/[ =]4\.2\.2[ ;,)]|[ =]5\.2\.2[ ;,)]/ || tolower($0) ~ /mailbox (is )?full|over quota|quota exceeded/) && (/milter-reject|status=(deferred|bounced)/) {
      u_ = tolower(substr($0, RSTART+4, RLENGTH-5)); mbf[u_]++ }
    / status=(sent|deferred|bounced)/ && /postfix\/smtp\[/ && (qid($0) in dsnq) && !((qid($0)) in dsnx) {
      dsnx[qid($0)] = 1; dsnn++; if (dsnex == "") dsnex = rdom($0) }
    / status=(sent|deferred|bounced)/ && /postfix\/smtp\[/ {
      p = prov($0); st = ($0 ~ / status=sent/ ? 1 : ($0 ~ / status=deferred/ ? 2 : 3)); pv[p, st]++; pt[p]++
      # deferred counts attempts (one log line each); the distinct mails behind them too
      if (st == 2 && !((p, qid($0)) in dq)) { dq[p, qid($0)] = 1; dm[p]++ }
      w = watched(rdom($0))
      if (w != "") { wv[w, st]++
        if (st > 1 && wx[w] == "") { r = $0; sub(/.* status=(deferred|bounced) \(/, "", r); sub(/\)$/, "", r); wx[w] = substr($0, 1, 15) " " rdom($0) ": " substr(r, 1, 200) } }
    }
    / status=sent/     { sent++ }
    / status=deferred/ { def++ }
    / status=bounced/  { bou++ }
    / status=(deferred|bounced)/ {
      l=tolower($0); sub(/.* status=(deferred|bounced) /, "", l)   # only the remote reply, not the addresses
      # blocklists and reputation, plus the wording of the big providers:
      #   Gmail: "likely unsolicited", "unusual rate" (4.7.28), unauthenticated (5.7.26)
      #   Microsoft: "block list", "rate limited" (4.7.650)
      #   Apple iCloud: "local policy" [CS01]/[HM08], SPF+DKIM failed [HME1], "excessive volume", Proofpoint DNSBL
      #   Yahoo/AOL: [TSS04] "unexpected volume or user complaints"
      #   GMX/web.de: "policy restrictions"; T-Online: "contact tosa@rx.t-online.de"; any DMARC rejection
      # Greylisting ("Greylisted", postgrey) is no rejection: every first mail from an unknown
      # server waits a few minutes, then it is accepted – it matched "listed" before.
      if (l ~ /greylist|graylist|grey-list|gray-list|postgrey/) { }
      else if (l ~ /blacklist|blocklist|block list|blocked|spamhaus|barracuda|spamcop|listed|reputation|poor ip|banned|unsolicited|spam|rate limit|rate-limit|unusual rate|4\.7\.28|5\.7\.26|4\.7\.650|local policy|\[cs0[0-9]\]|\[hm0[0-9]\]|\[hme[0-9]\]|excessive volume|unexpected volume|user complaints|\[ts+[0-9]+\]|dnsbl|policy restrictions|tosa@rx\.t-online|dmarc|spf and dkim/ || spffail(l)) {
        # a forwarded mail (SRS sender): not sent by a customer – counted apart, with an alert only from
        # WARN_FORWARD_REJECT on (forwarded spam still counts against this server IP). Per recipient
        # (the forwarding target; orig_to, if logged, is the forwarding address) and original sender domain
        # Every delivery attempt is a log line: Postfix retries a deferred mail for days, so attempts and
        # mails (distinct queue IDs) are counted apart; the queue IDs go into the report, so the summary
        # can count a mail retried over several runs once
        q_ = qid($0); sd_ = spffail(l) ? spfdom(l) : ""; lb_ = ""   # lb_: label in the example
        if (sd_ != "") lb_ = "SPF check" (sd_ == "-" ? "" : " of " sd_) " failed"
        if (q_ in nullq) lb_ = lb_ (lb_ == "" ? "" : "; ") "forwarded bounce/spam"
        if (lb_ != "") lb_ = " (" lb_ ")"
        if (q_ in srsq) { fwn++; if (!(q_ in fwseen)) { fwseen[q_] = 1; fwm++ }
          t=$0; sub(/.* to=</, "", t); sub(/>.*/, "", t); o="-"
          if ($0 ~ / orig_to=</) { o=$0; sub(/.* orig_to=</, "", o); sub(/>.*/, "", o) }
          k_ = tolower(o) "\t" tolower(t) "\t" srsq[q_]; fwto[k_]++
          if (!((k_ SUBSEP q_) in fwkq)) { fwkq[k_ SUBSEP q_] = 1; fwtm[k_]++; fwtq[k_] = fwtq[k_] (fwtq[k_] == "" ? "" : " ") q_ }
          if (fwx < 2) { d=$0; e=substr($0, 1, 15); sub(/.* to=<[^@>]*@?/, "", d); sub(/>.*/, "", d); r=$0; sub(/.* status=(deferred|bounced) \(/, "", r)
            fex[++fwx]=e " " d lb_ ": " substr(r, 1, 220) }
          if (sd_ != "") fspf[sd_ "\t" (l ~ /dkim *= *did not pass/ ? 1 : 0)]++
          next }
        # example: time, recipient domain and the remote reply (without the delivery details)
        if (blx < 3) { d=$0
          e=substr($0, 1, 15); sub(/.* to=<[^@>]*@?/, "", d); sub(/>.*/, "", d); r=$0; sub(/.* status=(deferred|bounced) \(/, "", r)
          bex[++blx]=e " " d lb_ ": " substr(r, 1, 220) }
        if ((q_ in nullq) && !(q_ in nullx)) { nullx[q_] = 1; nulln++ }
        bl++
        if (q_ == "" || !(q_ in blseen)) { if (q_ != "") { blseen[q_] = 1; blq = blq (blq == "" ? "" : " ") q_ }; blm++ }
        # who rejected: the list or service named in the reply first (its link decides), then the
        # receiving provider – each gets a hint how to get the IP removed (rej_hint in bash)
        if      (l ~ /trendmicro|mail-abuse\.com/)                         rk = "trendmicro"
        else if (l ~ /spamhaus/)                                            rk = "spamhaus"
        else if (l ~ /cloudmark/)                                           rk = "cloudmark"
        else if (l ~ /proofpoint|pphosted/)                                 rk = "proofpoint"
        else if (l ~ /barracuda/)                                           rk = "barracuda"
        else if (l ~ /spamcop/)                                             rk = "spamcop"
        else if (l ~ /5\.7\.511/)                                            rk = "ms511"
        else if (l ~ /sender\.office\.com|banned sending ip|5\.7\.6[0-4][0-9]/) rk = "ms365"
        else if (l ~ /s3150|s3140|olcsupport|outlook\.com|hotmail/)          rk = "outlook"
        else if (l ~ /nemesis|postmaster\.(gmx|web\.de|1und1|ionos)/)        rk = "gmx"
        else if (l ~ /rx\.t-online\.de|t-online/)                            rk = "tonline"
        else if (l ~ /gsmtp|google\.com|4\.7\.28|5\.7\.28/)                  rk = "gmail"
        else if (l ~ /\[ts+[0-9]+\]|yahoo/)                                  rk = "yahoo"
        else if (l ~ /\[cs0[0-9]\]|\[hm0[0-9]\]|\[hme[0-9]\]|icloud|ht204137/)  rk = "apple"
        else rk = ""
        # a failed SPF check gets a hint of its own: it is not about the reputation of the IP
        if (sd_ != "") rspf[sd_ "\t" (l ~ /dkim *= *did not pass/ ? 1 : 0) "\t" (rk == "" ? "-" : rk)]++
        else if (rk != "") rkn[rk]++
      }
    }
    # SpamAssassin skipped a message because it is larger than the scan limit (Plesk: SA_MAX_MAIL_SIZE)
    /spamc\[[0-9]+\]: skipped message, greater than max message size/ {
      sk++; if (match($0, /\([0-9]+ bytes\)/)) skl = substr($0, RSTART+1, RLENGTH-8)
    }
    # SpamAssassin results: rules ending in _BLOCKED (URIBL_BLOCKED, URIBL_DBL_BLOCKED_OPENDNS …) mean
    # a blocklist refused to answer – usually because the DNS resolver is shared and over its free limit
    /spamd: result: / && match($0, / - [A-Z0-9_,]+ scantime=/) {
      sas++; t_ = substr($0, RSTART+3, RLENGTH-13); nb_ = 0
      n_ = split(t_, a_, ","); for (i = 1; i <= n_; i++) if (a_[i] ~ /_BLOCKED/) { sbr[a_[i]]++; nb_ = 1 }
      sab += nb_
    }
    /SASL [A-Z0-9-]+ authentication failed/ {
      sf++; sip[ipof($0)]++
      if (match($0, /sasl_username=[^ ,]+/)) { u_ = tolower(substr($0, RSTART+14, RLENGTH-14)); fu[u_]++; fp[u_ SUBSEP ipof($0)]++ }   # Office@ = office@
    }
    # login names that do not exist (Plesk: authpsa for IMAP/POP3, plesk_saslauthd for SMTP; Dovecot: "unknown user")
    /in mail authorization database/ && index($0, "No such user " apo) { r = $0; sub(".*No such user " apo, "", r); sub(apo ".*", "", r); if (r != "") nu[tolower(r)]++ }
    /auth.*\([^,()]+,[^()]*\): unknown user/ { match($0, /\([^,()]+,/); nu[tolower(substr($0, RSTART+1, RLENGTH-2))]++ }
    # plausibility check: lines of the IMAP/POP3 server vs. login lines recognized (ok or failed)
    /(dovecot|imap-login|pop3-login|imap[ds]|pop3[ds])/ { imapl++ }
    /(imap|pop3)-login: Login: / || /(imap|pop3)[ds](-ssl)?(\[[0-9]+\])?: LOGIN, user=/ { imapok++ }
    # successful IMAP/POP3 logins per mailbox and client IP (country check)
    /(imap|pop3)-login: Login: user=<[^>]+>.*rip=/ {
      u=$0; sub(/.*user=</, "", u); sub(/>.*/, "", u); r=$0; sub(/.*rip=/, "", r); sub(/[, ].*/, "", r); iok[u SUBSEP r]++
      if (match($0, /session=<[^>]+>/)) dses[substr($0, RSTART+9, RLENGTH-10)] = u SUBSEP r
    }
    # how much mail a session read, for the country check ("no mail read" vs. "3.4 MB read"):
    # Courier: "DISCONNECTED|LOGOUT, user=x, ip=[…], headers=N, body=N" (IMAP) or "retr=N, top=N" (POP3)
    /(imap|pop3)[ds](-ssl)?(\[[0-9]+\])?: (DISCONNECTED|LOGOUT|TIMEOUT), user=[^,]+, ip=\[/ {
      u=$0; sub(/.*, user=/, "", u); sub(/,.*/, "", u); r=$0; sub(/.*ip=\[/, "", r); sub(/\].*/, "", r); sub(/^::ffff:/, "", r)
      b = 0
      if (match($0, /headers=[0-9]+/)) b += substr($0, RSTART+8, RLENGTH-8)
      if (match($0, /body=[0-9]+/))    b += substr($0, RSTART+5, RLENGTH-5)
      if (match($0, /retr=[0-9]+/))    b += substr($0, RSTART+5, RLENGTH-5)
      if (match($0, /top=[0-9]+/))     b += substr($0, RSTART+4, RLENGTH-4)
      ird[u SUBSEP r] += b; irs[u SUBSEP r] = 1
    }
    # Dovecot: "imap(x)<pid><session>: Disconnected: … hdr_bytes=N body_bytes=N" / pop3 "retr=n/bytes"
    /(imap|pop3)\([^)]+\)<[0-9]+><[^>]+>: Disconnected/ {
      s_ = $0; sub(/.*\)<[0-9]+></, "", s_); sub(/>.*/, "", s_)
      if (s_ in dses) {
        b = 0
        if (match($0, /hdr_bytes=[0-9]+/))  b += substr($0, RSTART+10, RLENGTH-10)
        if (match($0, /body_bytes=[0-9]+/)) b += substr($0, RSTART+11, RLENGTH-11)
        if (match($0, /retr=[0-9]+\/[0-9]+/)) { x = substr($0, RSTART, RLENGTH); sub(/.*\//, "", x); b += x }
        ird[dses[s_]] += b; irs[dses[s_]] = 1
      }
    }
    /(imap|pop3)[ds](-ssl)?(\[[0-9]+\])?: LOGIN, user=[^,]+, ip=\[/ {
      u=$0; sub(/.*LOGIN, user=/, "", u); sub(/,.*/, "", u); r=$0; sub(/.*ip=\[/, "", r); sub(/\].*/, "", r); sub(/^::ffff:/, "", r)
      iok[u SUBSEP r]++
    }
    # IMAP/POP3 – Dovecot: "imap-login: Disconnected (auth failed, …): user=<x>, …, rip=1.2.3.4"
    /(imap|pop3)-login: .*(auth failed|Authentication failed)/ {
      df++; r=$0; ip_ = ""; if (match(r, /rip=[0-9a-fA-F:.]+/)) { ip_ = substr(r, RSTART+4, RLENGTH-4); dip[ip_]++ }
      if (match($0, /user=<[^>]+>/)) { u_ = tolower(substr($0, RSTART+6, RLENGTH-7)); fu[u_]++; if (ip_ != "") fp[u_ SUBSEP ip_]++ }
    }
    # IMAP/POP3 – Courier (Plesk alternative): one line per failed attempt,
    # "imapd: LOGIN FAILED, user=x, ip=[::ffff:1.2.3.4], port=[…]" (user= is not always logged)
    /(imap|pop3)[ds](-ssl)?(\[[0-9]+\])?: LOGIN FAILED/ {
      df++; r = ""
      if (match($0, /ip=\[[^]]+\]/)) { r=substr($0, RSTART+4, RLENGTH-5); sub(/^::ffff:/, "", r); dip[r]++ }
      if (match($0, /user=[^,]+/)) { u_ = tolower(substr($0, RSTART+5, RLENGTH-5)); fu[u_]++; if (r != "") fp[u_ SUBSEP r]++ }
    }
    END {
      printf "TOT\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", sent, def, bou, bl, sf, df, blm
      printf "BLQ\t%s\n", blq
      printf "IMAPCHK\t%d\t%d\n", imapl, imapok + df
      printf "SKIP\t%d\t%s\n", sk, skl
      rl_ = ""; for (r in sbr) rl_ = rl_ (rl_ == "" ? "" : ", ") r " ×" sbr[r]
      printf "SADNS\t%d\t%d\t%s\n", sas, sab, rl_
      for (p in pt) printf "PROV\t%d\t%d\t%d\t%d\t%s\t%d\n", pt[p], pv[p, 1], pv[p, 2], pv[p, 3], p, dm[p]
      for (k in dq) { split(k, kk, SUBSEP); printf "DEFQ\t%s\t%s\n", kk[1], kk[2] }
      printf "DSNOUT\t%d\t%s\n", dsnn, dsnex
      for (u in mbf) printf "MBFULL\t%d\t%s\n", mbf[u], u
      nw = split(watch, ww, " "); for (i = 1; i <= nw; i++) { w = tolower(ww[i]); printf "WATCH\t%d\t%d\t%d\t%s\t%s\n", wv[w, 1], wv[w, 2], wv[w, 3], w, wx[w] }
      for (k in iok) { split(k, kk, SUBSEP); printf "IMOK\t%d\t%s\t%s\n", iok[k], kk[1], kk[2] }
      for (k in irs) { split(k, kk, SUBSEP); printf "IMRD\t%d\t%s\t%s\n", ird[k], kk[1], kk[2] }
      for (u in sasl) printf "SASL\t%d\t%d\t%s\t%s\n", sasl[u], nip[u], u, ipl[u]
      for (k in sic) { split(k, kk, SUBSEP); printf "SAIP\t%d\t%s\t%s\n", sic[k], kk[1], kk[2] }
      for (m in pick) printf "PICK\t%d\t%s\n", pick[m], m
      for (f in rc)   printf "RCPT\t%d\t%s\n", rc[f], f
      for (f in orc)  printf "ORCP\t%d\t%s\n", orc[f], f
      for (i in sip)  printf "SFIP\t%d\t%s\n", sip[i], i
      for (i in dip)  printf "DFIP\t%d\t%s\n", dip[i], i
      for (u in fu)   printf "FUSR\t%d\t%s\n", fu[u], u
      for (k in fp)   { split(k, kk, SUBSEP); printf "FPAIR\t%d\t%s\t%s\n", fp[k], kk[1], kk[2] }
      for (u in nu)   printf "NOUSR\t%d\t%s\n", nu[u], u
      for (u in mm)   printf "MISM\t%d\t%s\t%s\n", mm[u], u, mml[u]
      for (i=1; i<=blx; i++) printf "BLEX\t%s\n", bex[i]
      printf "FWREJ\t%d\t%d\n", fwm, fwn
      for (k in fwto) printf "FWTO\t%d\t%d\t%s\t%s\n", fwtm[k], fwto[k], fwtq[k], k
      for (i=1; i<=fwx; i++) printf "FWEX\t%s\n", fex[i]
      for (k in rkn) printf "REJBY\t%d\t%s\n", rkn[k], k
      for (k in rspf) printf "REJSPF\t%d\t%s\n", rspf[k], k
      for (k in fspf) printf "FWSPF\t%d\t%s\n", fspf[k], k
      printf "NULLFW\t%d\n", nulln
      if (ownn) printf "OWNF\t%d\t%s\n", ownn, ownx
      else if (bnc) printf "OWNF\t%d\t%s\n", bnc, "a mail to the sender address " self " arrived – probably a later bounce from the receiving server"
    }' "$TMP")

  local BLM BLQ
  read -r _ SENT DEF BOU BL SF DF BLM <<<"$(grep '^TOT' <<<"$MAILSTATS")"
  BLQ=$(grep '^BLQ' <<<"$MAILSTATS" | cut -f2)
  QUEUE=$(T "$CMD_TIMEOUT" postqueue -j 2>/dev/null | wc -l)
  out "Delivered: $SENT | deferred: $DEF | bounced: $BOU | queue: $QUEUE"
  out "Rejections mentioning blocklist/reputation/spam/rate limit: $(mails_attempts "$BLM" "$BL" "$BLQ")"
  metric mail_delivered "$SENT"; metric mail_deferred "$DEF"; metric mail_bounced "$BOU"
  metric mail_queue "$QUEUE"; metric mail_blocklist_rejections "$BLM"; metric mail_blocklist_rejection_attempts "$BL"
  (( DEF > WARN_DEFERRED )) && alert "Mail: $DEF deferred deliveries"
  local rejby="" rk rn
  while IFS=$'\t' read -r _ rn rk; do
    [[ -n $rk ]] && rejby+="${rejby:+, }$(rej_hint "$rk" name)"
  done < <(grep '^REJBY' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr)
  # failed SPF checks: "Gmail (SPF check of example.com)"
  local rspf=() sd sk nullfw
  while IFS=$'\t' read -r _ rn sd sk rk; do
    [[ -n $rk ]] || continue
    n="SPF check$([[ $sd == - ]] || echo " of $sd")"; [[ $rk == - ]] || n="$(rej_hint "$rk" name) ($n)"
    rejby+="${rejby:+, }$n"; rspf+=("$n (${rn}×): $(spf_hint "$sd" "$sk")")
  done < <(grep '^REJSPF' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr -k3)
  (( BLM > 0 && BLM >= WARN_BLOCKLIST )) && alert "Mail: $(mails_attempts "$BLM" "$BL") rejected by remote servers mentioning a blocklist, reputation, spam or rate limit – check the server IP and the examples${rejby:+ (rejected by: $rejby – what to do: see the report)}"
  (( QUEUE > WARN_QUEUE )) && alert "Mail: $QUEUE messages in the queue"
  while IFS=$'\t' read -r _ n ex; do
    [[ -n $n ]] && alert "Mail: the report mail (REPORT_MAIL_TO) could not be delivered ($n×) – check the address: $ex"
  done < <(grep '^OWNF' <<<"$MAILSTATS")
  grep '^BLEX' <<<"$MAILSTATS" | cut -f2- | sed 's/^/  example: /' >>"$BODY"
  nullfw=$(grep '^NULLFW' <<<"$MAILSTATS" | cut -f2)
  if (( ${nullfw:-0} > 0 )); then
    out "  forwarded bounce/spam: $nullfw of these mails had an empty sender (a bounce, or spam posing as one) and was sent on by Plesk with MAILER-DAEMON@<domain> as the sender, usually by a mail forwarding: forwarding to an outside provider (Gmail & co.) passes spam on – the spam filter of the address should act before the mail is forwarded (daily check forwarding)"
  fi
  if grep -qE '^(REJBY|REJSPF)' <<<"$MAILSTATS"; then
    out "  What to do, by who rejected (the IP is ${PUBIP:-unknown}):"
    while IFS=$'\t' read -r _ rn rk; do
      out "    $(rej_hint "$rk" name) (${rn}×): $(rej_hint "$rk")"
    done < <(grep '^REJBY' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr)
    for n in "${rspf[@]}"; do out "    $n"; done
  fi
  # rejections of forwarded mail: not sent by a customer, but forwarded spam still counts against
  # this server's IP – listed per forwarding (address → target, original sender domain)
  local fwn fwa fwl="" fc fa fq fo ft fd fby fwd_redirs=""
  read -r _ fwn fwa <<<"$(grep '^FWREJ' <<<"$MAILSTATS" | tr '\t' ' ')"
  if (( ${fwn:-0} > 0 )); then
    out "Rejections of forwarded mail: $(mails_attempts "$fwn" "$fwa") (forwarding here, sender rewritten with SRS – not sent by a customer, but forwarded spam still counts against this server's IP; check the spam action of the forwarding address, daily check forwarding)"
    # the forwarding address: from orig_to, else from Plesk's forwarding settings (target → address)
    # (a tab-separated read collapses empty fields: "-" stands for "no orig_to"; the queue IDs are never empty)
    if grep -q $'^FWTO\t[0-9]*\t[0-9]*\t[^\t]*\t-\t' <<<"$MAILSTATS" && command -v plesk >/dev/null; then
      fwd_redirs=$(T "$CMD_TIMEOUT" plesk db -Ne "SELECT LOWER(r.address), CONCAT(m.mail_name, '@', d.name) FROM mail m JOIN domains d ON d.id = m.dom_id JOIN mail_redir r ON r.mn_id = m.id WHERE m.mail_group = 'true'" 2>/dev/null)
    fi
    while IFS=$'\t' read -r _ fc fa fq fo ft fd; do
      fby=$fo; [[ $fby == - ]] && fby=""
      [[ -z $fby && -n $fwd_redirs ]] && fby=$(awk -F'\t' -v t="$ft" '$1 == t {printf "%s%s", (n++ ? ", " : ""), $2}' <<<"$fwd_redirs")
      out "  ${fby:-forwarding address unknown} → $ft: $(mails_attempts "$fc" "$fa" "$fq" rejected) (original sender: ${fd:-?})"
      fwl+="${fwl:+; }${fby:+$fby → }$ft ×$fc (original sender: ${fd:-?})"
    done < <(grep '^FWTO' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr -k3,3nr | head -10)
    grep '^FWEX' <<<"$MAILSTATS" | cut -f2- | sed 's/^/  example (forwarded): /' >>"$BODY"
    while IFS=$'\t' read -r _ rn sd sk; do
      [[ -n $sk ]] && out "  SPF check$([[ $sd == - ]] || echo " of $sd") failed (${rn}×): $(spf_hint "$sd" "$sk")"
    done < <(grep '^FWSPF' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr -k3)
    if (( WARN_FORWARD_REJECT > 0 && fwn >= WARN_FORWARD_REJECT )); then
      alert "Mail: $fwn forwarded mail$( (( fwn == 1 )) || echo s) rejected by other providers$( (( fwa > fwn )) && echo " in $fwa attempts") ($fwl) – forwarded spam counts against this server's IP: set the spam filter of the forwarding address to delete spam or move it with a copy kept (plesk-server-report.sh --only forwarding)"
    fi
  fi
  metric mail_forwarded_rejections "${fwn:-0}"; metric mail_forwarded_rejection_attempts "${fwa:-0}"
  # outgoing deliveries per receiving mail server: shows trouble with a big provider whatever its
  # reply says. Grouped by the MX host, not the recipient's domain: a forged sender's domain shows
  # up under the name of its (often unreachable) mail server.
  if grep -q '^PROV' <<<"$MAILSTATS"; then
    out "Outgoing deliveries per receiving mail server (provider or MX host; sent / deferred attempts (mails) / bounced):"
    grep '^PROV' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -10 |
      awk -F'\t' '{printf "  %-22s %5d / %d%s / %d\n", $6, $3, $4, ($4 > 0 ? " (" $7 " mail" ($7 == 1 ? "" : "s") ")" : ""), $5}' >>"$BODY"
  fi
  # the deferred mails (provider, queue ID) for the summary: distinct mails over the day, not attempts
  if (( ! ONLY_MODE )); then
    { [[ -f $STATE_DIR/deferred_mails ]] &&
        awk -F'\t' -v old=$(( $(date +%s) - 2 * 86400 )) '$1 >= old' "$STATE_DIR/deferred_mails"
      grep '^DEFQ' <<<"$MAILSTATS" | awk -F'\t' -v now="$(date +%s)" '{ print now "\t" $2 "\t" $3 }'
      true
    } >"$STATE_DIR/deferred_mails.new" && mv "$STATE_DIR/deferred_mails.new" "$STATE_DIR/deferred_mails"
  fi
  # full mailboxes: mail to them is rejected – the customer often notices only days later
  while IFS=$'\t' read -r _ n k; do
    [[ -n $k ]] || continue
    out "Mailbox full: $k – $n delivery attempt(s) rejected"
    alert "Mail: mailbox $k is full – $n delivery attempt(s) rejected since the last run (senders retry for a few days after 4.2.2, 5.2.2 returns the mail at once). Raise its size limit, or have the customer delete or archive mail"
  done < <(grep '^MBFULL' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr)
  # delivery confirmations to other servers: Postfix offers DSN to everyone by default
  read -r _ n k <<<"$(grep '^DSNOUT' <<<"$MAILSTATS" | tr '\t' ' ')"
  if (( ${n:-0} > 0 )); then
    out "Delivery confirmations (DSN) sent to other servers: $n${k:+ (e.g. to $k)}"
    (( WARN_DSN > 0 && n >= WARN_DSN )) && alert "Mail: $n delivery confirmation(s) (DSN) sent to other servers${k:+, e.g. to $k} – spammers request them to verify addresses, and they go to forged senders. Offer DSN to the server itself only: smtpd_discard_ehlo_keyword_address_maps (see README)"
  fi
  # watched recipient domains (WATCH_RECIPIENT_DOMAINS): every deferral or bounce is an alert
  while IFS=$'\t' read -r _ n c k who ex; do
    [[ -n $who ]] || continue
    out "Watched recipient domain $who: $n sent, $c deferred, $k bounced"
    [[ -n $ex ]] && out "  example (watched): $ex"
    (( c + k > 0 )) && alert "Mail: deliveries to watched domain $who: $c deferred, $k bounced – check the examples (customer process affected?)"
  done < <(grep '^WATCH' <<<"$MAILSTATS")
  read -r _ n c <<<"$(grep '^SKIP' <<<"$MAILSTATS")"
  # current limit: from the log line, else from Plesk's configuration (default 256000 bytes)
  [[ -n ${c:-} ]] || c=$(awk '$1 == "SA_MAX_MAIL_SIZE" {print $2; exit}' /etc/psa/psa.conf /etc/psa/psa.conf.default 2>/dev/null)
  local lim=""
  [[ $c =~ ^[0-9]+$ ]] && lim="limit $(awk -v b="$c" 'BEGIN{printf "%.1f MB", b/1048576}') = $c bytes, Plesk: SA_MAX_MAIL_SIZE in /etc/psa/psa.conf"
  if (( ${n:-0} > 0 )); then
    out "Spam filter: $n mail(s) not scanned – larger than the size limit (${lim:-limit unknown})"
  else
    out "Spam filter: all mails scanned – none above the size limit${lim:+ ($lim)}"
  fi
  # blocklist lookups of SpamAssassin refused (URIBL_BLOCKED …): spam with such links gets through
  read -r _ n c k <<<"$(grep '^SADNS' <<<"$MAILSTATS" | tr '\t' ' ')"
  if (( ${c:-0} > 0 )); then
    out "Spam filter: blocklist lookups refused in $c of $n scanned mail(s) – $k"
    alert "Mail: SpamAssassin's blocklist lookups are refused ($c of $n mails: $k) – the DNS resolver is shared and over the lists' free limit, so links in spam are not checked. Let SpamAssassin ask a local resolver: 'dns_server 127.0.0.1' in a file of its own in the SpamAssassin configuration (Plesk: BIND answers on 127.0.0.1; test: dig @127.0.0.1 test.uribl.com.multi.uribl.com → 127.0.0.14), then restart spamd"
  elif (( ${n:-0} > 0 )); then
    out "Spam filter: blocklist lookups answered ($n mail(s) scanned)"
  fi

  if is_public_ipv4 "$PUBIP"; then
    REV=$(awk -F. '{print $4"."$3"."$2"."$1}' <<<"$PUBIP")
    BLRES=""; bl_init   # here, not inside $( ) – the choice of resolver must stick
    for bl in $DNSBL_LISTS; do
      # the test entry 127.0.0.2 (RFC 5782) must be listed – no answer means the list doesn't
      # answer this server (not registered, rate limited, resolver blocked), not "clean"
      t=$(bl_lookup "2.0.0.127.$bl")
      r=$(bl_lookup "$REV.$bl")
      if [[ $t == 127.255.255.* || $r == 127.255.255.* ]]; then BLRES+=" $bl:query-refused"
      elif [[ -z $t ]]; then BLRES+=" $bl:no-answer"
      elif [[ -z $r ]]; then BLRES+=" $bl:clean"
      else BLRES+=" $bl:LISTED($r)"; alert "Mail: server IP $PUBIP is listed on $bl"
      fi
    done
    out "DNS blocklists for $PUBIP (all queried via $BL_VIA):$BLRES"
  fi

  section "MAIL: senders & logins"
  out "Top senders (total recipients; incoming mail included):"
  grep '^RCPT' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -10 |
    awk -F'\t' '{printf "  %6d  %s\n", $2, $3}' >>"$BODY"
  # alert only on mail sent FROM this server (login or script) – the list above also
  # contains incoming mail, e.g. a shop sending many invoices to a customer's mailbox
  while IFS=$'\t' read -r _ n who; do
    [[ $who == "<> (bounce)" ]] && continue
    (( n > WARN_MAILS_PER_SENDER )) && alert "Mail: $who sent to $n recipients from this server (mailbox login or script)"
  done < <(grep '^ORCP' <<<"$MAILSTATS")

  out ""; out "Authenticated mailboxes (mails, distinct IPs; IPs with country/operator, mails per IP):"
  SAIP=$(grep '^SAIP' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr)
  while IFS=$'\t' read -r _ n nip who _; do
    printf '  %6d  %2d IPs  %s\n' "$n" "$nip" "$who" >>"$BODY"
    line=""; k=0
    while IFS=$'\t' read -r _ c _ ip; do
      k=$((k + 1)); (( k > 5 )) && { line+=", …"; break; }
      geo "$ip"; line+="${line:+, }$ip${GEO_LABEL:+ ($GEO_LABEL)} ×$c"
      mail_trusted "$who" "$ip" && line+=" [trusted]"
    done < <(awk -F'\t' -v u="$who" '$3 == u' <<<"$SAIP")
    [[ -n $line ]] && printf '          %s\n' "$line" >>"$BODY"
  done < <(grep '^SASL' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -10)
  # country alerts: mailbox submitted mails after a login from an unexpected country
  local -A FOREIGN_N=() FOREIGN_W=()
  while IFS=$'\t' read -r _ c who ip; do
    [[ -n $ip ]] || continue
    geo "$ip"
    if geo_foreign && ! mail_trusted "$who" "$ip"; then
      FOREIGN_N[$who]=$(( ${FOREIGN_N[$who]:-0} + c ))
      [[ ${FOREIGN_W[$who]:-} == *"$ip "* ]] || FOREIGN_W[$who]+="$ip ($GEO_LABEL) "
    fi
  done <<<"$SAIP"
  for who in "${!FOREIGN_N[@]}"; do
    alert "Mail: mailbox $who submitted ${FOREIGN_N[$who]} mails after logins from outside $ALLOWED_COUNTRIES: ${FOREIGN_W[$who]% } – password compromised?"
  done
  while IFS=$'\t' read -r _ n nip who _; do
    (( n > WARN_MAILS_PER_SASL )) && alert "Mail: mailbox $who submitted $n mails"
    (( nip > WARN_IPS_PER_MAILBOX )) && alert "Mail: mailbox $who used from $nip different IPs – password compromised?"
  done < <(grep '^SASL' <<<"$MAILSTATS")

  # successful IMAP/POP3 logins: a mailbox read from an unexpected country sends nothing, so the
  # sending checks above don't see it. Every login from outside ALLOWED_COUNTRIES is listed, but
  # the alert comes only once per mailbox and country: someone on holiday triggers one alert, not
  # one per run. State: known_imap_countries ("mailbox CC last-seen-epoch"); a country not seen
  # for IMAP_COUNTRY_KEEP_DAYS is forgotten, so the next trip alerts again. First run: silent.
  out ""; out "IMAP/POP3 logins (logins, mailbox, IP) from outside ALLOWED_COUNTRIES:"
  local -A IMF=() IMU=() IMI=() KC=() RD=()
  local DCL="" imn=0 KNOWNC="$STATE_DIR/known_imap_countries" firstc=0 isnew km kc kt now rd b
  now=$(date +%s)
  # bytes of mail read per mailbox and IP (sessions that ended in this run)
  while IFS=$'\t' read -r _ b who ip; do RD["$who $ip"]=$b; done < <(grep '^IMRD' <<<"$MAILSTATS")
  if [[ -f $KNOWNC ]]; then
    while read -r km kc kt; do
      [[ -n $kc ]] || continue
      kt=${kt:-$now}; [[ $kt =~ ^[0-9]+$ ]] || continue   # only a number may reach (( ))
      (( IMAP_COUNTRY_KEEP_DAYS > 0 && now - kt > IMAP_COUNTRY_KEEP_DAYS * 86400 )) && continue   # expired
      KC["$km $kc"]=$kt
    done <"$KNOWNC"
  else
    firstc=1
  fi
  while IFS=$'\t' read -r _ c who ip; do
    [[ -n $ip ]] || continue
    imn=$((imn + c)); IMU[$who]=1; IMI[$ip]=1
    geo "$ip"
    if geo_foreign; then
      isnew=""
      [[ -n ${KC["$who $GEO_CC"]+x} ]] || { (( firstc )) || mail_trusted "$who" "$ip" || isnew=1; }
      KC["$who $GEO_CC"]=$now
      rd=""
      if [[ -n ${RD["$who $ip"]+x} ]]; then
        b=${RD["$who $ip"]}
        if (( b == 0 )); then rd="no mail read"
        else rd="$(awk -v b="$b" 'BEGIN { if (b >= 1048576) printf "%.1f MB", b/1048576; else printf "%d KB", (b+1023)/1024 }') of mail read"; fi
      fi
      printf '  %6d  %s  from %s (%s)%s%s%s\n' "$c" "$who" "$ip" "$GEO_LABEL" "${rd:+  – $rd}" "${isnew:+  – first login from $GEO_CC}" \
        "$(mail_trusted "$who" "$ip" && echo "  – trusted (MAIL_TRUSTED_LOGINS)")" >>"$BODY"
      [[ -n $isnew && ${IMF[$who]:-} != *"$ip "* ]] && IMF[$who]+="$ip ($GEO_LABEL${rd:+, $rd}) "
    elif [[ $GEO_LABEL == *"[datacenter]"* ]] && ! mail_trusted "$who" "$ip" && ! { [[ -n $GEO_TRUSTED_ORGS ]] && grep -qiE "$GEO_TRUSTED_ORGS" <<<"$GEO_ORG"; }; then
      DCL+="$(printf '  %6d  %s  from %s (%s)  – IMAP/POP3' "$c" "$who" "$ip" "$GEO_LABEL")"$'\n'
    fi
  done < <(grep '^IMOK' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr)
  if can_write_state; then
    for km in "${!KC[@]}"; do printf '%s %s\n' "$km" "${KC[$km]}"; done | sort >"$KNOWNC.new" && mv "$KNOWNC.new" "$KNOWNC"
  fi
  (( firstc )) && out "  (first run: countries listed here are stored as known for these mailboxes, list: $KNOWNC)"
  if (( GEO_OK )) && [[ -n $ALLOWED_COUNTRIES ]]; then
    out "  ($imn logins of ${#IMU[@]} mailboxes from ${#IMI[@]} IPs checked)"
  else
    out "  ($imn logins of ${#IMU[@]} mailboxes – country check off: needs GeoIP and ALLOWED_COUNTRIES)"
  fi
  for who in "${!IMF[@]}"; do
    alert "Mail: mailbox $who logged in via IMAP/POP3 from a new country outside $ALLOWED_COUNTRIES: ${IMF[$who]% } – travelling, or password compromised?"
  done
  # inside the allowed countries, but from a datacenter: mail apps that fetch through their own
  # servers, VPNs – or a stolen password used from a rented server. Listed for information only.
  if (( GEO_OK )) && [[ -n $ALLOWED_COUNTRIES ]]; then
    while IFS=$'\t' read -r _ c who ip; do
      [[ -n $ip ]] || continue
      geo "$ip"; geo_foreign && continue
      [[ $GEO_LABEL == *"[datacenter]"* ]] || continue
      [[ -n $GEO_TRUSTED_ORGS ]] && grep -qiE "$GEO_TRUSTED_ORGS" <<<"$GEO_ORG" && continue
      mail_trusted "$who" "$ip" && continue
      DCL+="$(printf '  %6d  %s  from %s (%s)  – SMTP, mails sent' "$c" "$who" "$ip" "$GEO_LABEL")"$'\n'
    done <<<"$SAIP"
    if [[ -n $DCL ]]; then
      out "Mail logins from datacenters inside ALLOWED_COUNTRIES (info: mail apps fetching through their servers, VPNs – or a password used from a rented server):"
      sort -k2,2 -k1,1nr <<<"${DCL%$'\n'}" | head -10 >>"$BODY"
    fi
  fi
  remember_mail_ips

  out ""; out "Mailboxes sending with a foreign sender domain (login ≠ from):"
  while IFS=$'\t' read -r _ n who ex; do
    printf '  %6d  %s – e.g.%s\n' "$n" "$who" "$ex" >>"$BODY"
    (( n >= WARN_FROM_MISMATCH )) && alert "Mail: mailbox $who sent $n mails with a foreign sender domain – spam?"
  done < <(grep '^MISM' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -10)

  out ""; out "Mails sent by scripts (system user = subscription):"
  while IFS=$'\t' read -r _ n uid; do
    IFS=$'\t' read -r user home <<<"$(sysuser "$uid")"
    printf '  %6d  uid %s  %s  %s\n' "$n" "$uid" "${user:-?}" "${home:-}" >>"$BODY"
    (( n > WARN_MAILS_PER_SCRIPT )) && alert "Mail: scripts of ${user:-uid $uid} ($home) sent $n mails"
  done < <(grep '^PICK' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -10)

  # IMAP/POP3 server active, but none of its login lines recognized → unknown log format, counts would be 0
  read -r _ n c <<<"$(grep '^IMAPCHK' <<<"$MAILSTATS")"
  (( ${n:-0} > 0 && ${c:-0} == 0 )) &&
    note "mail: $n log lines of the IMAP/POP3 server, but no login recognized – log format unknown (supported: Dovecot, Courier), IMAP/POP3 figures are 0"
  section "MAIL: failed logins"
  out "Failed mail logins: SMTP $SF | IMAP/POP3 $DF – top IPs:"
  (( SF + DF > WARN_AUTH_FAIL )) && alert "Mail: $((SF + DF)) failed mail logins (brute force?)"
  metric mail_failed_logins_smtp "$SF"; metric mail_failed_logins_imap "$DF"
  while IFS=$'\t' read -r c ip; do
    geo "$ip"; printf '  %6d  %s%s\n' "$c" "$ip" "${GEO_LABEL:+ ($GEO_LABEL)}" >>"$BODY"
  done < <(grep -E '^(SFIP|DFIP)' <<<"$MAILSTATS" | awk -F'\t' '{a[$3]+=$2} END{for(i in a) print a[i]"\t"i}' | sort -nr | head -5)
  out "Most attacked mailboxes (failed SMTP/IMAP/POP3 logins):"
  # mark login names that don't exist: guessing, or a device of a deleted mailbox
  local -A NOU=()
  while IFS=$'\t' read -r _ n who; do [[ -n $who ]] && NOU[$who]=$n; done < <(grep '^NOUSR' <<<"$MAILSTATS")
  while IFS=$'\t' read -r _ n who; do
    printf '  %6d  %s%s\n' "$n" "$who" "${NOU[$who]+  – no such mailbox}" >>"$BODY"
  done < <(grep '^FUSR' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -5)
  if (( ${#NOU[@]} )); then
    # ${NOU[$who]}, never NOU[$who]: inside (( )) Bash before 5.2 expands the key a second time and
    # would run a $(command) in a login name
    n=0; for who in "${!NOU[@]}"; do n=$(( n + ${NOU[$who]} )); done
    out "  Login names that don't exist: ${#NOU[@]} (${n} attempts) – guessed by attackers, or a device of a deleted mailbox"
  fi
  old_password_check

}

# A customer's device with an outdated password (changed in Plesk, not on the phone/tablet) retries
# again and again from the same IP – until fail2ban bans the IP and with it the whole office or
# home connection. Attackers rarely come from an IP that has logged in successfully before, so
# failed logins of one mailbox from such an IP are reported before the ban (WARN_OLD_PASSWORD).
old_password_check() {
  local KM="$STATE_DIR/known_mail_ips" ip who t n line="" k q
  local -A KW=() KT=()
  (( WARN_OLD_PASSWORD > 0 )) || return 0
  if [[ -r $KM ]]; then
    while read -r ip who t; do
      [[ $t =~ ^[0-9]+$ ]] || continue   # only a number may reach (( ))
      KW[$ip]+=" $who "; (( t > ${KT["$ip $who"]:-0} )) && KT["$ip $who"]=$t
    done <"$KM"
  fi
  while IFS=$'\t' read -r _ _ who ip; do   # successful logins of this run
    ip=${ip#::ffff:}; [[ -n $ip ]] || continue
    [[ ${KW[$ip]:-} == *" $who "* ]] || KW[$ip]+=" $who "; KT["$ip $who"]=$(date +%s)
  done < <(grep -E '^(IMOK|SAIP)' <<<"$MAILSTATS")
  # keep the failed logins from these IPs for a day: when fail2ban bans one of them later, the ban
  # alert names the login that caused it (check_fail2ban)
  local FK="$STATE_DIR/failed_from_known_ips" now
  now=$(date +%s)
  if can_write_state; then
    {
      [[ -r $FK ]] && awk -v min=$(( now - 86400 )) '$4 ~ /^[0-9]+$/ && $4 >= min' "$FK"
      while IFS=$'\t' read -r _ n who ip; do
        ip=${ip#::ffff:}
        [[ -n ${KW[$ip]:-} && $who =~ ^[A-Za-z0-9._@+-]+$ ]] || continue
        echo "$ip $who $n $now $([[ -n ${NOU[$who]+x} ]] && echo 1 || echo 0)"
      done < <(grep '^FPAIR' <<<"$MAILSTATS")
    } | tail -n 2000 >"$FK.new" && mv "$FK.new" "$FK"
  fi
  while IFS=$'\t' read -r _ n who ip; do
    ip=${ip#::ffff:}
    if [[ -z ${KW[$ip]:-} ]] || (( n < WARN_OLD_PASSWORD )); then continue; fi
    geo "$ip"
    if [[ ${KW[$ip]} == *" $who "* ]]; then
      k="this mailbox logged in successfully from there before (last $(date -d "@${KT["$ip $who"]}" '+%Y-%m-%d'))"
    else
      k="other mailboxes logged in successfully from there:$(tr -s ' ' <<<"${KW[$ip]}" | sed 's/ $//' | tr ' ' ',' | sed 's/^,/ /; s/,/, /g')"
    fi
    if [[ -n ${NOU[$who]+x} ]]; then
      k+="; the mailbox doesn't exist (any more)"; q="A device still set up for a deleted mailbox? Remove the account from the device"
    else
      q="A device with an outdated password? Correct it on the device"
    fi
    line+="  $(printf '%6d' "$n")  $who from $ip${GEO_LABEL:+ ($GEO_LABEL)} – $k"$'\n'
    alert "Mail: $n failed logins of $who from $ip${GEO_LABEL:+ ($GEO_LABEL)} – $k. $q before fail2ban bans the IP (and with it the whole connection)"
  done < <(grep '^FPAIR' <<<"$MAILSTATS" | sort -t$'\t' -k2,2nr | head -10)
  if [[ -n $line ]]; then
    out "Failed logins from IPs with earlier successful mail logins (device with an outdated password?):"
    printf '%s' "$line" >>"$BODY"
  fi
  return 0
}

check_webmail() {   # Roundcube: mails sent per mailbox with real client IP, failed webmail logins
  local RC_DIR d WEBMAIL WSIP n nr who nip line k c ip fails WFL
  # Roundcube connects to Postfix/Dovecot from localhost, so the mail log shows neither
  # the real client IP nor (on Plesk) the mailbox. Roundcube's own logs have both:
  #   sendmail: "User <mailbox> [<ip>]; Message <id> for <rcpt>, <rcpt>; 250: ..."
  #   errors:   "Login failed for <mailbox> against localhost from <ip>."
  RC_DIR=$ROUNDCUBE_LOG_DIR
  if [[ -z $RC_DIR ]]; then
    for d in /var/log/plesk-roundcube /usr/share/psa-roundcube/logs; do [[ -d $d ]] && { RC_DIR=$d; break; }; done
  fi
  section "MAIL: webmail (Roundcube)"
  out "Webmail (Roundcube) – mails sent (mails, recipients, IPs):"
  if [[ -n $RC_DIR && -d $RC_DIR ]]; then
    WEBMAIL=$( { new_lines "$RC_DIR/sendmail" | sed 's/^/S /'; new_lines "$RC_DIR/errors" | sed 's/^/E /'; } | awk '
      $1 == "S" && / User [^ ]+ \[[0-9a-fA-F:.]+\]; Message / {
        u=$0; sub(/.* User /, "", u); ip=u; sub(/ .*/, "", u); sub(/^[^[]*\[/, "", ip); sub(/\].*/, "", ip)
        r=$0; sub(/.*; Message [^ ]+ for /, "", r); sub(/; [0-9][0-9][0-9]:.*/, "", r); nr=split(r, x, ",")
        ms[u]++; rcp[u]+=nr; mip[u SUBSEP ip]++
      }
      $1 == "E" && /Login failed for .* from / {
        u=$0; sub(/.*Login failed for /, "", u); sub(/ against .*/, "", u); u=tolower(u)
        ip=$0; sub(/.* from /, "", ip); sub(/ .*/, "", ip); sub(/\.$/, "", ip)
        fl++; fip[ip]++; fu[u]++; fui[u SUBSEP ip]++
      }
      END {
        printf "WTOT\t%d\n", fl
        for (u in ms) printf "WSND\t%d\t%d\t%s\n", ms[u], rcp[u], u
        for (k in mip) { split(k, kk, SUBSEP); printf "WSIP\t%d\t%s\t%s\t%d\n", mip[k], kk[1], kk[2], fui[k] + 0 }
        for (i in fip) printf "WFIP\t%d\t%s\n", fip[i], i
        for (u in fu)  printf "WFUS\t%d\t%s\n", fu[u], u
      }')
    WSIP=$(grep '^WSIP' <<<"$WEBMAIL" | sort -t$'\t' -k2,2nr)
    while IFS=$'\t' read -r _ n nr who; do
      nip=$(awk -F'\t' -v u="$who" '$3 == u' <<<"$WSIP" | grep -c .)
      printf '  %6d  %5d rcpt  %2d IPs  %s\n' "$n" "$nr" "$nip" "$who" >>"$BODY"
      line=""; k=0
      while IFS=$'\t' read -r _ c _ ip _; do
        k=$((k + 1)); (( k > 5 )) && { line+=", …"; break; }
        geo "$ip"; line+="${line:+, }$ip${GEO_LABEL:+ ($GEO_LABEL)} ×$c"
      done < <(awk -F'\t' -v u="$who" '$3 == u' <<<"$WSIP")
      [[ -n $line ]] && printf '          %s\n' "$line" >>"$BODY"
      (( n > WARN_MAILS_PER_SASL )) && alert "Mail: webmail user $who sent $n mails"
      (( nr > WARN_MAILS_PER_SENDER )) && alert "Mail: webmail user $who sent to $nr recipients"
      (( nip > WARN_IPS_PER_MAILBOX )) && alert "Mail: webmail user $who used from $nip different IPs – password compromised?"
    done < <(grep '^WSND' <<<"$WEBMAIL" | sort -t$'\t' -k2,2nr | head -10)
    local -A WFOREIGN=()
    while IFS=$'\t' read -r _ c who ip fails; do
      [[ -n $ip ]] || continue
      geo "$ip"
      geo_foreign && ! mail_trusted "$who" "$ip" && WFOREIGN[$who]+="$ip ($GEO_LABEL) "
      (( fails >= WARN_LOGIN_BRUTE_FAILS )) &&
        alert "Mail: webmail user $who sent $c mails from $ip${GEO_LABEL:+ ($GEO_LABEL)} after $fails failed logins from that IP – password guessed?"
    done <<<"$WSIP"
    for who in "${!WFOREIGN[@]}"; do
      alert "Mail: webmail user $who sent mails from outside $ALLOWED_COUNTRIES: ${WFOREIGN[$who]% } – password compromised?"
    done
    WFL=$(grep '^WTOT' <<<"$WEBMAIL" | cut -f2)
    out "Failed webmail logins: ${WFL:-0} – top IPs:"
    (( ${WFL:-0} > WARN_AUTH_FAIL )) && alert "Mail: ${WFL} failed webmail logins (brute force?)"
    while IFS=$'\t' read -r _ c ip; do
      geo "$ip"; printf '  %6d  %s%s\n' "$c" "$ip" "${GEO_LABEL:+ ($GEO_LABEL)}" >>"$BODY"
    done < <(grep '^WFIP' <<<"$WEBMAIL" | sort -t$'\t' -k2,2nr | head -5)
    out "Most attacked mailboxes (failed webmail logins):"
    grep '^WFUS' <<<"$WEBMAIL" | sort -t$'\t' -k2,2nr | head -5 | awk -F'\t' '{printf "  %6d  %s\n", $2, $3}' >>"$BODY"
  else
    out "  (no Roundcube log directory found)"
    note "webmail: no Roundcube log directory found (ROUNDCUBE_LOG_DIR) – webmail not checked"
  fi
}

check_system() {   # load, CPU per system user, top processes, RAM, filesystems
  local CORES L1 L5 L15 LIMIT pct user pid cmd who scr MEM MT MA MP SWAP mnt p ip
  section "LOAD, CPU, RAM, FILESYSTEMS"
  CORES=$(nproc)
  read -r L1 L5 L15 _ </proc/loadavg
  out "Load: $L1 / $L5 / $L15 (1/5/15 min) on $CORES cores | $(uptime -p)"
  metric load1 "$L1"; metric load5 "$L5"; metric load15 "$L15"; metric cpu_cores "$CORES"
  LIMIT=$(awk -v c="$CORES" -v f="$WARN_LOAD_FACTOR" 'BEGIN{print c*f}')
  num_gt "$L5" "$LIMIT" && alert "CPU: load $L5 above $LIMIT"

  # 3-second snapshot (second top iteration = current values)
  top -b -n 2 -d 3 -w 512 2>/dev/null | awk '/^top -/{n++} n==2' >"$TMP"
  out "$(grep -E '^%?Cpu' "$TMP" | head -1)"
  out ""; out "CPU per system user (snapshot):"
  # per user: the CPU of its processes and one PID, to get the full name and the web space (pid_owner)
  awk 'p && $9 ~ /^[0-9.]+$/ {u[$2]+=$9; if (!($2 in pd)) pd[$2]=$1} /PID +USER/{p=1} END{for(k in u) if (u[k]>=1) printf "%.1f\t%s\t%s\n", u[k], k, pd[k]}' "$TMP" |
    sort -nr | head -8 >"$TMP.u"
  while IFS=$'\t' read -r pct user pid; do
    pid_owner "$pid" "$user"; who="$PO_NAME${PO_SITE:+ ($PO_SITE)}"
    printf '  %6s %%  %s\n' "$pct" "$who" >>"$BODY"
    num_gt "$pct" "$WARN_CPU_USER_PCT" && alert "CPU: user $who is using $pct % CPU"
  done <"$TMP.u"
  out ""; out "Top processes:"
  while IFS=$'\t' read -r pct user cmd pid; do
    scr=$(script_of "$pid" "$cmd")
    pid_owner "$pid" "$user"
    printf '  %5s %%  %-12s %s%s\n' "$pct" "$PO_NAME" "$cmd${scr:+ $scr}" "${PO_SITE:+  ($PO_SITE)}" >>"$BODY"
  done < <(awk '/PID +USER/{p=1; next} p {printf "%s\t%s\t%s\t%s\n", $9, $2, $12, $1}' "$TMP" | head -8)

  MEM=$(free -m | awk '/^Mem:/{printf "%d %d %d", $2, $7, ($7*100)/$2}')
  read -r MT MA MP <<<"$MEM"
  SWAP=$(free -m | awk '/^Swap:/{print $3"/"$2}')
  out ""; out "RAM: $MA of $MT MB available ($MP %) | swap used: $SWAP MB"
  metric mem_total_mb "$MT"; metric mem_avail_mb "$MA"; metric mem_avail_pct "$MP"
  (( MP < WARN_MEM_AVAIL_PCT )) && alert "RAM: only $MP % available"

  # space and inodes: a filesystem with many small files (sessions, mails, caches) can run out
  # of inodes – "no space left on device" – while df still shows free space
  out ""; out "Filesystems (space used, inodes used):"
  local -A INO=()
  local dmax=0 imax=0
  while read -r pct mnt; do INO[$mnt]=${pct%\%}; done < <(df -P -i -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null | awk 'NR>1{print $5, $6}')
  while read -r pct mnt; do
    p=${pct%\%}; ip=${INO[$mnt]:-}
    [[ $ip =~ ^[0-9]+$ ]] || ip=""                    # "-" on filesystems without a fixed number of inodes
    printf '  %4s  %s%s\n' "$pct" "$mnt" "${ip:+  (inodes $ip%)}" >>"$BODY"
    [[ $p =~ ^[0-9]+$ ]] && (( p > dmax )) && dmax=$p
    [[ -n $ip ]] && (( ip > imax )) && imax=$ip
    (( p > WARN_DISK_PCT )) && alert "Disk: $mnt is $pct full"
    [[ -n $ip ]] && (( ip > WARN_DISK_PCT )) && alert "Disk: $mnt has used $ip% of its inodes (too many small files) – no new files can be created when they run out"
  done < <(df -P -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null | awk 'NR>1{print $5, $6}')
  metric disk_max_pct "$dmax"; metric inodes_max_pct "$imax"
}

# known_mail_ips ("IP mailbox last-seen-epoch"): client IPs of successful IMAP/POP3 and SMTP
# logins. check_fail2ban warns when a jail bans one of them – usually a customer's device with
# an outdated password, which retries until its whole connection is banned. Once banned, its
# attempts no longer reach the server, so the failed-login figures don't show it any more.
remember_mail_ips() {
  local f="$STATE_DIR/known_mail_ips" now tag who ip t
  local -A M=()
  can_write_state || return 0
  now=$(date +%s)
  if [[ -f $f ]]; then
    while read -r ip who t; do
      [[ $t =~ ^[0-9]+$ ]] || continue   # only a number may reach (( ))
      (( KNOWN_MAIL_IP_DAYS > 0 && now - t > KNOWN_MAIL_IP_DAYS * 86400 )) && continue
      M["$ip $who"]=$t
    done <"$f"
  elif [[ -n ${MAILLOG:-} ]]; then
    # first run: learn from the rotated mail logs too, so a customer banned before the
    # update is recognized (the current run only sees logins since the previous run)
    while read -r ip who; do M["$ip $who"]=$now; done < <(
      for t in "$MAILLOG"*; do [[ -f $t && -r $t ]] && T "$CMD_TIMEOUT" zcat -f -- "$t" 2>/dev/null; done | awk '
        /(imap|pop3)-login: Login: user=<[^>]+>.*rip=/ {
          u=$0; sub(/.*user=</, "", u); sub(/>.*/, "", u); r=$0; sub(/.*rip=/, "", r); sub(/[, ].*/, "", r); k[r " " u]=1 }
        /(imap|pop3)[ds](-ssl)?(\[[0-9]+\])?: LOGIN, user=[^,]+, ip=\[/ {
          u=$0; sub(/.*LOGIN, user=/, "", u); sub(/,.*/, "", u); r=$0; sub(/.*ip=\[/, "", r); sub(/\].*/, "", r); sub(/^::ffff:/, "", r); k[r " " u]=1 }
        /postfix\/.*smtpd.*sasl_username=/ && !/authentication failed/ && match($0, /client=[^ ,]*\[[0-9a-fA-F:.]+\]/) {
          r=substr($0, RSTART, RLENGTH); sub(/.*\[/, "", r); sub(/\]$/, "", r); sub(/^::ffff:/, "", r); u=$0; sub(/.*sasl_username=/, "", u); sub(/[ ,].*/, "", u); k[r " " u]=1 }
        END { for (x in k) print x }' | grep -vE '^(127\.0\.0\.1|::1) ')
  fi
  while IFS=$'\t' read -r tag _ who ip; do
    [[ $tag == IMOK || $tag == SAIP ]] || continue
    ip=${ip#::ffff:}
    [[ -n $ip && -n $who && $ip != 127.0.0.1 && $ip != ::1 ]] || continue
    M["$ip $who"]=$now
  done < <(grep -E '^(IMOK|SAIP)' <<<"$MAILSTATS")
  for t in "${!M[@]}"; do printf '%s %s\n' "$t" "${M[$t]}"; done | sort >"$f.new" && mv "$f.new" "$f"
}

check_fail2ban() {
  local JAILS j s cb tb cf ip k who t ban="" KM="$STATE_DIR/known_mail_ips" KL="$STATE_DIR/known_login_ips"
  local FK="$STATE_DIR/failed_from_known_ips" n nu fl hint
  local -A MW=() ML=() FW=() FN=()
  section "FAIL2BAN"
  if command -v fail2ban-client >/dev/null; then
    # IPs with earlier successful logins: mail clients (mailbox, last seen) and SSH/panel
    if [[ -r $KM ]]; then
      while read -r ip who t; do
        [[ $t =~ ^[0-9]+$ ]] || continue   # only a number may reach (( ))
        MW[$ip]+="$who, "; (( t > ${ML[$ip]:-0} )) && ML[$ip]=$t
      done <"$KM"
    fi
    # failed logins from these IPs in the last day (old_password_check): the login behind a ban
    if [[ -r $FK ]]; then
      while read -r ip who n nu; do
        [[ $n =~ ^[0-9]+$ ]] || continue
        FN["$ip $who"]=$(( ${FN["$ip $who"]:-0} + n ))
        [[ $nu == 1 ]] && FN["$ip $who nu"]=1
        [[ " ${FW[$ip]:-} " == *" $who "* ]] || FW[$ip]+=" $who"
      done < <(awk '{print $1, $2, $3, $5}' "$FK")
    fi
    local st nto
    nto=$(timeouts_seen)
    st=$(T "$CMD_TIMEOUT" fail2ban-client status 2>/dev/null)
    if [[ $st != *"Jail list:"* ]]; then
      out "fail2ban is installed, but its server doesn't answer (fail2ban-client status)"
      # a time limit hit is reported as such (timeout_alerts) – no second alert for it
      [[ $(timeouts_seen) == "$nto" ]] && alert "fail2ban is not running – nothing bans password guessing right now. Start it: systemctl start fail2ban (why it stopped: journalctl -u fail2ban)"
      return 0
    fi
    JAILS=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<<"$st" | tr -d ' ' | tr ',' ' ')
    local nj=0 shown=0
    for j in $JAILS; do
      nj=$(( nj + 1 ))
      s=$(T "$CMD_TIMEOUT" fail2ban-client status "$j" 2>/dev/null)
      cb=$(sed -n 's/.*Currently banned:[[:space:]]*//p' <<<"$s")
      tb=$(sed -n 's/.*Total banned:[[:space:]]*//p' <<<"$s")
      cf=$(sed -n 's/.*Currently failed:[[:space:]]*//p' <<<"$s")
      if [[ ${cb:-0} -gt 0 || ${cf:-0} -gt 0 ]]; then
        printf '  %-28s banned: %3s (total %s), currently failed: %s\n' "$j" "$cb" "$tb" "$cf" >>"$BODY"
        shown=$(( shown + 1 ))
      fi
      # banned IPs that logged in successfully before – a device with an outdated password?
      local -a banned=()
      read -ra banned <<<"$(sed -n 's/.*Banned IP list:[[:space:]]*//p' <<<"$s")"
      for ip in "${banned[@]}"; do
        k=""
        [[ -n ${MW[$ip]:-} ]] && k="mail logins of ${MW[$ip]%, } (last $(date -d "@${ML[$ip]}" '+%Y-%m-%d'))"
        known_login_ip "$ip" "$KL" && k="${k:+$k; }SSH/Plesk logins"
        [[ -n $k ]] || continue
        geo "$ip"
        # which login failed from there – usually one device names the cause
        fl=""; hint="a device with an outdated password?"
        if [[ -n ${FW[$ip]:-} ]]; then
          local nall=0 nnu=0
          for who in ${FW[$ip]}; do
            fl+="${fl:+, }$who ×${FN["$ip $who"]}"
            nall=$(( nall + 1 ))
            [[ -n ${FN["$ip $who nu"]:-} ]] && { fl+=" (no such mailbox)"; nnu=$(( nnu + 1 )); }
          done
          (( nnu == nall )) && hint="a device still set up for a mailbox that doesn't exist (any more)? Remove that account from the device."
          fl="; failed logins from there: $fl"
        fi
        ban+="    $j: $ip${GEO_LABEL:+ ($GEO_LABEL)} – earlier successful $k$fl"$'\n'
        alert "fail2ban: jail $j bans $ip${GEO_LABEL:+ ($GEO_LABEL)}, which had successful logins before ($k)$fl – $hint Unban: fail2ban-client set $j unbanip $ip"
      done
    done
    if (( nj == 0 )); then
      out "  fail2ban runs, but no jail is active"
      alert "fail2ban runs without any active jail – nothing is banned (Plesk: Tools & Settings → IP Address Banning → Jails)"
    elif (( shown == 0 )); then
      out "  $nj jail(s) active, none with bans or failed logins right now: $JAILS"
    else
      out "  (jails without bans/failures hidden)"
    fi
    if [[ -n $ban ]]; then
      out "  Banned IPs with earlier successful logins (customer or own device with an outdated password?):"
      printf '%s' "$ban" >>"$BODY"
    fi
  else
    out "fail2ban not installed"
    alert "fail2ban is not installed – nothing bans password guessing on mail, SSH and the panel (Plesk: Tools & Settings → IP Address Banning, or install fail2ban)"
  fi
}

check_web() {   # requests, 5xx, WordPress logins, PHP errors, attack patterns, peaks, ModSecurity
  local dir dom lf n e5 lp top wl ws xr xb nl lt succ brute sline tok sip xnote ex
  local sq sq2 tr tr2 rc rc2 xs xs2 sf sf2 sfl pk pkm dp dn root f h b
  section "WEB (since last run)"
  if [[ -z $VHOST_LOGS || ! -d $VHOST_LOGS ]]; then
    out "  skipped – log directory not found"
    note "web: log directory VHOST_LOGS=\"$VHOST_LOGS\" not found – web figures are 0"
    return 0
  fi
  : >"$TMP"; : >"$TMP.php"; : >"$TMP.att"; : >"$TMP.modsec"; : >"$TMP.scan"
  for dir in "$VHOST_LOGS"/*/logs; do
    [[ -d $dir ]] || continue
    dom=$(basename "$(dirname "$dir")")
    for lf in "$dir/access_ssl_log" "$dir/access_log"; do
      new_lines "$lf"
    done | awk -v d="$dom" '
      { n++; ip[$1]++ }
      $9 ~ /^5[0-9][0-9]$/ { e5++ }
      # WordPress logins: a successful wp-login.php POST answers 302 (redirect to
      # wp-admin), a failed one 200. Requests with ?action= (lost password, ...) are ignored.
      # 401/403: refused by the web server before WordPress runs (password protection with .htaccess,
      # an IP block) – the bots send their POSTs anyway; they never reach WordPress
      $6 == "\"POST" && $7 ~ /wp-login\.php/ {
        lp++; wl++; lip[$1]++; if ($9 == 401 || $9 == 403) wb++
        if ($7 !~ /action=/) { if ($9 == 302) ws[$1]++; else if ($9 == 200) wf[$1]++ }
      }
      $6 == "\"POST" && $7 ~ /xmlrpc\.php/ { lp++; xr++; lip[$1]++; if ($9 ~ /^40[0-9]$/) xb++ }
      # ---- attack patterns, sensitive-file probes, traffic peaks, distributed requests
      as {
        u=tolower($7); ok=($9 == 200)
        pm[substr($4, 2, 17)]++                                   # requests per minute
        path=$7; sub(/\?.*/, "", path)
        if (path !~ /\.(css|js|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map)$/ && !((path SUBSEP $1) in pseen)) { pseen[path SUBSEP $1]=1; pn[path]++ }
        if (u ~ /union(\+|%20| |\/\*\*\/)+(all(\+|%20| )+)?select|information_schema|(sleep|benchmark)(\(|%28)|%27(\+|%20)*(or|and)(\+|%20)|select(\+|%20)+.*(\+|%20)from(\+|%20)/) { sq++; if (ok) sq2++ }
        else if (u ~ /\.\.\/|\.\.%2f|%2e%2e|\/etc\/passwd|php:\/\/|file:\/\/|\/proc\/self/) { tr++; if (ok) tr2++ }
        else if (u ~ /\$\{jndi|\/bin\/(ba)?sh|(cmd|exec|command)=|system(\(|%28)|shell_exec|passthru|eval(\(|%28)|wget(\+|%20)|curl(\+|%20)|;id;|%3bid%3b/) { rc++; if (ok) rc2++ }
        else if (u ~ /<script|%3cscript|javascript:|onerror(=|%3d)|onload(=|%3d)|alert(\(|%28)/) { xs++; if (ok) xs2++ }
        lp_=tolower(path)
        if (lp_ ~ /\/\.env(\.|$)|\/\.git\/|\/\.svn\/|\/\.hg\/|\.sql(\.gz|\.zip|\.bz2)?$|\/(backup|backups|dump|db|database|site|www|httpdocs|wordpress)[^\/]*\.(zip|tar|tgz|tar\.gz|gz|7z|rar)$|wp-config\.php[._~-]|\.(bak|old|orig|save|swp)$|\/\.htpasswd$|\/\.aws\/|\/\.ssh\/|id_rsa|\/\.ds_store$|\/phpinfo\.php$|\/info\.php$|\/adminer[^\/]*\.php$|\/\.vscode\/|\/\.idea\//) {
          sf++; if (ok && $10 + 0 > 0) { sf2++; if (!(path in sfp) && sfn < 5) { sfp[path]=1; sfn++; sfl=sfl " " path } } }
      }
      END { if (as && n) {
              pk=0; pkm="-"; for (m in pm) if (pm[m] > pk) { pk=pm[m]; pkm=m }
              dp="-"; dn=0; for (x in pn) if (pn[x] > dn) { dn=pn[x]; dp=x }
              if (sfl == "") sfl="-"
              printf "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%d\t%s\t%s\t%d\n", d, sq, sq2, tr, tr2, rc, rc2, xs, xs2, sf, sf2, sfl, pk, pkm, dp, dn >> attf
            }
            if (n) { top=""; m=0; for (i in ip) if (ip[i]>m) { m=ip[i]; top=i }
                     nl=0; lt="-"; lm=0; for (i in lip) { nl++; if (lip[i]>lm) { lm=lip[i]; lt=i } }
                     succ=""; nsucc=0; brute=""
                     for (i in ws) { nsucc+=ws[i]; succ=succ " " i "=" (wf[i]+0)
                                     if (wf[i] >= bf) brute=brute " " i }
                     if (succ == "") succ="-"; if (brute == "") brute="-"
                     printf "%d\t%d\t%d\t%s\t%s (%d)\t%d\t%d\t%d\t%d\t%d\t%s (%d)\t%s\t%s\t%d\n",
                            n, e5+0, lp+0, d, top, m, wl+0, nsucc, xr+0, xb+0, nl, lt, lm, succ, brute, wb+0 } }' \
      bf="$WARN_LOGIN_BRUTE_FAILS" as="$ATTACK_STATS" attf="$TMP.att" >>"$TMP"
    new_lines "$dir/error_log" | awk -v d="$dom" -v msf="$TMP.modsec" -v scf="$TMP.scan" '
      # A scanner that requests a theme, plugin or wp-admin file directly runs it without WordPress:
      # "Call to undefined function <WordPress core function>()" / undefined constant ABSPATH. Not an
      # error of the site – counted separately, not towards WARN_PHP_FATAL.
      /PHP Fatal error/ && (/Call to undefined function (add_action|add_filter|add_shortcode|apply_filters|do_action|get_header|get_footer|get_sidebar|get_template_part|get_locale|load_textdomain|load_theme_textdomain|load_plugin_textdomain|language_attributes|get_bloginfo|bloginfo|wp_head|wp_footer|wp_die|is_admin|get_option|plugin_dir_path|plugin_dir_url|plugins_url|register_activation_hook|get_template_directory|get_template_directory_uri|get_stylesheet_directory|wp_enqueue_script|wp_enqueue_style|esc_html|esc_attr|esc_html__|esc_html_e|__|_e)\(\)/ || /Undefined constant "?ABSPATH/) { ns++; next }
      /PHP Fatal error/ { n++; if (ex == "") { ex=$0; sub(/.*PHP Fatal error: */, "", ex); ex=substr(ex, 1, 160) } }
      /ModSecurity: / {
        if (/Access denied/) mb++; else mw++
        id="?"; if (match($0, /\[id "[0-9]+"\]/)) id=substr($0, RSTART+5, RLENGTH-7)
        msg="";  if (match($0, /\[msg "[^"]*"\]/)) msg=substr($0, RSTART+6, RLENGTH-8)
        r[id]++; rm[id]=substr(msg, 1, 70)
      }
      END { if (n) printf "%d\t%s\t%s\n", n, d, ex
            if (ns) printf "%d\t%s\n", ns, d >> scf
            if (mb + mw) { top=""; for (k=0; k<3; k++) { b=""; c=0; for (i in r) if (r[i] > c) { c=r[i]; b=i }
                                                       if (b == "") break; top=top (top==""?"":"; ") b " " rm[b] " ×" c; delete r[b] }
                           printf "%d\t%d\t%s\t%s\n", mb+mw, mb, d, top >> msf } }' >>"$TMP.php"
  done
  out "requests | 5xx | login POSTs | domain | busiest IP"
  if json_on; then
    local wreq t5 tl
    read -r wreq t5 tl < <(awk -F'\t' '{ r += $1; e += $2; l += $3 } END { print r + 0, e + 0, l + 0 }' "$TMP")
    metric web_requests "$wreq"; metric web_5xx "$t5"; metric web_login_posts "$tl"
  fi
  sort -t$'\t' -k1,1nr "$TMP" | head -10 | awk -F'\t' '{printf "  %7d %5d %6d  %s  %s\n", $1, $2, $3, $4, $5}' >>"$BODY"
  # login attempts that reached WordPress: without those the web server refused (401/403, 4xx for xmlrpc.php)
  while IFS=$'\t' read -r n e5 lp dom _ _ _ _ xb _ _ _ _ wb; do
    ignored_domain "$dom" && continue
    (( e5 > WARN_5XX_PER_DOMAIN )) && alert "Web: $dom returned $e5 server errors (5xx)"
    (( lp - ${wb:-0} - ${xb:-0} > WARN_LOGIN_POSTS )) && alert "Web: $dom received $(( lp - ${wb:-0} - ${xb:-0} )) login attempts (wp-login/xmlrpc)"
  done <"$TMP"

  out ""; out "WordPress login attacks (domains with at least $WARN_LOGIN_DETAIL login POSTs):"
  while IFS=$'\t' read -r n e5 lp dom top wl ws xr xb nl lt succ brute wb; do
    sline=""
    if [[ $succ != - ]]; then
      for tok in $succ; do
        sip=${tok%=*}; geo "$sip"
        sline+="${sline:+, }$sip${GEO_LABEL:+ ($GEO_LABEL)}, ${tok##*=} failures before"
        if geo_foreign && ! ignored_domain "$dom"; then
          alert "Web: $dom – successful WordPress login from $sip ($GEO_LABEL), outside $ALLOWED_COUNTRIES"
        fi
      done
    fi
    if [[ $brute != - ]] && ! ignored_domain "$dom"; then
      alert "Web: $dom – successful WordPress login from$brute after repeated failures – brute force succeeded? Check the users of this site"
    fi
    (( lp >= WARN_LOGIN_DETAIL )) || continue
    xnote=""; (( xr > 0 && xb == 0 )) && xnote=" – xmlrpc.php is NOT blocked"
    (( lp > 0 && ${wb:-0} + xb == lp )) && xnote+=" – all refused by the web server, none reached WordPress"
    printf '  %s: %d POSTs from %d IPs (busiest %s)\n    wp-login.php: %d, blocked (401/403): %d, successful (302): %d | xmlrpc.php: %d, blocked (4xx): %d%s\n' \
      "$dom" "$lp" "$nl" "$lt" "$wl" "${wb:-0}" "$ws" "$xr" "$xb" "$xnote" >>"$BODY"
    [[ $succ != - ]] && printf '    successful wp-login from: %s\n' "$sline" >>"$BODY"
  done < <(sort -t$'\t' -k3,3nr "$TMP")
  out ""; out "PHP fatal errors (count, domain, first message):"
  sort -t$'\t' -k1,1nr "$TMP.php" | head -8 | while IFS=$'\t' read -r n dom ex; do
    printf '  %5d  %s – %s\n' "$n" "$dom" "$ex" >>"$BODY"
  done
  while IFS=$'\t' read -r n dom _; do
    ignored_domain "$dom" && continue
    (( n > WARN_PHP_FATAL )) && alert "Web: $dom logged $n PHP fatal errors"
  done <"$TMP.php"
  [[ -s $TMP.scan ]] &&
    out "  not counted – scanners calling WordPress files directly (undefined WordPress function/ABSPATH): $(sort -t$'\t' -k1,1nr "$TMP.scan" | head -8 | awk -F'\t' '{ printf "%s%s ×%d", (NR > 1 ? ", " : ""), $2, $1 }')"

  if (( ATTACK_STATS )); then
    out ""; out "Attack patterns & sensitive-file probes (count, of which answered 200):"
    while IFS=$'\t' read -r dom sq sq2 tr tr2 rc rc2 xs xs2 sf sf2 sfl pk pkm dp dn; do
      (( sq + tr + rc + xs + sf > 0 )) || continue
      printf '  %-26s SQLi %d/%d | traversal %d/%d | code exec %d/%d | XSS %d/%d | sensitive files %d/%d\n' \
        "$dom" "$sq" "$sq2" "$tr" "$tr2" "$rc" "$rc2" "$xs" "$xs2" "$sf" "$sf2" >>"$BODY"
      if [[ $sfl != - ]]; then
        root=$(docroot_of "$dom")
        for f in $sfl; do
          if [[ -n $root && -e $root$f ]]; then
            printf '      served with 200 AND present on disk: %s\n' "$f" >>"$BODY"
            ignored_domain "$dom" || alert "Web: $dom served the sensitive file $f (HTTP 200, file exists) – a request in the access log since the last run; remove the file or block access, and assume it was downloaded"
          else
            printf '      200 without such file (catch-all route?): %s\n' "$f" >>"$BODY"
          fi
        done
      fi
    done < <(sort -t$'\t' -k10,10nr "$TMP.att" | awk -F'\t' '($2+$4+$6+$8+$10) > 0' | head -12)
    out ""; out "Traffic peaks & distributed requests (busiest minute; URL requested by most different IPs):"
    while IFS=$'\t' read -r dom sq sq2 tr tr2 rc rc2 xs xs2 sf sf2 sfl pk pkm dp dn; do
      (( pk >= WARN_REQ_PER_MIN / 4 || dn >= WARN_DISTRIBUTED_IPS / 2 )) || continue
      printf '  %-26s peak %d req/min at %s | %s from %d IPs\n' "$dom" "$pk" "${pkm#*:}" "$dp" "$dn" >>"$BODY"
      ignored_domain "$dom" && continue
      (( pk > WARN_REQ_PER_MIN )) && alert "Web: $dom peaked at $pk requests/minute (${pkm#*:} UTC) – load spike or application-layer flood?"
      (( dn >= WARN_DISTRIBUTED_IPS )) && alert "Web: $dom – $dp requested by $dn different IPs within one run – distributed (botnet) traffic?"
    done < <(sort -t$'\t' -k13,13nr "$TMP.att" | head -10)
    out ""; out "ModSecurity (hits, of which blocked; top rules):"
    if [[ -s $TMP.modsec ]]; then
      sort -t$'\t' -k1,1nr "$TMP.modsec" | head -8 | while IFS=$'\t' read -r h b dom top; do
        printf '  %6d %6d  %s – %s\n' "$h" "$b" "$dom" "$top" >>"$BODY"
      done
    else
      out "  none (or ModSecurity not active)"
    fi
  fi
  rm -f "$TMP.att" "$TMP.modsec" "$TMP.scan"
}

# php_placeholder FILE – true if FILE is a placeholder that only blocks a directory listing: at
# most UPLOADS_PLACEHOLDER_MAX bytes, one PHP block (<?php … with or without ?>, nothing after it)
# and in it nothing but comments and the statements header(…), http_response_code(N),
# echo/print '…', exit/die – whose arguments are only strings, numbers, true/false and
# $_SERVER['…'] joined with "." or ",". Plugins put such files into their upload folders
# ("Silence is golden", a 404 header). A plain allowlist, not a PHP parser, and PHP is never run:
# anything else – a "…" string with a $ in it or backticks (PHP evaluates code in them), another
# variable or function, a nested call, "#[" (an attribute, not a comment) – is not a placeholder,
# and the file raises the alert as before.
php_placeholder() {
  local sz
  (( UPLOADS_PLACEHOLDER_MAX > 0 )) && [[ -f $1 && ! -L $1 ]] || return 1
  sz=$(stat -c %s "$1" 2>/dev/null) || return 1
  (( sz <= UPLOADS_PLACEHOLDER_MAX )) || return 1
  LC_ALL=C awk '
    { s = s $0 "\n" }
    END {
      sub(/^\357\273\277/, "", s); gsub(/\r/, "", s)                 # BOM, Windows line ends
      if (s !~ /^[ \t\n]*<\?[pP][hH][pP]([ \t\n]|$)/) exit 1
      sub(/^[ \t\n]*<\?[pP][hH][pP]/, "", s)
      e = index(s, "?>")                                         # end of the PHP block: only blanks after it
      if (e) { r = substr(s, e + 2); s = substr(s, 1, e - 1); if (r !~ /^[ \t\n]*$/) exit 1 }
      if (index(s, "<?")) exit 1
      n = length(s); i = 1; o = ""
      while (i <= n) {                                           # strip comments and blanks, strings → S
        c = substr(s, i, 1); c2 = substr(s, i, 2)
        if (c2 == "/*") { j = index(substr(s, i + 2), "*/"); if (!j) exit 1; i += j + 3; continue }
        if (c2 == "#[") exit 1
        if (c2 == "//" || c == "#") { j = index(substr(s, i), "\n"); if (!j) break; i += j; continue }
        if (c == "\047" || c == "\"") {                          # a string; in "…" no $ (PHP evaluates it)
          j = i + 1
          while (j <= n) { d = substr(s, j, 1); if (c == "\"" && (d == "$" || substr(s, j, 2) == "\\$")) exit 1; if (d == "\\") { j += 2; continue }; if (d == c) break; j++ }
          if (j > n) exit 1
          o = o "S"; i = j + 1; continue
        }
        if (c == "`") exit 1
        if (c != " " && c != "\t" && c != "\n") o = o c
        i++
      }
      o = tolower(o)
      a = "(s|[0-9]+|true|false|\\$_server\\[s\\])"; arg = a "([.,]" a ")*"
      k = split(o, st, ";")
      for (x = 1; x <= k; x++) {
        if (st[x] == "") continue
        if (st[x] ~ ("^header\\(" arg "\\)$")) continue
        if (st[x] ~ /^http_response_code\([0-9]+\)$/) continue
        if (st[x] ~ /^(echo|print)(s|\(s\))$/) continue
        if (st[x] ~ /^(exit|die)(\((s|[0-9]+)?\))?$/) continue
        exit 1
      }
      exit 0
    }' "$1"
}

check_uploads() {   # new PHP files in wp-content/uploads
  local SCAN_STAMP up CNT nto PH="$TMPD/uploads_placeholders" NPH=0
  section "WEBROOTS: PHP files in upload folders"
  if [[ -z $VHOST_LOGS || ! -d $VHOST_LOGS ]]; then
    out "  skipped – VHOST_LOGS not found"
    note "web: log directory VHOST_LOGS=\"$VHOST_LOGS\" not found – web figures are 0"
    return 0
  fi
  SCAN_STAMP="$STATE_DIR/last_scan"
  nto=$(timeouts_seen)
  can_write_state && touch "$SCAN_STAMP.new"   # remember the time before scanning
  while IFS= read -r up; do
    if [[ -f $SCAN_STAMP ]]; then
      # changed since the last scan – by file date (mtime) OR by inode change time (ctime): malware
      # sets the file date back (PHP touch()) to look old; the change time can't be set by a user
      T "$FIND_TIMEOUT" find "$up" -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' -o -iname '*.phar' \) \( -newer "$SCAN_STAMP" -o -cnewer "$SCAN_STAMP" \) -print0 2>/dev/null
    else
      T "$FIND_TIMEOUT" find "$up" -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' -o -iname '*.phar' \) ! -name 'index.php' -print0 2>/dev/null
    fi
  done < <(T "$FIND_TIMEOUT" find "$(dirname "$VHOST_LOGS")" -mindepth 2 -maxdepth 7 -type d -path '*/wp-content/uploads' ! -path '*/system/*' 2>/dev/null) |
    tr '\n\0' '?\n' |   # one name per line: a line break in a name is shown as ?
    grep -vE "$UPLOADS_PHP_IGNORE" >"$TMP" || true   # (no file left: grep fails – fine)
  : >"$PH"
  if (( UPLOADS_PLACEHOLDER_MAX > 0 )) && [[ -s $TMP ]]; then   # placeholders apart, no alert
    while IFS= read -r up; do
      if php_placeholder "$up"; then printf '%s\n' "$up" >>"$PH"; else printf '%s\n' "$up"; fi
    done <"$TMP" >"$TMP.real"
    mv "$TMP.real" "$TMP"
    NPH=$(wc -l <"$PH")
  fi
  CNT=$(wc -l <"$TMP")
  if [[ -f $SCAN_STAMP ]]; then
    out "New since last run: $CNT"
    (( CNT > 0 )) && alert "Web: $CNT new PHP file(s) in wp-content/uploads – possible malware"
  else
    out "First run – existing PHP files (excluding index.php): $CNT"
    (( CNT > 0 )) && alert "Web: $CNT PHP file(s) found in wp-content/uploads – check whether legitimate"
  fi
  local st=0 fm
  [[ -f $SCAN_STAMP ]] && st=$(stat -c %Y "$SCAN_STAMP")
  head -15 "$TMP" | while IFS= read -r up; do
    fm=$(stat -c %Y "$up" 2>/dev/null || echo 0)
    if (( st > 0 && fm > 0 && fm < st )); then     # found by its change time only
      printf '  %s  (file date %s is older than its last change – set back, or the file was moved/its permissions changed)\n' "$up" "$(date -d "@$fm" +%F)" >>"$BODY"
    else printf '  %s\n' "$up" >>"$BODY"; fi
  done
  if (( NPH > 0 )); then
    out "Placeholders that only block a directory listing (no other PHP code – no alert): $NPH"
    head -5 "$PH" | sed 's/^/    /' >>"$BODY"
    (( NPH > 5 )) && out "    … and $(( NPH - 5 )) more"
  fi
  # after a timeout the scan was incomplete: keep the old stamp, so the next run looks again
  if [[ $(timeouts_seen) == "$nto" ]]; then can_write_state && mv "$SCAN_STAMP.new" "$SCAN_STAMP"; fi
  return 0
}

# known_login_ips: "IP last-seen-epoch" per line (older versions wrote only "IP").
known_login_ip() { [[ -r $2 ]] && awk -v ip="$1" '$1 == ip { f = 1; exit } END { exit !f }' "$2"; }
# keep the newest line per IP, drop IPs not seen for KNOWN_LOGIN_IP_DAYS; old lines without a
# date count as seen now, so an update doesn't forget them at once
compact_login_ips() {
  local f=$1 now
  can_write_state && [[ -f $f ]] || return 0
  now=$(date +%s)
  awk -v now="$now" -v keep=$(( KNOWN_LOGIN_IP_DAYS * 86400 )) '
    NF { t = ($2 ~ /^[0-9]+$/) ? $2 : now; if (t > last[$1]) last[$1] = t }
    END { for (ip in last) if (keep == 0 || now - last[ip] <= keep) print ip, last[ip] }' "$f" | sort >"$f.new" &&
    mv "$f.new" "$f"
}

# ssh_login_misfit USER – why USER is not meant to log in over SSH; nothing if it may. A login
# that succeeds for such an account is its own finding, also from a known IP: a system account
# (UID below UID_MIN of /etc/login.defs, except root), a login shell that refuses logins (nologin,
# false – sshd still accepts the key, and a tunnel with ssh -N works without a shell), or a Plesk
# system user (group psacln) with a full shell not in ALLOWED_FULL_SHELL_USERS
LOGIN_DEFS=/etc/login.defs
ssh_login_misfit() {
  local u=$1 ent uid gid shell min pgid pmem
  [[ $u == root ]] && return 0
  ent=$(getent passwd "$u" 2>/dev/null) || return 0
  IFS=: read -r _ _ uid gid _ _ shell <<<"$ent"
  [[ $uid =~ ^[0-9]+$ ]] || return 0
  case $shell in
    *nologin|*false|"") echo "its login shell ${shell:-(none)} refuses logins"; return 0 ;;
  esac
  min=$(awk '$1 == "UID_MIN" { print $2; exit }' "$LOGIN_DEFS" 2>/dev/null)
  [[ $min =~ ^[0-9]+$ ]] || min=1000
  if (( uid < min )); then echo "a system account (UID $uid)"; return 0; fi
  IFS=: read -r _ _ pgid pmem < <(getent group psacln 2>/dev/null)
  if [[ -n $pgid ]] && [[ $gid == "$pgid" || ,$pmem, == *,"$u",* ]] && [[ $shell != */chrootsh ]] &&
     [[ " $ALLOWED_FULL_SHELL_USERS " != *" $u "* ]]; then
    echo "a Plesk system user with a full shell ($shell), not in ALLOWED_FULL_SHELL_USERS"
  fi
  return 0
}
check_logins() {   # successful SSH and Plesk panel logins, alert for previously unknown IPs
  local KNOWN NEWLOGINS FIRST_LOGIN_RUN cnt rest kind user ip meth fnote a who why
  section "SUCCESSFUL LOGINS (SSH, Plesk panel)"
  KNOWN="$STATE_DIR/known_login_ips"
  NEWLOGINS=$TMPD/new_login_alerts; : >"$NEWLOGINS.misfit"
  [[ -n $PLESK_PANEL_LOG && -r $PLESK_PANEL_LOG ]] ||
    note "logins: Plesk panel log PLESK_PANEL_LOG=\"$PLESK_PANEL_LOG\" not found – panel logins not checked"
  FIRST_LOGIN_RUN=0; [[ -f $KNOWN ]] || { FIRST_LOGIN_RUN=1; can_write_state && : >"$KNOWN"; }
  {
    if [[ -n $AUTH_LOG && -r $AUTH_LOG ]]; then new_lines "$AUTH_LOG"
    elif [[ -r /var/log/auth.log ]]; then new_lines /var/log/auth.log
    elif [[ -r /var/log/secure ]]; then new_lines /var/log/secure
    elif command -v journalctl >/dev/null; then T "$CMD_TIMEOUT" journalctl --since "@$SINCE" -u ssh -u sshd -o short 2>/dev/null | log_clean
    else note "logins: no SSH log (/var/log/auth.log, /var/log/secure) and no journal – SSH logins not checked"; fi |
      awk '/sshd.*Accepted / { for (i=1;i<=NF;i++) { if ($i=="Accepted") m=$(i+1); if ($i=="for") u=$(i+1); if ($i=="from") ip=$(i+1) }
                               print "SSH\t" u "\t" ip "\t" m }'
    # Plesk panel: the access log shows the logins: a login is a "POST /login_up.php", and only
    # a successful one is followed by a page of the panel (/admin/, /smb/, /cp/) with
    # login_up.php as referrer. Requests proxied through a domain (https://domain/login.php)
    # come from 127.0.0.1 with the real client IP in the last quoted field. The user name is
    # not in that log – but in Plesk's action log (database table log_actions, "Action Log" in
    # the Log Browser): cp_user_login with IP and user, matched here by IP.
    : >"$TMPD/panel_users"
    if command -v plesk >/dev/null; then
      T "$CMD_TIMEOUT" plesk db -Ne "SELECT ip_address, GROUP_CONCAT(DISTINCT user ORDER BY user SEPARATOR ',') FROM log_actions WHERE action_name = 'cp_user_login' AND date >= FROM_UNIXTIME($((SINCE - 300))) GROUP BY ip_address" \
        >"$TMPD/panel_users" 2>/dev/null || : >"$TMPD/panel_users"
    fi
    new_lines "$PLESK_PANEL_LOG" | awk -F'"' -v failf="$TMPD/panel_fail" -v usersf="$TMPD/panel_users" '
      BEGIN { while ((getline l < usersf) > 0) { split(l, uf, "\t"); if (uf[1] != "" && uf[2] ~ /^[A-Za-z0-9_.@,+-]+$/) pu[uf[1]] = uf[2] } }
      { ip = $1; sub(/ .*/, "", ip)
        if ((ip == "127.0.0.1" || ip == "::1") && $(NF-1) ~ /^[0-9a-fA-F:.]+$/) ip = $(NF-1)
        split($2, rq, " "); st = $3; sub(/^ /, "", st); sub(/ .*/, "", st) }
      rq[1] == "POST" && rq[2] ~ /^\/login_up\.php/ { pend[ip]++; next }
      (ip in pend) && rq[1] == "GET" && rq[2] ~ /^\/(admin|smb|cp)\// && $4 ~ /login_up\.php/ && st ~ /^(200|30[0-9])$/ {
        if (ip in pu) print "Plesk\t" pu[ip] "\t" ip "\tpanel"
        else print "Plesk\t-\t" ip "\tpanel, user not logged"
        delete pend[ip] }
      END { for (i in pend) f += pend[i]; print f + 0 > failf }'
  } | sort | uniq -c | while read -r cnt rest; do
    IFS=$'\t' read -r kind user ip meth <<<"$rest"
    geo "$ip"
    printf '  %4d× %-5s %-14s from %-16s (%s)%s\n' "$cnt" "$kind" "$user" "$ip" "$meth" "${GEO_LABEL:+  $GEO_LABEL}" >>"$BODY"
    if [[ $kind == SSH ]] && why=$(ssh_login_misfit "$user") && [[ -n $why ]]; then
      echo "        ↳ $user is not meant to log in over SSH: $why" >>"$BODY"
      echo "SSH login as $user from $ip${GEO_LABEL:+ ($GEO_LABEL)} – not meant for SSH: $why" >>"$NEWLOGINS.misfit"
    fi
    if known_login_ip "$ip" "$KNOWN"; then
      can_write_state && echo "$ip $(date +%s)" >>"$KNOWN"      # last seen; compacted below
    else
      can_write_state && echo "$ip $(date +%s)" >>"$KNOWN"
      fnote=""; geo_foreign && fnote=" – OUTSIDE $ALLOWED_COUNTRIES"
      if [[ $kind == Plesk ]]; then who="Plesk panel login"; [[ $user != - ]] && who+=" as $user"
      else who="$kind login as $user"; fi
      (( FIRST_LOGIN_RUN )) || echo "$who from previously unknown IP $ip${GEO_LABEL:+ ($GEO_LABEL)}$fnote" >>"$NEWLOGINS"
    fi
  done
  compact_login_ips "$KNOWN"
  if [[ -s $NEWLOGINS.misfit ]]; then
    while IFS= read -r a; do alert "Login: $a"; done <"$NEWLOGINS.misfit"
  fi
  if [[ -s $NEWLOGINS ]]; then
    while IFS= read -r a; do alert "Login: $a"; done <"$NEWLOGINS"
  fi
  # without Plesk's own log, the access log gives at least the number of failed panel logins
  local panel_runs=0
  if [[ -r $PLESK_ERROR_LOG ]]; then
    if (( ONLY_MODE )); then [[ " ${ONLY//,/ } " == *" panel "* ]] && panel_runs=1
    else [[ " $HOURLY_CHECKS " == *" panel "* ]] && panel_runs=1; fi
  fi
  (( ! panel_runs )) && [[ -s $TMPD/panel_fail ]] && (( $(cat "$TMPD/panel_fail") > 0 )) &&
    out "  Plesk panel: $(cat "$TMPD/panel_fail") failed login attempt(s) (fail2ban jail plesk-panel)"
  (( FIRST_LOGIN_RUN )) && out "  (first run: all IPs stored as known; from now on new IPs raise an alert. List: $KNOWN)"
  return 0
}

# Plesk's own log (panel.log): failed panel logins with the login name, and failed automatic
# certificate renewals (Let's Encrypt via SSL It!) with Let's Encrypt's reason. Plesk renews
# 30 days before expiry and retries daily, so a failure shows up weeks before the certificate
# check warns – usually a domain whose DNS points elsewhere, or a blocked challenge URL.
check_panel() {
  local PL n who ip d r line="" k
  section "PLESK PANEL: failed logins"
  PL=$PLESK_ERROR_LOG
  if [[ -z $PL || ! -r $PL ]]; then out "Plesk log PLESK_ERROR_LOG=\"$PL\" not found (no Plesk?) – skipped"; return 0; fi
  new_lines "$PL" | awk -v apo="'" '
    /\[Action Log\] Failed login attempt with login / {
      l = $0; sub(".*with login " apo, "", l); sub(apo ".*", "", l)
      i = $0; sub(/.* from IP /, "", i); sub(/[ ,].*/, "", i)
      fl[l]++; fi_[i]++; nf++ }
    # one line per failed renewal; the reason of Lets Encrypt follows as "Type:" and "Detail:"
    /\[extension\/sslit\] Failed to renew certificate of domain / {
      d = $0; sub(".*of domain " apo, "", d); sub(apo ".*", "", d); fr[d]++; cur = d; wait = 6; next }
    wait > 0 { wait--
      if (/^Detail: /) { r = $0; sub(/^Detail: /, "", r); sub(/: ".*/, "", r); sub(/ - check that .*/, "", r); sub(/; DNS problem.*/, "", r)
        gsub(/acme-challenge\/[A-Za-z0-9_-]+/, "acme-challenge/…", r); why[cur] = substr(r, 1, 160); wait = 0 }
      else if (/^\[/) wait = 0 }
    END {
      printf "PFAIL\t%d\n", nf
      for (l in fl) printf "PLOG\t%d\t%s\n", fl[l], l
      for (i in fi_) printf "PIP\t%d\t%s\n", fi_[i], i
      for (d in fr) printf "CERT\t%d\t%s\t%s\n", fr[d], d, why[d] }' >"$TMP.panel"

  read -r _ n <<<"$(grep '^PFAIL' "$TMP.panel")"
  out "Failed panel logins: ${n:-0}"
  if (( ${n:-0} > 0 )); then
    out "  login names: $(grep '^PLOG' "$TMP.panel" | sort -t$'\t' -k2,2nr | head -5 | awk -F'\t' '{printf "%s%s ×%d", (NR > 1 ? ", " : ""), $3, $2}')"
    while IFS=$'\t' read -r _ n ip; do
      geo "$ip"; line+="${line:+, }$ip${GEO_LABEL:+ ($GEO_LABEL)} ×$n"
    done < <(grep '^PIP' "$TMP.panel" | sort -t$'\t' -k2,2nr | head -5)
    out "  top IPs: $line"
  fi
  # the renewals belong to the web theme: their own part of the report (see run_hourly)
  part certrenew
  section "CERTIFICATE RENEWALS (Let's Encrypt, from the Plesk panel log)"
  out "Failed automatic certificate renewals (Let's Encrypt):"
  k=0
  while IFS=$'\t' read -r _ n d r; do
    [[ -n $d ]] || continue
    ignored_domain "$d" && continue
    k=$((k + 1))
    out "  $d: ${n}× – ${r:-no reason logged}"
    alert "Certificate: automatic renewal for $d failed${r:+ – $r}. Let's Encrypt must reach the domain on this server: DNS pointing elsewhere (remove the domain or its certificate), or the challenge URL blocked"
  done < <(grep '^CERT' "$TMP.panel" | sort -t$'\t' -k3,3)
  (( k )) || out "  none"
  return 0
}

# ---------------------------------------------------------------- access & persistence
# What an attacker leaves behind after a break-in, to come back or to use the server: an SSH
# key, an account with a login shell, sudo rights, a cron job or autostart entry, a process
# started from /tmp, a port listening for him. Read only – the script changes and blocks nothing.
# Each list is compared with the previous run's ($STATE_DIR/baseline/); the first run stores
# them silently. Stored are fingerprints, names, checksums and cron lines with passwords masked.

# content that has no business in a cron job or autostart file: download piped into a shell,
# base64 decoding, reverse shells, interpreter one-liners, known miners – and programs in /tmp:
# in a cron line any path there (a cron job has no reason to use /tmp but to start something),
# in an autostart script only a program started from there (scripts use temporary files)
PERSIST_SUSPICIOUS='(curl|wget|fetch)[^|;]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|da|z|k)?sh([[:space:]]|$)|base64[[:space:]]+(-d|--decode)|python[0-9.]*[[:space:]]+-c[[:space:]]|(perl|ruby)[[:space:]]+-e[[:space:]]|php[0-9.]*[[:space:]]+-r[[:space:]]|(^|[[:space:];&|])nc(at)?[[:space:]].*-[ec][[:space:]]|xmrig|minerd|kdevtmpfsi|kinsing'
PERSIST_TMP_LINE='(^|[[:space:];&|`(=])/(tmp|var/tmp|dev/shm)/'
PERSIST_TMP_SCRIPT='(^[[:space:]]*|[;&|`(][[:space:]]*|(exec|nohup|sh|bash|setsid)[[:space:]]+)/(tmp|var/tmp|dev/shm)/'
# persist_suspicious TEXT [script] – prints the first suspicious line (passwords masked); output
# redirections (> /tmp/x.log) don't count, except to /dev/tcp (reverse shell)
persist_suspicious() {
  local re="$PERSIST_SUSPICIOUS|$PERSIST_TMP_LINE" n
  [[ ${2:-} == script ]] && re="$PERSIST_SUSPICIOUS|$PERSIST_TMP_SCRIPT"
  n=$(grep -nE '/dev/(tcp|udp)/' <<<"$1" | head -1) ||
    n=$(sed -E 's/[0-9&]*>>?[[:space:]]*[^[:space:];|&]+//g' <<<"$1" | grep -nEi -- "$re" | head -1)
  [[ -n $n ]] || return 1
  sed -n "${n%%:*}p" <<<"$1" | sed 's/^[[:space:]]*//' | persist_mask | cut -c1-160
}
persist_mask() {   # cron lines may hold passwords (mysqldump -pSECRET, https://user:pw@…): mask them
  sed -E 's/(^|[[:space:]])-p[^[:space:]]+/\1-p***/g
          s/(pass(word|wd)?|pwd|token|secret|api_?key)([=:])[^[:space:]&"'"'"']+/\1\3***/Ig
          s/(--pass(word)?[[:space:]]+)[^[:space:]]+/\1***/Ig
          s#(://[^/:@[:space:]]+:)[^@[:space:]]+@#\1***@#g'
}
# baseline_diff NAME FILE – entries of FILE (one per line) not in $STATE_DIR/baseline/NAME go to
# FILE.add, entries gone from it to FILE.del; then FILE becomes the baseline. Returns 1 on the
# first run (no baseline yet: nothing is reported as new).
baseline_diff() {
  local b="$STATE_DIR/baseline/$1" f=$2 rc=0
  sort -u "$f" -o "$f"
  if [[ -f $b ]]; then comm -13 "$b" "$f" >"$f.add"; comm -23 "$b" "$f" >"$f.del"
  else : >"$f.add"; : >"$f.del"; rc=1; fi
  if can_write_state; then
    mkdir -p "$STATE_DIR/baseline" && cp "$f" "$b.new" && chmod 600 "$b.new" && mv "$b.new" "$b"
  fi
  return $rc
}
# booting_or_stopping – true while the server shuts down or has just started: services are missing
# then that belong there. "starting" of systemctl doesn't count: one hanging job keeps it for days.
BOOT_SETTLE=600   # seconds after the start of the server
UPTIME_FILE=/proc/uptime
booting_or_stopping() {
  local up=""
  [[ -r $UPTIME_FILE ]] && IFS=' .' read -r up _ <"$UPTIME_FILE"
  [[ $up =~ ^[0-9]+$ ]] && (( up < BOOT_SETTLE )) && return 0
  command -v systemctl >/dev/null && [[ $(T "$CMD_TIMEOUT" systemctl is-system-running 2>/dev/null) == stopping ]]
}
persist_first_note() {   # persist_first_note FIRST – suffix of a summary line in the first run
  (( $1 )) || return 0
  if can_write_state; then echo " – first run, stored as baseline"
  else echo " – no baseline yet (stored by the next normal run; --only stores nothing)"; fi
}
# persist_finding SIGN TEXT [ALERT] – a report line under the section (+ new, - gone, ~ changed,
# ! finding) and, with ALERT, an alert; findings matching PERSISTENCE_IGNORE are left out (return 1)
PERSIST_BULK=5   # more accounts than this with the same new login shell in one run: one alert for them
persist_finding() {
  [[ -n $PERSISTENCE_IGNORE && $2 =~ $PERSISTENCE_IGNORE ]] && return 1
  out "  $1 $2"
  [[ -n ${3:-} ]] && alert "$3"
  return 0
}

# What sshd applies to one account (sshd -T -C, read only): the effective settings after all Match
# blocks, e.g. AuthorizedKeysFile, ForceCommand, AllowUsers. Cached for the run; empty when sshd is
# missing or its configuration has an error (sshd_cfg_ok says which).
SSHD_BIN=""
sshd_find() { [[ -n $SSHD_BIN ]] || SSHD_BIN=$(command -v sshd 2>/dev/null || { [[ -x /usr/sbin/sshd ]] && echo /usr/sbin/sshd; }); [[ -n $SSHD_BIN ]]; }
sshd_cfg() {   # sshd_cfg USER – "keyword value" lines, lower-case keywords
  local c="$TMP.sshd.$1"
  [[ -f $c ]] || { sshd_find && T "$CMD_TIMEOUT" "$SSHD_BIN" -T -C "user=$1,host=test.invalid,addr=192.0.2.1" 2>/dev/null; } >"$c"
  cat "$c"
}
sshd_has_match() {   # any Match block in the sshd configuration: settings can differ per account
  local f
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [[ -f $f ]] && grep -qiE '^[[:space:]]*Match[[:space:]]' "$f" 2>/dev/null && return 0
  done
  return 1
}
# ssh_keyfiles USER HOME UID [SETTING] – the authorized_keys files sshd reads for the account
# (AuthorizedKeysFile: %h home, %u name, %U uid, %% a %, relative = in the home folder). SETTING
# instead of asking sshd for this account; without sshd the usual two files
ssh_keyfiles() {
  local u=$1 h=$2 id=$3 line=${4-} f
  [[ -n $line ]] || line=$(sshd_cfg "$u" | awk '$1 == "authorizedkeysfile" { $1 = ""; print; exit }')
  [[ -n $line ]] || line=".ssh/authorized_keys .ssh/authorized_keys2"
  for f in $line; do
    [[ $f == none ]] && continue
    f=${f//%%/$'\x01'}; f=${f//%h/$h}; f=${f//%u/$u}; f=${f//%U/$id}; f=${f//$'\x01'/%}
    [[ $f == /* ]] || f="$h/$f"
    echo "$f"
  done
}
persist_keys() {   # every authorized SSH key: account TAB fingerprint TAB comment TAB keys file
  local user home id shell f per=0 all=""
  local -A seen=()
  # where the keys are: the same for every account unless a Match block changes it for some
  if sshd_find; then
    all=$(sshd_cfg root | awk '$1 == "authorizedkeysfile" { $1 = ""; print; exit }')
    sshd_has_match && per=1
  fi
  while IFS=: read -r user _ id _ _ home shell; do
    [[ -n $home && $home != / ]] || continue
    for f in $(if (( per )) && [[ $shell != *nologin && $shell != *false ]]; then ssh_keyfiles "$user" "$home" "$id"
               else ssh_keyfiles "$user" "$home" "$id" "${all:-.ssh/authorized_keys .ssh/authorized_keys2}"; fi); do
      [[ -f $f && -z ${seen[$f]:-} ]] || continue
      seen[$f]=1
      if command -v ssh-keygen >/dev/null; then   # "256 SHA256:… comment (ED25519)"; skips options and bad lines
        T "$CMD_TIMEOUT" ssh-keygen -lf "$f" 2>/dev/null |
          awk -v u="$user" -v f="$f" '{ c = ""; for (i = 3; i < NF; i++) c = c (c == "" ? "" : " ") $i
                              t = $NF; gsub(/[()]/, "", t); print u "\t" t " " $2 "\t" c "\t" f }'
      else                                         # no ssh-keygen: key type and the end of the key
        awk -v u="$user" -v f="$f" '!/^[[:space:]]*(#|$)/ {
          for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) {
            c = ""; for (j = i + 2; j <= NF; j++) c = c (c == "" ? "" : " ") $j
            print u "\t" $i " …" substr($(i+1), length($(i+1)) - 15) "\t" c "\t" f; break } }' "$f"
      fi
    done
  done < <(getent passwd 2>/dev/null)
}
persist_access() {   # accounts with a login shell or UID 0, sudo groups, sudoers files, ld.so.preload
  local g f
  getent passwd 2>/dev/null | awk -F: '$3 == 0 || $7 !~ /(nologin|false|sync|shutdown|halt)$/ {
    print "account\t" $1 "\tuid " $3 ", shell " ($7 == "" ? "/bin/sh (default)" : $7) }'
  for g in sudo wheel admin; do
    getent group "$g" 2>/dev/null | awk -F: -v g="$g" '{ n = split($4, m, ","); for (i = 1; i <= n; i++) if (m[i] != "") print "sudo group\t" m[i] "\tmember of " g }'
  done
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [[ -f $f ]] && printf 'sudoers file\t%s\tchecksum %s\n' "$f" "$(md5sum <"$f" | cut -c1-12)"
  done
  [[ -s /etc/ld.so.preload ]] && printf 'preload\t/etc/ld.so.preload\t%s\n' "$(grep -v '^[[:space:]]*#' /etc/ld.so.preload | xargs | cut -c1-200)"
  return 0
}
persist_cron() {   # cron lines: "line TAB where TAB line"; autostart files: "file TAB path TAB checksum"
  local f d
  for d in /var/spool/cron/crontabs /var/spool/cron; do   # Debian/Ubuntu | RHEL-based
    for f in "$d"/*; do
      [[ -f $f ]] || continue
      grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | persist_mask | awk -v w="crontab of ${f##*/}" '{ print "line\t" w "\t" $0 }'
    done
  done
  for f in /etc/crontab /etc/cron.d/*; do
    [[ -f $f ]] || continue
    grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | persist_mask | awk -v w="$f" '{ print "line\t" w "\t" $0 }'
  done
  for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /etc/rc.local \
           /etc/systemd/system/*.service /etc/systemd/system/*.timer; do
    [[ -f $f && ! -L $f ]] && printf 'file\t%s\t%s\n' "$f" "$(md5sum <"$f" | cut -c1-12)"
  done
  return 0
}
# One line per port. The process name is information only: several processes share a socket
# (Postfix: master and smtpd), and ss names whichever comes first – it changes from run to run.
persist_addrs() {   # global IP addresses of the server: "address TAB interface"
  T "$CMD_TIMEOUT" ip -o addr show scope global 2>/dev/null |
    awk '$3 == "inet" || $3 == "inet6" { a = $4; sub(/\/.*/, "", a); print a "\t" $2 }'
}
persist_ports() {   # output of "ss -ltnp" on stdin → TCP ports listening on a non-loopback address: "port TAB process"
  awk '$1 == "LISTEN" {
    a = $4; p = a; sub(/.*:/, "", p); h = a; sub(/:[^:]*$/, "", h)
    if (h ~ /^(127\.|\[?::1\]?$|\[?::ffff:127\.)/ || h ~ /%lo$/) next
    n = "?"; if (match($0, /users:\(\("[^"]+"/)) n = substr($0, RSTART + 9, RLENGTH - 10)
    if (!(p in seen)) { seen[p] = 1; print p "\t" n } }'
}
# persist_procs [FILE] – processes whose program lies in /tmp, /var/tmp, /dev/shm or a web folder,
# exists only in memory, was deleted after start (and not replaced by an update), or that pose
# as a kernel thread. Reads "/proc/PID TAB uid TAB program" (from FILE in tests); prints
# "pid TAB uid TAB reason TAB program"
# shellcheck disable=SC2120   # the argument is for tests only
persist_procs() {
  { if [[ -n ${1:-} ]]; then cat "$1"; else find /proc -mindepth 2 -maxdepth 2 -name exe -printf '%h\t%U\t%l\n' 2>/dev/null; fi
    echo "--ps--"
    ps -eo pid=,args= 2>/dev/null | awk '{ p = $1; sub(/^ *[0-9]+ /, ""); print p "\t" $0 }'
  } | awk -F'\t' -v rf="$TMPD/procs_readable" '
    $0 == "--ps--" { ps = 1; next }
    !ps { pid = $1; sub(/.*\//, "", pid); if (pid !~ /^[0-9]+$/ || $3 == "") next
          nr++; exe[pid] = $3; uid[pid] = $2; next }
    ($1 in exe) { args[$1] = $2 }
    END {
      print nr + 0 > rf
      for (p in exe) {
        e = exe[p]; r = ""
        if (e ~ /^\/(tmp|var\/tmp|dev\/shm)\//)            { d = e; sub(/^\//, "", d); sub(/\/.*/, "", d); if (d == "var") d = "var/tmp"; if (d == "dev") d = "dev/shm"; r = "runs from /" d }
        else if (e ~ /^\/var\/www\//)                       r = "runs from a web folder"
        else if (e ~ /^\/memfd:/) { if (uid[p] != 0)        r = "runs from memory only (memfd), no file on disk" }
        else if (e ~ / \(deleted\)$/)                       r = "DELETED"
        if (r == "" && substr(args[p], 1, 1) == "[")      { k = args[p]; sub(/\].*/, "]", k); r = "poses as a kernel thread " k }
        if (r != "") print p "\t" uid[p] "\t" r "\t" e
      }
    }'
}

# A program that is just starting or ending has an empty command line for a moment, and ps then shows
# it as [name], like a kernel thread. So a [name] with an EMPTY command line is looked at again. A name
# in brackets written into the command line, or the name of a real kernel thread, is no coincidence.
KTHREAD_NAMES='^\[(kworker|kthreadd|ksoftirqd|kswapd|kcompactd|khugepaged|khungtaskd|kdevtmpfs|kauditd|kblockd|kintegrityd|kdmflush|ksmd|kstrp|kthrotld|jbd2|ext4|xfs|btrfs|rcu|migration|cpuhp|idle_inject|watchdog|irq/|scsi_|md[0-9]|nvme|mm_percpu|netns|writeback|oom_reaper|ata_|crypto|bioset|psimon|loop[0-9])'
PROC_RECHECK_SECS=3      # wait before the second look
PROC_SHORT_RUNS=3        # the same short-lived program in this many runs within 24 hours: alert
# proc_state PID – "gone", "fake" (brackets in its command line), "named" (ordinary command line) or
# "empty" TAB start time of the process (tells a reused PID from the same process)
proc_state() {
  local st cl=""
  { st=$(<"$PROC_DIR/$1/stat"); } 2>/dev/null || { echo gone; return 0; }
  st=${st##*) }   # the name before ")" may contain anything
  read -r -a st <<<"$st"
  [[ ${st[0]:-Z} == [ZXx] ]] && { echo gone; return 0; }
  { IFS= read -r -d '' -n 200 cl <"$PROC_DIR/$1/cmdline"; } 2>/dev/null
  case $cl in
    "")   printf 'empty\t%s\n' "${st[19]:-?}" ;;
    \[*)  echo fake ;;
    *)    echo named ;;
  esac
}
# kthread_check FILE – FILE has lines of persist_procs. Settles the "poses as a kernel thread" ones:
# prints only those that are no coincidence, unchanged; writes those that were gone at the second look
# to FILE.short. All other findings (program in /tmp, deleted, …) pass through at once.
kthread_check() {
  local pid uid why exe s wait=() i
  : >"$1.short"
  while IFS=$'\t' read -r pid uid why exe; do
    if [[ $why != "poses as a kernel thread "* || ${why#poses as a kernel thread } =~ $KTHREAD_NAMES ]]; then
      printf '%s\t%s\t%s\t%s\n' "$pid" "$uid" "$why" "$exe"; continue
    fi
    s=$(proc_state "$pid")
    case $s in
      named) ;;
      fake)  printf '%s\t%s\t%s\t%s\n' "$pid" "$uid" "$why" "$exe" ;;
      gone)  printf '%s\t%s\t%s\n' "$pid" "$uid" "$exe" >>"$1.short" ;;
      *)     wait+=("$s"$'\t'"$pid"$'\t'"$uid"$'\t'"$exe"$'\t'"$why") ;;
    esac
  done <"$1"
  (( ${#wait[@]} )) || return 0
  sleep "$PROC_RECHECK_SECS"
  for i in "${wait[@]}"; do
    IFS=$'\t' read -r _ s pid uid exe why <<<"$i"
    case $(proc_state "$pid") in
      named) ;;
      fake|empty$'\t'"$s") printf '%s\t%s\t%s\t%s\n' "$pid" "$uid" "$why" "$exe" ;;
      *) printf '%s\t%s\t%s\n' "$pid" "$uid" "$exe" >>"$1.short" ;;
    esac
  done
}
# short_procs FILE.short – programs whose command line was never seen. Once is normal (a program caught
# while starting); the same one in several runs of a day may be a hidden program started again and again.
# State: short_procs (time, uid, program; 24 hours). Prints "runs TAB pid TAB uid TAB program"
short_procs() {
  local f="$STATE_DIR/short_procs" now
  now=$(date +%s)
  { [[ -f $f ]] && awk -F'\t' -v t="$((now - 86400))" 'NF == 3 && $1 ~ /^[0-9]+$/ && $1 + 0 >= t' "$f"
    awk -F'\t' -v n="$now" '!s[$2 FS $3]++ { print n "\t" $2 "\t" $3 }' "$1"; } >"$1.new"
  awk -F'\t' 'NR == FNR { c[$2 FS $3]++; next } !s[$2 FS $3]++ { print c[$2 FS $3] "\t" $1 "\t" $2 "\t" $3 }' "$1.new" "$1"
  can_write_state || return 0
  if [[ -s $1.new ]]; then cp "$1.new" "$f.new" && chmod 600 "$f.new" && mv "$f.new" "$f"; else rm -f "$f"; fi
  return 0
}

check_persistence() {   # SSH keys, accounts, sudo, cron/autostart, suspicious processes, listening ports
  local first w k v c n u what nto pid uid why exe user cmd ports partial key hit kf
  local -A gone=() before=() said=()
  section "ACCESS & PERSISTENCE (SSH keys, accounts, sudo, cron, autostart, processes, ports, addresses)"
  nto=$(timeouts_seen)

  # without the account database every key and account would look removed, and new in the next run
  if ! getent passwd root >/dev/null 2>&1; then
    out "SSH keys and accounts: not checked (getent passwd root gives no answer)"
  else
  # --- SSH keys
  # the baseline keeps account, key and comment (as before 1.23.0); the file only goes into the messages
  persist_keys >"$TMP.kf"; cut -f1-3 "$TMP.kf" >"$TMP.k"
  if [[ $(timeouts_seen) != "$nto" ]]; then out "SSH keys: incomplete (time limit) – compared again in the next run"
  else
    first=0; baseline_diff keys "$TMP.k" || first=1
    out "SSH keys (authorized_keys): $(wc -l <"$TMP.k") key(s) of $(cut -f1 "$TMP.k" | sort -u | wc -l) account(s)$(persist_first_note "$first")"
    # same account and fingerprint gone and back = only the comment changed: same access, no alert
    while IFS=$'\t' read -r u k c; do gone["$u"$'\t'"$k"]=$c; done <"$TMP.k.del"
    while IFS=$'\t' read -r u k c; do
      key="$u"$'\t'"$k"
      if [[ -n ${gone[$key]+x} ]]; then
        persist_finding '~' "SSH key for $u: $k – comment changed: ${gone[$key]:-no comment} → ${c:-no comment}"
        unset 'gone[$key]'
      else
        kf=$(awk -F'\t' -v u="$u" -v k="$k" '$1 == u && $2 == k { print $4; exit }' "$TMP.kf")
        persist_finding + "SSH key for $u${kf:+ in $kf}: $k${c:+ ($c)}" "Access: new SSH key for $u${kf:+ in $kf}: $k${c:+ ($c)} – added by you?"
      fi
    done <"$TMP.k.add"
    for key in "${!gone[@]}"; do persist_finding - "SSH key removed for ${key%%$'\t'*}: ${key#*$'\t'}${gone[$key]:+ (${gone[$key]})}"; done
    gone=()
  fi

  # --- accounts with a login shell, sudo, sudoers, ld.so.preload
  persist_access >"$TMP.a"
  first=0; baseline_diff access "$TMP.a" || first=1
  out "Accounts with a login shell: $(grep -c '^account' "$TMP.a") | sudo group members: $(grep -c '^sudo group' "$TMP.a") | sudoers files: $(grep -c '^sudoers file' "$TMP.a")$(persist_first_note "$first")"
  while IFS=$'\t' read -r w k v; do
    [[ $w == account && $k != root && $v == "uid 0,"* ]] && persist_finding '!' "account $k has UID 0 – full root rights under another name" "Access: account $k has UID 0 (root rights under another name) – check it"
    [[ $w == preload ]] && persist_finding '!' "/etc/ld.so.preload loads: $v" \
      "$( ((first)) && echo "Access: /etc/ld.so.preload loads $v – a classic rootkit technique, check it")"
  done <"$TMP.a"
  while IFS=$'\t' read -r w k v; do gone["$w"$'\t'"$k"]=$v; done <"$TMP.a.del"
  # many accounts getting the same shell in one run is one change (e.g. a service plan, or the SSH
  # setting of all subscriptions): one alert for them, each account still listed
  local -A bulk=() bulkn=()
  while IFS=$'\t' read -r w k v; do
    [[ $w == account && $v == *", shell "* ]] || continue
    [[ -n $PERSISTENCE_IGNORE && "account $k ($v)" =~ $PERSISTENCE_IGNORE ]] && continue
    bulkn[${v##*, shell }]=$(( ${bulkn[${v##*, shell }]:-0} + 1 )); bulk[${v##*, shell }]+="${bulk[${v##*, shell }]:+, }$k"
  done <"$TMP.a.add"
  for key in "${!bulkn[@]}"; do
    if (( ${bulkn[$key]} > PERSIST_BULK )); then   # ${…}: see NOU in check_mail
      w=${bulk[$key]}; (( ${bulkn[$key]} > 5 )) && w="$(cut -d, -f1-5 <<<"$w"), …"
      alert "Access: ${bulkn[$key]} accounts got the login shell $key in one run (new or changed: $w) – done by you?"
    else unset 'bulk[$key]'; fi
  done
  while IFS=$'\t' read -r w k v; do
    key="$w"$'\t'"$k"
    if [[ $w == account && -n ${bulk[${v##*, shell }]+x} ]]; then   # covered by the one alert above
      if [[ -n ${gone[$key]+x} ]]; then persist_finding '~' "$w $k: ${gone[$key]} → $v"; unset 'gone[$key]'
      else persist_finding + "new account with a login shell: $k ($v)"; fi
    elif [[ -n ${gone[$key]+x} ]]; then
      persist_finding '~' "$w $k: ${gone[$key]} → $v" "Access: $w $k changed: $v – changed by you?"
      unset 'gone[$key]'
    else
      case $w in
        account)        what="new account with a login shell: $k ($v)" ;;
        "sudo group")   what="$k is now ${v} (sudo rights)" ;;
        "sudoers file") what="new sudoers file $k" ;;
        preload)        what="/etc/ld.so.preload now loads $v – a classic rootkit technique" ;;
        *)              what="$w $k $v" ;;
      esac
      persist_finding + "$what" "Access: $what – done by you?"
    fi
  done <"$TMP.a.add"
  for key in "${!gone[@]}"; do
    w=${key%%$'\t'*}; k=${key#*$'\t'}
    case $w in
      account)        persist_finding - "account $k removed or without login shell now (was: ${gone[$key]})" ;;
      "sudo group")   persist_finding - "$k is no longer ${gone[$key]}" ;;
      "sudoers file") persist_finding - "sudoers file removed: $k" ;;
      *)              persist_finding - "$w $k removed" ;;
    esac
  done
  fi

  # --- cron and autostart
  persist_cron >"$TMP.c"
  [[ -f $STATE_DIR/baseline/cron ]] && while IFS=$'\t' read -r w k _; do before["$k"]=1; done <"$STATE_DIR/baseline/cron"
  first=0; baseline_diff cron "$TMP.c" || first=1
  out "Cron jobs: $(grep -c '^line' "$TMP.c") entr(y/ies) | autostart files (cron.hourly…monthly, rc.local, systemd units in /etc): $(grep -c '^file' "$TMP.c")$(persist_first_note "$first")"
  if (( first )); then   # first run: nothing is new, but already present suspicious content is shown
    cp "$TMP.c" "$TMP.c.add"; : >"$TMP.c.del"
  fi
  gone=()
  while IFS=$'\t' read -r w k v; do [[ $w == file ]] && gone["$k"]=1; done <"$TMP.c.del"
  while IFS=$'\t' read -r w k v; do
    if [[ $w == line ]]; then
      if persist_suspicious "$v" >/dev/null; then
        persist_finding '!' "cron ($k): $v" "Cron: $( ((first)) && echo "entry" || echo "new entry") with suspicious content in $k: $(cut -c1-160 <<<"$v") – check it"
      elif (( ! first )); then
        # a new entry of root or the system (not of a customer's subscription) is rare: alert once
        if [[ -z ${said[$k]:-} ]] && [[ $k == "crontab of root" || -z ${before[$k]:-} && $k == /etc/* ]]; then
          said[$k]=1
          persist_finding + "cron ($k): $v" "Cron: new entry in $k: $(cut -c1-160 <<<"$v") – added by you or a package update?"
        else persist_finding + "cron ($k): $v"; fi
      fi
    else
      c=$(grep -vE '^[[:space:]]*(#|$)' "$k" 2>/dev/null | head -c 20000)
      if hit=$(persist_suspicious "$c" script); then
        persist_finding '!' "autostart file $k contains: $hit" "Cron: $( ((first)) && echo "autostart file" || echo "new or changed autostart file") $k contains suspicious commands: $hit – check it"
      elif (( ! first )); then
        if [[ -n ${gone[$k]:-} ]]; then persist_finding '~' "autostart file changed: $k"
        else persist_finding + "new autostart file: $k" "Cron: new autostart file $k – added by you or a package update?"; fi
      fi
      unset 'gone[$k]'
    fi
  done <"$TMP.c.add"
  while IFS=$'\t' read -r w k v; do
    if [[ $w == line ]]; then persist_finding - "cron ($k): $v"
    elif [[ -n ${gone[$k]:-} ]]; then persist_finding - "autostart file removed: $k"; fi
  done <"$TMP.c.del"

  # --- processes (live state, no baseline: reported in every run while they run)
  persist_procs >"$TMP.pa"
  kthread_check "$TMP.pa" >"$TMP.p"
  n=$(cat "$TMPD/procs_readable" 2>/dev/null || echo 0)
  if (( n == 0 )); then
    out "Processes: program paths not readable (/proc/<pid>/exe – container without that right?) – not checked"
  else
    c=0
    while IFS=$'\t' read -r pid uid why exe; do
      if [[ $why == DELETED ]]; then
        [[ -e ${exe% (deleted)} ]] && continue        # replaced by an update, only a restart is pending
        why="program deleted after start"
      fi
      user=$(getent passwd "$uid" 2>/dev/null | cut -d: -f1) || true; user=${user:-uid $uid}
      cmd=$( { tr '\0' ' ' <"/proc/$pid/cmdline"; } 2>/dev/null | cut -c1-120 | sed 's/ *$//') || true
      persist_finding '!' "process $pid of $user $why: $exe${cmd:+ – $cmd}" "Process: PID $pid of $user $why: $exe – crypto miner or backdoor? Check it" &&
        c=$((c + 1))
    done <"$TMP.p"
    while IFS=$'\t' read -r k pid uid exe; do
      user=$(getent passwd "$uid" 2>/dev/null | cut -d: -f1) || true; user=${user:-uid $uid}
      if (( ${k:-0} >= PROC_SHORT_RUNS )); then
        persist_finding '!' "short-lived program of $user without a command line: $exe (PID $pid) – in $k runs within 24 hours" \
          "Process: $exe of $user ran only briefly and without a command line, in $k runs within 24 hours – a hidden program started again and again? Check the cron jobs and services of $user" &&
          c=$((c + 1))
      else
        persist_finding '~' "short-lived program of $user: $exe (PID $pid) – ended before its command line could be read, usually a program caught while starting; alert from $PROC_SHORT_RUNS runs within 24 hours on" || true
      fi
    done < <(short_procs "$TMP.pa.short")
    out "Processes: $n checked, $c suspicious (program in /tmp, /dev/shm or a web folder, deleted, memory only, fake kernel thread)"
  fi

  # --- listening ports
  if ! command -v ss >/dev/null; then
    out "Listening ports: not checked (no ss command, package iproute2)"
  else
    nto=$(timeouts_seen)
    # no output at all means ss failed; a list without ports after the loopback filter is "none"
    T "$CMD_TIMEOUT" ss -ltnp >"$TMP.ss" 2>/dev/null
    persist_ports <"$TMP.ss" >"$TMP.o"
    if [[ $(timeouts_seen) != "$nto" || ! -s $TMP.ss ]]; then out "Listening ports: could not be read (ss gave no answer) – compared again in the next run"
    else
      # compared by port number only – the process name of a port is not stable (see persist_ports)
      local -A oldp=()
      first=1
      if [[ -f $STATE_DIR/baseline/ports ]]; then
        first=0
        while IFS=$'\t' read -r k v; do [[ -n $k ]] && oldp[$k]=${v:-?}; done <"$STATE_DIR/baseline/ports"
      fi
      ports=$(sort -t$'\t' -k1,1n "$TMP.o" | awk -F'\t' '{ printf "%s%s %s", (NR > 1 ? ", " : ""), $1, $2 }')
      out "Listening TCP ports (not loopback): ${ports:-none}$(persist_first_note "$first")"
      # during a reboot the known ports stay known: otherwise every service would be "new" afterwards
      cp "$TMP.o" "$TMP.ob"; partial=0
      if (( ! first )) && booting_or_stopping; then
        partial=1
        for k in "${!oldp[@]}"; do cut -f1 "$TMP.o" | grep -qxF -- "$k" || printf '%s\t%s\n' "$k" "${oldp[$k]}" >>"$TMP.ob"; done
      fi
      baseline_diff ports "$TMP.ob" || true   # first run: decided above, by the stored file
      while IFS=$'\t' read -r k v; do
        if (( ! first )) && [[ -z ${oldp[$k]+x} ]]; then
          if [[ $k == 8447 && $v == autoinstaller ]]; then
            # the Plesk installer listens only while Updates is open in the panel – back every time
            persist_finding + "listening port $k ($v) – the Plesk installer, runs while it is used (no alert)"
          else persist_finding + "listening port $k ($v)" "Ports: new listening TCP port $k ($v) – started by you?"; fi
        fi
        unset 'oldp[$k]'
      done <"$TMP.o"
      if (( partial && ${#oldp[@]} )); then
        out "  (${#oldp[@]} known port(s) not open: the server is shutting down or has just started – compared again in the next run)"
      else
        for k in "${!oldp[@]}"; do persist_finding - "listening port $k (${oldp[$k]}) closed"; done
      fi
    fi
  fi

  # --- IP addresses of the server: a hosting provider may switch on IPv6 (or add an address)
  # without notice, and mail then leaves from an address without reverse DNS and SPF entry
  if command -v ip >/dev/null; then
    persist_addrs >"$TMP.o"
    first=0; baseline_diff addrs "$TMP.o" || first=1
    out "IP addresses (global): $(awk -F'\t' '{ printf "%s%s (%s)", (NR > 1 ? ", " : ""), $1, $2 }' "$TMP.o")$(persist_first_note "$first")"
    while IFS=$'\t' read -r k v; do
      [[ -n $k ]] || continue
      if [[ $k =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|f[cd]) ]]; then
        persist_finding + "address $k on $v (private network)"
      else
        persist_finding + "address $k on $v" "Network: new public address $k on $v – added by you, or by the hosting provider? Mail may now leave from it: check reverse DNS and SPF, or keep the mail server on the old address (Postfix: inet_protocols, smtp_bind_address)"
      fi
    done <"$TMP.o.add"
    while IFS=$'\t' read -r k v; do [[ -n $k ]] && persist_finding - "address $k on $v removed"; done <"$TMP.o.del"
  fi
  return 0
}

# crash_records – one line "PROGRAM TAB COUNT TAB SIGNALS" per program that crashed since the previous run.
# Sources: the kernel's line for a program killed by a fault (segfault, general protection, invalid
# opcode, divide error) and the lines nginx ("worker process N exited on signal 11"), Apache ("child
# pid N exit signal Segmentation fault (11)") and PHP-FPM ("child N exited on signal 11") write in
# CRASH_LOGS. Plesk runs its panel (ports 8443/8880) on a nginx of its own, sw-cp-server, with its
# own error log: its workers count as "plesk-panel", in either source. Only the signals of a program fault count – 4 SIGILL, 6 SIGABRT, 7 SIGBUS, 8 SIGFPE,
# 11 SIGSEGV –, not a kill (9, 15) by the OOM killer, a timeout or an admin. One crash usually shows
# in both sources: per program the higher of the two counts is taken.
crash_records() {
  local f
  {
    if command -v journalctl >/dev/null; then
      T "$CMD_TIMEOUT" journalctl -k -q -o cat --since "@$SINCE" 2>/dev/null | log_clean |
        grep -E 'segfault at|general protection|trap (invalid opcode|divide error)' | sed 's/^/K /' || true
    fi
    for f in $CRASH_LOGS; do
      [[ -f $f ]] || continue
      # P = the Plesk panel's nginx (sw-cp-server), L = every other log
      new_lines "$f" | grep -E 'exited on signal|exit signal' | sed "s/^/$([[ $f == */sw-cp-server/* ]] && echo P || echo L) /" || true
    done
  } | awk '
    function norm(p) {
      if (p ~ /^sw-cp-server/) return "plesk-panel"
      if (p ~ /^nginx/) return "nginx"
      if (p ~ /^(apache2|httpd)/) return "apache"
      if (p ~ /^php-fpm/) return "php-fpm"
      return p
    }
    function signame(x) { return x == 4 ? "SIGILL" : x == 6 ? "SIGABRT" : x == 7 ? "SIGBUS" : x == 8 ? "SIGFPE" : x == 11 ? "SIGSEGV" : "" }
    function add(src, p, s) {
      if (s == "") return
      p = norm(p); n[src SUBSEP p]++
      if (!(p in seen)) { seen[p] = 1; order[++np] = p }
      if (index(" " sg[p] " ", " " s " ") == 0) sg[p] = sg[p] (sg[p] == "" ? "" : " ") s
    }
    $1 == "K" {   # "nginx[1234]: segfault at …", "traps: nginx[1234] general protection fault …", "… trap invalid opcode …"
      if (!match($0, /[A-Za-z0-9_.+-]+\[[0-9]+\]:? (segfault|general protection|trap)/)) next
      m = substr($0, RSTART, RLENGTH); p = m; sub(/\[.*/, "", p)
      add("K", p, m ~ /segfault|general protection/ ? "SIGSEGV" : $0 ~ /invalid opcode/ ? "SIGILL" : "SIGFPE")
      next
    }
    $1 == "P" {                                                            # the Plesk panel (sw-cp-server)
      if (match($0, /process [0-9]+ exited on signal [0-9]+/)) {
        m = substr($0, RSTART, RLENGTH); sub(/.* /, "", m); add("L", "plesk-panel", signame(m + 0))
      }
      next
    }
    $1 == "L" {
      if (match($0, /process [0-9]+ exited on signal [0-9]+/)) {          # nginx
        m = substr($0, RSTART, RLENGTH); sub(/.* /, "", m); add("L", "nginx", signame(m + 0))
      } else if (match($0, /child pid [0-9]+ exit signal [^(]*\([0-9]+\)/)) {   # Apache
        m = substr($0, RSTART, RLENGTH); sub(/.*\(/, "", m); sub(/\)/, "", m); add("L", "apache", signame(m + 0))
      } else if (match($0, /child [0-9]+ exited on signal [0-9]+/)) {     # PHP-FPM
        m = substr($0, RSTART, RLENGTH); sub(/.* /, "", m); add("L", "php-fpm", signame(m + 0))
      }
    }
    END {
      for (i = 1; i <= np; i++) {
        p = order[i]; a = n["K" SUBSEP p] + 0; b = n["L" SUBSEP p] + 0
        printf "%s\t%d\t%s\n", p, (a > b ? a : b), sg[p]
      }
    }'
}

check_services() {   # failed systemd units, OOM killer, crashes
  local FAILED OOM
  section "SERVICES"
  if command -v systemctl >/dev/null; then
    local u p ign shown=() ignored=() rcl=0
    FAILED=$(T "$CMD_TIMEOUT" systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | xargs)
    for u in $FAILED; do
      # the deprecated rc.local: a line here, the daily check rclocal judges it (no alert of its own)
      [[ $u == rc-local.service ]] && { rcl=1; continue; }
      ign=0
      for p in ${IGNORE_FAILED_UNITS:-}; do
        # shellcheck disable=SC2053  # $p is a pattern on purpose
        [[ $u == $p || $u == "$p.service" ]] && { ign=1; break; }
      done
      if (( ign )); then ignored+=("$u"); else shown+=("$u"); fi
    done
    out "Failed units: ${shown[*]:-none}"
    (( ${#ignored[@]} )) && out "Failed units without an alert (IGNORE_FAILED_UNITS): ${ignored[*]}"
    (( rcl )) && out "rc-local.service failed at boot – see rc.local in the daily checks (no alert of its own)"
    (( ${#shown[@]} )) && alert "Service(s) failed: ${shown[*]}"
  fi
  if command -v journalctl >/dev/null; then
    OOM=$(T "$CMD_TIMEOUT" journalctl -k --since "@$SINCE" 2>/dev/null | grep -iE 'out of memory|oom-kill|killed process' | grep -oE 'Killed process [0-9]+ \([^)]+\)' | sort | uniq -c | xargs)
    out "OOM killer: ${OOM:-none}"
    [[ -n $OOM ]] && alert "RAM: the kernel killed processes due to low memory: $OOM"
  fi
  local p cnt sig crash=() crash_ign=()
  while IFS=$'\t' read -r p cnt sig; do
    [[ -n $p ]] || continue
    if [[ " ${IGNORE_CRASHES:-} " == *" $p "* ]]; then crash_ign+=("$p ${cnt}× ($sig)"); else crash+=("$p ${cnt}× ($sig)"); fi
  done < <(crash_records)
  out "Crashes: $(join_comma "${crash[@]}")"
  (( ${#crash_ign[@]} )) && out "Crashes without an alert (IGNORE_CRASHES): $(join_comma "${crash_ign[@]}")"
  if (( ${#crash[@]} )); then
    out "  A program that crashes again and again: an attack on a memory bug in it (probing for an exploit"
    out "  makes workers crash), or a faulty module or PHP extension. Install updates; its error log shows when."
    alert "Crash: $(join_comma "${crash[@]}") – an attack on a memory bug, or a faulty module? Install updates, see the error log"
  fi
  return 0
}

check_backups() {   # latest Plesk backup (time, age, errors), Acronis agent – every run, so the age is current
  local pmm last age st now mt
  now=$(date +%s)
  section "BACKUPS"
  for pmm in ${BACKUP_LOG_DIR:-/var/log/plesk/PMM /usr/local/psa/PMM/logs /opt/psa/PMM/logs}; do [[ -d $pmm ]] && break; pmm=""; done
  if [[ -n $pmm ]]; then
    last=$(T "$CMD_TIMEOUT" find -L "$pmm" -maxdepth 2 -type d -name 'backup-*' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1 | cut -d' ' -f2-)
    if [[ -n $last ]]; then
      mt=$(stat -c %Y "$last"); age=$(( (now - mt) / 3600 ))
      local blog="$last/backup.log" nerr=0 nwarn=0 ec="" ex=""
      if [[ -r $blog ]]; then
        nerr=$(grep -cE '\] (ERROR|CRITICAL|FATAL):' "$blog"); nwarn=$(grep -cE '\] WARNING:' "$blog")
        ec=$(grep -oE 'Exit code: [0-9]+' "$blog" | tail -1 | grep -oE '[0-9]+$')
        ex=$(grep -m1 -E '\] (ERROR|CRITICAL|FATAL):' "$blog" | cut -c1-220)
      fi
      if [[ ! -r $blog ]]; then st="unknown (no backup.log)"
      elif (( nerr > 0 )) || [[ -n $ec && $ec != 0 ]]; then st="ERROR ($nerr error lines, exit code ${ec:-?})"
      elif (( nwarn > 0 )); then st="OK with $nwarn warnings"
      else st="OK (exit code ${ec:-?})"; fi
      out "Plesk backup: last run $(date -d "@$mt" '+%Y-%m-%d %H:%M %Z') ($age h ago, $(basename "$last")), status: $st"
      [[ -n $ex ]] && out "  first error: $ex"
      (( age > WARN_BACKUP_HOURS )) && alert "Backup: latest Plesk backup is $age hours old"
      [[ $st == ERROR* ]] && alert "Backup: latest Plesk backup finished with errors"
    else
      out "Plesk backup: no backup logs found in $pmm"
    fi
  else
    out "Plesk backup: log directory not found"
  fi
  # Acronis agent (used by several hosting providers for image backups) – only if installed
  if pgrep -x aakore >/dev/null || pgrep -f '[a]cronis' >/dev/null; then
    out "Acronis agent: running"
  elif [[ -d /usr/lib/Acronis || -d /opt/acronis || -d /var/lib/Acronis ]]; then
    out "Acronis agent: installed but NOT running"; alert "Backup: Acronis agent is not running"
  fi
  return 0
}

# =============================================================================
# Daily checks – write their section text to stdout, alerts via dalert
# =============================================================================

# A newer kernel is installed than the one running? Fallback where the distribution's own signal
# is missing: /var/run/reboot-required only exists where a package writes it (Debian/Ubuntu:
# unattended-upgrades, update-notifier-common), needs-restarting needs dnf-utils (RHEL family).
# Only if the running kernel is one from /boot – a container or a provider kernel can't be compared.
# dnf_reboot_check – needs-restarting -r: exit 1 = reboot required (updated kernel, glibc, systemd …).
# As a dnf plugin ("dnf needs-restarting", dnf-plugins-core, usually installed) or the older
# command (yum-utils/dnf-utils). Its answer only counts when the (English) text says one of the two
# results – a missing plugin also exits with 1. Otherwise: compare the kernels.
dnf_reboot_check() {
  local o rc=0
  if command -v needs-restarting >/dev/null; then
    o=$(LC_ALL=C T "$CMD_TIMEOUT" needs-restarting -r 2>&1) || rc=$?
  else
    o=$(LC_ALL=C T "$CMD_TIMEOUT" dnf needs-restarting -r 2>&1) || rc=$?
  fi
  if [[ $o == *"Reboot is required"* ]] && (( rc == 1 )); then
    echo "Reboot required (needs-restarting: core libraries or services were updated since boot)"
    dalert "System: reboot required after updates"
  elif [[ $o == *"Reboot should not be necessary"* ]]; then
    :
  else
    kernel_reboot_check
  fi
  return 0
}
kernel_reboot_check() {
  local run new k
  run=$(uname -r)
  [[ -e /boot/vmlinuz-$run ]] || return 0
  new=$(for k in /boot/vmlinuz-*; do echo "${k#/boot/vmlinuz-}"; done | sort -V | tail -1)
  if [[ -n $new && $new != "$run" ]]; then
    echo "Reboot required: kernel $run is running, $new is installed"
    dalert "System: reboot required – kernel $new is installed, $run is still running"
  fi
  return 0
}
check_updates() {   # pending (security) updates, reboot required
  local upg sec
  if command -v apt-get >/dev/null; then
    # --with-new-pkgs: plain "upgrade" leaves out every update that needs a new package – on
    # Debian/Ubuntu that is nearly every kernel update (linux-image-<new version>)
    # (an apt too old for the option falls back to the plain simulation)
    upg=$(T "$CMD_TIMEOUT" apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>/dev/null) ||
      upg=$(T "$CMD_TIMEOUT" apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null)
    upg=$(grep '^Inst' <<<"$upg" || true)
    sec=$(grep -ci 'security' <<<"$upg" || true)
    echo "Updates available: $(grep -c . <<<"$upg" || true), security updates: $sec"
    grep -i security <<<"$upg" | awk '{print "  " $2}' | head -10
    (( sec > 0 )) && dalert "Updates: $sec security update(s) pending"
    # "Inst NAME [OLD] (NEW REPO …)" – Plesk's own packages, from Plesk's repository
    plesk_pending "$(apt_plesk <<<"$upg")"
    if [[ -f /var/run/reboot-required ]]; then
      echo "Reboot required (since $(date -r /var/run/reboot-required '+%Y-%m-%d'))"
      dalert "System: reboot required after updates"
    else kernel_reboot_check; fi
  elif command -v dnf >/dev/null; then
    sec=$(T "$CMD_TIMEOUT" dnf -q updateinfo list --security 2>/dev/null | grep -c . || true)
    # check-update: one line "name.arch version repo" per update (exit code 100 when there are any);
    # "Obsoleting packages" and its lines below are not counted
    upg=$(T "$CMD_TIMEOUT" dnf -q check-update 2>/dev/null | awk '/^Obsoleting/ { exit } NF == 3 && $1 ~ /\./' | grep -c . || true)
    echo "Updates available: $upg, security updates: $sec"
    (( sec > 0 )) && dalert "Updates: $sec security update(s) pending"
    plesk_pending "$(T "$CMD_TIMEOUT" dnf -q check-update 'sw-*' 'psa*' 'plesk*' 2>/dev/null | awk '/^Obsoleting/ { exit } NF == 3 && $1 ~ /\./ { n = $1; sub(/\.[^.]*$/, "", n); print n, "-", $2 }' || true)"
    dnf_reboot_check
  fi
  check_nginx_versions
  (( UPDATE_CHECK )) && script_update_check
  return 0
}
# apt_plesk – Plesk's packages among apt's "Inst NAME [OLD] (NEW REPO …)" lines → "NAME OLD NEW"
apt_plesk() { awk '$1 == "Inst" && $2 ~ /^(sw-|psa|plesk)/ { o = $3; gsub(/[][]/, "", o); n = $4; sub(/^\(/, "", n); print $2, (o ~ /^\(/ ? "-" : o), n }'; }
# plesk_pending "NAME OLD NEW" lines – Plesk's own packages with an update. Plesk ships fixes for its
# nginx (sw-nginx, and sw-cp-server for the panel) in its own packages, often before nginx.org
# releases a new version; the package manager doesn't count them as security updates, so they would
# get lost among the ordinary updates. A pending update of Plesk's nginx is a daily warning
plesk_pending() {
  local name old new ng=""
  [[ -n $1 ]] || return 0
  echo "Plesk packages with an update (not counted as security updates above):"
  while read -r name old new; do
    [[ -n $name ]] || continue
    if [[ $old == - ]]; then echo "  $name → $new"; else echo "  $name $old → $new"; fi
    [[ $name == sw-nginx || $name == sw-cp-server ]] && ng+="${ng:+, }$name $new"
  done <<<"$1"
  [[ -n $ng ]] && dalert "Updates: Plesk's nginx has an update ($ng) – Plesk ships nginx fixes in its own packages, not counted as security updates; install it (Tools & Settings → Updates, or plesk installer --select-release-latest --upgrade-installed-components)"
  return 0
}
# The nginx that actually runs: for the websites and for the Plesk panel (sw-cp-server, its own
# nginx on ports 8443/8880). Version of the running program (/proc/PID/exe -v, also when the file on
# disk was replaced), the package it comes from – sw-nginx from Plesk carries backported fixes, a
# distribution package gets them with the system updates, a nginx without package (compiled by hand)
# gets none of them –, and the dynamic modules it loads with their packages: a module from elsewhere
# is not covered by anyone's updates. An update installed while the old program keeps running (the
# file was replaced, the process not restarted) is a warning: the fix is on disk, not in memory.
NGINX_MODULE_CONFS="/etc/nginx/nginx.conf /etc/nginx/modules-enabled/*.conf /etc/nginx/conf.d/*.conf /usr/share/nginx/modules/*.conf"
pkg_of() {   # pkg_of FILE – "NAME VERSION" of the package that installed FILE, nothing if none
  local f=$1 n
  if command -v dpkg-query >/dev/null; then
    n=$(T "$CMD_TIMEOUT" dpkg-query -S "$f" 2>/dev/null | awk -F': ' 'NR == 1 { print $1 }' || true)
    [[ -z $n && -L $f ]] && n=$(T "$CMD_TIMEOUT" dpkg-query -S "$(readlink -f "$f")" 2>/dev/null | awk -F': ' 'NR == 1 { print $1 }' || true)
    n=${n%%,*}; n=${n%%:*}
    # shellcheck disable=SC2016   # ${Version} is dpkg-query's field, not a shell variable
    [[ -n $n ]] && echo "$n $(T "$CMD_TIMEOUT" dpkg-query -W -f '${Version}' "$n" 2>/dev/null || true)"
  elif command -v rpm >/dev/null; then
    T "$CMD_TIMEOUT" rpm -qf --qf '%{NAME} %{VERSION}-%{RELEASE}\n' "$f" 2>/dev/null | grep -v 'not owned' | head -1 || true
  fi
  return 0
}
check_nginx_versions() {
  local proc label pid exe path ver pkg any=0 m mf mods="" f
  for proc in nginx:websites sw-cp-serverd:"the Plesk panel (sw-cp-server)"; do
    label=${proc#*:}; proc=${proc%%:*}
    pid=$(pgrep -o -x "$proc" 2>/dev/null || true)
    [[ -n $pid && -e $PROC_DIR/$pid/exe ]] || continue
    (( any++ )) || echo "nginx running (version, package):"
    exe=$(readlink "$PROC_DIR/$pid/exe" 2>/dev/null || true); path=${exe% (deleted)}
    ver=$(T "$CMD_TIMEOUT" "$PROC_DIR/$pid/exe" -v 2>&1 | awk -F'version: ' 'NF > 1 { print $2; exit }' || true)
    pkg=$(pkg_of "$path")
    if [[ -n $pkg ]]; then
      [[ $pkg == sw-* ]] && pkg+=" (Plesk)"
      echo "  $label: ${ver:-version unknown} – $path, package $pkg"
    else
      echo "  $label: ${ver:-version unknown} – $path, not from a package (compiled by hand?): no updates from the system or from Plesk"
    fi
    if [[ $exe == *" (deleted)" ]]; then
      echo "  ↳ the running program was replaced on disk by an update, but not restarted – it still runs the old version"
      dalert "Updates: nginx of $label still runs the program from before an update – the fix is on disk, not running; restart it (systemctl restart ${proc/sw-cp-serverd/sw-cp-server})"
    fi
  done
  (( any )) || return 0
  # dynamic modules (load_module …so;) of the websites' nginx
  # shellcheck disable=SC2086   # the globs are meant to expand
  for f in $NGINX_MODULE_CONFS; do
    [[ -r $f ]] || continue
    while read -r m; do
      mf=$m; [[ $mf == /* ]] || mf=/usr/share/nginx/$mf
      [[ " $mods " == *" ${m##*/}="* ]] && continue
      pkg=$(pkg_of "$mf"); mods+=" ${m##*/}=${pkg%% *}"
      echo "  module ${m##*/}: ${pkg:+package $pkg}${pkg:-not from a package – its updates are up to you}"
    done < <(awk '$1 == "load_module" { m = $2; sub(/;$/, "", m); gsub(/["'"'"']/, "", m); print m }' "$f" 2>/dev/null)
  done
  return 0
}

# Kernel modules of network protocols few servers use (RARE_MODULES: SCTP, DCCP, TIPC, RDS). The kernel
# loads them on demand when any process opens such a socket – also a web server worker taken over
# through a vulnerability –, and their bugs were the way to root more than once (SCTP in Nov. 2026,
# chained with the nginx vulnerabilities "nginx2root"). Read only: the report shows how to block them.
MODULES_SYS=/sys/module
MODULES_DIR=/lib/modules
mod_state() {   # mod_state MODULE – builtin | loaded | blocked | blacklisted | missing | loadable ($MODPROBE_RULES set)
  local m=$1
  if grep -qE "/${m}\.ko" "$MODULES_DIR/$(uname -r)/modules.builtin" 2>/dev/null; then echo builtin
  elif [[ -d $MODULES_SYS/$m ]]; then echo loaded
  elif mod_blocked "$m"; then echo blocked
  elif grep -qxF "blacklist $m" <<<"$MODPROBE_RULES"; then echo blacklisted
  elif ! T "$CMD_TIMEOUT" modinfo -n "$m" >/dev/null 2>&1; then echo missing
  else echo loadable; fi
}
# mod_blocked MODULE – an "install MODULE /bin/false" (or /bin/true) rule: modprobe never loads it
mod_blocked() { grep -qE "^install $1 (/usr)?/bin/(false|true)( |\$)" <<<"$MODPROBE_RULES"; }
check_kmodules() {   # rarely used network protocol modules: loaded (warning) or loadable (recommendation)
  local m st parts=() loaded=() todo=()
  echo ""
  if ! command -v modprobe >/dev/null; then echo "Kernel modules: modprobe not found – not checked"; return 0; fi
  MODPROBE_RULES=$(T "$CMD_TIMEOUT" modprobe -c 2>/dev/null | grep -E '^(install|blacklist) ' || true)
  for m in $RARE_MODULES; do
    st=$(mod_state "$m")
    case $st in
      loaded)
        if mod_blocked "$m"; then parts+=("$m LOADED (blocked from the next boot on)")
        else parts+=("$m LOADED"); todo+=("$m"); fi
        loaded+=("$m") ;;
      loadable)    parts+=("$m loadable"); todo+=("$m") ;;
      blocked)     parts+=("$m blocked") ;;
      blacklisted) parts+=("$m blacklisted (not loaded automatically)") ;;
      builtin)     parts+=("$m built into the kernel") ;;
      missing)     parts+=("$m not installed") ;;
    esac
  done
  echo "Kernel modules of rarely used network protocols: $(join_comma "${parts[@]}")"
  if (( ${#todo[@]} )); then
    echo "  Recommendation: block what no service needs (SCTP is used by telephony, a few cluster setups) – any process,"
    echo "  also a web server worker taken over through a vulnerability, loads them by opening a socket, and their"
    echo "  bugs were the way to root more than once:"
    printf '    printf '\''install %%s /bin/false\\n'\'' %s >/etc/modprobe.d/rare-net-modules.conf\n' "${todo[*]}"
  fi
  if (( ${#loaded[@]} )); then
    echo "  Loaded: ${loaded[*]} – no longer needed? After blocking: modprobe -r ${loaded[*]}, or reboot if it is in use"
    dalert "Kernel: rarely used network module(s) loaded: ${loaded[*]} – a way to root in kernel vulnerabilities; needed by a service? If not, block and unload them (see the report)"
  fi
  return 0
}

# BIND on a server without IPv6 still asks name servers over IPv6: every such try fails ("network
# unreachable resolving …"), fills the log and delays lookups. A hint from WARN_NAMED_IPV6 on, no alert.
has_ipv6() { ip -6 route get 2001:4860:4860::8888 2>/dev/null | grep -q ' src '; }   # a route to the internet over IPv6
named_args() { ps -ww -C named -o args= 2>/dev/null; }                              # command line of the running BIND
check_named() {
  local a n f=/etc/default/named
  echo ""
  a=$(named_args)
  if [[ -z $a ]]; then echo "DNS server (BIND): not running here"; return 0; fi
  if [[ " $a " =~ \ -4\  ]]; then echo "DNS server (BIND): uses IPv4 only (-4)"; return 0; fi
  if has_ipv6; then echo "DNS server (BIND): running, the server has IPv6"; return 0; fi
  if ! command -v journalctl >/dev/null; then echo "DNS server (BIND): no journal – failed IPv6 lookups not counted"; return 0; fi
  n=$(T "$CMD_TIMEOUT" journalctl -q -o cat --since "@$(( $(date +%s) - 86400 ))" -u named -u bind9 -u named-chroot 2>/dev/null |
    grep -cE 'network unreachable resolving .*: [0-9A-Fa-f]*:[0-9A-Fa-f:.]*#53')
  echo "DNS server (BIND): $n failed lookup(s) over IPv6 in 24 h, the server has no IPv6"
  if (( n >= WARN_NAMED_IPV6 )); then
    if [[ -f /etc/sysconfig/named ]]; then f=/etc/sysconfig/named
    elif [[ ! -f $f && -f /etc/default/bind9 ]]; then f=/etc/default/bind9; fi
    echo "  Recommendation: let BIND use IPv4 only – add -4 to OPTIONS in $f, then restart it (systemctl restart named)."
    echo "  Harmless, but it fills the log and delays lookups. A Plesk update can reset the file."
  fi
  return 0
}

# Is there a newer release of this script? One request to the GitHub API, once a day. Info only,
# no alert: the update is never installed automatically.
SCRIPT_REPO=cmelius/plesk-monitoring-server-Report
latest_release() {   # latest_release – the version of the latest release on GitHub, or nothing
  command -v curl >/dev/null || return 0
  T 20 curl -fsS --connect-timeout 5 --max-time 15 -H 'Accept: application/vnd.github+json' \
      "https://api.github.com/repos/$SCRIPT_REPO/releases/latest" 2>/dev/null |
    sed -n 's/.*"tag_name": *"v\{0,1\}\.\{0,1\}\([0-9][0-9.]*\)".*/\1/p' | head -1
}
# latest_release_in_major N – the newest release N.x (no pre-release), or nothing. Version 1
# may still get fixes when version 2 is out, so 1.x compares with the newest 1.x release.
latest_release_in_major() {
  command -v curl >/dev/null || return 0
  T 20 curl -fsS --connect-timeout 5 --max-time 15 -H 'Accept: application/vnd.github+json' \
      "https://api.github.com/repos/$SCRIPT_REPO/releases?per_page=100" 2>/dev/null |
    awk -v m="$1" '/"tag_name":/ { t = $0; sub(/.*"tag_name": *"v?/, "", t); sub(/".*/, "", t) }
                   /"prerelease": *false/ && t ~ ("^" m "\\.[0-9.]+$") { print t; t = "" }' |
    sort -V | tail -1
}
script_update_check() {
  local latest newest other
  command -v curl >/dev/null || return 0
  latest=$(latest_release_in_major "${VERSION%%.*}")
  other=$(latest_release)
  [[ ${other%%.*} =~ ^[0-9]+$ && ${other%%.*} -gt ${VERSION%%.*} ]] &&
    other=" – version $other is available too (a new major version: see README, Updating from 1.x)" || other=""
  if [[ -z $latest ]]; then
    echo "Script version: $VERSION (update check failed – no answer from GitHub; UPDATE_CHECK=0 switches it off)"
  elif [[ $latest == "$VERSION" ]]; then
    echo "Script version: $VERSION (latest ${VERSION%%.*}.x release)$other"
  else
    newest=$(printf '%s\n%s\n' "$VERSION" "$latest" | sort -V | tail -1)
    if [[ $newest == "$latest" ]]; then
      echo "Script version: $VERSION – version $latest is available (update: plesk-server-report.sh --self-update)$other"
    else
      echo "Script version: $VERSION (newer than the latest release $latest – development version from main)$other"
    fi
  fi
}

# Certificates of all sites, fetched live from the server's public IP (cached for this run):
# CERT_INFO[domain] = openssl output (end date, issuer, SAN) or empty; LE_DOMAINS = Let's Encrypt sites
declare -gA CERT_INFO=()
cert_scan() {
  local d port
  [[ -n ${LE_DOMAINS+x} ]] && return 0
  LE_DOMAINS=""
  for d in $(site_domains); do
    port=443; [[ $d == "$HOST" ]] && port=8443
    CERT_INFO[$d]=$(echo | timeout 6 openssl s_client -connect "${PUBIP:-127.0.0.1}:$port" -servername "$d" 2>/dev/null | openssl x509 -noout -enddate -issuer -ext subjectAltName 2>/dev/null)
    grep -qi "Let's Encrypt" <<<"${CERT_INFO[$d]}" && LE_DOMAINS+=" $d"
  done
  return 0
}
# cert_covers DOMAIN CERT-INFO – true if the certificate is valid for DOMAIN itself: a name in it is the
# domain, or a wildcard of the level above. webmail.DOMAIN alone is not enough (Plesk issues such a
# certificate for a domain whose website is elsewhere)
cert_covers() {
  local d=${1,,} n names
  read -r -a names <<<"$(grep -o 'DNS:[^,]*' <<<"$2" | sed 's/^DNS://' | tr '[:upper:]' '[:lower:]' | xargs)"
  for n in "${names[@]}"; do
    [[ $n == "$d" ]] && return 0
    [[ $d == *.*.* && $n == "*.${d#*.}" ]] && return 0
  done
  return 1
}
# web_aliases – domain aliases with web service that are switched on: "alias TAB main domain"
web_aliases() {
  command -v plesk >/dev/null || return 0
  T "$CMD_TIMEOUT" plesk db -Ne "SELECT a.name, d.name FROM domain_aliases a JOIN domains d ON d.id = a.dom_id WHERE a.web = 'true' AND a.status = 0 ORDER BY a.name" 2>/dev/null
}
# alias_cert_one "ALIAS TAB MAIN" – for an alias that points to this server: "ok", "none" (no answer
# on https) or "bad" (certificate for other names only) TAB alias TAB main domain; nothing otherwise
alias_cert_one() {
  local a=${1%%$'\t'*} p=${1#*$'\t'} c
  [[ $a =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || return 0   # only a plain host name goes to dig and openssl
  DIGQ A "$a" | grep -qxF -- "${PUBIP:-none}" || return 0
  c=$(echo | timeout 6 openssl s_client -connect "$PUBIP:443" -servername "$a" 2>/dev/null | openssl x509 -noout -enddate -issuer -ext subjectAltName 2>/dev/null)
  if [[ -z $c ]]; then printf 'none\t%s\t%s\n' "$a" "$p"
  elif cert_covers "$a" "$c"; then printf 'ok\t%s\t%s\n' "$a" "$p"
  else printf 'bad\t%s\t%s\n' "$a" "$p"; fi
}
alias_certs() {   # does the certificate cover the domain aliases too? (a recommendation, no alert)
  local r a p n=0 bad="" none="" al=()
  mapfile -t al < <(web_aliases)
  (( ${#al[@]} )) && [[ -n ${PUBIP:-} ]] || return 0
  while IFS=$'\t' read -r r a p; do
    n=$((n + 1))
    case $r in bad) bad+="${bad:+, }$a (alias of $p)" ;; none) none+="${none:+, }$a (alias of $p)" ;; esac
  done < <(par_map alias_cert_one "${al[@]}")
  if [[ -n $bad ]]; then
    echo "  alias not in the certificate – visitors get a browser warning on https: $bad"
    echo "    Recommendation: reissue the certificate of the main domain in Plesk and select the alias there"
  fi
  [[ -n $none ]] && echo "  alias without an answer on https: $none"
  (( n )) && [[ -z $bad && -z $none ]] && echo "  $n domain alias(es) pointing here, all covered by a certificate"
  return 0
}
check_certificates() {   # expiry of all site certificates and the panel certificate
  local now d c end days soon=0 nossl=""
  echo ""; echo "TLS certificates:"
  cert_scan
  now=$(date +%s)
  for d in $(site_domains); do
    c=${CERT_INFO[$d]}
    [[ -z $c ]] && { nossl+=" $d"; continue; }
    cert_covers "$d" "$c" || { nossl+=" $d"; continue; }
    end=$(sed -n 's/^notAfter=//p' <<<"$c"); days=$(( ($(date -d "$end" +%s) - now) / 86400 ))
    if (( days < WARN_CERT_DAYS )); then
      echo "  $d: expires in $days days ($end)"; soon=$((soon + 1))
      dalert "TLS: certificate of $d expires in $days days"
    fi
  done
  (( soon == 0 )) && echo "  all valid certificates are good for at least $WARN_CERT_DAYS more days"
  [[ -n $nossl ]] && echo "  no matching certificate (e.g. no SSL, mail-only, redirect):$nossl"
  alias_certs
}

# https_head URL DOMAIN – response headers of one request to this server (no redirects followed)
https_head() {
  curl -skI --max-time 6 --resolve "$2:443:$PUBIP" --resolve "www.$2:443:$PUBIP" \
       --resolve "$2:80:$PUBIP" --resolve "www.$2:80:$PUBIP" "$1" 2>/dev/null | tr -d '\r'
}
# same_site URL DOMAIN – true if URL points to DOMAIN or www.DOMAIN (redirects worth following)
same_site() { [[ $1 =~ ^https?://(www\.)?${2//./\\.}(:[0-9]+)?(/|$) ]]; }

check_https() {   # HSTS header and http→https redirect on domains with a valid certificate that point here
  local now d c end h loc a n=0 skip=0 nohsts="" noredir="" noans=""
  echo ""; echo "HTTPS (HSTS and http→https redirect; domains with a valid certificate that point here):"
  [[ -n ${PUBIP:-} ]] || { echo "  skipped: public IP of the server unknown"; return 0; }
  command -v curl >/dev/null || { echo "  skipped: curl not installed"; return 0; }
  cert_scan
  now=$(date +%s)
  for d in $(site_domains); do
    [[ $d == "$HOST" || $d =~ ^[0-9.]+$ ]] && continue
    # only domains whose certificate is valid for them – the others can't use HSTS (aliases, redirects, mail-only)
    c=${CERT_INFO[$d]}; [[ -z $c ]] && continue
    cert_covers "$d" "$c" || continue
    end=$(sed -n 's/^notAfter=//p' <<<"$c"); (( $(date -d "$end" +%s 2>/dev/null || echo 0) > now )) || continue
    # only domains that point here – elsewhere (CDN, other hoster) this server's headers don't matter
    a=$(DIGQ A "$d" | grep -E '^[0-9.]+$' | xargs)
    [[ " $a " == *" $PUBIP "* ]] || { skip=$((skip + 1)); continue; }
    n=$((n + 1))
    # HSTS: on the first answer, or after one redirect to the same site (domain ↔ www)
    h=$(https_head "https://$d/" "$d")
    if [[ -z $h ]]; then noans+=" $d"; continue; fi
    if ! grep -qi '^strict-transport-security:' <<<"$h"; then
      loc=$(sed -n 's/^[Ll]ocation: *//p' <<<"$h" | head -1)
      if [[ $loc == https://* ]] && same_site "$loc" "$d"; then h=$(https_head "$loc" "$d"); fi
      grep -qi '^strict-transport-security:' <<<"$h" || nohsts+=" $d"
    fi
    # http → https: a redirect to https (directly or after one hop to www/without www); port 80 closed is fine too
    h=$(https_head "http://$d/" "$d")
    if [[ -n $h ]]; then
      loc=$(sed -n 's/^[Ll]ocation: *//p' <<<"$h" | head -1)
      if [[ $loc == http://* ]] && same_site "$loc" "$d"; then
        h=$(https_head "$loc" "$d"); loc=$(sed -n 's/^[Ll]ocation: *//p' <<<"$h" | head -1)
      fi
      [[ $loc == https://* ]] || noredir+=" $d"
    fi
  done
  [[ -n $noans ]] && echo "  no answer on https (timeout or error):$noans"
  if [[ -z $nohsts && -z $noredir ]]; then
    if (( n )); then echo "  $n domain(s) checked, all send HSTS and redirect http to https"; else echo "  0 domain(s) checked"; fi
  else
    [[ -n $nohsts ]] && echo "  no HSTS:$nohsts"
    [[ -n $noredir ]] && echo "  no redirect from http to https:$noredir"
    echo "  security can be improved (Plesk: Websites & Domains → SSL/TLS Certificates → HSTS / Redirect from http to https)"
    echo "  $n domain(s) checked"
  fi
  (( skip )) && echo "  $skip domain(s) with a certificate point elsewhere and were skipped"
  echo "  DNS queried via ${MAILAUTH_RESOLVER:-system resolver}"
  return 0
}

# xmlrpc.php of every WordPress site (a WordPress in the document root or one folder below it): open
# or blocked. It is a second way in for password guessing – one request can try many passwords
# (system.multicall) – and most sites don't need it (Jetpack and the WordPress app do). One harmless
# request per site (system.listMethods), sent to this server whatever the DNS says: WordPress answers
# with its list of methods = open; 401/403/404/405, or a fault in place of the list (a plugin that
# turns XML-RPC off) = blocked. A recommendation, no alert.
XMLRPC_BODY='<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
xmlrpc_probe() {   # xmlrpc_probe DOMAIN PATH – "open", "blocked" or "none" (no answer)
  local d=$1 p=$2 out code body
  out=$(curl -sk --globoff --max-time 8 -o - -w '\n%{http_code}' -X POST -H 'Content-Type: text/xml' --data "$XMLRPC_BODY" \
          -L --post301 --post302 --post303 --max-redirs 2 \
          --resolve "$d:443:$PUBIP" --resolve "www.$d:443:$PUBIP" --resolve "$d:80:$PUBIP" --resolve "www.$d:80:$PUBIP" \
          "https://$d$(url_path "$p")/xmlrpc.php" 2>/dev/null)
  code=${out##*$'\n'}; body=${out%$'\n'*}
  case $code in
    200) if [[ $body == *"<methodResponse"* && $body != *"<fault>"* ]]; then echo open; else echo blocked; fi ;;
    401|403|404|405|406|410|429|444|451) echo blocked ;;
    *) echo none ;;
  esac
}
check_xmlrpc() {
  local d root f rel n=0 open="" blocked=0 none="" r
  echo ""; echo "xmlrpc.php (WordPress sites; a second way in for password guessing):"
  [[ -n ${PUBIP:-} ]] || { echo "  skipped: public IP of the server unknown"; return 0; }
  command -v curl >/dev/null || { echo "  skipped: curl not installed"; return 0; }
  while IFS=$'\t' read -r d root; do
    [[ -n $d && -d $root ]] || continue
    ignored_domain "$d" && continue
    # WordPress in the document root or one folder below it (e.g. /wordpress)
    f=""; for f in "$root/xmlrpc.php" "$root"/*/xmlrpc.php; do [[ -f $f && -d ${f%/xmlrpc.php}/wp-includes ]] && break; f=""; done
    [[ -n $f ]] || continue
    rel=${f%/xmlrpc.php}; rel=${rel#"$root"}
    n=$((n + 1))
    r=$(xmlrpc_probe "$d" "$rel")
    case $r in
      open)    open+=" $d$rel" ;;
      blocked) blocked=$((blocked + 1)) ;;
      *)       none+=" $d$rel" ;;
    esac
  done < <(docroots | sort -u)
  if (( n == 0 )); then echo "  no WordPress site found"; return 0; fi
  if [[ -z $open ]]; then echo "  blocked: $blocked | open: 0 – blocked on all WordPress sites"
  else
    echo "  blocked: $blocked | open: $(wc -w <<<"$open") –${open// /, }" | sed 's/–, /– /'
    echo "  Recommendation: block it where nothing needs it (Jetpack, the WordPress app) – Plesk: WP Toolkit → the site →"
    echo "  Security → \"Block access to xmlrpc.php\"; a second way in for password guessing, many passwords per request"
  fi
  [[ -n $none ]] && echo "  no answer (timeout, error, redirect elsewhere):$none"
  return 0
}

check_serverdns() {   # PTR of the server IP, HELO name, IPv6 reverse DNS
  local ptr fwd helo
  echo ""; echo "Server DNS (reverse DNS / HELO):"
  ptr=$(DIGQ -x "$PUBIP" | head -1); ptr=${ptr%.}
  helo=$(postconf -h smtp_helo_name 2>/dev/null)
  # shellcheck disable=SC2016  # the literal Postfix default "$myhostname", not a shell variable
  [[ -z $helo || $helo == '$myhostname' ]] && helo=$(postconf -h myhostname 2>/dev/null)
  if ! is_public_ipv4 "$PUBIP"; then
    # behind NAT: the public address is elsewhere (router, provider's NAT) – its PTR can't be checked from here
    echo "  ${PUBIP:-no IPv4 address}: private address (behind NAT?) – reverse DNS not checked"
  elif [[ -z $ptr ]]; then
    echo "  $PUBIP: NO PTR record"
    dalert "Mail: server IP $PUBIP has no reverse DNS (PTR) – many receivers (Gmail, Microsoft, T-Online) reject such mail; set it at your hosting provider"
  else
    if host_has_ip "$ptr" "$PUBIP"; then fwd="ok (forward-confirmed)"
    else fwd="does NOT resolve back to $PUBIP"
      dalert "Mail: reverse DNS $PUBIP → $ptr does not resolve back to the IP – fix A record or PTR"
    fi
    echo "  $PUBIP → $ptr: $fwd"
  fi
  if [[ -n $helo ]] && ! is_public_ipv4 "$PUBIP"; then
    echo "  Postfix HELO name: $helo (not compared – the server's address is private)"
  elif [[ -n $helo ]]; then
    if host_has_ip "$helo" "$PUBIP"; then echo "  Postfix HELO name: $helo (resolves to this server$([[ $helo == "$ptr" ]] && echo ", matches PTR"))"
    else echo "  Postfix HELO name: $helo – does NOT resolve to $PUBIP"
      dalert "Mail: Postfix HELO name $helo does not resolve to $PUBIP – set myhostname/smtp_helo_name to the PTR name ${ptr:-?}"
    fi
  fi
  if [[ -n $PUBIP6 ]]; then
    ptr=$(DIGQ -x "$PUBIP6" | head -1); ptr=${ptr%.}
    if [[ -z $ptr ]]; then
      echo "  $PUBIP6 (IPv6): NO PTR record"
      dalert "Mail: server IPv6 $PUBIP6 has no reverse DNS – Gmail rejects IPv6 mail without it; set the PTR or send over IPv4 only (postconf -e 'inet_protocols = ipv4', restart Postfix; Plesk may reset it after 'plesk repair mail' or updates)"
    elif host_has_ip "$ptr" "$PUBIP6"; then echo "  $PUBIP6 → $ptr: ok (forward-confirmed)"
    else echo "  $PUBIP6 → $ptr: does NOT resolve back (no matching AAAA)"
      dalert "Mail: IPv6 reverse DNS $PUBIP6 → $ptr has no matching AAAA record – Gmail rejects IPv6 mail without it; add the AAAA record (and the address to SPF) or send over IPv4 only (postconf -e 'inet_protocols = ipv4', restart Postfix; Plesk may reset it after 'plesk repair mail' or updates)"
    fi
  else
    echo "  IPv6: not used for mail (CHECK_IPV6=$CHECK_IPV6)"
  fi
  echo "  DNS queried via ${MAILAUTH_RESOLVER:-system resolver}"
}

check_mailtls() {   # certificate of the mail server on the mail ports
  local name=${MAIL_TLS_NAME:-$HOST} p st c end days chk bad=0
  echo ""; echo "Mail server certificates for $name:"
  for p in $MAIL_TLS_PORTS; do
    case $p in 25|587) st="-starttls smtp" ;; 143) st="-starttls imap" ;; 110) st="-starttls pop3" ;; *) st="" ;; esac
    # shellcheck disable=SC2086  # $st is empty or two words ("-starttls smtp") – split on purpose
    c=$(echo | timeout 8 openssl s_client -connect "${PUBIP:-127.0.0.1}:$p" -servername "$name" $st 2>/dev/null | openssl x509 2>/dev/null)
    if [[ -z $c ]]; then echo "  port $p: no TLS certificate (port closed or no TLS)"; continue; fi
    end=$(openssl x509 -noout -enddate <<<"$c" | sed 's/^notAfter=//'); days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
    if openssl x509 -noout -checkhost "$name" <<<"$c" 2>/dev/null | grep -q 'does match'; then chk="name ok"
    else chk="NAME MISMATCH"; bad=1; dalert "TLS: mail certificate on port $p is not valid for $name – mail clients will show certificate warnings"; fi
    if (( days < 0 )); then chk+=", EXPIRED"; bad=1; dalert "TLS: mail certificate on port $p has expired ($end)"
    elif (( days < WARN_CERT_DAYS )); then chk+=", expires in $days days"; bad=1; dalert "TLS: mail certificate on port $p expires in $days days"
    else chk+=", valid $days more days"; fi
    echo "  port $p: $chk"
  done
}

# domaindns_one DOMAIN – findings as lines "  domain: …"; "REFUSED<TAB>list" for a blocklist that
# refused the query
domaindns_one() {
  local d=$1 st a aaaa here caa par r bl
  st=$(dig_status "$d" A)
  if [[ $st == SERVFAIL ]]; then
    if [[ $(dig +cd +time=3 +tries=2 ${MAILAUTH_RESOLVER:+"@$MAILAUTH_RESOLVER"} A "$d" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1) == NOERROR ]]; then
      printf '%s\n' "  $d: DNSSEC broken – validating resolvers cannot resolve the domain"
      dalert "DNS: $d does not resolve for validating resolvers – DNSSEC is broken (DS record at the registrar vs. zone signing)"
    else
      printf '%s\n' "  $d: SERVFAIL – name servers not answering"
      dalert "DNS: $d does not resolve (SERVFAIL) – website and mail unreachable"
    fi
    return 0
  fi
  [[ $st == NXDOMAIN ]] && { printf '%s\n' "  $d: does not exist in public DNS (NXDOMAIN)"; return 0; }
  # does the domain still point here?
  a=$(DIGQ A "$d" | grep -E '^[0-9.]+$' | xargs); here=0
  [[ " $a " == *" $PUBIP "* ]] && here=1
  if (( ! here )) && [[ -n $a ]]; then
    geo "${a%% *}"; printf '%s\n' "  $d: website points elsewhere ($a${GEO_LABEL:+, $GEO_LABEL}) – moved? CDN?"
  elif [[ -z $a ]]; then printf '%s\n' "  $d: no A record"; fi
  if [[ -n ${PUBIP6:-} ]]; then
    aaaa=$(DIGQ AAAA "$d" | grep ':' | xargs)
    [[ -n $aaaa && " $aaaa " != *" $PUBIP6 "* ]] && (( here )) &&
      printf '%s\n' "  $d: AAAA ($aaaa) differs from A – IPv6 visitors reach another server"
  fi
  # CAA: issuance by Let's Encrypt allowed? (CAA is inherited from parent domains)
  if [[ " $LE_DOMAINS " == *" $d "* ]]; then
    par=$d; caa=""
    while [[ $par == *.* && -z $caa ]]; do caa=$(DIGQ CAA "$par" | grep -i 'issue'); [[ -z $caa ]] && par=${par#*.}; done
    if [[ -n $caa ]] && ! grep -qi 'issue.*letsencrypt\.org' <<<"$caa"; then
      printf '%s\n' "  $d: CAA ($par) does not allow Let's Encrypt – renewal will fail"
      dalert "TLS: CAA record of $par does not allow Let's Encrypt – the certificate of $d cannot be renewed"
    fi
  fi
  # domain blocklists (listed domains: phishing/malware on a hacked site, or spam links)
  for bl in $DOMAIN_BLOCKLISTS; do
    r=$(bl_lookup "$d.$bl")
    [[ -z $r ]] && continue
    case "$bl:$r" in
      *:127.255.255.*|dbl.spamhaus.org:127.0.1.255|multi.surbl.org:127.0.0.1|multi.uribl.com:127.0.0.1) printf 'REFUSED\t%s\n' "$bl" ;;
      *) printf '%s\n' "  $d: LISTED on $bl ($r)"
         dalert "DNS: domain $d is listed on $bl ($r) – mails mentioning it get rejected; check the website for malware/phishing" ;;
    esac
  done
  return 0
}
check_domaindns() {   # still pointing here?, CAA vs. Let's Encrypt, DNSSEC, domain blocklists
  local d n=0 out="" doms=() line
  cert_scan   # Let's Encrypt sites for the CAA check
  BL_REFUSED=""; bl_init
  for d in $(site_domains); do
    [[ $d == "$HOST" || $d =~ ^[0-9.]+$ ]] && continue
    n=$((n + 1)); doms+=("$d")
  done
  while IFS= read -r line; do
    if [[ $line == REFUSED$'\t'* ]]; then BL_REFUSED+=" ${line#*$'\t'}"; else out+="$line"$'\n'; fi
  done < <(par_map domaindns_one "${doms[@]}")
  echo ""; echo "Domain DNS (points here? CAA, DNSSEC, domain blocklists):"
  [[ -n $out ]] && printf '%s' "$out"
  echo "  $n domain(s) checked, findings listed above"
  if [[ -n ${DOMAIN_BLOCKLISTS// /} ]]; then bl_init; echo "  DNS queried via ${MAILAUTH_RESOLVER:-system resolver}, domain blocklists via $BL_VIA"
  else echo "  DNS queried via ${MAILAUTH_RESOLVER:-system resolver}"; fi
  [[ -n ${BL_REFUSED:-} ]] && echo "  note: some blocklists refused queries from this resolver:$(tr ' ' '\n' <<<"$BL_REFUSED" | sort -u | xargs -r echo ' ')"
  return 0
}

# url_path PATH – percent-encoded for a URL: a space, ? or # in a folder name would ask for another path
url_path() {
  local LC_ALL=C s=$1 o="" c h i   # C locale: byte by byte
  for (( i = 0; i < ${#s}; i++ )); do
    c=${s:i:1}
    if [[ $c == [A-Za-z0-9._~/-] ]]; then o+=$c
    else printf -v h '%d' "'$c"; printf -v h '%%%02X' "$(( h & 255 ))"; o+=$h; fi
  done
  printf '%s' "$o"
}
check_exposed() {   # .env, .git, dumps, backups, config copies in document roots (with reachability test)
  local dom root f rel code out="" n=0 found=0 pub=0 nblk ex nerr exerr
  echo ""; echo "Exposed files in document roots (.env, .git, dumps, backups, config copies, info/admin tools):"
  while IFS=$'\t' read -r dom root; do
    [[ -d $root ]] || continue
    n=$((n + 1)); nblk=0; ex=""; nerr=0; exerr=""
    while IFS= read -r f; do
      [[ -n $EXPOSED_FILES_IGNORE && $f =~ $EXPOSED_FILES_IGNORE ]] && continue
      rel=${f#"$root"}; [[ -d $f ]] && rel+="/"
      # is it really reachable from the internet? (--globoff: a folder named [1-999999] is one request)
      code=$(curl -sk --globoff -o /dev/null -w '%{http_code}' --max-time 6 --resolve "$dom:443:${PUBIP:-127.0.0.1}" "https://$dom$(url_path "$rel")$([[ -d $f ]] && echo HEAD)" 2>/dev/null)
      found=$((found + 1))
      if [[ $code == 200 ]]; then
        out+="  $dom$rel – PUBLICLY REACHABLE (HTTP 200)"$'\n'; pub=$((pub + 1))
        dalert "Web: $dom exposes $rel publicly (HTTP 200) – remove it from the document root or block access, then check again: $(basename "$0") --only exposed"
      elif [[ $code == 403 || $code == 401 ]]; then
        nblk=$((nblk + 1)); [[ -z $ex ]] && ex="$rel"
      else
        nerr=$((nerr + 1)); [[ -z $exerr ]] && exerr="$rel (HTTP ${code:-no answer})"
      fi
    done < <(T "$FIND_TIMEOUT" find "$root" -maxdepth 6 \( -path '*/node_modules' -o -path '*/wp-content/cache' -o -path '*/vendor/*/tests' \) -prune -o \
               \( \( -type d -name .git \) -o \( -type d -name .svn \) \
                  -o \( -type f \( -name '.env' -o -name '.env.*' -o -iname '*.sql' -o -iname '*.sql.gz' -o -iname '*.sql.zip' \
                       -o -name 'wp-config.php.*' -o -name 'wp-config.php~' -o -name '.htpasswd' -o -name 'id_rsa' -o -name 'phpinfo.php' \
                       -o -iname 'adminer*.php' \
                       -o -iregex '.*/\(backup\|backups\|dump\|db\|database\|site\|www\|httpdocs\|wordpress\)[^/]*\.\(zip\|tar\|tgz\|tar\.gz\|gz\|7z\|rar\)' \) \) \) \
               -print -prune 2>/dev/null | head -200)
    (( nblk )) && out+="  $dom: $nblk file(s) found but blocked by the web server (HTTP 403), e.g. $ex"$'\n'
    (( nerr )) && out+="  $dom: $nerr file(s) found, not served (server error/no answer), e.g. $exerr"$'\n'
  done < <(docroots)
  [[ -n $out ]] && printf '%s' "$out"
  echo "  $n document root(s) scanned, $found finding(s); only publicly reachable ones raise an alert"
  (( pub )) && echo "  This list is from the daily check (see \"as of\" in the heading) and repeats until the next one. After fixing a file, check again right away: $(basename "$0") --only exposed – or rm $STATE_DIR/daily_date to refresh the daily checks in the next run"
  return 0
}
# "Recently changed" = by file date (mtime) or by inode change time (ctime): a backdated file
# (PHP touch()) still has a fresh ctime.
# .htaccess / .user.ini / php.ini: settings that make the web server run attacker code – a file
# loaded before every PHP request (auto_prepend_file/auto_append_file, except known security
# plugins), PHP executed for image or text files, and the signature of a widespread WordPress
# malware campaign that blocks every PHP file except its own. Prints "FILE<TAB>LINE" per hit.
php_config_backdoors() {   # php_config_backdoors < list of files, each ending with NUL
  # shellcheck disable=SC2016  # awk program: its $0 is awk's, not the shell's
  T "$FIND_TIMEOUT" xargs -r -0 awk '
    FNR == 1 { img = 0; done_ = 0 }
    done_ { next }
    { l = tolower($0); sub(/^[ \t]+/, "", l) }
    l ~ /^[#;]/ { next }
    l ~ /auto_(prepend|append)_file/ && l !~ /(wordfence-waf|ninjafirewall|sucuri)/ && l !~ /auto_(prepend|append)_file[ \t=]+"?(none)?"?[ \t]*$/ { hit(); next }
    l ~ /(addhandler|addtype)[^#]*php/ && l ~ /\.(jpe?g|png|gif|ico|bmp|svg|webp|txt)([ \t$]|$)/ { hit(); next }
    l ~ /<filesmatch[^>]*(jpe?g|png|gif|ico|bmp|svg|webp|txt)/ { img = 1 }
    img && l ~ /sethandler[^#]*php/ { hit(); next }
    l ~ /<\/filesmatch/ { img = 0 }
    l ~ /<filesmatch[^>]*\.\(py\|exe\|php\)/ { hit(); next }
    function hit() { fn = FILENAME; gsub(/[\n\t]/, "?", fn); printf "%s\t%s\n", fn, substr($0, 1, 160); done_ = 1 }
  ' 2>/dev/null
}
# webshell_update_hint FILE – for a finding in wp-content/plugins/<slug>/ or themes/<slug>/: how many
# files of that plugin/theme changed (inode change time) within WEBSHELL_UPDATE_MINUTES of FILE.
# Prints "KIND<TAB>SLUG<TAB>VERSION<TAB>SAME<TAB>TOTAL<TAB>UPDATE" (UPDATE 1 = at least
# WEBSHELL_UPDATE_PCT % of at least 2 files: the file came with an install or update of the whole
# plugin – WordPress replaces the folder, an attacker changes or adds single files). Nothing
# printed outside plugin/theme folders, for unreadable files or with WEBSHELL_UPDATE_PCT=0.
# The change time can't be set back (unlike the file date); a chmod/chown -R over the folder or a
# restore gives the same picture as an update – the alert says so.
webshell_update_hint() {
  local f=$1 dir kind slug t main ver total same upd=0
  (( WEBSHELL_UPDATE_PCT > 0 )) || return 0
  [[ $f =~ ^(.*/wp-content/(plugins|themes)/([^/]+))/ ]] || return 0
  dir=${BASH_REMATCH[1]}; kind=${BASH_REMATCH[2]%s}; slug=${BASH_REMATCH[3]}
  t=$(stat -c %Z "$f" 2>/dev/null) || return 0
  read -r total same < <(T "$FIND_TIMEOUT" find "$dir" -type f -printf '%C@\n' 2>/dev/null |
    awk -v t="$t" -v w="$((WEBSHELL_UPDATE_MINUTES * 60))" '{ n++; d = int($1) - t; if (d < 0) d = -d; if (d <= w) s++ } END { print n + 0, s + 0 }')
  (( total > 0 )) || return 0
  (( same >= 2 && same * 100 >= total * WEBSHELL_UPDATE_PCT )) && upd=1
  # regular files only, with a time limit: reading a named pipe (mkfifo x.php) would wait forever
  if [[ $kind == plugin ]]; then
    main=$(T "$FIND_TIMEOUT" find "$dir" -maxdepth 1 -type f -name '*.php' -print0 2>/dev/null | LC_ALL=C sort -z |
      T "$FIND_TIMEOUT" xargs -r -0 grep -lis -m1 'Plugin Name:' 2>/dev/null | head -1)
  else main="$dir/style.css"; fi
  ver=$([[ -f $main ]] && T "$FIND_TIMEOUT" sed -n 's/^[[:space:]*#@/]*Version:[[:space:]]*\([^[:space:]]*\).*/\1/Ip' "$main" 2>/dev/null | head -1 | LC_ALL=C tr -cd 'A-Za-z0-9._+-' | cut -c1-20)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$slug" "$ver" "$same" "$total" "$upd"
}
check_webshell() {   # recently changed PHP files with typical backdoor code, PHP settings in .htaccess/.user.ini
  local stamp="$STATE_DIR/webshell_scan" new="$STATE_DIR/webshell_scan.new" dom root out="" n=0 hits=0 f nto ln
  local kind slug ver same total upd what
  # shellcheck disable=SC2016  # a grep pattern: $_POST etc. are PHP, not shell variables
  local re='eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode)[[:space:]]*\(|assert[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)|\$_(POST|GET|REQUEST|COOKIE)[[:space:]]*\[[^]]*\][[:space:]]*\(|preg_replace[[:space:]]*\([[:space:]]*["'"'"'][^"'"'"']*/e["'"'"']|create_function[[:space:]]*\([^)]*\$_(POST|GET|REQUEST)|(system|shell_exec|passthru|exec|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)'
  can_write_state && touch "$new"
  nto=$(timeouts_seen)
  echo ""; echo "Suspicious code in recently changed PHP files, .htaccess and .user.ini (typical webshell/backdoor patterns):"
  while IFS=$'\t' read -r dom root; do
    [[ -d $root ]] || continue
    n=$((n + 1))
    while IFS= read -r f; do
      [[ -n $WEBSHELL_IGNORE && $f =~ $WEBSHELL_IGNORE ]] && continue
      hits=$((hits + 1))
      out+="  $f (file date $(date -r "$f" '+%Y-%m-%d %H:%M' 2>/dev/null), last change $(date -d "@$(stat -c %Z "$f" 2>/dev/null || echo 0)" '+%Y-%m-%d %H:%M'))"$'\n'
      kind=""; upd=0
      IFS=$'\t' read -r kind slug ver same total upd < <(webshell_update_hint "$f") || true
      if [[ -n ${kind:-} ]]; then
        what="$kind $slug${ver:+ $ver}"
        if (( upd )); then
          out+="    ↳ came with an install or update of the $what: $same of $total files changed within $WEBSHELL_UPDATE_MINUTES minutes of it – most likely the ${kind}'s own code (tests, libraries)"$'\n'
          dalert "Web: code like a webshell in $f, but it came with an install or update of the $what ($same of $total files changed at the same time) – most likely harmless; check it if nobody installed or updated the $kind then"
          continue
        fi
        out+="    ↳ not part of an update: only $same of $total files of the $what changed within $WEBSHELL_UPDATE_MINUTES minutes of it"$'\n'
      fi
      dalert "Web: suspicious code in recently changed file $f – check it (webshell/backdoor?)"
    # names end with NUL, not a line break: a folder name with a line break hides nothing; such a
    # line break is shown as ?
    done < <(if [[ -f $stamp ]]; then T "$FIND_TIMEOUT" find "$root" -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php[0-9]' \) \( -newer "$stamp" -o -cnewer "$stamp" \) -print0 2>/dev/null
             else T "$FIND_TIMEOUT" find "$root" -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php[0-9]' \) \( -mtime -"$WEBSHELL_FIRST_DAYS" -o -ctime -"$WEBSHELL_FIRST_DAYS" \) -print0 2>/dev/null; fi |
             T "$FIND_TIMEOUT" xargs -r -0 grep -lZE "$re" 2>/dev/null | tr '\n\0' '?\n' | head -30)
    while IFS=$'\t' read -r f ln; do
      [[ -n $WEBSHELL_IGNORE && $f =~ $WEBSHELL_IGNORE ]] && continue
      hits=$((hits + 1))
      out+="  $f: $ln (file date $(date -r "$f" '+%Y-%m-%d %H:%M' 2>/dev/null))"$'\n'
      dalert "Web: suspicious PHP setting in recently changed $f: $ln – check it (backdoor?)"
    # these files are few and small: the first scan (and the first after the update that added
    # them) checks all of them, whatever their date – a backdoor may be older than the script
    done < <(if [[ -f $stamp && -f $STATE_DIR/webshell_conf_full ]]; then T "$FIND_TIMEOUT" find "$root" -type f \( -name .htaccess -o -name .user.ini -o -name php.ini \) \( -newer "$stamp" -o -cnewer "$stamp" \) -print0 2>/dev/null
             else T "$FIND_TIMEOUT" find "$root" -type f \( -name .htaccess -o -name .user.ini -o -name php.ini \) -print0 2>/dev/null; fi |
             php_config_backdoors | head -30)
  done < <(docroots)
  # after a timeout the scan was incomplete: keep the old stamp, so the next scan looks again
  if [[ $(timeouts_seen) == "$nto" ]]; then can_write_state && { mv "$new" "$stamp"; : >"$STATE_DIR/webshell_conf_full"; }; fi
  [[ -n $out ]] && printf '%s' "$out"
  echo "  $n document root(s) scanned, $hits suspicious file(s)"
}

# Plesk domain aliases: ALIAS_OF[alias]=primary domain, ALIAS_MAIL[alias]=true|false (mail service of the alias)
declare -gA ALIAS_OF=() ALIAS_MAIL=()
load_aliases() {
  local a m p
  command -v plesk >/dev/null || return 0
  while IFS=$'\t' read -r a m p; do
    [[ -n $a ]] || continue
    ALIAS_OF[$a]=$p; ALIAS_MAIL[$a]=$m
  done < <(T "$CMD_TIMEOUT" plesk db -Ne "SELECT a.name, a.mail, d.name FROM domain_aliases a JOIN domains d ON d.id = a.dom_id" 2>/dev/null)
  return 0
}
# domains with at least one mail address in Plesk (mailbox, forwarding or autoresponder), one per line.
# MAIL_ADDR_KNOWN=0: the database gave no answer – then no domain is taken for one without addresses
MAIL_ADDR_DOMS=""; MAIL_ADDR_KNOWN=1
load_mail_addr_domains() {
  MAIL_ADDR_DOMS=""; MAIL_ADDR_KNOWN=1
  command -v plesk >/dev/null || return 0   # without Plesk only the mailbox directories count
  MAIL_ADDR_DOMS=$(T "$CMD_TIMEOUT" plesk db -Ne "SELECT DISTINCT LOWER(d.name) FROM mail m JOIN domains d ON d.id = m.dom_id" 2>/dev/null) ||
    MAIL_ADDR_KNOWN=0
  return 0
}
# no_mail_addr DOMAIN MAILBOXES – true if the domain certainly has no mail address on this server
# (an alias has none of its own: the mailboxes of its main domain send with it, so that one counts)
no_mail_addr() {
  local m=${ALIAS_OF[$1]:-}
  (( $2 == 0 && MAIL_ADDR_KNOWN )) && [[ -n $MAILNAMES_DIR && -d $MAILNAMES_DIR ]] || return 1
  grep -qxF -- "${1,,}" <<<"$MAIL_ADDR_DOMS" && return 1
  [[ -z $m ]] && return 0
  grep -qxF -- "${m,,}" <<<"$MAIL_ADDR_DOMS" && return 1
  ! T "$CMD_TIMEOUT" find "$MAILNAMES_DIR/$m" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | grep -qv '/@'
}
# par_map FUNC ITEM… – FUNC ITEM for every item, PAR_JOBS at a time (the DNS checks of many
# domains wait for name servers, not for the CPU). Output, daily alerts and JSON lines come out in
# the order of the items, as if they had run one after the other.
par_map() {
  local f=$1 i=0 k dir pids=() p
  shift
  dir=$(mktemp -d "${TMPD:-/tmp}/par.XXXXXX") || { for k in "$@"; do "$f" "$k"; done; return 0; }
  for k in "$@"; do
    i=$((i + 1))
    ( PAR_DALERTS="$dir/$i.a"; PAR_DJSON="$dir/$i.j"; "$f" "$k" >"$dir/$i.o" ) &
    pids+=("$!")
    if (( ${#pids[@]} >= ${PAR_JOBS:-1} )); then wait "${pids[0]}" 2>/dev/null || true; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  for ((k = 1; k <= i; k++)); do
    [[ -f $dir/$k.o ]] && cat "$dir/$k.o"
    [[ -f $dir/$k.a ]] && cat "$dir/$k.a" >>"$DALERTS"
    [[ -n ${DJSON:-} && -f $dir/$k.j ]] && cat "$dir/$k.j" >>"$DJSON"
  done
  rm -rf "$dir"
  return 0
}

# mailauth_one DOMAIN – one line "RESULT<TAB>text" (ok, bad, nomail, unknown – or nothing: no mail)
mailauth_one() {
  local d=$1 spf spf_ok dkim dmarc mxinfo mxhere ns line key dnskey m nmb probs mailoff noaddr=0 note unk=""
  {
    nmb=$(T "$CMD_TIMEOUT" find "$MAILNAMES_DIR/$d" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | grep -vc '/@')
    # MX: is mail for this domain hosted here?
    mxhere=0; mxinfo=""
    for m in $(DIGQ MX "$d" | awk '{print $2}'); do
      if host_has_ip "${m%.}" "$PUBIP"; then mxhere=1; else mxinfo+="${mxinfo:+,}${m%.}"; fi
    done
    (( nmb == 0 && mxhere == 0 )) && [[ -z $mxinfo ]] && return 0     # no MX, no mailboxes → no mail
    # SPF
    spf_eval "$d" "$PUBIP"; spf=$SPF_RES; spf_ok=0
    [[ $spf == pass ]] && spf_ok=1
    [[ $spf == temperror ]] && { spf="?"; unk+=" SPF"; }
    (( SPF_PLUSALL )) && spf="+all"
    if [[ -n ${PUBIP6:-} ]]; then   # server sends via IPv6 too: SPF must cover both addresses
      spf_eval "$d" "$PUBIP6"
      if [[ $SPF_RES != pass ]]; then spf+="/v6:${SPF_RES%%:*}"; spf_ok=0; fi
    fi
    # DKIM: compare the public key in DNS with the private key on this server
    dkim="off"
    if [[ -r $DKIM_KEY_DIR/$d/$DKIM_SELECTOR ]]; then
      key=$(openssl rsa -in "$DKIM_KEY_DIR/$d/$DKIM_SELECTOR" -pubout -outform DER 2>/dev/null | base64 -w0)
      txt_get "$DKIM_SELECTOR._domainkey.$d"
      dnskey=$(grep -i 'p=' <<<"$TXT_RECS" | head -1 | tr -d ' ' | sed -n 's/.*p=\([^;]*\).*/\1/p') || true
      if (( TXT_FAIL )); then dkim="?"; unk+=" DKIM"
      elif [[ -z $dnskey ]]; then dkim="MISSING"
      elif [[ $dnskey == "$key" ]]; then dkim="ok"
      else dkim="MISMATCH"; fi
    fi
    txt_get "_dmarc.$d"
    dmarc=$(grep -i '^v=DMARC1' <<<"$TXT_RECS" | head -1 | grep -oiE 'p=[a-z]+' | head -1) || true
    (( TXT_FAIL )) && { dmarc="?"; unk+=" DMARC"; }
    ns=$(DIGQ NS "$d" | head -1); ns=${ns%.}
    # Plesk alias with mail service switched off: nobody can send or receive mail with this domain
    # here, so missing SPF/DKIM is irrelevant (SPF -all + DMARC p=reject is even the right setup)
    mailoff=0; note=""
    if [[ -n ${ALIAS_OF[$d]:-} && ${ALIAS_MAIL[$d]} == false ]]; then
      mailoff=1; note=" | alias of ${ALIAS_OF[$d]}, mail off – info only"
    elif no_mail_addr "$d" "$nmb"; then   # MX here (Plesk's default), but nobody has a mailbox to send from
      noaddr=1; note=" | no mail addresses – info only"
    fi
    probs=""
    (( spf_ok )) || [[ $spf == "+all" || $spf == "?" ]] || probs+=" SPF:${spf}"
    if [[ $spf == "+all" ]] && (( mxhere || mailoff )); then   # +all lets anyone forge mail, sending or not
      dalert "Mail auth: $d – SPF ends in +all: anyone may send mail as this domain (DNS at ${ns:-?})"
    fi
    if [[ $spf == permerror* ]] && (( mxhere && ! mailoff && ! noaddr )); then
      dalert "Mail auth: $d – SPF record is invalid (${spf#permerror:}) – receivers treat it as a hard error (DNS at ${ns:-?})"
    fi
    [[ $dkim == MISSING || $dkim == MISMATCH ]] && probs+=" DKIM:${dkim,,}"
    # no DMARC record: Gmail and Yahoo require one from bulk senders, and without it nobody learns
    # about forged mails with this domain – a recommendation, mail is still delivered
    [[ -z $dmarc ]] && (( mxhere )) && probs+=" DMARC:missing"
    # DMARC passes if SPF *or* DKIM passes – only both failing breaks delivery
    local broken=0
    (( ! spf_ok )) && [[ $spf != "+all" && $spf != "?" && $dkim != ok && $dkim != "?" ]] && broken=1
    line=$(printf '  %-28s SPF %-9s | DKIM %-8s | DMARC %-12s | MX %s | DNS %s%s' "$d" \
      "$spf" "$dkim" "${dmarc:-missing}" "$( ((mxhere)) && echo here || echo "${mxinfo:-none}")" "${ns:-?}" "$note")
    [[ -n $unk ]] && line+=" | no DNS answer for${unk} – not rated"
    if (( mailoff || (noaddr && mxhere) )); then
      printf 'nomail\t%s\n' "$( [[ -n $probs ]] || (( MAILAUTH_SHOW_ALL )) && echo "$line")"
    elif [[ -n $probs ]]; then
      printf 'bad\t%s\n' "$line"
      # alert only if mail for the domain is hosted here (users send through this server)
      # and neither SPF nor DKIM passes; a single failing one is listed as a recommendation
      if (( mxhere && broken )) && [[ $spf != permerror* ]]; then   # permerror already alerted above
        dalert "Mail auth: $d – neither SPF nor DKIM passes (${probs# }, DNS at ${ns:-?}) – mails from this domain are likely rejected or marked as spam"
      fi
    elif [[ -n $unk ]]; then
      printf 'unknown\t%s\n' "$line"
    else
      printf 'ok\t%s\n' "$( (( MAILAUTH_SHOW_ALL )) && echo "$line")"
    fi
  }
  return 0
}
mailauth_scan() {
  local d doms=() ok=0 bad=0 nomail=0 unk=0 r line
  load_aliases; load_mail_addr_domains
  [[ -n $MAILNAMES_DIR && -d $MAILNAMES_DIR ]] ||
    note "mailauth: mailbox directory MAILNAMES_DIR=\"$MAILNAMES_DIR\" not found – mailbox counts are 0"
  for d in $( { ls "$MAILNAMES_DIR" 2>/dev/null; ls "$DKIM_KEY_DIR" 2>/dev/null; } | sort -u); do
    [[ $d == *.* && " $MAILAUTH_IGNORE_DOMAINS " != *" $d "* ]] && doms+=("$d")
  done
  while IFS=$'\t' read -r r line; do
    case $r in
      ok) ok=$((ok + 1)) ;; bad) bad=$((bad + 1)) ;; nomail) nomail=$((nomail + 1)) ;; unknown) unk=$((unk + 1)) ;; *) continue ;;
    esac
    [[ -n $line ]] && echo "$line"
  done < <(par_map mailauth_one "${doms[@]}")
  (( unk )) && echo "  $unk domain(s) not rated: the name server gave no answer (timeout or SERVFAIL, after a retry) – checked again in the next daily run"
  echo "  $ok domain(s) OK, $bad with findings$( ((nomail)) && echo ", $nomail without mail service or addresses (info only)"). Alert only if SPF and DKIM both fail and the MX points here;"
  echo "  a single missing/outdated record (SPF, DKIM or DMARC) is a recommendation (DMARC passes if SPF or DKIM passes)."
  echo "  DNS queried via ${MAILAUTH_RESOLVER:-system resolver}"
}
check_mailauth() {   # SPF / DKIM / DMARC of every domain with mail service
  echo ""; echo "Mail authentication (SPF / DKIM / DMARC):"
  if ! command -v dig >/dev/null; then
    echo "  skipped – dig not installed (Debian/Ubuntu: apt install bind9-dnsutils)"
  elif [[ -z ${PUBIP:-} ]]; then
    echo "  skipped – public IPv4 of this server unknown"
  else
    mailauth_scan
  fi
}

# =============================================================================
# Running the checks, report, upload
# =============================================================================

# check_enabled NAME – the on/off switches from the settings (with --only every named check runs)
# Mailbox fill level: usage from the Maildir++ file maildirsize (Courier and Dovecot keep it up
# to date), the size limit from Plesk – the mailbox's own, or with -1 the subscription's default
# (domains inside a subscription use the main domain's). Without Plesk the limit in maildirsize
# counts. Mailboxes without limit or without maildirsize are left out.
fmt_bytes() {   # fmt_bytes N – 1.07 GB / 512 MB, in units of 1024 like Plesk shows them
  awk -v b="$1" 'BEGIN { if (b >= 1073741824) printf "%.2f GB", b/1073741824; else printf "%.0f MB", b/1048576 }'
}
maildir_used() {   # maildir_used FILE – bytes used according to a maildirsize file
  awk 'NR > 1 { s += $1 } END { printf "%.0f\n", s + 0 }' "$1" 2>/dev/null
}
RC_LOCAL=/etc/rc.local
# rc.local is deprecated: systemd runs it (rc-local.service) only when it exists and is executable,
# which no current distribution ships (Debian/Ubuntu: no file, RHEL family: not executable)
rc_local_failed() { command -v systemctl >/dev/null && T "$CMD_TIMEOUT" systemctl is-failed --quiet rc-local.service 2>/dev/null; }
check_rclocal() {
  local n f=""
  echo ""
  rc_local_failed && f=" rc-local.service failed at boot: a command in it returned an error, or it could not be run at all (shebang, line endings) – systemctl status rc-local shows why."
  if [[ ! -e $RC_LOCAL ]]; then echo "rc.local: not used ($RC_LOCAL doesn't exist)${f:+ –$f}"; return 0; fi
  if [[ ! -x $RC_LOCAL ]]; then echo "rc.local: not used ($RC_LOCAL is not executable, so systemd doesn't run it)${f:+ –$f}"; return 0; fi
  n=$(grep -cvE '^[[:space:]]*(#.*)?$|^[[:space:]]*exit[[:space:]]+0[[:space:]]*;?[[:space:]]*$' "$RC_LOCAL" 2>/dev/null || true)
  if (( ${n:-0} == 0 )); then
    echo "rc.local: $RC_LOCAL is executable but has no commands – systemd runs it at boot for nothing (recommendation: chmod -x $RC_LOCAL).$f"
    return 0
  fi
  echo "rc.local: in use ($n command line(s) in $RC_LOCAL) – deprecated, not the default on any current distribution; better a systemd unit (README: Notes).$f"
  (( WARN_RC_LOCAL )) && dalert "rc.local: $RC_LOCAL runs $n command line(s) at boot${f:+ (and failed)} – deprecated, and not the default on any current distribution: find out what added it (an old installer, an online guide?) and move the commands to a systemd unit (README: Notes); WARN_RC_LOCAL=0 keeps only the report line"
  return 0
}
# SSH access of the Plesk system users (group psacln): each subscription has one, its sites' PHP runs
# under it. Plesk offers per subscription: Forbidden (/bin/false), /bin/bash (chrooted) – locked in its
# web space – or a full shell such as /bin/bash. A full shell sees the whole server, and its keys file
# usually lies in the web space, where a hacked site (PHP runs as the same user) can add an SSH key.
# Reads passwd/group, the keys files' owners and modes, and what sshd applies (sshd -T). Read only.
# path_writable UID GID PATH – the first part of PATH (the file or one of its folders) the account
# can change: owner with write permission, its group with write permission, or writable by everyone
path_writable() {
  local uid=$1 gid=$2 p=$3 st o g m
  while :; do
    if [[ -e $p ]] && st=$(stat -c '%u %g %a' "$p" 2>/dev/null); then
      read -r o g m <<<"$st"; m=$(( 8#$m ))
      if { [[ $o == "$uid" ]] && (( m & 0200 )); } || { [[ $g == "$gid" ]] && (( m & 020 )); } ||
         { (( m & 02 )) && ! { [[ -d $p ]] && (( m & 01000 )); }; }; then
        echo "$p"; return 0
      fi
    fi
    [[ $p == / || -z $p ]] && return 1
    p=$(dirname "$p")
  done
}
ssh_match() {   # ssh_match NAME PATTERN… – NAME matches one of sshd's patterns (* and ?, user@host: the user)
  local n=$1 p; shift
  # shellcheck disable=SC2053   # the patterns are globs on purpose, like sshd's
  for p; do [[ $n == ${p%%@*} ]] && return 0; done
  return 1
}
ssh_denied() {   # ssh_denied USER – sshd refuses the account (AllowUsers/DenyUsers/AllowGroups/DenyGroups)
  local u=$1 cfg g du dg au ag
  cfg=$(sshd_cfg "$u")
  du=$(awk '$1 == "denyusers" { $1 = ""; print }' <<<"$cfg");  dg=$(awk '$1 == "denygroups" { $1 = ""; print }' <<<"$cfg")
  au=$(awk '$1 == "allowusers" { $1 = ""; print }' <<<"$cfg"); ag=$(awk '$1 == "allowgroups" { $1 = ""; print }' <<<"$cfg")
  # shellcheck disable=SC2086   # pattern lists, split on purpose
  {
    [[ -n $du ]] && ssh_match "$u" $du && return 0
    for g in $(id -nG "$u" 2>/dev/null); do [[ -n $dg ]] && ssh_match "$g" $dg && return 0; done
    [[ -n $au ]] && ! ssh_match "$u" $au && return 0
    if [[ -n $ag ]]; then
      for g in $(id -nG "$u" 2>/dev/null); do ssh_match "$g" $ag && return 1; done
      return 0
    fi
  }
  return 1
}
check_sshusers() {
  local gid members u id g home shell n=0 nnone=0 nchroot=0 nfull=0 ndenied=0 nsftp=0 nshell=0 fc f kf w keys sshd_ok=1
  local -a full=()
  echo ""
  IFS=: read -r _ _ gid members < <(getent group psacln 2>/dev/null)
  [[ -n $gid ]] || { echo "SSH access of Plesk system users: no group psacln – not a Plesk server, not checked"; return 0; }
  sshd_find && [[ -n $(sshd_cfg root) ]] || sshd_ok=0
  while IFS=: read -r u _ id g _ home shell; do
    [[ $g == "$gid" || ,$members, == *,"$u",* ]] || continue
    n=$((n + 1))
    case $shell in
      *nologin|*false|"") nnone=$((nnone + 1)); continue ;;
      */chrootsh)         nchroot=$((nchroot + 1)) ;;
      *)                  nfull=$((nfull + 1)); full+=("$u:$id:$g:$home:$shell") ;;
    esac
    (( sshd_ok )) || continue
    if ssh_denied "$u"; then ndenied=$((ndenied + 1)); continue; fi
    nshell=$((nshell + 1))
    fc=$(sshd_cfg "$u" | awk '$1 == "forcecommand" { print $2; exit }')
    [[ $fc == internal-sftp || $fc == */sftp-server ]] && nsftp=$((nsftp + 1))
  done < <(getent passwd 2>/dev/null)
  echo "SSH access of Plesk system users (group psacln, $n accounts):"
  echo "  locked in their web space (chrooted): $nchroot | full shell: $nfull | no SSH (Forbidden, /bin/false, nologin): $nnone"
  if (( sshd_ok )); then
    if (( nchroot + nfull )); then
      w=""; (( ndenied )) && w=" | refused by sshd (AllowUsers/DenyUsers…): $ndenied"
      echo "  of the $((nchroot + nfull)) with a shell: SFTP only (ForceCommand): $nsftp$w"
    fi
  else echo "  sshd -T gave no answer (sshd missing, or an error in sshd_config – then sshd won't start after the next restart: sshd -t shows it) – settings of sshd not checked"; fi
  for f in "${full[@]}"; do
    IFS=: read -r u id g home shell <<<"$f"
    if (( sshd_ok )) && ssh_denied "$u"; then echo "  full shell: $u ($shell) – sshd refuses it (AllowUsers/DenyUsers…), no SSH login"; continue; fi
    keys=""; w=""
    while IFS= read -r kf; do   # the first keys file the account can change, else the first one
      [[ -z $keys ]] && keys=$kf
      if w=$(path_writable "$id" "$g" "$kf"); then keys=$kf; break; fi
    done < <(ssh_keyfiles "$u" "$home" "$id")
    if [[ " $ALLOWED_FULL_SHELL_USERS " == *" $u "* ]]; then
      echo "  full shell: $u ($shell) – allowed (ALLOWED_FULL_SHELL_USERS)"
    else
      echo "  full shell: $u ($shell) – not locked in its web space, sees the whole server; the PHP of its sites runs as this user"
      echo "  Recommendation: Plesk → the subscription → Hosting & DNS → Hosting → SSH access: /bin/bash (chrooted) or Forbidden;"
      echo "  if intended: ALLOWED_FULL_SHELL_USERS=\"$u\""
      dalert "SSH: Plesk system user $u has a full shell ($shell), not locked in its web space – intended? Else set SSH access to chrooted or Forbidden in Plesk (intended: ALLOWED_FULL_SHELL_USERS)"
    fi
    if [[ -n $w ]]; then
      echo "  keys of $u: $keys – $w can be changed by $u itself: a hacked site (PHP runs as $u) can add an SSH key"
      echo "  Recommendation: keep the keys outside the web space, owned by root, e.g. in sshd_config: Match User $u /"
      echo "  AuthorizedKeysFile /etc/ssh/authorized_keys/%u"
      dalert "SSH: the keys file of $u ($keys) can be changed by $u itself – a hacked site of the subscription can add an SSH key for a full shell; keep the keys outside the web space, owned by root"
    else
      echo "  keys of $u: $keys – not changeable by $u"
    fi
  done
  return 0
}
# PHP versions without security support. Which version each domain uses (Plesk's database), which
# are installed (plesk bin php_handler --list) and still the default of a service plan – a plan with
# an old version gives every new subscription that version. The end of security support of each
# version comes, in this order, from PHP_EOL, from php.net's list of branches (once a day, kept in
# the state folder, PHP_EOL_ONLINE=0 = never), from the table below, else it is estimated from
# php.net's schedule since 8.2 (a new 8.x every November, security fixes until 31 Dec four years
# later: 8.N until 31 Dec 2024+N). A daily alert only when something changes: a domain that newly
# uses a version without support, or a version in use that loses it – once.
PHP_EOL_BUILTIN="5.6=2018-12-31 7.0=2019-01-10 7.1=2019-12-01 7.2=2020-11-30 7.3=2021-12-06 7.4=2022-11-28 8.0=2023-11-26 8.1=2025-12-31 8.2=2026-12-31 8.3=2027-12-31 8.4=2028-12-31 8.5=2029-12-31 8.6=2030-12-31"
PHP_EOL_URL="https://www.php.net/releases/states.php"
php_states() {   # php.net's JSON list of branches (stdin) → "8.1=2025-12-31" lines, only well-formed ones
  tr -d '\n' | awk '{
    s = $0
    while (match(s, /"[0-9]+\.[0-9]+" *: *\{[^}]*\}/)) {
      e = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
      v = e; sub(/^"/, "", v); sub(/".*/, "", v)
      if (match(e, /"security_support_end" *: *"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/)) {
        d = substr(e, RSTART, RLENGTH); sub(/.*"/, "", d); print v "=" d
      }
    } }'
}
php_eol_load() {   # fills PHPEOL[version]=date and PHPEOL_SRC[version]=source
  local f="$STATE_DIR/php_eol" kv new
  declare -gA PHPEOL=() PHPEOL_SRC=()
  for kv in $PHP_EOL_BUILTIN; do PHPEOL[${kv%%=*}]=${kv#*=}; PHPEOL_SRC[${kv%%=*}]=built-in; done
  if (( PHP_EOL_ONLINE )) && command -v curl >/dev/null; then
    if [[ ! -s $f || -n $(find "$f" -mmin +1380 2>/dev/null) ]]; then
      new=$(T 20 curl -fsS --connect-timeout 5 --max-time 15 "$PHP_EOL_URL" 2>/dev/null | php_states)
      if [[ $(grep -c . <<<"$new") -ge 5 ]]; then echo "$new" >"$f.tmp" && mv "$f.tmp" "$f"; fi
    fi
    if [[ -s $f ]]; then
      while IFS='=' read -r k v; do
        [[ $k =~ ^[0-9]+\.[0-9]+$ && $v =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
        PHPEOL[$k]=$v; PHPEOL_SRC[$k]=php.net
      done <"$f"
    fi
  fi
  for kv in $PHP_EOL; do
    [[ ${kv%%=*} =~ ^[0-9]+\.[0-9]+$ && ${kv#*=} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
    PHPEOL[${kv%%=*}]=${kv#*=}; PHPEOL_SRC[${kv%%=*}]=PHP_EOL
  done
}
php_eol() {   # php_eol VERSION – "date source", estimated for an unknown 8.x, nothing if unknown
  local v=$1
  if [[ -n ${PHPEOL[$v]:-} ]]; then echo "${PHPEOL[$v]} ${PHPEOL_SRC[$v]}"
  elif [[ $v =~ ^8\.([0-9]+)$ ]] && (( BASH_REMATCH[1] >= 2 )); then echo "$((2024 + BASH_REMATCH[1]))-12-31 estimated"; fi
}
php_state() {   # php_state VERSION TODAY – eol, soon (within 90 days), ok or unknown
  local e d
  e=$(php_eol "$1"); [[ -n $e ]] || { echo unknown; return; }
  d=${e%% *}
  if [[ ! $d > $2 ]]; then echo eol
  elif [[ ! $d > $(date -d "$2 + 90 days" +%F 2>/dev/null || echo 9999) ]]; then echo soon
  else echo ok; fi
}
php_join() {   # php_join MAX – stdin lines joined with ", ", the first MAX and "…"
  awk -v m="$1" 'NR <= m { o = o (NR > 1 ? ", " : "") $0 } END { if (NR > m) o = o ", …"; print o }'
}
check_php() {
  local today handlers doms plans v st e src f="$STATE_DIR/php_domains" d h n line out=""
  local -A hver=() hfull=() dcount=() dlist=() plan=() installed=() now=() prev=()
  local vv fv
  today=$(date +%F)
  php_eol_load
  echo ""
  if ! command -v plesk >/dev/null; then
    v=$(T "$CMD_TIMEOUT" php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)
    if [[ -z $v ]]; then echo "PHP: no php command – not checked"; return 0; fi
    e=$(php_eol "$v"); st=$(php_state "$v" "$today")
    echo "PHP (php command, no Plesk): $v – $(php_say "$st" "$e")"
    [[ $st == eol ]] && echo "  Recommendation: update to a version with security support"
    return 0
  fi
  # handler id → version, installed handlers (enabled ones count as installed)
  handlers=$(T "$CMD_TIMEOUT" plesk bin php_handler --list 2>/dev/null)
  # the id, the first column that is only "major.minor" (the display name may have spaces) and the
  # full version (first "major.minor.patch")
  while read -r h v fv; do
    hver[$h]=$v; installed[$v]=1; [[ -n $fv && -z ${hfull[$v]:-} ]] && hfull[$v]=$fv
  done < <(awk '{ v = ""; f = ""
      for (i = 2; i <= NF; i++) { if (v == "" && $i ~ /^[0-9]+\.[0-9]+$/) v = $i; if (f == "" && $i ~ /^[0-9]+\.[0-9]+\.[0-9]+$/) f = $i }
      if (v != "") print $1, v, f }' <<<"$handlers")
  doms=$(T "$CMD_TIMEOUT" plesk db -Ne "SELECT d.name, h.php_handler_id FROM domains d JOIN hosting h ON h.dom_id = d.id WHERE h.php = 'true'" 2>/dev/null)
  plans=$(T "$CMD_TIMEOUT" plesk db -Ne "SELECT t.name, c.type, c.login, td.value FROM Templates t JOIN TmplData td ON td.tmpl_id = t.id LEFT JOIN clients c ON c.id = t.owner_id WHERE td.element = 'php_handler_id' AND t.type = 'domain'" 2>/dev/null)
  while IFS=$'\t' read -r d h; do
    [[ -n $d ]] || continue
    v=${hver[$h]:-}; [[ -n $v ]] || { [[ $h =~ php([0-9])([0-9]+) ]] && v="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"; }
    [[ -n $v ]] || v="? ($h)"
    now[$d]=$v; dcount[$v]=$(( ${dcount[$v]:-0} + 1 )); dlist[$v]+="$d"$'\n'
  done <<<"$doms"
  while IFS=$'\t' read -r n st line h; do
    [[ -n $n ]] || continue
    v=${hver[$h]:-}; [[ -n $v ]] || { [[ $h =~ php([0-9])([0-9]+) ]] && v="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"; }
    [[ -n $v ]] || continue
    if [[ $st == admin || -z $line ]]; then plan[$v]+="$n"$'\n'; else plan[$v]+="$n ($st $line)"$'\n'; fi
  done <<<"$plans"
  echo "PHP versions (security support per ${PHP_EOL_URL%%/releases*}; domains with PHP: ${#now[@]}):"
  for v in $(printf '%s\n' "${!dcount[@]}" "${!installed[@]}" "${!plan[@]}" | sort -uV); do
    e=$(php_eol "$v"); st=$(php_state "$v" "$today"); vv=$v; [[ -n ${hfull[$v]:-} ]] && vv="$v (${hfull[$v]})"
    if [[ -n ${dcount[$v]:-} ]]; then
      line="  $vv – ${dcount[$v]} domain(s), $(php_say "$st" "$e")"
      [[ $st == eol || $st == soon ]] && line+=": $(sed '/^$/d' <<<"${dlist[$v]}" | sort | php_join 8)"
      echo "$line"
    elif [[ -n ${plan[$v]:-} ]]; then
      echo "  $vv – no domain, but the default of $(grep -c . <<<"${plan[$v]}") service plan(s): $(sed '/^$/d' <<<"${plan[$v]}" | php_join 6) – $(php_say "$st" "$e")"
      [[ $st == eol || $st == soon ]] && echo "  Recommendation: set a newer PHP version in these plans – new subscriptions get this one"
    else
      echo "  $vv – installed, used by no domain and no service plan – $(php_say "$st" "$e")"
      [[ $st == eol ]] && echo "  Recommendation: remove it (Tools & Settings → Updates → Add/Remove Components)"
    fi
    [[ $st == unknown ]] && echo "  (support end of $v unknown – add it to PHP_EOL, e.g. PHP_EOL=\"$v=YYYY-12-31\")"
  done
  (( ${#now[@]} )) || echo "  no domain with PHP"
  # alert only on a change: a domain that newly uses a version without support (new domain, switched,
  # or its version lost support since the last check); the first check names all of them once
  if [[ -f $f ]]; then while IFS=$'\t' read -r d v st; do prev[$d]="$v $st"; done <"$f"; fi
  local -a newly=()
  : >"$f.tmp"
  for d in "${!now[@]}"; do
    v=${now[$d]}; st=$(php_state "$v" "$today")
    printf '%s\t%s\t%s\n' "$d" "$v" "$st" >>"$f.tmp"
    [[ $st == eol && ${prev[$d]:-} != "$v eol" ]] && newly+=("$d ($v)")
  done
  mv "$f.tmp" "$f"
  if (( ${#newly[@]} )); then
    out=$(printf '%s\n' "${newly[@]}" | sort | php_join 8)
    dalert "PHP: ${#newly[@]} domain(s) now use a PHP version without security support: $out – switch them to a supported version (Plesk: the domain → PHP)"
  fi
  return 0
}
php_say() {   # php_say STATE "DATE SOURCE" – words for the report
  local d=${2%% *} src=${2#* }
  case $1 in
    eol)     echo "WITHOUT security support since $d ($src)" ;;
    soon)    echo "security support ends $d ($src) – within 90 days" ;;
    ok)      echo "supported until $d ($src)" ;;
    *)       echo "support end unknown" ;;
  esac
}
# Reachable from outside: database servers and the Plesk installer. A database that listens on all
# addresses and is not filtered can be attacked directly (password guessing, bugs of the server);
# Plesk only opens it with "Allow local MySQL server to accept external connections". The Plesk
# installer (port 8447) runs only while it is used, but Plesk's firewall allows it from everywhere by
# default. Reads what listens (ss) and the rules of the Plesk Firewall (plesk ext firewall --list-json):
# a rule's "from" holds the selected sources – none: the action applies to everyone; some: the action
# applies to them, the opposite to everyone else. A firewall in front of the server (at the hosting
# provider) is not visible from here. Read only.
# class:default port:name:processes – the port is taken from the running server (ss -p), so a database
# on another port is checked on that one; the default only when ss shows no process names
FW_SERVICES="mysql:3306:MySQL/MariaDB:mysqld|mariadbd postgresql:5432:PostgreSQL:postgres|postmaster"
fw_listen() {   # fw_listen PORT – the local addresses with a TCP socket listening on PORT (ss on stdin)
  awk -v port="$1" '$1 == "LISTEN" { a = $4; p = a; sub(/.*:/, "", p); h = a; sub(/:[^:]*$/, "", h)
    if (p == port && !(h in seen)) { seen[h] = 1; print h } }'
}
fw_procports() {   # fw_procports REGEX – the TCP ports a process named REGEX listens on (ss -p on stdin)
  awk -v re="^(${1})$" '$1 == "LISTEN" && match($0, /users:\(\("[^"]*"/) {
    n = substr($0, RSTART + 9, RLENGTH - 10); if (n !~ re) next
    p = $4; sub(/.*:/, "", p); if (!(p in seen)) { seen[p] = 1; print p } }' | sort -n
}
fw_loopback() { [[ $1 =~ ^(127\.|\[?::1\]?$|\[?::ffff:127\.) || $1 == *%lo ]]; }
fw_rules() {   # Plesk Firewall rules (JSON on stdin) → "class TAB direction TAB action TAB from TAB ports", one per rule
  tr '\n' ' ' | awk 'BEGIN { RS = "}" }
    function val(k,   v) { if (!match($0, "\"" k "\" *: *(\"[^\"]*\"|\\[[^]]*\\])")) return ""
      v = substr($0, RSTART, RLENGTH); sub(/^"[^"]*" *: */, "", v); gsub(/[]["]/, "", v); gsub(/\\\//, "/", v)
      gsub(/ *, */, ", ", v); sub(/^ +/, "", v); sub(/ +$/, "", v); return v }
    { c = val("class"); if (c != "") print c "\t" val("direction") "\t" val("action") "\t" val("from") "\t" val("ports") }'
}
# fw_reach PORT – "all", "none", "only: SOURCES" or "all except: SOURCES" for TCP PORT: from the first
# input rule in $FW_RULES whose ports cover it (single ports and ranges, e.g. 49152-65535/tcp), else
# the catch-all input rule; nothing without a rule
fw_reach() {
  local r act from
  r=$(awk -F'\t' -v port="$1" '$2 == "input" && $1 != "catchall" {
      n = split($5, ps, / *, */)
      for (i = 1; i <= n; i++) {
        q = ps[i]; sub(/^ip[46]:/, "", q); if (q !~ /\/tcp$/) continue; sub(/\/tcp$/, "", q)
        if (split(q, r2, "-") == 2) { if (port + 0 >= r2[1] + 0 && port + 0 <= r2[2] + 0) { print; f = 1; exit } }
        else if (q == port) { print; f = 1; exit }
      } }
    END { if (!f) exit 1 }' <<<"$FW_RULES") ||
    r=$(awk -F'\t' '$1 == "catchall" && $2 == "input" { print; exit }' <<<"$FW_RULES")
  [[ -n $r ]] || return 0
  act=$(cut -f3 <<<"$r"); from=$(cut -f4 <<<"$r")   # not read: it would merge the empty fields between tabs
  case $act/${from:+list} in
    allow/)     echo all ;;
    deny/)      echo none ;;
    allow/list) echo "only: $from" ;;
    deny/list)  echo "all except: $from" ;;
  esac
}
fw_from() { if [[ $1 == all ]]; then echo everywhere; else echo "everywhere except ${1#all except: }"; fi; }
# kfw_reach PORT – the same answer as fw_reach ("all", "none", "only: …", "all except: …"), from the
# rules the kernel actually applies (iptables-save / ip6tables-save on stdin, table filter): whatever
# put them there – the Plesk Firewall, fail2ban, another security tool, a script or a command by hand.
# Follows a new TCP connection to PORT from the internet through the chain INPUT and the chains it
# jumps to, up to the first ACCEPT, DROP or REJECT for everyone, else the policy of INPUT. Rules for
# certain sources (-s, an ipset with -m set … src) only decide for those sources. What can't be judged
# from the rule alone (limits, recent, tcp flags, a negation) counts as a match for ACCEPT and as no
# match for DROP – in doubt the port is rated as more open, not less. Loopback rules (-i lo), rules
# only for established connections and the bans of fail2ban (chains and ipsets f2b-…) don't count. $KFW_SETS: "NAME ENTRIES" per ipset, for the labels.
kfw_reach() {
  awk -v port="$1" -v sets="${KFW_SETS:-}" '
    function inports(v,   n, i, a, r) {   # "22", "1000:2000", "22,80,1000:2000"
      n = split(v, a, ",")
      for (i = 1; i <= n; i++) {
        if (split(a[i], r, ":") == 2) { if (port + 0 >= r[1] + 0 && port + 0 <= r[2] + 0) return 1 }
        else if (a[i] + 0 == port + 0) return 1
      }
      return 0
    }
    # parse RULE → M ("yes", "no", "maybe"), S (source label or ""), J (target)
    function parse(l,   t, n, k, neg, o, v, p) {
      gsub(/"[^"]*"/, "x", l)
      n = split(l, t, " "); M = "yes"; S = ""; J = ""; p = ""; neg = 0
      for (k = 3; k <= n; k++) {
        o = t[k]
        if (o == "!") { neg = 1; continue }
        v = t[k + 1]
        if (o == "-p" || o == "--protocol") { k++; if (neg) M = (M == "no" ? M : "maybe"); else if (v !~ /^(tcp|6|all|0)$/) M = "no" }
        else if (o == "-s" || o == "--source") { k++; if (neg) { if (M != "no") M = "maybe" }
          else if (v !~ /^(0\.0\.0\.0\/0|::\/0)$/) { sub(/\/(32|128)$/, "", v); S = v } }
        else if (o == "-i" || o == "--in-interface") { k++; if (v == "lo" && !neg) M = "no" }
        else if (o == "--dport" || o == "--destination-port" || o == "--dports" || o == "--destination-ports" || o == "--ports") {
          k++; if (neg) { if (inports(v)) M = "no" } else if (!inports(v)) M = "no" }
        else if (o == "--state" || o == "--ctstate") { k++
          if ((v ~ /(^|,)NEW(,|$)/) == neg) M = "no" }
        else if (o == "--match-set") { k += 2
          if (t[k] ~ /src/) { if (neg) { if (M != "no") M = "maybe" } else S = "ipset " v } }
        else if (o == "--syn") { if (neg) M = "no" }
        else if (o == "--tcp-flags") { k += 2; if (M != "no") M = "maybe" }
        else if (o == "-m" || o == "--match") { k++; if (v ~ /^(limit|hashlimit|recent|connlimit|string|time|u32|bpf|statistic|owner|geoip|xt_geoip)$/ && M != "no") M = "maybe" }
        else if (o == "--sport" || o == "--sports" || o == "--source-port" || o == "--source-ports") { k++; if (M != "no") M = "maybe" }
        else if (o == "-j" || o == "--jump" || o == "-g" || o == "--goto") { k++; J = v }
        neg = 0
      }
    }
    function decide(src, v) { if (!(src in dec)) { dec[src] = v; ord[++nord] = src } }
    # ev CHAIN SRC DEPTH – for everyone (SRC ""): "ACCEPT", "DROP" or "" (fell through / RETURN);
    # for one source: "T" when a rule decided for it, else ""
    function ev(ch, src, d,   i, m, s, j, e, r) {
      if (d > 20) return ""
      for (i = 1; i <= nr[ch]; i++) {
        parse(rl[ch, i]); m = M; s = S; j = J
        if (m == "no" || j == "") continue
        if (s != "" && src != "" && s != src) continue
        e = (s != "") ? s : src
        if (j == "ACCEPT" || j == "DROP" || j == "REJECT") {
          if (m == "maybe" && j != "ACCEPT") continue
          if (e == "") return (j == "ACCEPT") ? "ACCEPT" : "DROP"
          # bans of fail2ban (its chains f2b-…, its ipsets f2b-…) are no rule about the port
          if (j != "ACCEPT" && (ch ~ /^f2b-/ || e ~ /^ipset f2b-/)) { if (src != "") return "T"; continue }
          decide(e, j == "ACCEPT" ? "ACCEPT" : "DROP")
          if (src != "") return "T"
          continue
        }
        if (j == "RETURN") { if (m == "maybe" || s != "") continue; return "" }
        if (j in chain) {
          r = ev(j, e, d + 1)
          if (e == "" && r != "") return r
          if (src != "" && r == "T") return "T"
        }
      }
      return ""
    }
    function label(x) { return (x in setn) ? x " (" setn[x] " entries)" : x }
    function list(v,   i, n, out) {
      for (i = 1; i <= nord; i++) if (dec[ord[i]] == v) { n++; if (n <= 5) out = out (n > 1 ? ", " : "") label(ord[i]) }
      if (n > 5) out = out " and " (n - 5) " more"
      return out
    }
    BEGIN { n = split(sets, a, "\n"); for (i = 1; i <= n; i++) if (split(a[i], b, " ") == 2) setn["ipset " b[1]] = b[2] }
    /^\*/ { tab = substr($0, 2); next }
    tab != "filter" { next }
    /^:/ { c = substr($1, 2); chain[c] = 1; pol[c] = $2; next }
    $1 == "-A" { chain[$2] = 1; rl[$2, ++nr[$2]] = $0 }
    END {
      r = ev("INPUT", "", 0)
      if (r == "") r = (pol["INPUT"] ~ /^(DROP|REJECT)$/) ? "DROP" : "ACCEPT"
      if (r == "ACCEPT") { x = list("DROP"); print (x == "" ? "all" : "all except: " x) }
      else { x = list("ACCEPT"); print (x == "" ? "none" : "only: " x) }
    }'
}
fw_open() { [[ $1 == all || $1 == "all except:"* ]]; }   # reachable for (nearly) everyone
# fw_kernel PORT ADDRESSES – the kernel's answer for IPv4 and, if the port listens on IPv6 and the
# server has a global IPv6 address, for IPv6. Sets FWK_ANS to the answer that decides (the more open
# one) and FWK_TXT to "IPv4: …; IPv6: …" when the two differ, else empty
fw_kernel() {
  local port=$1 addrs=$2 r4="" r6=""
  [[ $addrs == *0.0.0.0* || $addrs == *'*'* || $addrs =~ (^|, )[0-9]+\. ]] && r4=$(kfw_reach "$port" <<<"$KFW4")
  if [[ -n $KFW_V6 && ( $addrs == *'['* || $addrs == *'*'* || $addrs == *::* ) ]]; then
    if [[ -n $KFW6 ]]; then r6=$(kfw_reach "$port" <<<"$KFW6"); else r6=all; fi
  fi
  FWK_ANS=${r4:-$r6}; FWK_TXT=""
  if fw_open "$r6" && ! fw_open "$r4"; then FWK_ANS=$r6; fi
  [[ -n $r4 && -n $r6 && $r4 != "$r6" ]] && FWK_TXT="IPv4: $r4; IPv6: $r6"
  return 0
}
fw_say() {   # fw_say ANSWER – the answer in words: "from everywhere", "only from …", "nobody"
  case $1 in
    all|"all except:"*) echo "from $(fw_from "$1")" ;;
    none)    echo "for nobody" ;;
    only:*)  echo "${1/only:/only from}" ;;
    IPv4:*)  local a=${1#IPv4: } b; b=${a#*; IPv6: }; a=${a%%; IPv6: *}; echo "over IPv4 $(fw_say "$a"), over IPv6 $(fw_say "$b")" ;;
  esac
}
check_firewall() {
  local ss_out fw="" e svc cls port def name procs ports addrs ext reach a loc src p kw
  echo ""
  if ! command -v ss >/dev/null; then echo "Reachable from outside: ss not found – not checked"; return 0; fi
  ss_out=$(T "$CMD_TIMEOUT" ss -ltnpH 2>/dev/null || T "$CMD_TIMEOUT" ss -ltnp 2>/dev/null || T "$CMD_TIMEOUT" ss -ltn 2>/dev/null)
  FW_RULES=""
  if command -v plesk >/dev/null; then
    e=$(T "$CMD_TIMEOUT" plesk ext firewall --is-enabled 2>/dev/null | tr -d '[:space:]')
    if [[ $e == enabled ]]; then
      FW_RULES=$(T "$CMD_TIMEOUT" plesk ext firewall --list-json 2>/dev/null | fw_rules)
      [[ -n $FW_RULES ]] && fw="Plesk Firewall"
    fi
  fi
  # the rules the kernel applies – they win over what the Plesk Firewall has stored
  KFW4=""; KFW6=""; KFW_SETS=""; KFW_V6=""
  if command -v iptables-save >/dev/null; then KFW4=$(T "$CMD_TIMEOUT" iptables-save -t filter 2>/dev/null | grep -v '^#' || true); fi
  if command -v ip6tables-save >/dev/null; then KFW6=$(T "$CMD_TIMEOUT" ip6tables-save -t filter 2>/dev/null | grep -v '^#' || true); fi
  [[ $KFW4 == *"-A "* || $KFW4 == *":INPUT DROP"* || $KFW4 == *":INPUT REJECT"* ]] || KFW4=""
  [[ $KFW6 == *"-A "* || $KFW6 == *":INPUT DROP"* || $KFW6 == *":INPUT REJECT"* ]] || KFW6=""
  if command -v ipset >/dev/null; then KFW_SETS=$(T "$CMD_TIMEOUT" ipset list -t 2>/dev/null | awk '/^Name: / { n = $2 } /^Number of entries: / { print n, $4 }' || true); fi
  if command -v ip >/dev/null; then KFW_V6=$(ip -6 -o addr show scope global 2>/dev/null | head -1 || true); fi
  e="databases"; command -v plesk >/dev/null && e+=", Plesk installer"
  if [[ -n $KFW4 ]]; then src="firewall rules in the kernel (iptables)"; else src=${fw:+rules of the $fw}; fi
  echo "Reachable from outside ($e)${src:+ – $src}:"
  for svc in $FW_SERVICES; do
    IFS=: read -r cls def name procs <<<"$svc"
    ports=$(fw_procports "$procs" <<<"$ss_out"); [[ -n $ports ]] || ports=$def
    for port in $ports; do
      addrs=$(fw_listen "$port" <<<"$ss_out")
      if [[ -z $addrs ]]; then echo "  $name ($port): not listening"; continue; fi
      ext=""; loc=""
      while IFS= read -r a; do if fw_loopback "$a"; then loc+="${loc:+, }$a"; else ext+="${ext:+, }$a"; fi; done <<<"$addrs"
      if [[ -z $ext ]]; then echo "  $name ($port): listens only locally ($loc) – not reachable from outside"; continue; fi
      reach=""; kw=""
      if [[ -n $KFW4 ]]; then
        fw_kernel "$port" "$ext"; reach=$FWK_ANS; kw=$FWK_TXT
      elif [[ -n $fw ]]; then reach=$(fw_reach "$port"); fi
      case $reach in
        none)  echo "  $name ($port): listens on $ext, the firewall blocks it – Recommendation: let it listen only locally, if no application connects from outside" ;;
        only:*) echo "  $name ($port): listens on $ext, the firewall allows it ${kw:+$(fw_say "$kw") – }${reach/only:/only from}" ;;
        all|"all except:"*)
          echo "  $name ($port): listens on $ext, the firewall allows it ${kw:+$(fw_say "$kw"): }from $(fw_from "$reach") – reachable from the internet"
          if [[ $cls == mysql ]]; then
            echo "  Recommendation: if no application connects from outside, let it listen only locally (Plesk: Tools & Settings → Database Servers"
            echo "  → Settings: untick \"Allow local MySQL server to accept external connections\"), else allow only the addresses that need it"
          else echo "  Recommendation: if no application connects from outside, let it listen only locally, else allow only the addresses that need it"; fi
          dalert "Database: $name listens on $ext and the firewall allows port $port from everywhere – reachable from the internet (password guessing, server bugs); let it listen only locally, or allow only the addresses that need it" ;;
        *) if [[ -n $fw ]]; then e="no rule for it in the Plesk Firewall"; else e="firewall not checked (no Plesk Firewall)"; fi
           echo "  $name ($port): listens on $ext – $e: make sure port $port is filtered, if no application connects from outside" ;;
      esac
      fw_compare "$port" "$reach"
    done
  done
  if command -v plesk >/dev/null; then
    p="Plesk installer (8447, runs only while used)"
    if [[ -n $KFW4 ]]; then reach=$(kfw_reach 8447 <<<"$KFW4")
    elif [[ -n $fw ]]; then reach=$(fw_reach 8447)
    else reach=-; fi
    case $reach in
      -) echo "  $p: Plesk Firewall not enabled or not installed – not checked" ;;
      all|"all except:"*)
        echo "  $p: the firewall allows it from $(fw_from "$reach")"
        (( WARN_INSTALLER_OPEN )) && {
          echo "  Recommendation: allow it only from your own addresses, or block it – Tools & Settings → Firewall → rule"
          echo "  \"Plesk installer\": Sources, or Action \"Deny\" – and update over SSH as root: plesk installer --select-release-latest --upgrade-installed-components"
          echo "  (it runs only while used, but then anyone can reach its login)"; } ;;
      none)   echo "  $p: the firewall blocks it (updates over SSH: plesk installer --select-release-latest --upgrade-installed-components)" ;;
      only:*) echo "  $p: the firewall allows it ${reach/only:/only from}" ;;
      *)      echo "  $p: no firewall rule found" ;;
    esac
    [[ $reach != - ]] && fw_compare 8447 "$reach"
  fi
  if [[ -n $KFW4 ]]; then
    e=""
    if command -v nft >/dev/null; then
      e=$(T "$CMD_TIMEOUT" nft list tables 2>/dev/null | awk '$1 == "table" && !($2 ~ /^ip6?$/ && $3 ~ /^(filter|nat|mangle|raw|security)$/) { printf "%s%s %s", (n++ ? ", " : ""), $2, $3 }' || true)
    fi
    [[ -n $e ]] && echo "  (nftables has more tables: $e – their rules are not read here; nft list ruleset shows them)"
    [[ -z $fw ]] && command -v plesk >/dev/null && echo "  (Plesk Firewall not enabled or not installed – the rules above come from elsewhere)"
  elif command -v nft >/dev/null && [[ -n $(T "$CMD_TIMEOUT" nft list tables 2>/dev/null || true) ]]; then
    echo "  (no iptables rules, but nftables has tables – their rules are not read here; nft list ruleset shows them)"
  fi
  echo "  (a firewall in front of the server, e.g. at the hosting provider, is not visible from here)"
  return 0
}
# fw_compare PORT KERNEL-ANSWER – a note when the Plesk Firewall's own rule says the opposite of what
# the kernel does (open vs. closed): another program or a command by hand changed the rules, or the
# Plesk Firewall's changes were never applied. Banned IPs (fail2ban) alone are no difference.
fw_compare() {
  local p
  [[ -n $KFW4 && -n $FW_RULES ]] || return 0
  p=$(fw_reach "$1")
  [[ -n $p ]] || return 0
  if fw_open "$p" && ! fw_open "$2"; then
    echo "  note: the Plesk Firewall's rule allows port $1 from $(fw_from "$p"), but the kernel's rules don't – changed by another program or by hand?"
  elif ! fw_open "$p" && fw_open "$2"; then
    echo "  note: the Plesk Firewall's rule $( [[ $p == none ]] && echo "blocks port $1" || echo "allows port $1 ${p/only:/only from}" ), but the kernel's rules let everyone in – changed by another program or by hand, or the Plesk Firewall's changes not applied?"
  fi
  return 0
}
# Mail forwarding to other providers (Plesk). A forwarded spam mail leaves from this server: Gmail,
# Microsoft & co. rate this server's IP for it and throttle or reject its mail – for every customer.
# Plesk runs the spam filter before forwarding (tested with a blocklisted sender): spam that is deleted
# or moved to the Spam folder of the mailbox is not forwarded, spam that is only marked is. "Move"
# needs a copy kept in the mailbox: with "Do not deliver copies of forwarded emails" Plesk doesn't
# offer it, and a "move" left from before keeps nothing back – listed like "mark". What else keeps spam out: the
# SpamAssassin size limit (Plesk's default of 256000 bytes lets bigger spam through unchecked) and a
# DNS blocklist for incoming mail. Read only: the report shows the setting and how to change it.
PSA_CONF=/etc/psa/psa.conf
PSA_SA_DEFAULT=256000
check_forwarding() {
  local a sf act tgt d n=0 nd=0 i lim rbl
  local -A hosted=() fwd_to=() fwd_sf=() fwd_act=() fwd_copy=()
  local -a order=() nofilter=() fwdspam=()
  echo ""; echo "Mail forwarding to other providers (spam that is only marked is forwarded too):"
  if ! command -v plesk >/dev/null; then echo "  not a Plesk server – not checked"; return 0; fi
  if pgrep -x rspamd >/dev/null 2>&1; then
    echo "  Rspamd runs (Plesk Email Security?) – its spam actions are not read here; check that spam is blocked, not only marked, for forwarding addresses"
  else
    while IFS= read -r d; do [[ -n $d ]] && hosted[${d,,}]=1; done < <(T "$CMD_TIMEOUT" plesk db -Ne "SELECT name FROM domains UNION SELECT name FROM domain_aliases" 2>/dev/null)
    # address, spam filter on (true/false), action (delete | move | text = mark | - = none; never empty: read
    # with a tab IFS would merge two tabs), copy kept in the mailbox (true/false), forwarding target.
    # Only active forwarding: mail_group = 'true' is the switch "Switch on mail forwarding" – the
    # addresses in mail_redir stay when it is switched off
    while IFS=$'\t' read -r a sf act cp tgt; do
      [[ -n $a && -n $tgt ]] || continue
      d=${tgt##*@}; d=${d,,}
      [[ -n ${hosted[$d]:-} ]] && continue                     # forwarding to a mailbox on this server
      if [[ -z ${fwd_sf[$a]+x} ]]; then order+=("$a"); fwd_sf[$a]=$sf; fwd_act[$a]=$act; fwd_copy[$a]=$cp; fi
      [[ " ${fwd_to[$a]:-} " == *" $d "* ]] || fwd_to[$a]="${fwd_to[$a]:+${fwd_to[$a]} }$d"
    done < <(T "$CMD_TIMEOUT" plesk db -Ne "SELECT CONCAT(m.mail_name, '@', d.name), m.spamfilter, IFNULL(NULLIF(p.value, ''), '-'), m.delivery, r.address FROM mail m JOIN domains d ON d.id = m.dom_id JOIN mail_redir r ON r.mn_id = m.id LEFT JOIN spamfilter s ON s.username = CONCAT(m.mail_name, '@', d.name) LEFT JOIN spamfilter_preferences p ON p.spamfilter_id = s.id AND p.preference = 'action' WHERE m.mail_group = 'true'" 2>/dev/null)
    for a in "${order[@]}"; do
      n=$((n + 1))
      if [[ ${fwd_sf[$a]} != true ]]; then nofilter+=("$a → ${fwd_to[$a]// /, }")
      elif [[ ${fwd_act[$a]} == delete ]] || [[ ${fwd_act[$a]} == move && ${fwd_copy[$a]} == true ]]; then nd=$((nd + 1))
      else
        case ${fwd_act[$a]} in
          move) act="set to move, but no copy is kept in the mailbox" ;;
          text) act="marked" ;;
          *)    act="no action set" ;;
        esac
        fwdspam+=("$a → ${fwd_to[$a]// /, } (spam $act)")
      fi
    done
    if (( n == 0 )); then
      echo "  no address forwards to another provider"
    else
      echo "  $n address(es) forward to other providers: $nd keep spam back (delete, or move with a copy kept), ${#fwdspam[@]} forward it, ${#nofilter[@]} without spam filter"
      for i in "${nofilter[@]}"; do echo "  ! no spam filter: $i"; done
      for i in "${fwdspam[@]}"; do echo "  - spam forwarded too: $i"; done
      if (( ${#fwdspam[@]} )); then
        echo "  Recommendation: set the spam filter of these addresses to \"Delete spam\" (Plesk: Mail → address → Spam Filter,"
        echo "  or: plesk bin spamassassin --update ADDRESS -action del) – or to \"Move spam to the Spam folder\" with copies"
        echo "  kept in the mailbox. Marked spam is forwarded, and the receiving provider rates this server for it."
      fi
      (( ${#nofilter[@]} )) && dalert "Mail: ${#nofilter[@]} address(es) forward to other providers without spam filter: ${nofilter[*]:0:3}$( (( ${#nofilter[@]} > 3 )) && echo " …") – all spam goes out from this server; switch the filter on and set it to delete spam"
    fi
  fi
  # the SpamAssassin size limit: bigger mails pass unchecked – and spammers send them big on purpose
  lim=$(awk '$1 == "SA_MAX_MAIL_SIZE" {print $2; exit}' "$PSA_CONF" 2>/dev/null)
  if [[ -z $lim ]] || { [[ $lim =~ ^[0-9]+$ ]] && (( lim <= PSA_SA_DEFAULT )); }; then
    echo "  Spam filter size limit: ${lim:-$PSA_SA_DEFAULT} bytes (Plesk's default) – bigger mails are not checked, and spam is sent bigger"
    echo "  on purpose. Recommendation: SA_MAX_MAIL_SIZE 5242880 (5 MB) in $PSA_CONF (read for every mail, no restart)"
  else
    echo "  Spam filter size limit: $lim bytes ($(awk -v b="$lim" 'BEGIN{printf "%.1f MB", b/1048576}'))"
  fi
  # DNS blocklist for incoming mail (Plesk: Tools & Settings → Mail Server Settings → DNS blocklist)
  rbl=$(T "$CMD_TIMEOUT" postconf -h smtpd_client_restrictions smtpd_recipient_restrictions 2>/dev/null |
    grep -oE 'reject_rbl_client [^ ,=]+' | awk '{print $2}' | sort -u | tr '\n' ' ')
  if [[ -n ${rbl// } ]]; then echo "  DNS blocklist for incoming mail: ${rbl% }"
  else echo "  DNS blocklist for incoming mail: none – Recommendation: e.g. zen.spamhaus.org (Plesk: Tools & Settings → Mail Server Settings)"; fi
  return 0
}

check_mailboxes() {
  local who lim sub f used pct n=0 nolim=0 nofile=0 d mb h where kb utot=0 umax=0 uwho="" big
  echo ""; echo "Mailboxes (fill level of the size limit; warning from WARN_MAILBOX_PCT=$WARN_MAILBOX_PCT %, without a limit from WARN_MAILBOX_UNLIMITED_GB=$WARN_MAILBOX_UNLIMITED_GB GB):"
  if [[ -z $MAILNAMES_DIR || ! -d $MAILNAMES_DIR ]]; then echo "  mailbox directory MAILNAMES_DIR=\"$MAILNAMES_DIR\" not found – skipped"; return 0; fi
  {
    if command -v plesk >/dev/null; then
      T "$CMD_TIMEOUT" plesk db -Ne "SELECT CONCAT(m.mail_name, '@', d.name), m.mbox_quota, IFNULL(l.value, -1) FROM mail m JOIN domains d ON d.id = m.dom_id LEFT JOIN Subscriptions s ON s.object_id = IF(d.webspace_id > 0, d.webspace_id, d.id) AND s.object_type = 'domain' LEFT JOIN SubscriptionProperties sp ON sp.subscription_id = s.id AND sp.name = 'limitsId' LEFT JOIN Limits l ON l.id = sp.value AND l.limit_name = 'mbox_quota' WHERE m.postbox = 'true'" 2>/dev/null
    else
      # without Plesk: every <domain>/<mailbox> with a maildirsize file, limit from its first line
      for f in "$MAILNAMES_DIR"/*/*/Maildir/maildirsize; do
        [[ -f $f ]] || continue
        h=${f%/Maildir/maildirsize}; mb=${h##*/}; d=${h%/*}; d=${d##*/}
        printf '%s@%s\t%s\t-1\n' "$mb" "$d" "$(head -1 "$f" | grep -oE '^[0-9]+' || echo -1)"
      done
    fi
  } >"$TMP.mbx"
  while IFS=$'\t' read -r who lim sub; do
    [[ -n $who ]] || continue
    [[ $lim =~ ^[0-9]+$ ]] && (( lim > 0 )) || lim=$sub
    if ! [[ $lim =~ ^[0-9]+$ ]] || (( lim <= 0 )); then
      # no limit: size of the Maildir folder (maildirsize is often missing or stale without a quota)
      nolim=$((nolim + 1))
      d="$MAILNAMES_DIR/${who#*@}/${who%@*}/Maildir"
      [[ -d $d ]] || continue
      kb=$(T "$FIND_TIMEOUT" du -sk "$d" 2>/dev/null | awk 'NR == 1 { print $1 }')
      [[ $kb =~ ^[0-9]+$ ]] || continue
      used=$(( kb * 1024 )); utot=$(( utot + used ))
      (( used > umax )) && { umax=$used; uwho=$who; }
      if (( WARN_MAILBOX_UNLIMITED_GB > 0 && used > WARN_MAILBOX_UNLIMITED_GB * 1073741824 )); then
        dalert "Mail: mailbox $who has no size limit and holds $(fmt_bytes "$used") (more than $WARN_MAILBOX_UNLIMITED_GB GB) – it fills the disk and the backups. Set a size limit, or have the customer delete or archive mail"
      fi
      continue
    fi
    f="$MAILNAMES_DIR/${who#*@}/${who%@*}/Maildir/maildirsize"
    if [[ ! -r $f ]]; then nofile=$((nofile + 1)); continue; fi
    used=$(maildir_used "$f"); n=$((n + 1))
    pct=$(( used * 100 / lim ))
    printf '%d\t%s\t%s\t%s\n' "$pct" "$who" "$(fmt_bytes "$used")" "$(fmt_bytes "$lim")" >>"$TMP.mbp"
    if (( WARN_MAILBOX_PCT > 0 && pct >= WARN_MAILBOX_PCT )); then
      dalert "Mail: mailbox $who is $pct % full ($(fmt_bytes "$used") of $(fmt_bytes "$lim")) – when it is full, mail to it is rejected. Raise its size limit, or have the customer delete or archive mail"
    fi
  done <"$TMP.mbx"
  if [[ -s $TMP.mbp ]]; then
    sort -t$'\t' -k1,1nr "$TMP.mbp" | head -5 | awk -F'\t' '{ printf "  %3d %%  %s  (%s of %s)\n", $1, $2, $3, $4 }'
  fi
  where="in Plesk"; command -v plesk >/dev/null || where="in maildirsize"
  big=""; [[ -n $uwho ]] && big="; largest: $uwho $(fmt_bytes "$umax"), all together $(fmt_bytes "$utot")"
  echo "  $n mailbox(es) checked; $nolim unlimited (no size limit set $where$big), $nofile without maildirsize (not counted)"
  rm -f "$TMP.mbp"
  return 0
}
check_enabled() {
  (( ONLY_MODE )) && return 0
  case $1 in
    serverdns) (( SERVER_DNS_CHECK )) ;;
    domaindns) (( DOMAIN_DNS_CHECK )) ;;
    exposed)   (( EXPOSED_FILES_CHECK )) ;;
    webshell)  (( WEBSHELL_CHECK )) ;;
    mailauth)  (( MAILAUTH_CHECK )) ;;
    mailboxes) (( WARN_MAILBOX_PCT > 0 || WARN_MAILBOX_UNLIMITED_GB > 0 )) ;;
    forwarding) (( FORWARD_CHECK )) ;;
    https)     (( HTTPS_CHECK )) ;;
    xmlrpc)    (( XMLRPC_CHECK )) ;;
    persistence) (( PERSISTENCE_CHECK )) ;;
    kmodules)  [[ -n ${RARE_MODULES// /} ]] ;;
    named)     (( WARN_NAMED_IPV6 > 0 )) ;;
    firewall)  (( FIREWALL_CHECK )) ;;
    sshusers)  (( SSHUSERS_CHECK )) ;;
    php)       (( PHP_CHECK )) ;;
    *) return 0 ;;
  esac
}
# checks that need dig are skipped silently without it (mailauth prints a note)
check_needs_dig() { [[ $1 == serverdns || $1 == domaindns || $1 == https ]]; }

# theme_heading THEME – the heading of a theme in the report and the summary: framed by a line
# of # above and below, so the start of a theme stands out when scrolling
theme_heading() {
  local h="######## $1 ########"
  printf '%s\n%s\n%s\n' "${h//?/#}" "$h" "${h//?/#}"
}
# theme_of CHECK – the theme of a check (THEME_*): MAIL, ACCESS, WEB or SYSTEM; SCRIPT for
# alerts of the script itself (outside a check)
theme_of() {
  local t v
  [[ $1 == script ]] && { echo SCRIPT; return 0; }
  for t in $THEMES; do v=THEME_$t; [[ " ${!v} " == *" $1 "* ]] && { echo "$t"; return 0; }; done
  echo SYSTEM
}
# part NAME – the rest of the running hourly check's output goes to a part of its own, with its
# alerts counted for NAME: for a check whose findings belong to two themes (panel → certrenew)
part() {
  CUR_CHECK=$1
  [[ -n ${PARTS:-} ]] && BODY=$PARTS/h.$1
  return 0
}
run_hourly() {   # run_hourly NAME… – each check writes its part of the report: $PARTS/h.NAME
  local c body=$BODY
  PARTS=$TMPD/parts; mkdir -p "$PARTS"
  for c in "$@"; do
    check_enabled "$c" || continue
    step "$c"; CUR_CHECK=$c; BODY=$PARTS/h.$c
    "check_$c"
    BODY=$body
  done
  CUR_CHECK=script
  return 0
}
# run_daily NAME… – section text to stdout, alerts to $DALERTS; the check of each alert and the
# byte range of each check's text in $DAILY_OUT (the file stdout goes to) go to $DJSON, cached
# like the text (daily_parts splits the text by it)
run_daily() {
  local c s=0 t0 t1 dt=() d
  t0=$SECONDS
  : >"$DALERTS"
  [[ -n ${DJSON:-} ]] && : >"$DJSON"
  echo "As of: $(date '+%Y-%m-%d %H:%M %Z')"
  daily_mark _start; detect_pubip6; daily_mark
  for c in "$@"; do
    check_enabled "$c" || continue
    check_needs_dig "$c" && ! command -v dig >/dev/null && continue
    step "daily: $c"; CUR_CHECK=$c
    [[ -n ${DJSON:-} ]] && s=$(fsize "${DAILY_OUT:-}")
    t1=$SECONDS
    if [[ " ${DAILY_SKIP:-} " == *" $c "* ]]; then
      echo ""; echo "Check $c: skipped – an earlier run today was stopped during it. Run it by hand to see why: $(basename "$0") --only $c"
      dalert "Script: the daily check $c was skipped – an earlier run today was stopped during it (blocked?), its results are missing today; run it by hand to see why: $(basename "$0") --only $c"
    else
      daily_mark "$c"; "check_$c"; daily_mark
    fi
    dt+=("$(( SECONDS - t1 )) $c")
    [[ -n ${DJSON:-} ]] && jline S "$c" 1 "$s" "$(fsize "${DAILY_OUT:-}")" >>"$DJSON"
  done
  # how long they took, with the slowest checks (5 s and more) – they wait for DNS and web servers
  d=$(printf '%s\n' "${dt[@]}" | sort -rn | awk '$1 >= 5 && n < 3 {printf "%s%s %s", (n++ ? ", " : ""), $2, $1 " s"}')
  echo ""
  echo "Daily checks took $(fmt_dur $(( SECONDS - t0 )))${d:+ (slowest: $d)}"
  CUR_CHECK=script
  return 0
}
# daily_parts TEXT INDEX – the daily text split into one part per check ($PARTS/d.NAME), plus
# its time (d._asof) and how long the checks took (d._took). Without an index: one part "daily"
daily_parts() {
  local text=$1 idx=$2 typ c d s e last=0
  PARTS=$TMPD/parts; mkdir -p "$PARTS"
  [[ -s $text ]] || return 0
  sed -n '1s/^As of: //p' "$text" >"$PARTS/d._asof"
  if [[ -s $idx ]] && grep -q '^S' "$idx"; then
    while IFS=$'\t' read -r typ c d s e; do
      [[ $typ == S && $c =~ ^[a-z0-9_]+$ && $s =~ ^[0-9]+$ && $e =~ ^[0-9]+$ ]] || continue
      (( e > s )) || continue
      tail -c +"$(( s + 1 ))" "$text" | head -c "$(( e - s ))" >>"$PARTS/d.$c"
      (( e > last )) && last=$e
    done <"$idx"
    tail -c +"$(( last + 1 ))" "$text" | grep -m1 '^Daily checks took ' >"$PARTS/d._took"
  else
    sed '1{/^As of: /d}' "$text" >"$PARTS/d.daily"
  fi
  return 0
}
# assemble_body – the parts of the checks into the report body, theme by theme: a heading, the
# sections of the hourly checks, then "THEME – daily checks" with the texts of the daily checks.
# A theme without any part (--only) is left out. With JSON_REPORT=1 each part becomes a section.
assemble_body() {
  [[ -d ${PARTS:-} ]] || return 0
  local t v c f s asof="" took="" known=" " list=() hp=() dp=() first
  [[ -s $PARTS/d._asof ]] && asof=$(<"$PARTS/d._asof")
  [[ -s $PARTS/d._took ]] && took=$(<"$PARTS/d._took")
  for t in $THEMES; do v=THEME_$t; known+="${!v} "; done
  for t in $THEMES; do
    v=THEME_$t; read -ra list <<<"${!v}"
    if [[ $t == SYSTEM ]]; then   # parts of checks no theme lists
      for f in "$PARTS"/[hd].*; do
        c=${f##*/}; c=${c#?.}
        [[ -e $f && $c != _* && $known != *" $c "* && " ${list[*]} " != *" $c "* ]] && list+=("$c")
      done
    fi
    hp=(); dp=()
    for c in "${list[@]}"; do
      [[ -s $PARTS/h.$c ]] && hp+=("$c")
      [[ -s $PARTS/d.$c ]] && grep -q '[^[:space:]]' "$PARTS/d.$c" && dp+=("$c")
    done
    (( ${#hp[@]} + ${#dp[@]} )) || continue
    { echo; theme_heading "$t"; } >>"$BODY"
    for c in "${hp[@]}"; do
      s=$(fsize "$BODY"); cat "$PARTS/h.$c" >>"$BODY"
      jrec S "$c" 0 "$s" "$(fsize "$BODY")"
    done
    (( ${#dp[@]} )) || continue
    section "$t – daily checks${asof:+ (as of $asof)}"
    first=1
    for c in "${dp[@]}"; do
      (( first )) || echo >>"$BODY"; first=0
      s=$(fsize "$BODY")
      # without the blank lines around it: one blank line between two checks
      awk 'NF { for (; b > 0; b--) print ""; started = 1; print; next } started { b++ }' "$PARTS/d.$c" >>"$BODY"
      jrec S "$c" 1 "$s" "$(fsize "$BODY")"
    done
    [[ $t == SYSTEM && -n $took ]] && { echo; echo "$took"; } >>"$BODY"
  done
  rm -rf "$PARTS"
  return 0
}
# sort_alerts – the alerts by theme (MAIL, ACCESS, WEB, SYSTEM, then those of the script), the
# critical ones first within a theme, otherwise in the order they were raised; ALERT_THEME: the
# theme of each
sort_alerts() {
  local i t sv a=() c=() th=() o
  local -A rank=([MAIL]=1 [ACCESS]=2 [WEB]=3 [SYSTEM]=4 [SCRIPT]=5)
  ALERT_THEME=()
  (( ${#ALERTS[@]} )) || return 0
  for i in "${!ALERTS[@]}"; do
    t=$(theme_of "${ALERT_CHK[i]%% *}"); th[i]=$t
    sv=1; [[ $(alert_severity "${ALERTS[i]}") == critical ]] && sv=0
    printf '%d %d %d\n' "${rank[$t]:-4}" "$sv" "$i"
  done >"$TMPD/alert_order"
  while read -r _ _ o; do
    a+=("${ALERTS[o]}"); c+=("${ALERT_CHK[o]}"); ALERT_THEME+=("${th[o]}")
  done < <(sort -n -k1,1 -k2,2 -k3,3 "$TMPD/alert_order")
  ALERTS=("${a[@]}"); ALERT_CHK=("${c[@]}")
  return 0
}
# fmt_dur SECONDS – "42 s" or "3 min 12 s"
fmt_dur() { if (( $1 < 60 )); then echo "$1 s"; else echo "$(( $1 / 60 )) min $(( $1 % 60 )) s"; fi; }
# replay_daily_alerts – the cached daily alerts become alerts of this report, each with the name
# of its check (from $DJSON) – for the theme it is shown under, and for the JSON report
replay_daily_alerts() {
  local a i=0 chk=()
  if [[ -s ${DJSON:-} ]]; then
    mapfile -t chk < <(awk -F'\t' '$1 == "A" { print $2 }' "$DJSON")
    (( ${#chk[@]} == $(grep -c '' "$DALERTS" 2>/dev/null) )) || chk=()
  fi
  ALERT_DAILY=1
  [[ -f $DALERTS ]] && while IFS= read -r a; do
    CUR_CHECK=${chk[i]:-daily}; i=$(( i + 1 ))
    [[ -n $a ]] && alert "$a"
  done <"$DALERTS"
  ALERT_DAILY=0; CUR_CHECK=script
  return 0
}
# daily checks run once per day (first run after midnight); later runs reuse the cached text.
# After an update or a change of the configuration file they run again right away, so the
# daily checks show the new results (and the new version line) at once instead of from the
# next night on. "Update" means the script file changed – also between two releases.
# They also run again after packages were installed or removed (apt/dnf upgrade), and after a
# reboot: otherwise an installed security update, or "reboot required" after the reboot, would
# stay in the report until the next day.
PKG_DB=""   # the package database whose time counts; empty: dpkg's, or the RPM database
pkgdb_stamp() {   # pkgdb_stamp – modification time of the package database, or nothing
  local f
  for f in ${PKG_DB:-/var/lib/dpkg/status /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages}; do
    [[ -f $f ]] && { stat -c %Y "$f" 2>/dev/null; return 0; }
  done
  return 0
}
BOOT_ID_FILE=/proc/sys/kernel/random/boot_id   # changes with every boot (Linux)
boot_stamp() { [[ -r $BOOT_ID_FILE ]] && cat "$BOOT_ID_FILE"; return 0; }
self_sum() {   # self_sum – short checksum of this script and its configuration file
  cat "$(readlink -f "$0" 2>/dev/null || echo "$0")" "$CONF" 2>/dev/null |
    { sha256sum 2>/dev/null || cksum; } | awk '{print substr($1, 1, 12)}'
}
# daily_mark [CHECK] – note the daily check about to run in daily_unfinished; without CHECK: it is done
daily_mark() {
  [[ -n ${DAILY_UN:-} ]] || return 0
  if [[ -n ${1:-} ]]; then echo "$1" >>"$DAILY_UN"; else sed -i '$d' "$DAILY_UN"; fi
}
# An aborted run (MAX_RUNTIME, killed) must not cost the results of the day: the next run repeats the
# daily checks without the one that was running – so a check somebody manages to block takes only
# itself out, and an alert says so. After DAILY_TRIES aborted runs: no more tries until the next day,
# so that the hourly part still gets reported.
DAILY_TRIES=3
daily_checks() {
  local daily="$STATE_DIR/daily.txt" stamp un="$STATE_DIR/daily_unfinished" DAILY_UN="" DAILY_SKIP="" bad
  DALERTS="$STATE_DIR/daily_alerts.txt"; DAILY_TEXT=$daily; DJSON="$STATE_DIR/daily_index.txt"
  rm -f "$STATE_DIR/daily_json.txt"   # its name before 1.21.0, written only with JSON_REPORT=1
  stamp="$(date +%F) $VERSION $(self_sum) $(pkgdb_stamp) $(boot_stamp)"
  # a new day (or script, configuration, packages …), or repeat by hand (rm daily_date): start afresh
  if [[ $(cat "$STATE_DIR/daily_date" 2>/dev/null) != "$stamp" ]]; then echo "$stamp" >"$un"; fi
  if [[ -f $un ]]; then bad=$(tail -n +2 "$un" | sort -u | xargs); fi
  if [[ -f $un ]] && (( $(wc -l <"$un") > DAILY_TRIES )); then
    alert "Script: the daily checks could not finish today – $DAILY_TRIES runs were stopped during them (${bad//_start/start}); the daily results are those of an earlier day"
  elif [[ -f $un ]]; then
    DAILY_UN=$un; DAILY_SKIP=$bad
    echo "$stamp" >"$STATE_DIR/daily_date"
    DJSON+=.new                            # text and index of the same run, both or neither
    # shellcheck disable=SC2086  # a list of check names, one argument each – split on purpose
    DAILY_OUT=$daily.new run_daily $DAILY_CHECKS >"$daily.new" 2>/dev/null; mv "$daily.new" "$daily"
    DJSON=${DJSON%.new}
    if [[ -f $DJSON.new ]]; then mv "$DJSON.new" "$DJSON"; else rm -f "$DJSON"; fi
    rm -f "$un"
  fi
  daily_parts "$daily" "$DJSON"
  replay_daily_alerts
  return 0
}

write_report() {
  assemble_body
  sort_alerts
  {
    echo "Server report $HOST – $NOW${ONLY:+ (only: $ONLY)} – plesk-server-report v$VERSION"
    if (( ${#ALERTS[@]} )); then
      echo "STATUS: WARNING (${#ALERTS[@]})"
      local i g=""
      for i in "${!ALERTS[@]}"; do   # grouped by theme, the theme with its number of alerts
        if [[ ${ALERT_THEME[i]} != "$g" ]]; then
          g=${ALERT_THEME[i]}
          printf '%s (%d):\n' "$g" "$(printf '%s\n' "${ALERT_THEME[@]}" | grep -cx "$g")"
        fi
        printf ' ! %s\n' "${ALERTS[i]}"
      done
    else
      echo "STATUS: OK"
    fi
    [[ -s $TMPD/notes ]] && sed 's/^/ i /' "$TMPD/notes"
    cat "$BODY"
    echo ""
    # run time up to the report (the upload follows; its time is from the previous run)
    local ut=""; [[ -r $STATE_DIR/upload_time ]] && ut=$(<"$STATE_DIR/upload_time"); [[ $ut =~ ^[0-9]+$ ]] || ut=""
    [[ -n ${RUN_START:-} ]] && echo "Run time: $(fmt_dur $(( $(date +%s) - RUN_START )))${ut:+ (upload in the previous run: $(fmt_dur "$ut"))}"
    if (( GEO_OK )); then echo "IP geolocation: DB-IP.com Lite databases (CC BY 4.0)"
    elif [[ -n $GEO_NOTE ]]; then echo "$GEO_NOTE"; fi
  } | LC_ALL=C tr -d '\000-\010\013-\037\177' >"$REPORT"   # file names and the like: no terminal control sequences
  chmod 600 "$REPORT"
  write_json
}
# alert_severity TEXT – "critical" (signs of a compromise or an outage: act now) or "warning"
# (check it). Only in the JSON reports – the text report doesn't show it. Listed in the README
# ("Severity"); tests/json.bats checks one example of every critical alert.
alert_severity() {
  case $1 in
    # "password compromised?", but often a trip or a phone on the move
    "Mail: mailbox "*" logged in via IMAP/POP3 from a new country"*) echo warning ;;
    # critical: outgoing spam, a hijacked mailbox or WordPress login; malware, backdoors, exposed
    # secrets; outages
    "Mail: server IP "*" is listed on "*|"DNS: domain "*" is listed on "*|\
    *"password compromised?"*|*"password guessed?"*|"Mail: mailbox "*" with a foreign sender domain – spam?"|\
    "Web: "*"brute force succeeded?"*|\
    "Web: "*" new PHP file(s) in wp-content/uploads"*|"Web: suspicious "*|\
    "Web: "*" served the sensitive file "*|"Web: "*" exposes "*" publicly"*|\
    "Login: SSH login as "*" – not meant for SSH: "*|"Access: new SSH key "*|"Access: account "*" has UID 0"*|"Access: /etc/ld.so.preload "*|\
    "Cron: "*"suspicious"*|"Process: "*|\
    "Service(s) failed: "*|"fail2ban is not running"*|"Crash: "*"nginx "*|"Crash: "*"apache "*|"Crash: "*"plesk-panel "*|"RAM: the kernel killed processes"*|\
    "DNS: "*" does not resolve"*|"TLS: mail certificate on port "*" has expired"*) echo critical ;;
    *) echo warning ;;
  esac
}
# utf8_clean – drop byte sequences that are not UTF-8 (a log line can hold any bytes; JSON must be UTF-8)
utf8_clean() {
  # glibc iconv -c exits with 1 when it dropped something – that is the point, not an error
  if command -v iconv >/dev/null; then iconv -c -f UTF-8 -t UTF-8 2>/dev/null || true
  else LC_ALL=C tr '\200-\377' '?'; fi
}
# write_json – the JSON report next to the text report (JSON_REPORT=1): report-<date>-<time>.json.
# Format in the README ("JSON report"). Built from ALERTS/ALERT_CHK and $TMPD/json; the text
# report is not parsed. alerts[].new: the alert's key (alert_key, figures left out) was not in
# any report of the last 24 hours ($STATE_DIR/json_alerts_seen).
write_json() {
  # switched off: no outdated out/latest.json for a dashboard to show
  json_on || { (( ${ONLY_MODE:-0} )) || rm -f "${OUT_DIR:-/nonexistent}/latest.json"; return 0; }
  local f=${REPORT%.txt}.json sf="$STATE_DIR/json_alerts_seen" line typ chk d s e src i now asof="" geo=""
  local -a keys=()
  now=$(date +%s)
  local seenf=$sf; [[ -f $seenf ]] || seenf=/dev/null
  [[ -n ${DAILY_TEXT:-} && $DAILY_TEXT != "${BODY:-}" && -s $DAILY_TEXT ]] && asof=$(sed -n '1s/^As of: //p' "$DAILY_TEXT")
  if (( GEO_OK )); then geo="DB-IP.com Lite databases (CC BY 4.0)"; else geo=${GEO_NOTE:-}; fi
  for i in "${!ALERTS[@]}"; do keys[i]=$(alert_key "${ALERTS[i]}"); done
  {
    for i in "${!ALERTS[@]}"; do
      read -r chk d <<<"${ALERT_CHK[i]:-script 0}"
      jline A "$chk" "$d" "${keys[i]}" "$(alert_severity "${ALERTS[i]}")" "${ALERTS[i]}"
    done
    [[ -f $TMPD/json ]] && while IFS= read -r line; do
      typ=${line%%$'\t'*}
      if [[ $typ == S ]]; then
        IFS=$'\t' read -r _ chk d s e <<<"$line"
        src=$BODY
        [[ -r $src && $s =~ ^[0-9]+$ && $e =~ ^[0-9]+$ ]] || continue
        (( e > s )) || continue
        printf 'S\t%s\t%s\n' "$chk" "$d"
        tail -c +"$(( s + 1 ))" "$src" | head -c "$(( e - s ))" | sed 's/^/L\t/'
      else
        printf '%s\n' "$line"
      fi
    done <"$TMPD/json"
  } | LC_ALL=C tr -d '\000-\010\013-\037\177' | utf8_clean |
    awk -F'\t' -v seenf="$seenf" -v now="$now" -v version="$VERSION" -v host="$HOST" \
        -v utc="$(date -u -d "@${RUN_START:-$now}" '+%Y-%m-%dT%H:%M:%SZ')" -v loc="${NOW:-}" \
        -v only="${ONLY:-}" -v report="${REPORT##*/}" -v asof="$asof" -v geo="$geo" '
      function esc(x) { gsub(/\\/, "\\\\", x); gsub(/"/, "\\\"", x); gsub(/\t/, "\\t", x); return "\"" x "\"" }
      function str(x) { return x == "" ? "null" : esc(x) }
      function after(x, n,   p) { while (n-- > 0) { p = index(x, "\t"); if (!p) return ""; x = substr(x, p + 1) } return x }
      FILENAME == seenf { if (now - $2 < 86400) seen[$1] = 1; next }
      $1 == "A" { na++; ac[na] = $2; ad[na] = $3; ak[na] = $4; av[na] = $5; at[na] = after($0, 5); if ($5 == "critical") crit = 1; next }
      $1 == "N" { nn++; nc[nn] = $2; nt[nn] = after($0, 2); next }
      $1 == "M" { if (!($2 in mv)) { nm++; mn[nm] = $2; mv[$2] = $3 } next }
      $1 == "S" { ns++; sc[ns] = $2; sd[ns] = $3; st[ns] = ""; sl[ns] = 0; next }
      $1 == "L" && ns { l = after($0, 1)
        # title: the "== … ==" heading of a section, or for a daily check its first line when it ends with ":"
        if (sd[ns] == 0 && st[ns] == "" && sl[ns] == 0 && l ~ /^== .* ==$/) { st[ns] = substr(l, 4, length(l) - 6); next }
        # a further heading in the part of an hourly check (mail): a section of its own
        if (sd[ns] == 0 && l ~ /^== .* ==$/) { ns++; sc[ns] = sc[ns - 1]; sd[ns] = 0; st[ns] = substr(l, 4, length(l) - 6); sl[ns] = 0; next }
        if (sd[ns] == 1 && st[ns] == "" && sl[ns] == 0 && l ~ /^[^ ].*:$/) { st[ns] = substr(l, 1, length(l) - 1); next }
        if (sl[ns] == 0 && l ~ /^ *$/) next
        sx[ns, ++sl[ns]] = l; next }
      END {
        print "{"
        print "  \"schema\": 1,"
        print "  \"generator\": \"plesk-server-report\","
        print "  \"version\": " esc(version) ","
        print "  \"host\": " esc(host) ","
        print "  \"time\": " esc(utc) ","
        print "  \"time_local\": " esc(loc) ","
        print "  \"only\": " str(only) ","
        print "  \"report\": " esc(report) ","
        print "  \"pseudonymised\": false,"
        print "  \"status\": " (na ? "\"warning\"" : "\"ok\"") ","
        print "  \"level\": " (crit ? "\"critical\"" : na ? "\"warning\"" : "\"ok\"") ","
        printf "  \"alerts\": ["
        for (i = 1; i <= na; i++)
          printf "%s\n    {\"check\": %s, \"daily\": %s, \"severity\": %s, \"key\": %s, \"new\": %s, \"text\": %s}", (i > 1 ? "," : ""),
            esc(ac[i]), (ad[i] ? "true" : "false"), esc(av[i]), esc(ak[i]), ((ak[i] in seen) ? "false" : "true"), esc(at[i])
        print (na ? "\n  ]," : "],")
        printf "  \"notes\": ["
        for (i = 1; i <= nn; i++) printf "%s\n    {\"check\": %s, \"text\": %s}", (i > 1 ? "," : ""), esc(nc[i]), esc(nt[i])
        print (nn ? "\n  ]," : "],")
        printf "  \"metrics\": {"
        for (i = 1; i <= nm; i++) printf "%s\n    %s: %s", (i > 1 ? "," : ""), esc(mn[i]), mv[mn[i]]
        print (nm ? "\n  }," : "},")
        printf "  \"sections\": ["
        for (i = 1; i <= ns; i++) {
          n = sl[i]; while (n > 0 && sx[i, n] ~ /^ *$/) n--
          printf "%s\n    {\"check\": %s, \"daily\": %s, \"title\": %s, \"lines\": [", (i > 1 ? "," : ""),
            esc(sc[i]), (sd[i] ? "true" : "false"), str(st[i])
          for (j = 1; j <= n; j++) printf "%s\n      %s", (j > 1 ? "," : ""), esc(sx[i, j])
          printf "%s]}", (n ? "\n    " : "")
        }
        print (ns ? "\n  ]," : "],")
        print "  \"daily_as_of\": " str(asof) ","
        print "  \"geo\": " str(geo)
        print "}"
      }' "$seenf" - >"$f.new" 2>/dev/null
  if [[ -s $f.new ]]; then mv "$f.new" "$f"
  else rm -f "$f.new"; logger -t plesk-server-report "writing the JSON report $f failed" 2>/dev/null; return 0; fi
  chmod 600 "$f"
  # the newest one also as out/latest.json, for tools on the server (not with --only: its report is not kept)
  if [[ $f == "$OUT_DIR"/* ]]; then cp -p "$f" "$OUT_DIR/latest.json.new" && mv "$OUT_DIR/latest.json.new" "$OUT_DIR/latest.json"; fi
  # remember the keys of this report's alerts for "new" (last seen; entries older than 24 h go)
  if can_write_state; then
    { [[ -f $sf ]] && cat "$sf"; for i in "${!keys[@]}"; do printf '%s\t%s\n' "${keys[i]}" "$now"; done; } |
      awk -F'\t' -v now="$now" '$2 ~ /^[0-9]+$/ && now - $2 < 86400 { if ($2 > t[$1]) t[$1] = $2 }
        END { for (k in t) printf "%s\t%s\n", k, t[k] }' | sort >"$sf.new" && mv "$sf.new" "$sf"
  fi
  return 0
}

# ---------------------------------------------------------------- 24-hour summary
# Condenses the local reports of the last SUMMARY_HOURS into one file (summary.txt):
# every alert with count and first/last time, totals and peaks per section, and every
# line of the rarely filled sections (logins, new PHP files, login ≠ from, webmail, …).
# A reviewer (human or AI) reads only this file – it has the themes of the reports, fail2ban and
# the newest daily checks – instead of every single report. Built from the report files, so nothing is lost
# that a report contains; the per-run reports stay as they are.
# write_summary_json OUTFILE – summary.json (JSON_REPORT=1): the JSON reports of the last
# SUMMARY_HOURS condensed – every run with status, level, number of alerts and its figures, every
# alert once with severity, count, first and last time. Reads only the JSON the script wrote
# itself (one alert or figure per line, see write_json), never the text reports. Format: README.
write_summary_json() {
  local outf=$1 files
  if ! json_on; then (( ${ONLY_MODE:-0} || ${SUMMARY_ONLY:-0} )) || rm -f "$outf"; return 0; fi
  files=$(find "$OUT_DIR" -maxdepth 1 -name 'report-*.json' -mmin -$(( SUMMARY_HOURS * 60 )) 2>/dev/null | sort)
  if [[ -z $files ]]; then rm -f "$outf"; return 0; fi
  # shellcheck disable=SC2086  # a list of report files (names without spaces, made by the script) – split on purpose
  awk -v version="$VERSION" -v host="$HOST" -v hours="$SUMMARY_HOURS" \
      -v utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ')" '
    function esc(x) { gsub(/\\/, "\\\\", x); gsub(/"/, "\\\"", x); return "\"" x "\"" }
    # tok(NAME) – the raw JSON value of "NAME": in line L (a string with its quotes, or a word)
    function tok(name,   p, r) {
      p = index(L, "\"" name "\": "); if (!p) return ""
      r = substr(L, p + length(name) + 4)
      if (substr(r, 1, 1) == "\"") { match(r, /^"([^"\\]|\\.)*"/); return substr(r, 1, RLENGTH) }
      match(r, /^[a-z0-9.-]+/); return substr(r, 1, RLENGTH)
    }
    FNR == 1 { nr++; inm = 0; rs[nr] = "\"ok\""; rl[nr] = ""; rn[nr] = 0; rm[nr] = ""; rc[nr] = 0 }
    { L = $0; sub(/,$/, "", L) }
    L ~ /^  "(time|report|status|level)": / { v = tok(substr(L, 4, index(substr(L, 4), "\"") - 1))
      if (L ~ /^  "time"/) rt[nr] = v; else if (L ~ /^  "report"/) rr[nr] = v
      else if (L ~ /^  "status"/) rs[nr] = v; else rl[nr] = v
      next }
    L ~ /^  "metrics": \{$/ { inm = 1; next }
    inm && L ~ /^  \}/ { inm = 0; next }
    inm { sub(/^ +/, "", L); rm[nr] = rm[nr] (rm[nr] == "" ? "" : ", ") L; next }
    L ~ /^    \{"check": / && index(L, "\"key\": ") && index(L, "\"text\": ") {
      k = tok("key"); sv = tok("severity"); if (sv == "") sv = "\"warning\""   # 1.13.0 had no severity
      rn[nr]++; if (sv == "\"critical\"") { rc[nr] = 1; crit = 1 }
      if (!(k in cnt)) { na++; order[na] = k; first[k] = rt[nr] }
      cnt[k]++; last[k] = rt[nr]; chk[k] = tok("check"); dly[k] = tok("daily"); sev[k] = sv
      txt[k] = substr(L, index(L, "\"text\": ") + 8); sub(/\}$/, "", txt[k])
      next }
    function alertobj(k) {
      return "{\"check\": " chk[k] ", \"daily\": " dly[k] ", \"severity\": " sev[k] ", \"key\": " k \
             ", \"count\": " cnt[k] ", \"first\": " first[k] ", \"last\": " last[k] ", \"text\": " txt[k] "}"
    }
    END {
      if (!nr) exit 1
      print "{"
      print "  \"schema\": 1,"
      print "  \"generator\": \"plesk-server-report\","
      print "  \"version\": " esc(version) ","
      print "  \"host\": " esc(host) ","
      print "  \"time\": " esc(utc) ","
      print "  \"hours\": " hours ","
      print "  \"pseudonymised\": false,"
      print "  \"reports\": " nr ","
      print "  \"from\": " (rt[1] == "" ? "null" : rt[1]) ","
      print "  \"to\": " (rt[nr] == "" ? "null" : rt[nr]) ","
      print "  \"level\": " (crit ? "\"critical\"" : na ? "\"warning\"" : "\"ok\"") ","
      printf "  \"runs\": ["
      for (i = 1; i <= nr; i++) {
        lv = rl[i] != "" ? rl[i] : rc[i] ? "\"critical\"" : rn[i] ? "\"warning\"" : "\"ok\""
        printf "%s\n    {\"time\": %s, \"report\": %s, \"status\": %s, \"level\": %s, \"alerts\": %d, \"metrics\": {%s}}",
          (i > 1 ? "," : ""), (rt[i] == "" ? "null" : rt[i]), (rr[i] == "" ? "null" : rr[i]), rs[i], lv, rn[i], rm[i]
      }
      print "\n  ],"
      # critical alerts first, then the others, each in the order they first appeared
      printf "  \"alerts\": ["; n = 0
      for (i = 1; i <= na; i++) if (sev[order[i]] == "\"critical\"") printf "%s\n    %s", (n++ ? "," : ""), alertobj(order[i])
      for (i = 1; i <= na; i++) if (sev[order[i]] != "\"critical\"") printf "%s\n    %s", (n++ ? "," : ""), alertobj(order[i])
      print (n ? "\n  ]" : "]")
      print "}"
    }' $files >"$outf.new" 2>/dev/null
  if [[ -s $outf.new ]]; then mv "$outf.new" "$outf"; chmod 600 "$outf"
  else rm -f "$outf.new"; logger -t plesk-server-report "writing $outf failed" 2>/dev/null; fi
  return 0
}
summary_records() {   # summary_records FILE… – one tab-separated record per finding
  awk '
    function t(s) { gsub(/\t/, " ", s); return s }
    # "3 mails (16 attempts; queue IDs: A1, B2 +1 more)" → MA_M mails, MA_A attempts, MA_Q the queue IDs
    # (space-separated), MA_O mails without a listed queue ID (beyond the 20, or reports before 1.23.0:
    # their number counted attempts, so it can only be summed)
    function ma(x,   q) {
      MA_M = 0; MA_A = 0; MA_Q = ""; MA_O = 0
      if (match(x, /[0-9]+/)) MA_M = substr(x, RSTART, RLENGTH) + 0
      MA_A = (match(x, /[0-9]+ attempts/)) ? substr(x, RSTART, RLENGTH - 9) + 0 : MA_M
      if (match(x, /queue IDs: [^)]*/)) { q = substr(x, RSTART + 11, RLENGTH - 11)
        if (match(q, / \+[0-9]+ more$/)) { MA_O = substr(q, RSTART + 2, RLENGTH - 7) + 0; q = substr(q, 1, RSTART - 1) }
        gsub(/, /, " ", q); MA_Q = q }
      else MA_O = MA_M
    }
    FNR == 1 {
      tm = "?"; if (match($0, /[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]( [A-Z]+)?/)) tm = substr($0, RSTART, RLENGTH)
      sec = ""; sub_ = ""; cur = ""; grp = ""; head = 1; nrun++; next
    }
    FNR == 2 { print "RUN\t" tm "\t" $0; next }
    # the alerts at the top, grouped by theme: "MAIL (2):", then the " ! " lines
    head && /^[A-Z]+ \([0-9]+\):$/ { grp = $1; next }
    /^ ! / { a = substr($0, 4); if (!(a in ac)) { ac[a] = 0; af[a] = tm; ao[++nao] = a }; ac[a]++; al[a] = tm; ath[a] = grp; next }
    /^ i / { a = substr($0, 4); if (!(a in nc)) { nc[a] = 0; nf[a] = tm; no[++nno] = a }; nc[a]++; nl[a] = tm; next }
    /^######## / || /^#+$/ { head = 0; sec = ""; sub_ = ""; next }   # theme heading and its frame
    # the daily checks of a theme: kept from the newest report that has them
    /^== [A-Z]+ – daily checks/ { head = 0; sec = $0; dxt = $2; if (dxr[dxt] != nrun) { dxr[dxt] = nrun; dxn[dxt] = 0; dxh[dxt] = $0 }; next }
    /^== / { head = 0; sec = $0; sub_ = ""; next }
    # the lines below the last section: run time, GeoIP source
    /^(Run time: |IP geolocation: |GeoIP: )/ { sec = ""; next }
    sec ~ / – daily checks/ { dxl[dxt, ++dxn[dxt]] = $0; next }
    # ---------------- MAIL
    sec ~ /^== MAIL( ==|:)/ {
      if ($0 ~ /^Delivered: /) { n = split($0, x, /[^0-9]+/); dl += x[2]; df += x[3]; bo += x[4]; if (x[5] + 0 > mq) { mq = x[5] + 0; mqt = tm }; next }
      if ($0 ~ /^Rejections mentioning/) { r = $0; sub(/^[^:]*: /, "", r); ma(r); rja += MA_A; rjo += MA_O
        n = split(MA_Q, x, " "); for (i = 1; i <= n; i++) rjq[x[i]] = 1; next }
      if ($0 ~ /^  example: /) { if (nbx < 5) { l = $0; sub(/^  example: /, "", l); print "BLX\t" tm "\t" t(substr(l, 1, 260)); nbx++ }; next }
      if ($0 ~ /^Rejections of forwarded mail: /) { r = $0; sub(/^Rejections of forwarded mail: /, "", r); ma(r); fwr += MA_M; fwa += MA_A; next }
      # "  address → target: 1 mail rejected (16 attempts; queue IDs: …) (original sender: d)" – before 1.23.0: "…: 16 rejected (original sender: d)"
      if ($0 ~ /^  .* → .*: [0-9]+ (mails? )?rejected .*\(original sender: /) { k = $0; sub(/^  /, "", k); sub(/: [0-9]+ (mails? )?rejected .*/, "", k)
        ko = $0; sub(/^.*\(original sender: /, "(original sender: ", ko)
        r = $0; sub(/^.*→ [^:]*: /, "", r); sub(/ \(original sender: .*/, "", r); ma(r)
        k = k " " ko; fwka[k] += MA_A; fwko[k] += MA_O; fwoo += MA_O
        n = split(MA_Q, x, " "); for (i = 1; i <= n; i++) { if (!((k SUBSEP x[i]) in fwkq)) { fwkq[k SUBSEP x[i]] = 1; fwkm[k]++ }; fwall[x[i]] = 1 }
        fwb[k] = 1; next }
      if ($0 ~ /^  example \(forwarded\): /) { if (nfx < 3) { l = $0; sub(/^  example \(forwarded\): /, "", l); print "FWX\t" tm "\t" t(substr(l, 1, 260)); nfx++ }; next }
      if ($0 ~ /^Outgoing deliveries per (provider|receiving mail server)/) { sub_ = "prov"; next }
      if (sub_ == "prov" && $0 ~ /^  [^ ].* [0-9]+ \/ [0-9]+( \([0-9]+ mails?\))? \/ [0-9]+$/) {
        sub(/ \([0-9]+ mails?\)/, "")   # distinct mails: from the state file deferred_mails, not summed
        n = split($0, x, " "); pn = $0; sub(/^  /, "", pn); sub(/ +[0-9]+ \/ [0-9]+ \/ [0-9]+$/, "", pn)
        ps[pn] += x[n-4]; pd[pn] += x[n-2]; pb[pn] += x[n]; next }
      if ($0 ~ /^Watched recipient domain /) { sub_ = ""; w = $0; sub(/^Watched recipient domain /, "", w); sub(/:.*/, "", w)
        if (match($0, /[0-9]+ sent, [0-9]+ deferred, [0-9]+ bounced/)) { split(substr($0, RSTART, RLENGTH), x, /[^0-9]+/); ws[w] += x[1]; wd[w] += x[2]; wb[w] += x[3] }; next }
      if ($0 ~ /^  example \(watched\): /) { if (nwx < 5) { l = $0; sub(/^  example \(watched\): /, "", l); print "WATCHX\t" tm "\t" t(substr(l, 1, 260)); nwx++ }; next }
      if ($0 ~ /^Spam filter: /) { r = $0; sub(/^Spam filter: /, "", r); skt += r + 0
                                   if (match($0, /= [0-9]+ bytes/) || match($0, /limit of [0-9]+/)) { l = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", l); skl = l }; next }
      if ($0 ~ /^DNS blocklists for/ && $0 ~ /LISTED/) { print "BL\t" tm "\t" t($0); next }
      if ($0 ~ /^Mailbox full: /) { m = $0; sub(/^Mailbox full: /, "", m); n = m; sub(/ .*/, "", m); sub(/^[^ ]* [^ ]* /, "", n); print "MBF\t" tm "\t" (n + 0) "\t" t(m); next }
      if ($0 ~ /^Delivery confirmations \(DSN\) sent to other servers: /) { n = $0; sub(/.*servers: /, "", n); print "DSNO\t" tm "\t" (n + 0); next }
      if ($0 ~ /^Top senders/) { sub_ = "top"; next }
      if ($0 ~ /^Authenticated mailboxes/) { sub_ = "auth"; next }
      if ($0 ~ /^Mailboxes sending with a foreign/) { sub_ = "mism"; next }
      if ($0 ~ /^IMAP\/POP3 logins \(/) { sub_ = "imapf"; next }
      if ($0 ~ /^Mails sent by scripts/) { sub_ = "script"; next }
      if ($0 ~ /^Failed mail logins:/) { s = $0; sub(/.*SMTP /, "", s); a1 = s + 0; sub(/.*POP3 /, "", s); a2 = s + 0
                                         fs_ += a1; fd += a2; if (a1 + a2 > fm) { fm = a1 + a2; fmt = tm }; sub_ = "fip"; next }
      if ($0 ~ /^Most attacked mailboxes \(failed SMTP/) { sub_ = "fusr"; next }
      if ($0 ~ /^Failed logins from IPs with earlier/) { sub_ = "oldpw"; next }
      if ($0 ~ /^Mail logins from datacenters/) { sub_ = "dc"; next }
      if ($0 ~ /^  Login names that don.t exist: [0-9]+ \([0-9]+ attempts\)/) {   # different names per run: only the attempts add up
        split($0, x, /[^0-9]+/); noa += x[3]; if (x[2] + 0 > nom) { nom = x[2] + 0; nomt = tm }; next }
      if ($0 ~ /^Webmail \(Roundcube\)/) { sub_ = "wsend"; next }
      if ($0 ~ /^Failed webmail logins:/) { n = split($0, x, /[^0-9]+/); wf += x[2]; sub_ = "wfip"; next }
      if ($0 ~ /^Most attacked mailboxes \(failed webmail/) { sub_ = "wfusr"; next }
      if (sub_ == "auth" && $0 ~ /^ +[0-9]+ +[0-9]+ IPs /) { cur = $4; au[cur] += $1; next }
      if (sub_ == "auth" && $0 ~ /^          [^ ]/) {   # "ip (CC, operator) ×n, ip (…) ×n, …" → sum per mailbox and IP
        l = $0
        while (match(l, /[0-9a-fA-F:.]+( \([^)]*\))? ×[0-9]+/)) {
          e = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
          n = e; sub(/.*×/, "", n); e = substr(e, 1, length(e) - length(n) - 3)   # strip " ×n" (× is 2 bytes)
          k = cur SUBSEP e; if (!(k in aip)) { aip[k] = 0; aio[++naio] = k }; aip[k] += n
        }
        if (l ~ /…/) amore[cur] = 1
        next
      }
      if (sub_ == "imapf" && $0 ~ /^ +[0-9]+  .* from /) { l = $0; sub(/^ +/, "", l); print "IMAPF\t" tm "\t" t(l); next }
      if (sub_ == "mism" && $0 ~ /^ +[0-9]+ /) { l = $0; sub(/^ +/, "", l); print "MISM\t" tm "\t" t(l); next }
      if (sub_ == "script" && $0 ~ /^ +[0-9]+ +uid /) { l = $0; sub(/^ +[0-9]+ +/, "", l); sc[l] += $1; next }
      if (sub_ == "top" && $0 ~ /^ +[0-9]+  /) { l = $0; sub(/^ +[0-9]+  /, "", l); ts[l] += $1; next }
      if (sub_ == "fip" && $0 ~ /^ +[0-9]+  /) { l = $0; sub(/^ +[0-9]+  /, "", l); fi[l] += $1; next }
      if (sub_ == "dc" && $0 ~ /^ +[0-9]+  .* from /) { l = $0; sub(/^ +[0-9]+  /, "", l); dcl[l] += $1; next }
      if (sub_ == "fusr" && $0 ~ /^ +[0-9]+ /) { fu[tolower($2)] += $1; next }
      if (sub_ == "wsend" && $0 ~ / rcpt /) { l = $0; sub(/^ +/, "", l); print "WSEND\t" tm "\t" t(l); next }
      if (sub_ == "wsend" && $0 ~ /^          [^ ]/) { l = $0; sub(/^ +/, "", l); print "WSEND\t" tm "\t    " t(l); next }
      if (sub_ == "wfusr" && $0 ~ /^ +[0-9]+ /) { wu[tolower($2)] += $1; next }
      next
    }
    # ---------------- SYSTEM
    sec ~ /^== (SYSTEM ==|LOAD, CPU)/ {
      if ($0 ~ /^Load: /) { if ($4 + 0 > ml || mlt == "") { ml = $4 + 0; mlt = tm }; c = $0; sub(/.* on /, "", c); sub(/ cores.*/, "", c); cores = c; next }
      if ($0 ~ /^CPU per system user/) { sub_ = "cpu"; next }
      if ($0 ~ /^Top processes/) { sub_ = ""; next }
      if ($0 ~ /^RAM: / && match($0, /\([0-9]+ %\)/)) { p = substr($0, RSTART + 1, RLENGTH - 4) + 0; if (rmt == "" || p < rm) { rm = p; rmt = tm }; next }
      if ($0 ~ /^Filesystems/) { sub_ = "fs"; next }
      if (sub_ == "cpu" && $0 ~ /^ +[0-9.]+ %/) { k = $0; sub(/^ +[0-9.]+ % +/, "", k); if ($1 + 0 > cu[k] + 0) { cu[k] = $1 + 0; cut[k] = tm }; next }
      if (sub_ == "fs" && $0 ~ /^ +[0-9]+% /) { p = $1; sub(/%/, "", p); if (!($2 in dk) || p + 0 > dk[$2] + 0) dk[$2] = p + 0; next }
      next
    }
    # ---------------- WEB
    sec ~ /^== WEB \(/ {
      if ($0 ~ /^requests \|/) { sub_ = "table"; next }
      if ($0 ~ /^WordPress login attacks/) { sub_ = "wp"; next }
      if ($0 ~ /^PHP fatal errors/) { sub_ = "fatal"; next }
      if ($0 ~ /^Attack patterns/) { sub_ = "att"; next }
      if ($0 ~ /^Traffic peaks/) { sub_ = "peak"; next }
      if ($0 ~ /^ModSecurity/) { sub_ = "modsec"; next }
      if (sub_ == "table" && $0 ~ /^ +[0-9]+ +[0-9]+ +[0-9]+  /) { wr[$4] += $1; w5[$4] += $2; wl[$4] += $3; next }
      if (sub_ == "wp" && $0 ~ /^  /) { l = $0; sub(/^  /, "", l); print "WP\t" tm "\t" t(l); next }
      if (sub_ == "fatal" && $0 ~ /^ +[0-9]+ /) { fa[$2] += $1; if (!($2 in fx)) { m = $0; sub(/^[^–]*– /, "", m); fx[$2] = m }; next }
      if (sub_ == "att" && $0 ~ / SQLi /) {
        cur = $1; l = $0; i = 0
        while (match(l, /[0-9]+\/[0-9]+/)) { i++; v = substr(l, RSTART, RLENGTH); split(v, y, "/"); at[cur, i] += y[1]; at2[cur, i] += y[2]; l = substr(l, RSTART + RLENGTH) }
        atd[cur] = 1; next
      }
      if (sub_ == "att" && $0 ~ /served with 200 AND present on disk:/) { f = $0; sub(/.*disk: /, "", f); k = cur SUBSEP f; if (!(k in sv)) { sv[k] = 1; print "SERVED\t" tm "\t" cur "\t" t(f) }; next }
      if (sub_ == "peak" && $0 ~ /^  [^ ]/) { l = $0; sub(/^  /, "", l); print "PEAK\t" tm "\t" t(l); next }
      if (sub_ == "modsec" && $0 ~ /^ +[0-9]+ +[0-9]+  /) { mh[$3] += $1; mb[$3] += $2; next }
      next
    }
    # ---------------- WEBROOTS, LOGINS, SERVICES
    # ---------------- PANEL, CERTIFICATE RENEWALS, FAIL2BAN
    sec ~ /^== (PLESK PANEL|CERTIFICATE RENEWALS)/ && /^  [^ ]+: [0-9]+× – / {   # a failed renewal: domain, count, reason
      d = $1; sub(/:$/, "", d); n = $2; sub(/×/, "", n); r = $0; sub(/^[^–]*– /, "", r)
      crt[d] += n; crw[d] = r; if (!(d in crf)) crf[d] = tm; crl[d] = tm; next
    }
    sec ~ /^== PLESK PANEL/ {
      if ($0 ~ /^Failed panel logins: /) { n = $4 + 0; pft += n; if (n > pfm) { pfm = n; pfmt = tm }; next }
      if ($0 ~ /^  login names: / || $0 ~ /^  top IPs: /) {
        k = ($0 ~ /login names/) ? "PNAME" : "PIP"; l = $0; sub(/^  [^:]*: /, "", l)
        rx = (k == "PIP") ? "[0-9a-fA-F:.]+( [(][^)]*[)])? ×[0-9]+" : "[^ ,]+ ×[0-9]+"
        while (match(l, rx)) {
          e = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
          n = e; sub(/.*×/, "", n); e = substr(e, 1, length(e) - length(n) - 3); sub(/^ +/, "", e)   # × is 2 bytes
          pnc[k SUBSEP e] += n
        }
      }
      next
    }
    sec ~ /^== FAIL2BAN/ {
      if (f2run != nrun) { f2run = nrun; delete f2b; delete f2t; delete f2c; nf2x = 0 }
      if ($0 ~ /^  [^ ]+ +banned: +[0-9]+ \(total [0-9]+\), currently failed: [0-9]+$/) {
        j = $1; b = $3 + 0; tt = $5; gsub(/[^0-9]/, "", tt); cf = $NF + 0
        f2b[j] = b; f2t[j] = tt; f2c[j] = cf; if (!(j in f2m) || b > f2m[j]) { f2m[j] = b; f2mt[j] = tm }; next }
      if ($0 ~ /^    [^ ]+: /) { l = substr($0, 5); if (!(l in fbc)) { fbc[l] = 0; fbf[l] = tm; fbo[++nfbo] = l }; fbc[l]++; fbl[l] = tm; next }
      if ($0 ~ /^ *fail2ban / || $0 ~ /jail\(s\) active|no jail is active/) { l = $0; sub(/^ +/, "", l); f2x[++nf2x] = l }
      next
    }
    sec ~ /WEBROOTS/ {
      if ($0 ~ /^(New since last run|First run)/) { n = $0; sub(/.*: /, "", n); up += n; next }
      if ($0 ~ /^  \//) { l = $0; sub(/^  /, "", l); print "UPLOAD\t" tm "\t" t(l) }
      next
    }
    sec ~ /SUCCESSFUL LOGINS/ {
      if ($0 ~ /^ +[0-9]+× /) {
        c = $1; sub(/×.*/, "", c); l = $0; sub(/^ +[0-9]+× +/, "", l)
        if (!(l in lc)) { lc[l] = 0; lf[l] = tm; lo[++nlo] = l }; lc[l] += c; ll[l] = tm
      }
      next
    }
    sec ~ /ACCESS & PERSISTENCE/ {   # changes (+ - ~) and findings (!), counted like the logins
      if ($0 ~ /^  [-+~!] /) { l = substr($0, 3); if (!(l in pc)) { pc[l] = 0; pf[l] = tm; po[++npo] = l }; pc[l]++; pl[l] = tm }
      next
    }
    sec ~ /SERVICES/ {
      if ($0 ~ /^(Failed units|OOM killer|Crashes): / && $0 !~ /: none$/) print "SVC\t" tm "\t" t($0)
      next
    }
    sec ~ /== BACKUPS ==/ {   # backup status: the lines of the newest report
      if ($0 == "") next
      if (bkrun != nrun) { nbk = 0; bkrun = nrun }
      bk[++nbk] = $0; next
    }
    END {
      for (i = 1; i <= nao; i++) { a = ao[i]; print "ALERT\t" ac[a] "\t" af[a] "\t" al[a] "\t" (ath[a] == "" ? "OTHER" : ath[a]) "\t" t(a) }
      for (i = 1; i <= nno; i++) { a = no[i]; print "NOTE\t" nc[a] "\t" nf[a] "\t" nl[a] "\t" t(a) }
      for (i = 1; i <= nbk; i++) print "BKP\t" t(bk[i])
      # mails rejected: distinct queue IDs over all runs (a mail retried over several runs counts once),
      # plus those without a listed queue ID
      rjm = rjo; for (q in rjq) rjm++
      printf "MAILTOT\t%d\t%d\t%d\t%d\t%s\t%d\t%d\n", dl, df, bo, mq, mqt, rjm, rja
      fwm = fwoo; for (q in fwall) fwm++
      if (fwm == 0) fwm = fwr
      if (fwr) printf "FWTOT\t%d\t%d\n", fwm, fwa
      for (k in fwb) printf "FWB\t%d\t%d\t%s\n", fwkm[k] + fwko[k], fwka[k], t(k)
      printf "SKIPTOT\t%d\t%s\n", skt, skl
      for (p in ps) printf "PROVTOT\t%d\t%d\t%d\t%d\t%s\n", ps[p] + pd[p] + pb[p], ps[p], pd[p], pb[p], p
      for (w in ws) printf "WATCHTOT\t%d\t%d\t%d\t%s\n", ws[w], wd[w], wb[w], w
      printf "FAILTOT\t%d\t%d\t%d\t%s\t%d\n", fs_, fd, fm, fmt, wf
      if (nom) printf "NOUTOT\t%d\t%d\t%s\n", noa, nom, nomt
      for (l in dcl) print "DCLOGIN\t" dcl[l] "\t" t(l)
      for (u in au) print "AUTH\t" au[u] "\t" u
      for (i = 1; i <= naio; i++) { split(aio[i], kk, SUBSEP); print "AUTHIP\t" kk[1] "\t" aip[aio[i]] "\t" t(kk[2]) }
      for (u in amore) print "AUTHMORE\t" u
      for (s in sc) print "SCRIPT\t" sc[s] "\t" s
      for (u in fu) print "FUSR\t" fu[u] "\t" u
      for (u in ts) print "TOPS\t" ts[u] "\t" u
      for (u in fi) print "FIP\t" fi[u] "\t" t(u)
      for (u in wu) print "WFUSR\t" wu[u] "\t" u
      printf "SYS\t%s\t%s\t%s\t%s\t%s\n", ml, mlt, cores, rm, rmt
      for (u in cu) print "CPU\t" cu[u] "\t" u "\t" cut[u]
      for (d in dk) print "DISK\t" dk[d] "\t" d
      for (d in wr) print "WEB\t" wr[d] "\t" w5[d] "\t" wl[d] "\t" d
      for (d in fa) print "FATAL\t" fa[d] "\t" d "\t" t(fx[d])
      for (d in atd) printf "ATT\t%d\t%s\t%d/%d\t%d/%d\t%d/%d\t%d/%d\t%d/%d\n", at[d,1]+at[d,2]+at[d,3]+at[d,4]+at[d,5], d, at[d,1], at2[d,1], at[d,2], at2[d,2], at[d,3], at2[d,3], at[d,4], at2[d,4], at[d,5], at2[d,5]
      for (d in mh) print "MODSEC\t" mh[d] "\t" mb[d] "\t" d
      print "UPTOT\t" up
      for (i = 1; i <= nlo; i++) { l = lo[i]; print "LOGIN\t" lc[l] "\t" lf[l] "\t" ll[l] "\t" t(l) }
      for (i = 1; i <= npo; i++) { l = po[i]; print "PERS\t" pc[l] "\t" pf[l] "\t" pl[l] "\t" t(l) }
      printf "PANELTOT\t%d\t%d\t%s\n", pft, pfm, pfmt
      for (k in pnc) { split(k, kk, SUBSEP); print kk[1] "\t" pnc[k] "\t" t(kk[2]) }
      for (d in crt) print "CERT\t" crt[d] "\t" d "\t" crf[d] "\t" crl[d] "\t" t(crw[d])
      for (j in f2m) print "F2B\t" j "\t" (j in f2b ? f2b[j] : "-") "\t" (j in f2t ? f2t[j] : "-") "\t" (j in f2c ? f2c[j] : "-") "\t" f2m[j] "\t" f2mt[j]
      for (i = 1; i <= nf2x; i++) print "F2X\t" t(f2x[i])
      for (i = 1; i <= nfbo; i++) { l = fbo[i]; print "F2BAN\t" fbc[l] "\t" fbf[l] "\t" fbl[l] "\t" t(l) }
      for (d in dxh) { print "DHEAD\t" d "\t" t(dxh[d]); for (i = 1; i <= dxn[d]; i++) print "DAILY\t" d "\t" i "\t" t(dxl[d, i]) }
      print "NRUN\t" nrun
    }' "$@"
}

summary_theme_rank() { case $1 in MAIL) echo 1 ;; ACCESS) echo 2 ;; WEB) echo 3 ;; SYSTEM) echo 4 ;; SCRIPT) echo 5 ;; *) echo 6 ;; esac; }
write_summary() {   # write_summary OUTFILE – from the local reports of the last SUMMARY_HOURS
  local outf=$1 recs files newest n
  write_summary_json "${outf%.txt}.json"
  files=$(find "$OUT_DIR" -maxdepth 1 -name 'report-*.txt' -mmin -$(( SUMMARY_HOURS * 60 )) 2>/dev/null | sort)
  [[ -n $files ]] || return 0
  newest=$(tail -n 1 <<<"$files")
  # shellcheck disable=SC2086  # a list of report files (names without spaces, made by the script) – split on purpose
  recs=$(summary_records $files)
  rec() { grep "^$1"$'\t' <<<"$recs" | cut -f2-; }
  summary_daily() {   # summary_daily THEME – the daily checks of the theme, from the newest report that has them
    local h
    h=$(rec DHEAD | awk -F'\t' -v t="$1" '$1 == t { print $2 }')
    [[ -n $h ]] || return 0
    echo ""; echo "$h"
    rec DAILY | awk -F'\t' -v t="$1" '$1 == t' | sort -t$'\t' -k2,2n | cut -f3- |
      awk 'NF { for (; b > 0; b--) print ""; print; next } { b++ }'   # without blank lines at the end
  }
  n=$(rec NRUN)
  SUM_NALERTS=$(rec ALERT | grep -c .)   # for the subject of the summary mail
  {
    echo "Server summary $HOST – last $SUMMARY_HOURS h: $n report(s), $(rec RUN | head -1 | cut -f1) to $(rec RUN | tail -1 | cut -f1) – plesk-server-report v$VERSION"
    echo "Built from the reports of this period, in their themes: MAIL, ACCESS, WEB, SYSTEM – totals and peaks of the hourly checks, and the newest results of the daily checks. Details of a run: report-<date>-<time>.txt"
    echo ""
    echo "== RUNS (time, status) =="
    rec RUN | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    echo ""
    echo "== ALERTS (by theme, the critical ones first; times seen, first – last, text) =="
    if [[ -n $(rec ALERT) ]]; then
      rec ALERT | while IFS=$'\t' read -r c f l th a; do
        sv=1; [[ $(alert_severity "$a") == critical ]] && sv=0
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(summary_theme_rank "$th")" "$sv" "$c" "$f" "$l" "$th" "$a"
      done | sort -s -t$'\t' -k1,1n -k2,2n |
        awk -F'\t' '{ n++; th[n] = $6; x[n] = sprintf("  %3d×  %s – %s  %s", $3, $4, $5, $7); cnt[$6]++ }
          END { for (i = 1; i <= n; i++) { if (th[i] != g) { g = th[i]; printf "%s (%d):\n", g, cnt[g] }; print x[i] } }'
    else echo "  none"; fi
    if [[ -n $(rec NOTE) ]]; then
      echo ""; echo "== SCRIPT NOTES (missing data sources, shortened logs; times seen, first – last) =="
      rec NOTE | awk -F'\t' '{printf "  %3d×  %s – %s  %s\n", $1, $2, $3, $4}'
    fi
    echo ""; theme_heading MAIL
    echo ""; echo "== MAIL: delivery & spam filter (totals) =="
    rec MAILTOT | awk -F'\t' '{m = $6 + 0; a = $7 + 0
      printf "Delivered: %d | deferred: %d | bounced: %d | highest queue: %d%s\nRejections mentioning blocklist/reputation/spam/rate limit: %s\n", $1, $2, $3, $4, ($5 != "" ? " (" $5 ")" : ""), (m == 0 ? "0" : m " mail" (m == 1 ? "" : "s") (a > m ? " (" a " attempts)" : ""))}'
    rec BLX | awk -F'\t' '{printf "  example (%s): %s\n", $1, $2}'
    rec FWTOT | awk -F'\t' -v apo="'" '{m = $1 + 0; a = $2 + 0; printf "Rejections of forwarded mail: %s (forwarding here, sender rewritten with SRS – not sent by a customer, but forwarded spam still counts against this server%ss IP)\n", m " mail" (m == 1 ? "" : "s") (a > m ? " (" a " attempts)" : ""), apo}'
    rec FWB | sort -t$'\t' -k1,1nr -k2,2nr | head -5 | awk -F'\t' '{k = $3; o = k; m = $1 + 0; a = $2 + 0; sub(/ \(original sender: .*/, "", k); sub(/.* \(original sender: /, "(original sender: ", o)
      printf "  %s: %d mail%s rejected%s %s\n", k, m, (m == 1 ? "" : "s"), (a > m ? " (" a " attempts)" : ""), o}'
    rec FWX | awk -F'\t' '{printf "  example, forwarded (%s): %s\n", $1, $2}'
    if [[ -n $(rec PROVTOT) ]]; then
      echo "Outgoing deliveries per receiving mail server (provider or MX host; total sent / deferred attempts (mails) / bounced):"
      # distinct deferred mails of the period, from the state file (one line per provider and queue ID)
      { awk -F'\t' -v since=$(( $(date +%s) - SUMMARY_HOURS * 3600 )) '$1 >= since && !(($2, $3) in s) { s[$2, $3] = 1; n[$2]++ }
           END { for (p in n) print "M\t" p "\t" n[p] }' "$STATE_DIR/deferred_mails" 2>/dev/null
        rec PROVTOT | sort -t$'\t' -k1,1nr | head -10 | sed 's/^/P\t/'; } |
        awk -F'\t' '$1 == "M" { m[$2] = $3; next }
                     { printf "  %-22s %5d / %d%s / %d\n", $6, $3, $4, ($4 > 0 && ($6 in m) ? " (" m[$6] " mail" (m[$6] == 1 ? "" : "s") ")" : ""), $5 }'
    fi
    rec WATCHTOT | awk -F'\t' '{printf "Watched recipient domain %s: %d sent, %d deferred, %d bounced\n", $4, $1, $2, $3}'
    rec WATCHX | awk -F'\t' '{printf "  example (%s): %s\n", $1, $2}'
    if [[ -n $(rec MBF) ]]; then
      echo "Full mailboxes (rejected delivery attempts in total, first – last):"
      rec MBF | awk -F'\t' '{ n[$3] += $2; if (!($3 in f)) f[$3] = $1; l[$3] = $1 }
        END { for (m in n) printf "  %6d  %s  %s – %s\n", n[m], m, f[m], l[m] }' | sort -k1,1nr
    fi
    rec DSNO | awk -F'\t' '{ n += $2; if (f == "") f = $1; l = $1 }
      END { if (n > 0) printf "Delivery confirmations (DSN) sent to other servers: %d in total (%s – %s)\n", n, f, l }'
    rec SKIPTOT | awk -F'\t' '{ lim = ($2 != "" ? sprintf("limit %.1f MB = %s bytes", $2/1048576, $2) : "") }
      $1 > 0 {printf "Spam filter: %d mail(s) not scanned – larger than the size limit%s\n", $1, (lim != "" ? " (" lim ")" : "")}
      $1 == 0 {printf "Spam filter: all mails scanned – none above the size limit%s\n", (lim != "" ? " (" lim ")" : "")}'
    if [[ -n $(rec BL) ]]; then echo "Server IP LISTED on a DNS blocklist:"; rec BL | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    else echo "DNS blocklists for the server IP: not listed in any run"; fi
    echo ""; echo "== MAIL: senders & logins (totals) =="
    echo "Top senders (total recipients; incoming mail included):"
    rec TOPS | sort -t$'\t' -k1,1nr | head -10 | awk -F'\t' '{printf "  %6d  %s\n", $1, $2}'
    echo ""; echo "Authenticated mailboxes (mails in total; every client IP seen):"
    rec AUTH | sort -t$'\t' -k1,1nr | head -15 | while IFS=$'\t' read -r m u; do
      printf '  %6d  %s\n' "$m" "$u"
      rec AUTHIP | awk -F'\t' -v u="$u" '$1 == u {print $2 "\t" $3}' | sort -t$'\t' -k1,1nr |
        awk -F'\t' '{ s = s (s == "" ? "" : ", ") $2 " ×" $1; n++ } n == 6 { exit } END { if (s != "") print "          " s }'
      rec AUTHMORE | grep -qxF "$u" && echo "          (more IPs in single runs – see the reports)"
    done
    echo ""; echo "IMAP/POP3 logins from outside ALLOWED_COUNTRIES (time; logins, mailbox, IP):"
    rec IMAPF | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    if [[ -n $(rec DCLOGIN) ]]; then
      echo ""; echo "Mail logins from datacenters inside ALLOWED_COUNTRIES (in total; info: mail apps fetching through their servers, VPNs – or a password used from a rented server):"
      rec DCLOGIN | sort -t$'\t' -k1,1nr -k2,2 | head -10 | awk -F'\t' '{printf "  %6d  %s\n", $1, $2}'
    fi
    echo ""; echo "Mailboxes sending with a foreign sender domain (login ≠ from):"
    rec MISM | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    echo ""; echo "Mails sent by scripts (total per system user):"
    rec SCRIPT | sort -t$'\t' -k1,1nr | head -10 | awk -F'\t' '{printf "  %6d  %s\n", $1, $2}'
    echo ""; echo "== MAIL: failed logins (totals) =="
    rec FAILTOT | awk -F'\t' '{printf "Failed mail logins: SMTP %d | IMAP/POP3 %d in total, most in one run: %d%s\n", $1, $2, $3, ($4 != "" ? " (" $4 ")" : "")}'
    echo "Top IPs (failed mail logins, total; only IPs that were among the top 5 of a run):"
    rec FIP | sort -t$'\t' -k1,1nr | head -10 | awk -F'\t' '{printf "  %6d  %s\n", $1, $2}'
    echo "Most attacked mailboxes (failed SMTP/IMAP/POP3 logins, total):"
    rec FUSR | sort -t$'\t' -k1,1nr | head -8 | awk -F'\t' '{printf "  %6d  %s\n", $1, $2}'
    rec NOUTOT | awk -F'\t' '{printf "  Login names that don%st exist: %d attempts in total, most names in one run: %d (%s) – guessed by attackers, or a device of a deleted mailbox\n", apo, $1, $2, $3}' apo="'"
    echo ""; echo "== MAIL: webmail (Roundcube, totals) =="
    echo "Mails sent (time; mails, recipients, IPs):"
    rec WSEND | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    rec FAILTOT | awk -F'\t' '{printf "Failed webmail logins: %d in total\n", $5}'
    if [[ -n $(rec WFUSR) ]]; then
      echo "Most attacked mailboxes (failed webmail logins, total):"
      rec WFUSR | sort -t$'\t' -k1,1nr | head -5 | awk -F'\t' '{printf "  %6d  %s\n", $1, $2}'
    fi

    summary_daily MAIL

    echo ""; theme_heading ACCESS
    echo ""; echo "== SUCCESSFUL LOGINS (SSH, Plesk panel; count, first – last) =="
    rec LOGIN | awk -F'\t' '{printf "  %4d×  %s – %s  %s\n", $1, $2, $3, $4}'


    echo ""; echo "== PLESK PANEL: failed logins (totals) =="
    rec PANELTOT | awk -F'\t' '{printf "Failed panel logins: %d in total, most in one run: %d%s\n", $1, $2, ($3 != "" ? " (" $3 ")" : "")}'
    if [[ -n $(rec PNAME) ]]; then
      echo "  login names: $(rec PNAME | sort -t$'\t' -k1,1nr | head -8 | awk -F'\t' '{printf "%s%s ×%d", (NR > 1 ? ", " : ""), $2, $1}')"
      echo "  top IPs: $(rec PIP | sort -t$'\t' -k1,1nr | head -8 | awk -F'\t' '{printf "%s%s ×%d", (NR > 1 ? ", " : ""), $2, $1}')"
    fi

    echo ""; echo "== FAIL2BAN (per jail: banned now, total, failed now – newest report; most banned at once) =="
    if [[ -n $(rec F2B) ]]; then
      rec F2B | sort -t$'\t' -k1,1 | awk -F'\t' '$2 == "-" {printf "  %-28s not in the newest report | most banned: %d (%s)\n", $1, $5, $6; next}
        {printf "  %-28s banned: %3s (total %s), currently failed: %s | most banned: %d (%s)\n", $1, $2, $3, $4, $5, $6}'
    fi
    rec F2X | sed 's/^/  /'
    [[ -n $(rec F2B)$(rec F2X) ]] || echo "  not in the reports of this period"
    if [[ -n $(rec F2BAN) ]]; then
      echo "  Banned IPs with earlier successful logins (count, first – last):"
      rec F2BAN | awk -F'\t' '{printf "  %4d×  %s – %s  %s\n", $1, $2, $3, $4}'
    fi
    echo ""; echo "== ACCESS & PERSISTENCE (changes + − ~ and findings !; count, first – last) =="
    if [[ -n $(rec PERS) ]]; then rec PERS | awk -F'\t' '{printf "  %4d×  %s – %s  %s\n", $1, $2, $3, $4}'
    else echo "  no change, nothing suspicious"; fi

    summary_daily ACCESS
    echo ""; theme_heading WEB
    echo ""; echo "== WEB (totals) =="
    echo "requests | 5xx | login POSTs | domain"
    rec WEB | sort -t$'\t' -k1,1nr | head -10 | awk -F'\t' '{printf "  %7d %5d %6d  %s\n", $1, $2, $3, $4}'
    rec WEB | sort -t$'\t' -k1,1nr | tail -n +11 | awk -F'\t' '$2 > 0 || $3 > 0 {printf "  %7d %5d %6d  %s\n", $1, $2, $3, $4}'
    echo ""; echo "WordPress login attacks (time, details):"
    rec WP | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    echo ""; echo "PHP fatal errors (total, domain, first message):"
    rec FATAL | sort -t$'\t' -k1,1nr | head -8 | awk -F'\t' '{printf "  %5d  %s – %s\n", $1, $2, $3}'
    echo ""; echo "Attack patterns & sensitive-file probes (totals, of which answered 200):"
    rec ATT | sort -t$'\t' -k1,1nr | head -12 | awk -F'\t' '{printf "  %-26s SQLi %s | traversal %s | code exec %s | XSS %s | sensitive files %s\n", $2, $3, $4, $5, $6, $7}'
    if [[ -n $(rec SERVED) ]]; then
      echo "  served with 200 AND present on disk (time, domain, file):"
      rec SERVED | awk -F'\t' '{printf "    %s  %s  %s\n", $1, $2, $3}'
    fi
    echo ""; echo "Traffic peaks & distributed requests (time, details):"
    rec PEAK | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    echo ""; echo "ModSecurity (total hits, of which blocked):"
    rec MODSEC | sort -t$'\t' -k1,1nr | head -8 | awk -F'\t' '{printf "  %6d %6d  %s\n", $1, $2, $3}'

    echo ""; echo "== WEBROOTS: PHP files in upload folders =="
    echo "New in this period: $(rec UPTOT)"
    rec UPLOAD | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'


    echo ""; echo "== CERTIFICATE RENEWALS (failed Let's Encrypt renewals: count, domain, first – last, reason) =="
    if [[ -n $(rec CERT) ]]; then rec CERT | sort -t$'\t' -k1,1nr | awk -F'\t' '{printf "  %4d×  %s  %s – %s  %s\n", $1, $2, $3, $4, $5}'
    else echo "  none"; fi
    summary_daily WEB
    echo ""; theme_heading SYSTEM
    echo ""; echo "== LOAD, CPU, RAM, FILESYSTEMS =="
    rec SYS | awk -F'\t' '{printf "Highest 5-min load: %s (%s) on %s cores | lowest available RAM: %s %% (%s)\n", $1, $2, $3, $4, $5}'
    echo "Highest CPU per system user (snapshots):"
    rec CPU | sort -t$'\t' -k1,1nr | head -5 | awk -F'\t' '{printf "  %6s %%  %s (%s)\n", $1, $2, $3}'
    echo "Filesystems (highest usage):"
    rec DISK | sort -t$'\t' -k1,1nr | awk -F'\t' '{printf "  %4s%%  %s\n", $1, $2}'
    echo ""; echo "== SERVICES =="
    if [[ -n $(rec SVC) ]]; then echo "Failed services / OOM killer / crashes:"; rec SVC | awk -F'\t' '{printf "  %s  %s\n", $1, $2}'
    else echo "Failed services / OOM killer / crashes: none in any run"; fi
    echo ""; echo "== BACKUPS (newest report) =="
    if [[ -n $(rec BKP) ]]; then rec BKP | sed 's/^/  /'; else echo "  not in the reports of this period"; fi

    summary_daily SYSTEM

    echo ""; echo "Newest report: $(basename "$newest")"
  } >"$outf"
  chmod 600 "$outf"
}

# replace_remote LOCALFILE NAME – upload as a new file instead of overwriting: Google Drive (and
# some other backends) keep the old content of an overwritten file as a version for up to 30 days,
# which would keep report data longer than RETENTION_DAYS. Deleted permanently, not into the trash.
replace_remote() {
  rcl deletefile "$REMOTE/$2" --drive-use-trash=false --quiet 2>/dev/null
  rcl copyto "$1" "$REMOTE/$2" --quiet
}
# rclone with short network timeouts, as a whole limited to CMD_TIMEOUT. rclone's own retries
# stay at their defaults: Google Drive answers bursts with "rate limit exceeded", which rclone
# handles by waiting and retrying
rcl() { T "$CMD_TIMEOUT" rclone --contimeout 30s --timeout 60s "$@"; }

# Pseudonymised mailboxes (MASK_MAILBOXES=1): the uploaded copies show every mail address as
# mbx-<6 hex>@<domain>. The token is a hash of the address with a secret key that never leaves
# this server ($STATE_DIR/mask_key), so the same mailbox gets the same token in every report and
# on every day. $STATE_DIR/mailbox_pseudonyms keeps "pseudonym address last-seen" for --decode.
MAIL_RE='[A-Za-z0-9._%+=-]+@([A-Za-z0-9-]+[.])+[A-Za-z][A-Za-z]+'
mask_key() {
  local k="$STATE_DIR/mask_key"
  if [[ ! -s $k ]]; then
    ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$k" ) || return 1
  fi
  cat "$k"
}
# upload_copy FILE – the file to upload: FILE itself, or with MASK_MAILBOXES=1 a pseudonymised copy
# (a JSON report gets "pseudonymised": true instead of the note line)
upload_copy() {
  (( MASK_MAILBOXES )) || { printf '%s\n' "$1"; return 0; }
  local c map="$TMPD/pseudonyms" key a t now f="$STATE_DIR/mailbox_pseudonyms"
  c="$TMPD/upload-${1##*/}"
  key=$(mask_key) || { printf '%s\n' "$1"; return 0; }
  now=$(date +%s)
  # one token per distinct address (lower case: Office@ and office@ are the same mailbox)
  : >"$map"
  while read -r a; do
    t=$(printf '%s:%s' "$key" "$a" | sha256sum | cut -c1-6)
    printf '%s mbx-%s@%s\n' "$a" "$t" "${a#*@}" >>"$map"
  done < <(grep -oE "$MAIL_RE" "$1" | tr '[:upper:]' '[:lower:]' | sort -u)
  awk -v re="$MAIL_RE" -v json="$([[ $1 == *.json ]] && echo 1 || echo 0)" -v note="Mailbox addresses are pseudonymised (MASK_MAILBOXES=1) – decode on the server: plesk-server-report.sh --decode" '
    NR == FNR { m[$1] = $2; next }
    json && $0 == "  \"pseudonymised\": false," { print "  \"pseudonymised\": true,"; next }
    { out = ""; rest = $0
      while (match(rest, re)) { a = substr(rest, RSTART, RLENGTH)
        out = out substr(rest, 1, RSTART - 1) ((tolower(a) in m) ? m[tolower(a)] : a); rest = substr(rest, RSTART + RLENGTH) }
      print out rest
      if (!json && !done && (FNR == 1 && $0 !~ /^Server report/ || $0 ~ /^STATUS:/)) { print note; done = 1 } }' "$map" "$1" >"$c" ||
    { printf '%s\n' "$1"; return 0; }
  # remember the pseudonyms for --decode, as long as the uploaded reports may exist (at least 30 days)
  if can_write_state; then
    { [[ -f $f ]] && cat "$f"; awk -v now="$now" '{ print $2, $1, now }' "$map"; } |
      awk -v now="$now" -v keep=$(( (RETENTION_DAYS > 30 ? RETENTION_DAYS : 30) * 86400 )) '
        { if ($3 > t[$1]) { t[$1] = $3; a[$1] = $2 } }
        END { for (p in t) if (now - t[p] <= keep) print p, a[p], t[p] }' | sort >"$f.new" && mv "$f.new" "$f"
  fi
  printf '%s\n' "$c"
}
# --decode [PSEUDONYM ...]: the real address of each pseudonym, or – without arguments – stdin
# with every pseudonym replaced (paste an AI review to get it back with real addresses)
decode_pseudonyms() {
  local f="$STATE_DIR/mailbox_pseudonyms"
  [[ -r $f ]] || { echo "no pseudonyms stored ($f) – MASK_MAILBOXES was never active, or the file was deleted" >&2; return 1; }
  if (( $# )); then
    local p
    for p in "$@"; do awk -v p="${p,,}" '$1 == p || $1 ~ "^" p "@" { print $1, "=", $2; f = 1 } END { if (!f) print p, "= (unknown)" }' "$f"; done
  else
    awk 'NR == FNR { m[$1] = $2; next }
      { out = ""; rest = $0
        while (match(rest, /mbx-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]@([A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z]+/)) {
          p = substr(rest, RSTART, RLENGTH)
          out = out substr(rest, 1, RSTART - 1) ((p in m) ? m[p] : p); rest = substr(rest, RSTART + RLENGTH) }
        print out rest }' "$f" -
  fi
}
upload_report() {
  local js=${REPORT%.txt}.json
  if (( ! UPLOAD )); then
    if (( JSON_STDOUT )) && [[ -s $js ]]; then cat "$js"; else cat "$REPORT"; fi
  elif [[ -n $REMOTE ]] && command -v rclone >/dev/null; then
    local up sm
    local ok=1 err="$TMPD/rclone.err" uf="$STATE_DIR/upload_failed"
    up=$(upload_copy "$REPORT")
    { rcl copyto "$up" "$REMOTE/$(basename "$REPORT")" --quiet &&
      replace_remote "$up" latest.txt; } 2>"$err" ||
      { ok=0; logger -t plesk-server-report "upload to $REMOTE failed"; }
    if json_on && [[ -s $js ]]; then
      up=$(upload_copy "$js")
      { rcl copyto "$up" "$REMOTE/${js##*/}" --quiet &&
        replace_remote "$up" latest.json; } 2>>"$err" ||
        { ok=0; logger -t plesk-server-report "upload of the JSON report to $REMOTE failed"; }
    fi
    if (( SUMMARY )) && [[ -s $OUT_DIR/summary.txt ]]; then
      sm=$(upload_copy "$OUT_DIR/summary.txt")
      replace_remote "$sm" summary.txt 2>>"$err" ||
        { ok=0; logger -t plesk-server-report "upload of summary.txt to $REMOTE failed"; }
    fi
    if (( SUMMARY )) && json_on && [[ -s $OUT_DIR/summary.json ]]; then
      sm=$(upload_copy "$OUT_DIR/summary.json")
      replace_remote "$sm" summary.json 2>>"$err" ||
        { ok=0; logger -t plesk-server-report "upload of summary.json to $REMOTE failed"; }
    fi
    # a failed upload is only in the system log, and the report that could say so was not
    # uploaded: remember it (time of the first failure, rclone's message), the next run raises
    # an alert – in the local report, by mail (REPORT_MAIL_TO) and in the upload once it works again
    if can_write_state; then
      if (( ok )); then rm -f "$uf"
      else
        [[ -s $uf ]] || date '+%Y-%m-%d %H:%M %Z' >"$uf"
        { head -1 "$uf"; grep -v '^$' "$err" 2>/dev/null | tail -1 | cut -c1-200; } >"$uf.new" && mv "$uf.new" "$uf"
      fi
    fi
    if (( RETENTION_DAYS > 0 )); then
      # delete old reports permanently (Google Drive: not into the trash)
      rcl delete "$REMOTE" --include 'report-*.txt' --include 'report-*.json' --min-age "${RETENTION_DAYS}d" \
        --drive-use-trash=false --quiet 2>>"$err" ||
        logger -t plesk-server-report "deleting old reports in $REMOTE failed"
    fi
  fi
}

# ---------------------------------------------------------------- reports by mail
# send_mail SUBJECT FILE – hands the mail to the local mail server (sendmail of Postfix or qmail).
# For a mailbox on this server it is delivered locally and never leaves the server. The text
# follows MASK_MAILBOXES like an upload. The script leaves these mails out of its mail figures.
send_mail() {
  local body rcpt to
  if ! command -v sendmail >/dev/null; then
    logger -t plesk-server-report "REPORT_MAIL_TO is set, but there is no sendmail command – no mail sent"
    return 1                            # the report says so in its notes (init)
  fi
  body=$(upload_copy "$2")
  read -ra rcpt <<<"${REPORT_MAIL_TO//,/ }"
  to=$(printf '%s, ' "${rcpt[@]}"); to=${to%, }
  {
    printf 'From: plesk-server-report <%s>\n' "$REPORT_MAIL_FROM"
    printf 'To: %s\n' "$to"
    # the subject may contain non-ASCII characters (–, ≠): MIME encoded word
    printf 'Subject: =?UTF-8?B?%s?=\n' "$(printf '%s' "$1" | base64 -w0)"
    printf 'Date: %s\n' "$(LC_ALL=C date -R)"
    printf 'MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n'
    printf 'Auto-Submitted: auto-generated\n\n'
    cat "$body"
  } | T "$CMD_TIMEOUT" sendmail -oi -f "$REPORT_MAIL_FROM" "${rcpt[@]}" ||
    { logger -t plesk-server-report "mailing the report to $REPORT_MAIL_TO failed"
      can_write_state && date '+%Y-%m-%d %H:%M %Z' >"$STATE_DIR/mail_failed"; return 1; }
}
# --test-mail: mail the newest local report to REPORT_MAIL_TO right away and follow it in the mail
# log for up to 20 seconds, so a new setup can be checked without waiting for an alert or the next
# day's summary. Changes no state; a later normal run also reports a failed delivery.
test_mail() {
  local f log="" size=0 q="" lines="" i r st pl a p
  [[ -n $REPORT_MAIL_TO ]] || { echo "REPORT_MAIL_TO is empty – set it in $CONF first" >&2; return 1; }
  # shellcheck disable=SC2012  # the newest report; the script names these files itself
  f=$(ls -1t "$STATE_DIR"/out/report-*.txt 2>/dev/null | head -1)
  [[ -n $f ]] || { echo "no report in $STATE_DIR/out yet – let the script run once first" >&2; return 1; }
  for log in /var/log/maillog /var/log/mail.log ""; do [[ -z $log || -r $log ]] && break; done
  [[ -n $log ]] && size=$(stat -c %s "$log")
  echo "Sending $(basename "$f") to $REPORT_MAIL_TO (from $REPORT_MAIL_FROM) …"
  if ! send_mail "$HOST: test mail of plesk-server-report ($(basename "$f"))" "$f"; then
    if command -v sendmail >/dev/null; then echo "FAILED: sendmail did not accept the mail – see journalctl -t plesk-server-report"
    else echo "FAILED: there is no sendmail command – is a mail server (Postfix or qmail) installed?"; fi
    return 1
  fi
  echo "Accepted by the local mail server. Delivery (from the mail log):"
  if [[ -z $log ]] && ! command -v journalctl >/dev/null; then
    echo "  no mail log found – check the mailbox"; return 0
  fi
  for (( i = 0; i < 20; i++ )); do
    sleep 1
    if [[ -n $log ]]; then lines=$(tail -c +$(( size + 1 )) "$log" 2>/dev/null)
    else lines=$(journalctl --since "-$(( i + 30 )) s" -o short -u 'postfix*' 2>/dev/null); fi
    [[ -n $q ]] || q=$(grep 'postfix/pickup' <<<"$lines" | grep -F "from=<$REPORT_MAIL_FROM>" | tail -1 | sed -n 's/.*\]: \([0-9A-Za-z]*\): .*/\1/p')
    [[ -n $q ]] || continue
    # one status line per recipient; stop when every recipient has one
    st=$(grep -F " $q: to=<" <<<"$lines" | grep ' status=')
    (( $(grep -c . <<<"$st") >= $(wc -w <<<"${REPORT_MAIL_TO//,/ }") )) && break
  done
  if [[ -z $q ]]; then
    echo "  not found in the mail log within 20 s (qmail, or a log elsewhere) – check the mailbox"; return 0
  fi
  [[ -n $st ]] || { echo "  queued as $q, no delivery yet after 20 s – check the mailbox; the next normal run reports a failure"; return 0; }
  # Plesk hands the mail to its own delivery (relay=plesk_virtual, logged as "sent"); a missing
  # mailbox or a full one is only logged by postfix-local – and the mail is discarded, no bounce
  pl=$(grep -F " $q: " <<<"$lines" | grep 'postfix-local' | grep -E ': (Unknown user|.*[Qq]uota)')
  r=0
  while IFS= read -r i; do
    a=$(sed -n 's/.* to=<\([^>]*\)>.*/\1/p' <<<"$i")
    p=$(grep -F "$a" <<<"$pl" | head -1 | sed 's/.*postfix-local\[[0-9]*\]: [0-9A-Za-z]*: //')
    if [[ -n $p ]]; then printf '  %s: NOT delivered – Plesk: %s (the mail was discarded, no bounce)\n' "$a" "$p"; r=1
    elif [[ $i == *" status=deferred"* ]]; then
      printf '  %s: deferred – %s\n' "$a" "$(sed -n 's/.* status=deferred \(.*\)/\1/p' <<<"$i")"
      echo "    not failed yet: Postfix tries again (the next normal run still lists the deferral as an alert)"; (( r )) || r=2
    else printf '  %s: %s\n' "$a" "$(sed -n 's/.* status=\(.*\)/\1/p' <<<"$i")"; [[ $i == *" status=sent"* ]] || r=1; fi
  done <<<"$st"
  case $r in
    1) echo "Not delivered to every recipient – check REPORT_MAIL_TO (does the mailbox exist?)" ;;
    2) echo "Not delivered yet (deferred) – check the mailbox later" ;;
    *) echo "Delivered. If the mail is not in the inbox, look in the spam folder (see README: whitelist the sender)."
       [[ $st == *"relay=plesk_virtual"* ]] ||
         echo "(Delivered to another mail server: if it rejects the mail later, its bounce comes back to $REPORT_MAIL_FROM – the next normal run reports that.)" ;;
  esac
  return $(( r == 1 ))
}
# alert_key – an alert without its changing figures ("sent 163 mails" = "sent 170 mails"), so
# that the same problem in the next run is not mailed again; IPs and names stay
alert_key() {
  awk '{ n = split($0, w, " "); s = ""
         for (i = 1; i <= n; i++) { t = w[i]; gsub(/^[(\[]+|[),;:\]]+$/, "", t)
           s = s " " (t ~ /^[0-9]+([.,][0-9]+)?(%|×)?$/ ? "#" : w[i]) }
         print s }' <<<"$1" | md5sum | cut -c1-16
}
# mail_reports – what REPORT_MAIL asks for: the report when it has an alert that was not mailed in
# the last 24 hours (alerts), every report (all), summary.txt once a day from REPORT_MAIL_HOUR on
mail_reports() {
  [[ -n $REPORT_MAIL_TO ]] && (( UPLOAD )) || return 0
  local m=" ${REPORT_MAIL//[,|]/ } " f="$STATE_DIR/mailed_alerts" now a k first="" n=0 today hour subj
  now=$(date +%s)
  if [[ $m == *" all "* ]]; then
    if (( ${#ALERTS[@]} )); then subj="$HOST: WARNING (${#ALERTS[@]}) – ${ALERTS[0]}"
    else subj="$HOST: report OK"; fi
    send_mail "${subj:0:200}" "$REPORT"
  elif [[ $m == *" alerts "* ]] && (( ${#ALERTS[@]} )) && ! can_write_state; then
    # the previous run is stuck and holds the state: mail the alert every time
    subj="$HOST: WARNING (${#ALERTS[@]}) – ${ALERTS[0]}"
    send_mail "${subj:0:200}" "$REPORT"
  elif [[ $m == *" alerts "* ]] && (( ${#ALERTS[@]} )); then
    # mailed_alerts: "key epoch" of every alert mailed in the last 24 hours
    touch "$f"
    for a in "${ALERTS[@]}"; do
      k=$(alert_key "$a")
      if ! awk -v k="$k" -v now="$now" '$1 == k && now - $2 < 86400 { f = 1 } END { exit !f }' "$f"; then
        (( n++ )); [[ -z $first ]] && first=$a
        echo "$k $now" >>"$f"
      fi
    done
    awk -v now="$now" 'now - $2 < 86400' "$f" >"$f.new" && mv "$f.new" "$f"
    if (( n )); then
      subj="$HOST: WARNING (${#ALERTS[@]}, new: $n) – $first"
      send_mail "${subj:0:200}" "$REPORT"
    fi
  fi
  if [[ $m == *" summary "* ]] && (( SUMMARY )) && can_write_state && [[ -s $OUT_DIR/summary.txt ]]; then
    today=$(date +%F); hour=$(date +%-H)
    if (( hour >= REPORT_MAIL_HOUR )) && [[ $(cat "$STATE_DIR/mail_summary_date" 2>/dev/null) != "$today" ]]; then
      echo "$today" >"$STATE_DIR/mail_summary_date"
      if (( ${SUM_NALERTS:-0} )); then subj="$HOST: daily summary – ${SUM_NALERTS} alert(s) in the last $SUMMARY_HOURS h"
      else subj="$HOST: daily summary – no alerts in the last $SUMMARY_HOURS h"; fi
      send_mail "$subj" "$OUT_DIR/summary.txt"
    fi
  fi
  return 0
}

# Description of the state directory. Written to $STATE_DIR/README.txt in every normal run
# (only when it changed) and published in the repository as STATE-FILES.md
# (generated with --state-readme), so it always matches the installed version.
state_readme() {
  cat <<'EOF'
# State files of plesk-server-report

This folder (default `/var/lib/plesk-server-report`, or `state` next to the script
when its configuration file is there; setting `STATE_DIR`) is the script's memory
between runs. The whole folder may be deleted: the script then starts as on its
first run. The script writes this description itself and
replaces it when an update changes it – edits to this file are lost.

You never have to touch these files. Typical reasons to look anyway:
"why was there no alert?" (is the IP or country already known?) and
"the script should forget something" (a known IP that turned out to be an
attacker). `plesk-server-report.sh --show-state` prints the content in readable
form, with dates instead of Unix timestamps.

**Deleting is safe:** any file or folder here can be deleted. The script starts
that part from scratch on its next run. For the "known" lists this means: the
next run learns silently again (no alert for anything it sees then), so delete
them only if you want exactly that. To forget a single entry, delete its line.

Timestamps are Unix time (seconds since 1970, UTC): `date -d @1793684400`.

## Remembered for alerts

| File | Content (one entry per line) | Used for |
|---|---|---|
| `failed_from_known_ips` | `IP login count time no-such-mailbox` | failed mail logins from IPs in `known_mail_ips`, kept for a day: when fail2ban bans such an IP, the alert names the login that failed from there (often one device with an outdated password, or with an account of a deleted mailbox). |
| `known_login_ips` | `IP last-seen` | SSH and Plesk panel logins: an IP not in this list raises "login … from previously unknown IP". The first run fills it without alerts. An IP not seen for `KNOWN_LOGIN_IP_DAYS` is dropped. |
| `known_mail_ips` | `IP mailbox last-seen` | client IPs of successful IMAP/POP3 and SMTP logins, kept for `KNOWN_MAIL_IP_DAYS`. Failed logins from one of them raise "… failed logins of … – a device with an outdated password?" (`WARN_OLD_PASSWORD`); when fail2ban bans one of them, the report raises "fail2ban: jail … bans … which had successful logins before". |
| `deferred_mails` | `time provider queue-ID` | mails to other servers whose delivery was deferred, kept 2 days. `summary.txt` counts the distinct mails behind the deferred attempts from it ("deferred attempts (mails)"): a mail Postfix retries in many runs counts once. |
| `known_imap_countries` | `mailbox country last-seen` | countries outside `ALLOWED_COUNTRIES` a mailbox has fetched mail from. The alert "logged in via IMAP/POP3 from a new country" comes once per mailbox and country; an entry not seen for `IMAP_COUNTRY_KEEP_DAYS` is dropped, so the next trip alerts again. |

## Baseline for the access & persistence check (`baseline/`)

Each run compares the current state with these lists, reports what is new, changed
or gone, and then replaces them. Delete the folder or a file and the next run stores
the current state silently as the new baseline (except suspicious cron content, which
is always reported). Processes are not stored – they are checked live in every run.

| File | Content (one entry per line) | Used for |
|---|---|---|
| `baseline/keys` | `account key-type fingerprint comment` | the SSH keys of all accounts, from the files sshd reads for them (`AuthorizedKeysFile`, by default `~/.ssh/authorized_keys`; also e.g. `/etc/ssh/authorized_keys/%u`). A new key raises "Access: new SSH key for …". |
| `baseline/access` | `kind name details` | accounts with a login shell or UID 0, members of the groups `sudo`, `wheel` and `admin`, the sudoers files with a checksum, and – only if the file exists, which it normally doesn't – what `/etc/ld.so.preload` loads. New or changed entries raise an alert. |
| `baseline/cron` | `line where cron-line` or `file path checksum` | the cron jobs of all accounts and of the system (passwords in them masked), and checksums of the autostart files (`/etc/cron.hourly` … `monthly`, `rc.local`, systemd units in `/etc/systemd/system`). New entries are listed; suspicious ones and new entries of root or the system raise an alert. |
| `baseline/addrs` | `address interface` | the server's global IPv4 and IPv6 addresses. A new public address raises "Network: new public address …" – e.g. IPv6 switched on by the hosting provider; private addresses are listed without alert. |
| `short_procs` | `time uid program` | programs that ended before their command line could be read (they look like a kernel thread for a moment), for 24 hours. The same one in 3 runs raises an alert. |
| `baseline/ports` | `port process` | TCP ports listening on an address other than loopback. A new port number raises "Ports: new listening TCP port …" – except 8447 of the Plesk installer (`autoinstaller`), which listens only while it is used; the process name is information only otherwise (processes sharing a socket take turns, e.g. Postfix `master` and `smtpd`). While the server shuts down, and in the first ten minutes after its start, missing ports stay in the list. |

## Pseudonyms (only with `MASK_MAILBOXES=1`)

| File | Content | Used for |
|---|---|---|
| `mask_key` | a random secret (mode 600), created on first use | the pseudonym of a mail address is a hash of the address with this key, so the same mailbox always gets the same pseudonym (`mbx-4f2a91@example.com`) and nobody without the key can compute it back. It never leaves the server. Delete it and all mailboxes get new pseudonyms. |
| `mailbox_pseudonyms` | `pseudonym address last-seen` | `--decode` turns pseudonyms in a report or an AI review back into real addresses. Entries are kept for 30 days (or `RETENTION_DAYS`, if longer), as long as uploaded reports may contain them. |

## Mails (only with `REPORT_MAIL_TO`)

| File | Content | Used for |
|---|---|---|
| `mailed_alerts` | `key mailed-at` – a hash of each mailed alert without its figures | a report is mailed right away only for an alert that was not mailed in the last 24 hours, so a lasting problem doesn't send a mail every run. Delete it and the next alert is mailed again. |
| `mail_summary_date` | the day (YYYY-MM-DD) the summary was last mailed | the summary goes out once a day, with the first run from `REPORT_MAIL_HOUR` on. |
| `mail_failed` | time of a mail that `sendmail` refused | the next report mentions it as a note, then the file is deleted. Mails that were accepted but could not be delivered (wrong address, mailbox full) raise an alert in the next report instead. |

## Where reading stopped

| File | Content | Used for |
|---|---|---|
| `last_run` | Unix time of the last normal run | everything "since the last run" (journal, web logs). |
| `upload_time` | seconds the upload of the last run took | the next report shows it after its own run time (the upload comes after the report is written). |
| `offsets/` | one file per log, named after a hash of its path; content `inode bytes-read path` | the script reads only the lines added since the last run. The inode identifies the file after a rotation (`maillog` → `maillog.processed`), so the rest of the old file is still read. Delete a file here and that log is read again from its last 20,000 lines. |
| `journal_since` | Unix time | position in the systemd journal (only if there is no mail log file). |
| `last_scan` | empty; its modification time counts | new PHP files in upload folders are files changed after this – by file date or by inode change time, so a file with its date set back is found too. |
| `webshell_scan` | empty; its modification time counts | the daily scan for suspicious code looks only at PHP files, `.htaccess`, `.user.ini` and `php.ini` changed since then (file date or inode change time). |
| `webshell_conf_full` | empty | marks that `.htaccess`, `.user.ini` and `php.ini` were scanned completely once. Without it, the next daily scan checks all of them, whatever their date. |

## Daily checks

| File | Content |
|---|---|
| `daily_date` | the day (YYYY-MM-DD), the script version, a checksum of the script and its configuration file, the time of the package database and the boot ID of the last daily checks – they run in the first run of a new day, and right after the script or the configuration file changed, packages were installed or the server was rebooted (so an installed update, and "reboot required" after the reboot, leave the report at once). Delete it to run them again in the next run. |
| `daily_unfinished` | exists only while the daily checks run: the content of `daily_date`, then the name of the check that is running. If it is still there at the next run, that run was stopped during the check; the daily checks are repeated without it (one more line per stopped run, at most 3 tries a day) |
| `daily.txt` | their output, repeated in every report of that day – each check's text at the end of its theme (MAIL, ACCESS, WEB, SYSTEM). |
| `daily_alerts.txt` | their alerts, repeated in every report of that day. |
| `daily_index.txt` | the check of each daily alert and where each check's text is in `daily.txt`: for the theme they are shown under (and for the JSON report). Before 1.21.0 `daily_json.txt`, only with `JSON_REPORT=1`. |
| `php_domains` | `domain version state` | daily check of PHP versions: each domain's PHP version and whether it had security support (`ok`, `soon`, `eol`) at the last check. A domain that is `eol` now and wasn't before raises "PHP: … now use a PHP version without security support". Deleted: the first check after that names every domain without support once. |
| `php_eol` | `version=date` | the end of security support of each PHP version, from php.net's list of branches, fetched at most once a day (`PHP_EOL_ONLINE=0`: never). Kept when php.net can't be reached; deleted: fetched again. |

## Other

| File / folder | Content |
|---|---|
| `out/` | the reports and `summary.txt`, kept for `LOCAL_KEEP_DAYS`. `summary.txt` is built from these files. With `JSON_REPORT=1` also the JSON reports (`report-*.json`), the newest one as `latest.json`, and `summary.json` (built from the JSON reports). |
| `json_alerts_seen` | only with `JSON_REPORT=1`: `key last-seen` of every alert of the last 24 hours (key as in the JSON report). An alert whose key is not in it is `"new": true` in the JSON report. |
| `geoip/` | the DB-IP Lite databases for country and network operator (`GEOIP_DIR`), refreshed monthly. |
| `lock` | lock file, so that only one run at a time is active (it is never deleted). |
| `running` | exists only while a run is active: `PID start now step exit-code`. If it is still there at the next run, that run did not finish, and the report says so (alert "Script: …"; after a reboot a line without an alert). |
| `upload_failed` | time of the first failed upload, and rclone's last error message | while the upload to `REMOTE` fails, every report raises an alert (local report, mail). Deleted by the next successful upload. |
| `tmp.*` | temporary files of the current run, removed at its end. |
| `plesk-server-report.sh.old` | only after an update by version 1.15 or older: the previous version of the script. The next `--self-update` moves it to the backup folder next to the script, where the previous versions are kept from 1.16.0 on – this folder may be deleted without losing them. |
| `first-report.txt` | only from version 1.15: the report of the first run. From 1.16.0 on it is kept outside this folder, so that deleting it doesn't lose it – next to the script (one-folder installation) or in `plesk-server-report-backup/` next to it; the next run moves it there. |
| `.plesk-server-report-state` | marks this folder as the script's own. The script refuses a `STATE_DIR` with other files in it that has no such mark. |
| `README.txt` | this description. |
EOF
}
write_state_readme() {   # keep $STATE_DIR/README.txt in step with this version
  local f="$STATE_DIR/README.txt"
  can_write_state || return 0
  state_readme | cmp -s - "$f" 2>/dev/null || state_readme >"$f"
}

# --show-state: the remembered data in readable form (dates instead of Unix time)
show_state() {
  local f d ip who cc t ino off path
  d() { date -d "@$1" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "$1"; }
  echo "State directory: $STATE_DIR (description: README.txt there, or --state-readme)"
  echo ""
  f=$STATE_DIR/last_run; [[ -f $f ]] && echo "Last normal run: $(d "$(cat "$f")")"
  f=$STATE_DIR/daily_date; [[ -f $f ]] && echo "Daily checks last run on: $(cat "$f") (day, script version, checksum of script and configuration)"
  for f in last_scan webshell_scan; do
    [[ -f $STATE_DIR/$f ]] && echo "$f: $(date -r "$STATE_DIR/$f" '+%Y-%m-%d %H:%M')"
  done
  f=$STATE_DIR/running; [[ -f $f ]] && echo "Run in progress or not finished: $(tr '\t' ' ' <"$f")"
  echo ""
  echo "Known SSH/Plesk login IPs – IP, last seen ($STATE_DIR/known_login_ips):"
  f=$STATE_DIR/known_login_ips
  if [[ -s $f ]]; then
    while read -r ip t; do printf '  %-40s %s\n' "$ip" "${t:+$(d "$t")}"; done <"$f"
  else echo "  (none)"; fi
  echo ""
  echo "Known client IPs of successful mail logins – IP, mailbox, last seen ($STATE_DIR/known_mail_ips):"
  f=$STATE_DIR/known_mail_ips
  if [[ -s $f ]]; then
    while read -r ip who t; do printf '  %-40s %-40s %s\n' "$ip" "$who" "$(d "$t")"; done <"$f"
  else echo "  (none)"; fi
  echo ""
  echo "Known foreign countries per mailbox – mailbox, country, last seen ($STATE_DIR/known_imap_countries):"
  f=$STATE_DIR/known_imap_countries
  if [[ -s $f ]]; then
    while read -r who cc t; do printf '  %-40s %-3s %s\n' "$who" "$cc" "$(d "$t")"; done <"$f"
  else echo "  (none)"; fi
  echo ""
  if [[ -d $STATE_DIR/baseline ]]; then
    echo "Baseline of the access & persistence check ($STATE_DIR/baseline):"
    for f in keys access cron ports; do
      [[ -f $STATE_DIR/baseline/$f ]] && printf '  %-7s %4d entries, as of %s\n' "$f" "$(wc -l <"$STATE_DIR/baseline/$f")" "$(date -r "$STATE_DIR/baseline/$f" '+%Y-%m-%d %H:%M')"
    done
    [[ -s $STATE_DIR/baseline/keys ]] && { echo "  SSH keys:"; awk -F'\t' '{ printf "    %-16s %s%s\n", $1, $2, ($3 == "" ? "" : "  " $3) }' "$STATE_DIR/baseline/keys"; }
    [[ -s $STATE_DIR/baseline/addrs ]] && echo "  IP addresses: $(awk -F'\t' '{ printf "%s%s (%s)", (NR > 1 ? ", " : ""), $1, $2 }' "$STATE_DIR/baseline/addrs")"
    [[ -s $STATE_DIR/baseline/ports ]] && echo "  Listening TCP ports: $(sort -n "$STATE_DIR/baseline/ports" | awk -F'\t' '{ printf "%s%s %s", (NR > 1 ? ", " : ""), $1, $2 }')"
    echo ""
  fi
  f=$STATE_DIR/mailbox_pseudonyms
  [[ -s $f ]] && { echo "Mailbox pseudonyms for MASK_MAILBOXES: $(wc -l <"$f") ($f, decode with --decode)"; echo ""; }
  echo "Log positions – bytes read, inode, log ($STATE_DIR/offsets):"
  for f in "$STATE_DIR"/offsets/*; do
    [[ -f $f ]] || continue
    read -r ino off path <"$f"
    printf '  %12s  %-10s %s\n' "$off" "$ino" "${path:-(path not stored yet – written by the next run)}"
  done
}

# ---------------------------------------------------------------- --self-update (1.x)
# Version 1 is a single file: --self-update replaces it with the script of the newest 1.x
# release (by HTTPS from GitHub), after testing it. Version 2 comes as a signed archive with
# lib/ and plugins/; switching to it will be --self-update --major, checked with the key below
# (built in now, so that this check will not depend on a download).
# shellcheck disable=SC2034  # for --self-update --major (version 2), not used by 1.x yet
RELEASE_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBwQHy40R5vtIHxSSKofpOmJe3yW8LnONdOoWJyY/THA"   # the maintainer's public key; empty: no --self-update
SU_YES=0; SU_ROLLBACK=0; SU_ROLLBACK_TO=""; SU_MAJOR=0; SU_EDGE=0
su_fail() { echo "self-update: $*" >&2; [[ -n ${SU_WORK:-} ]] && rm -rf "$SU_WORK"; return 1; }
su_ask() {   # su_ask QUESTION – yes only for an answer starting with y (or j); with --yes always yes
  local a
  (( SU_YES )) && return 0
  read -r -p "$1 [y/N] " a || return 1
  [[ $a == [yYjJ]* ]]
}
su_lock() {   # wait for a running report (at most 15 min), so nothing is replaced under it
  # the state folder: refused if it holds other files, marked as the script's own before the lock
  # and the kept copy go into it – else the next run would take a new folder for a foreign one
  check_state_dir
  mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" && mark_state_dir
  if ! { exec 9>"$STATE_DIR/lock" && flock -w 900 9; }; then
    su_fail "a report run holds the lock – try again later"; return 1
  fi
}
# backups of the script: not in the state folder (which may be deleted at any time), but next to
# the script – backup/ in a one-folder installation, plesk-server-report-backup/ elsewhere (in
# /usr/local/sbin a folder called "backup" could be another tool's). BACKUP_DIR overrides it.
backup_dir() {   # backup_dir SCRIPT
  local d=${1%/*}
  if [[ -n ${BACKUP_DIR:-} ]]; then echo "$BACKUP_DIR"
  elif (( CONF_LOCAL )); then echo "$d/backup"
  else echo "$d/plesk-server-report-backup"; fi
}
SU_BACKUP_RE='^plesk-server-report-[0-9][0-9.]*(-[0-9]{8}-[0-9]{6})?\.sh$'
su_version_of() { sed -n 's/^VERSION=//p' "$1" 2>/dev/null | head -1; }
su_backups() {   # the kept versions, newest first (only files of this script's naming)
  # shellcheck disable=SC2010,SC2012  # sorted by time; only names of the script's own pattern count
  ls -1t "$SU_BACKUP" 2>/dev/null | grep -E "$SU_BACKUP_RE"
}
su_keep() {   # su_keep FILE – copy FILE into the backup folder as plesk-server-report-VERSION.sh (mode 600)
  local f=$1 v dest
  mkdir -p "$SU_BACKUP" && chmod 700 "$SU_BACKUP" || return 1
  v=$(su_version_of "$f"); [[ $v =~ ^[0-9]+(\.[0-9]+)*$ ]] || v=0
  dest=$SU_BACKUP/plesk-server-report-$v.sh
  # the same version number with other content (a copy from main): a name of its own
  [[ -e $dest ]] && ! cmp -s "$f" "$dest" && dest=$SU_BACKUP/plesk-server-report-$v-$(date +%Y%m%d-%H%M%S).sh
  if ! { cp "$f" "$dest.tmp" && chmod 600 "$dest.tmp" && mv -f "$dest.tmp" "$dest" && touch "$dest"; }; then
    rm -f "$dest.tmp"; return 1
  fi
  SU_KEPT=$dest
}
su_prune() {   # keep the newest SCRIPT_RETENTION versions (at least 1)
  local n=0 f keep=${SCRIPT_RETENTION:-5}
  [[ $keep =~ ^[0-9]+$ ]] && (( keep >= 1 )) || keep=1
  while IFS= read -r f; do
    (( ++n > keep )) && rm -f -- "${SU_BACKUP:?}/$f"
  done < <(su_backups)
  return 0
}
# a copy kept by 1.15.x in the state folder moves to the backup folder
su_move_old() {
  local old=$STATE_DIR/plesk-server-report.sh.old
  [[ -f $old ]] || return 0
  su_keep "$old" && touch -r "$old" "$SU_KEPT" && rm -f "$old"
}
su_find_backup() {   # su_find_backup SCRIPT [VERSION] – the newest kept version (of VERSION) that differs from SCRIPT
  local self=$1 want=${2:-} f
  while IFS= read -r f; do
    f=$SU_BACKUP/$f
    [[ -z $want || $(su_version_of "$f") == "$want" ]] || continue
    cmp -s "$f" "$self" && continue
    echo "$f"; return 0
  done < <(su_backups)
  return 1
}
su_list_backups() {
  local f l=""
  while IFS= read -r f; do l+=" $(su_version_of "$SU_BACKUP/$f") ($(date -r "$SU_BACKUP/$f" '+%Y-%m-%d'))"; done < <(su_backups)
  echo "${l:- none}"
}
is_root() { (( EUID == 0 )); }
su_by_hand() { [[ -t 0 || -t 1 ]]; }   # a terminal: started by hand, not by cron
su_fetch() { curl -fsSL --proto =https --connect-timeout 10 --max-time 120 --max-filesize 5000000 -o "$2" "$1"; }   # su_fetch URL FILE
su_major_note() {   # a newer major version: only a note
  local other
  other=$(latest_release)
  [[ ${other%%.*} =~ ^[0-9]+$ && ${other%%.*} -gt ${VERSION%%.*} ]] || return 0
  echo "Version $other is available. It can't be installed with --self-update of version ${VERSION%%.*}:"
  echo "version 2 comes as a release archive (script with lib/ and plugins/) – see README: Updating from 1.x"
}
su_api() { T 20 curl -fsS --proto =https --connect-timeout 5 --max-time 15 -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$SCRIPT_REPO/$1" 2>/dev/null; }
# su_dev_changes FILE VERSION CHANGELOG [REF WHAT] – for a copy taken from main: find the commit
# it came from (git's blob checksum, computed without git) among the last 20 commits that changed
# the script up to REF (default: the release tag of VERSION), and list the commits after it.
# Otherwise VERSION's CHANGELOG section. WHAT names the target in the text ("the release").
# Uses at most 21 GitHub API requests (60 an hour are allowed without login).
su_dev_changes() {
  local f=$1 ver=$2 log=$3 ref=${4:-v$2} what=${5:-the release} blob list i=0 c b msgs=()
  blob=$({ printf 'blob %d\0' "$(stat -c %s "$f")"; cat "$f"; } | sha1sum | cut -d' ' -f1)
  # newest first: top-level "sha" (4 spaces) and the first line of "message" (6 spaces) of each commit
  list=$(su_api "commits?path=plesk-server-report.sh&sha=$ref&per_page=20" |
         awk '/^    "sha": "/ { s = $0; sub(/.*"sha": "/, "", s); sub(/".*/, "", s) }
              /^      "message": "/ && s != "" { m = $0; sub(/.*"message": "/, "", m); sub(/\\n.*|",?$/, "", m)
                                                 gsub(/\\u[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]|[\001-\037\177]/, "", m)
                                                 gsub(/\\"/, "\"", m); print s "\t" m; s = "" }')
  while IFS=$'\t' read -r c m; do
    [[ $c =~ ^[0-9a-f]{40}$ ]] || continue
    b=$(su_api "contents/plesk-server-report.sh?ref=$c" | sed -n 's/^  "sha": "\([0-9a-f]*\)".*/\1/p' | head -1)
    if [[ -n $b && $b == "$blob" ]]; then
      if (( i == 0 )); then echo "your copy is the file of $what except for its line endings or mode"; return 0; fi
      echo ""; echo "Your copy is from commit ${c:0:7}; $what adds:"
      printf '  - %s\n' "${msgs[@]}"; echo ""; return 0
    fi
    msgs+=("${m:0:120}"); i=$((i + 1))
  done <<<"$list"
  echo ""; echo "Changes in $ver (your copy may contain some of them already):"
  [[ -s $log ]] && awk -v v="$ver" '/^## \[/ { if (p) exit; if (index($0, "[" v "]")) p = 1 } p' "$log" |
    LC_ALL=C tr -d '\000-\010\013-\037\177' | head -60   # downloaded text: no terminal control sequences
  echo ""
}
# su_edge SELF DIR OLD – --self-update --edge: the development version, the script of the newest
# commit on main. Only when GitHub's tests of that commit passed, and only within the installed
# major version. Same test, question, lock and kept copy as an update to a release.
su_edge() {
  local self=$1 dir=$2 sha checks total ok v raw rel=0 what="development version"
  sha=$(su_api "commits/main" | sed -n 's/^  "sha": "\([0-9a-f]\{40\}\)".*/\1/p' | head -1)
  [[ -n $sha ]] || { su_fail "no answer from GitHub about the newest commit on main"; return 1; }
  # the tests of that commit (GitHub Actions): all finished, none failed
  checks=$(su_api "commits/$sha/check-runs?per_page=100")
  total=$(sed -n 's/^  "total_count": \([0-9]*\).*/\1/p' <<<"$checks" | head -1)
  ok=$(grep -c '^      "conclusion": "\(success\|skipped\|neutral\)"' <<<"$checks")
  if [[ -z $total ]]; then su_fail "no answer from GitHub about the tests of commit ${sha:0:7}"; return 1; fi
  if (( total == 0 || ok < total )); then
    if grep -q '^      "status": "\(queued\|in_progress\)"' <<<"$checks"; then
      su_fail "the tests of commit ${sha:0:7} on main are still running – try again in a few minutes"
    else su_fail "the tests of commit ${sha:0:7} on main did not pass – not installed"; fi
    return 1
  fi
  raw="https://raw.githubusercontent.com/$SCRIPT_REPO/$sha"
  SU_WORK=$(mktemp "$dir/.plesk-server-report.XXXXXX") || { su_fail "no temporary file in $dir"; return 1; }
  su_fetch "$raw/plesk-server-report.sh" "$SU_WORK" || { su_fail "download of $raw/plesk-server-report.sh failed"; return 1; }
  v=$(sed -n 's/^VERSION=//p' "$SU_WORK" | head -1)
  if ! bash -n "$SU_WORK" 2>/dev/null || ! [[ $v =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
    su_fail "the version on main failed its test (syntax, or no version number) – nothing installed"; return 1
  fi
  if [[ ${v%%.*} != "${VERSION%%.*}" ]]; then
    su_fail "main is at version $v – --edge stays within version ${VERSION%%.*} (see README: Updating from 1.x)"; return 1
  fi
  if cmp -s "$SU_WORK" "$self"; then
    rm -f "$SU_WORK"; echo "your copy is the same as the version on main (newest commit ${sha:0:7}, version $v)"; return 0
  fi
  # right after a release the script on main is the released one: compare it with the release's file
  # (the version number alone isn't enough – main can be ahead of the release with the same number)
  if [[ $(latest_release_in_major "${VERSION%%.*}") == "$v" ]] &&
     su_fetch "https://raw.githubusercontent.com/$SCRIPT_REPO/v$v/plesk-server-report.sh" "$SU_WORK.changes" 2>/dev/null &&
     cmp -s "$SU_WORK" "$SU_WORK.changes"; then rel=1; what="release"; fi
  rm -f "$SU_WORK.changes"
  if (( rel )); then
    echo "main is the release $v (commit ${sha:0:7}, installed: $VERSION) – tests passed"
    echo "--self-update without --edge installs the same file; --self-update --rollback brings back your copy."
  else
    echo "development version on main: commit ${sha:0:7}, version $v (installed: $VERSION) – tests passed"
    echo "NOT A RELEASE: it may change again before the release. --self-update without --edge goes back to"
    echo "releases (the next release replaces it); --self-update --rollback brings back your copy."
  fi
  su_fetch "$raw/CHANGELOG.md" "$SU_WORK.changes" 2>/dev/null
  su_dev_changes "$self" "$v" "$SU_WORK.changes" "$sha" "main"
  rm -f "$SU_WORK.changes"
  su_ask "Install the $what $v (commit ${sha:0:7}) now?" || { rm -f "$SU_WORK"; echo "nothing changed"; return 0; }
  su_lock || return 1
  su_move_old
  # the kept copy is not executable (chmod 600) – it is only there for --rollback
  if ! { su_keep "$self" && chown --reference="$self" "$SU_WORK" && chmod --reference="$self" "$SU_WORK" &&
         mv -f "$SU_WORK" "$self"; }; then
    su_fail "could not replace $self – it is unchanged"; return 1
  fi
  su_prune
  exec 9>&-                            # release the lock
  echo "installed the $what $v (commit ${sha:0:7}). The previous copy ($VERSION) is kept in $SU_KEPT (--self-update --rollback goes back)."
  echo "Test it with your configuration: $self --only services"
}
self_update_1x() {
  local self dir d src latest v raw same
  self=${SU_SELF:-$(readlink -f "${BASH_SOURCE[0]}")}; dir=${self%/*}
  SU_BACKUP=$(backup_dir "$self"); SU_KEPT=""
  # no half-downloaded file left next to the script, also after Ctrl-C
  trap 'rm -f "${SU_WORK:-/nonexistent}" "${SU_WORK:-/nonexistent}.changes"' EXIT
  trap 'exit 130' INT; trap 'exit 143' TERM HUP
  is_root || { su_fail "run it as root"; return 1; }
  su_by_hand || { su_fail "start it by hand in a terminal, not from cron (--yes only skips the question)"; return 1; }
  d=$dir
  while [[ -n $d ]]; do
    [[ -e $d/.git ]] && { su_fail "$self is in a git checkout – update it with git pull"; return 1; }
    d=${d%/*}
  done
  if (( SU_MAJOR )); then
    echo "--self-update --major: switching to version 2 is not available in this version yet – see README: Updating from 1.x"
    su_major_note; return 0
  fi
  if (( SU_ROLLBACK )); then
    if ! src=$(su_find_backup "$self" "$SU_ROLLBACK_TO") && [[ -f $STATE_DIR/plesk-server-report.sh.old ]]; then
      su_lock || return 1; su_move_old; src=$(su_find_backup "$self" "$SU_ROLLBACK_TO")
    fi
    [[ -n $src ]] || { su_fail "no kept version${SU_ROLLBACK_TO:+ $SU_ROLLBACK_TO} in $SU_BACKUP – kept:$(su_list_backups)"; return 1; }
    v=$(su_version_of "$src")
    su_ask "Go back from $VERSION to ${v:-the kept version} (kept on $(date -r "$src" '+%Y-%m-%d %H:%M'))?" || { echo "nothing changed"; return 0; }
    su_lock || return 1
    su_move_old
    SU_WORK=$(mktemp "$dir/.plesk-server-report.XXXXXX") || { su_fail "no temporary file in $dir"; return 1; }
    # the copy brought back gets the owner and mode of the installed script; the one replaced is kept (not executable)
    if ! { cp "$src" "$SU_WORK" && chown --reference="$self" "$SU_WORK" && chmod --reference="$self" "$SU_WORK" &&
           su_keep "$self" && mv -f "$SU_WORK" "$self"; }; then
      su_fail "could not bring back $src – $self is unchanged"; return 1
    fi
    su_prune
    exec 9>&-                          # release the lock
    echo "back to ${v:-the kept version}; version $VERSION is kept in $SU_KEPT (--self-update --rollback goes back to it)"
    return 0
  fi
  if (( SU_EDGE )); then su_edge "$self" "$dir"; return $?; fi
  latest=$(latest_release_in_major "${VERSION%%.*}")
  [[ $latest =~ ^[0-9]+(\.[0-9]+)*$ ]] || { su_fail "no answer from GitHub about the latest release"; return 1; }
  # same number: the file can still differ – a copy taken from main before the release
  same=0; [[ $latest == "$VERSION" ]] && same=1
  if (( ! same )) && [[ $(printf '%s\n%s\n' "$VERSION" "$latest" | sort -V | tail -1) == "$VERSION" ]]; then
    echo "version $VERSION is newer than the latest ${VERSION%%.*}.x release $latest (development version from main) – nothing to do"
    su_major_note; return 0
  fi
  (( same )) || echo "version $latest is available (installed: $VERSION)"
  raw="https://raw.githubusercontent.com/$SCRIPT_REPO/v$latest"
  # next to the script, so that mv replaces it in one step
  SU_WORK=$(mktemp "$dir/.plesk-server-report.XXXXXX") || { su_fail "no temporary file in $dir"; return 1; }
  su_fetch "$raw/plesk-server-report.sh" "$SU_WORK" || { su_fail "download of $raw/plesk-server-report.sh failed"; return 1; }
  # test the new version without running it (nothing of it runs as root before you said yes):
  # valid bash, and its VERSION line is the expected version
  if ! bash -n "$SU_WORK" 2>/dev/null || [[ $(sed -n 's/^VERSION=//p' "$SU_WORK" | head -1) != "$latest" ]]; then
    su_fail "the new version failed its test (syntax, or not version $latest) – nothing installed"; return 1
  fi
  if (( same )); then
    if cmp -s "$SU_WORK" "$self"; then
      rm -f "$SU_WORK"; echo "version $VERSION is up to date (latest ${VERSION%%.*}.x release: $latest)"
      su_major_note; return 0
    fi
    echo "your copy of $VERSION differs from the release $latest (a development version from main?)"
  fi
  echo "test of the new version: good"
  if (( same )); then
    su_fetch "$raw/CHANGELOG.md" "$SU_WORK.changes" 2>/dev/null
    su_dev_changes "$self" "$latest" "$SU_WORK.changes"
  fi
  if (( ! same )) && su_fetch "$raw/CHANGELOG.md" "$SU_WORK.changes" 2>/dev/null; then
    echo ""; echo "Changes:"
    # every section newer than the installed version – also when that version has no section of
    # its own (a number that never became a release, e.g. a copy from main)
    awk -v cur="$VERSION" '
      function newer(a, b,   x, y, i) {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) { if (x[i] + 0 > y[i] + 0) return 1; if (x[i] + 0 < y[i] + 0) return 0 }
        return 0
      }
      /^## \[/ { v = $0; sub(/^## \[/, "", v); sub(/\].*/, "", v); if (!newer(v, cur)) exit; p = 1 } p' "$SU_WORK.changes" |
      LC_ALL=C tr -d '\000-\010\013-\037\177' | head -80   # downloaded text: no terminal control sequences
    echo ""
  fi
  rm -f "$SU_WORK.changes"
  local q="Install version $latest now?"; (( same )) && q="Replace your copy with the release $latest?"
  su_ask "$q" || { rm -f "$SU_WORK"; echo "nothing changed"; return 0; }
  su_lock || return 1
  su_move_old
  # the kept copy is not executable (chmod 600) – it is only there for --rollback
  if ! { su_keep "$self" && chown --reference="$self" "$SU_WORK" && chmod --reference="$self" "$SU_WORK" &&
         mv -f "$SU_WORK" "$self"; }; then
    su_fail "could not replace $self – it is unchanged"; return 1
  fi
  su_prune
  exec 9>&-                            # release the lock
  echo "installed version $latest. The previous copy ($VERSION) is kept in $SU_KEPT (--self-update --rollback goes back)."
  echo "Test it with your configuration: $self --only services"
  su_major_note
}

usage() {
  sed -n '/^# Options:/,/^# Settings:/p' "$0" | sed '$d; s/^# \{0,1\}//'
}
list_checks() {
  echo "hourly: $HOURLY_CHECKS"
  echo "daily:  $DAILY_CHECKS"
  echo "groups: hourly, daily, all"
}
parse_args() {
  UPLOAD=1; ONLY=""; ONLY_MODE=0; SUMMARY_ONLY=0; JSON_CLI=0
  while (( $# )); do
    case $1 in
      --no-upload) UPLOAD=0 ;;
      --json) JSON_CLI=1 ;;
      --only) [[ -n ${2:-} ]] || { echo "--only needs a check name (see --list)" >&2; exit 2; }
              ONLY=$2; shift ;;
      --only=*) ONLY=${1#--only=} ;;
      --list) list_checks; exit 0 ;;
      --summary) SUMMARY_ONLY=1 ;;
      --version) echo "plesk-server-report $VERSION"; exit 0 ;;
      --self-update) SELF_UPDATE=1 ;;
      --rollback) SU_ROLLBACK=1
              if [[ ${2:-} =~ ^[0-9]+(\.[0-9]+)*$ ]]; then SU_ROLLBACK_TO=$2; shift; fi ;;
      --yes) SU_YES=1 ;;
      --major) SU_MAJOR=1 ;;
      --edge) SU_EDGE=1 ;;
      --state-readme) state_readme; exit 0 ;;
      --config) [[ -n ${2:-} ]] || { echo "--config needs a file" >&2; exit 2; }
              [[ -e $2 ]] || { echo "--config: $2 doesn't exist" >&2; exit 2; }
              CONF_CLI=$2; shift ;;
      --init-config) INIT_CONFIG=1 ;;
      --print-config) PRINT_CONFIG=1 ;;
      --test-mail) TEST_MAIL=1 ;;
      --show-state) SHOW_STATE=1 ;;
      --decode) shift; DECODE=1; DECODE_ARGS=("$@"); break ;;
      --pseudonymise|--pseudonymize)
              [[ -r ${2:-} ]] || { echo "--pseudonymise needs a readable file, e.g. $STATE_DIR/out/summary.txt" >&2; exit 2; }
              PSEUDO_FILE=$2; shift ;;
      -h|--help) usage; exit 0 ;;
      *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
  done
  if (( (SU_ROLLBACK || SU_YES) && ! SELF_UPDATE )); then echo "--rollback and --yes go with --self-update" >&2; exit 2; fi
  if (( SU_MAJOR && ! SELF_UPDATE )); then echo "--major goes with --self-update" >&2; exit 2; fi
  if (( SU_EDGE && ! SELF_UPDATE )); then echo "--edge goes with --self-update" >&2; exit 2; fi
  if (( SU_EDGE && (SU_ROLLBACK || SU_MAJOR) )); then echo "--edge doesn't go with --rollback or --major" >&2; exit 2; fi
  if [[ -n $ONLY ]]; then
    local c
    ONLY_MODE=1; UPLOAD=0
    ONLY=${ONLY//,/ }
    ONLY=${ONLY//hourly/$HOURLY_CHECKS}; ONLY=${ONLY//daily/$DAILY_CHECKS}; ONLY=${ONLY//all/$HOURLY_CHECKS $DAILY_CHECKS}
    for c in $ONLY; do
      [[ " $HOURLY_CHECKS $DAILY_CHECKS " == *" $c "* ]] || { echo "unknown check: $c (see --list)" >&2; exit 2; }
    done
    ONLY=$(xargs <<<"$ONLY")
  fi
}
# only_list GROUP – the checks of a group that were selected with --only, in report order
# timeout_alerts – every command that hit its time limit in this run becomes an alert
timeout_alerts() {
  local a
  [[ -s $TMPD/timeouts ]] || return 0
  while IFS= read -r a; do alert "Script: $a – that part of the report is incomplete"; done < <(sort -u "$TMPD/timeouts")
}
only_list() {
  local c r=""
  for c in $1; do [[ " $ONLY " == *" $c "* ]] && r+=" $c"; done
  echo "$r"
}

# on_exit – runs at every end of the script: a run that did not finish (error, timeout, kill)
# leaves $RUNFILE with its last step and exit code, so the next run can report it
# ---------------------------------------------------------------- configuration file and state folder
self_dir() { dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")"; }
# find_conf – which configuration file: --config FILE, else plesk-server-report.conf next to the
# script, else /etc/plesk-server-report.conf. With the one next to the script, the state defaults
# to ./state next to it – unless an installation keeps its state in /var/lib/plesk-server-report
# and ./state doesn't exist yet (moving it silently would lose the log positions and known lists).
find_conf() {
  local d
  (( CONF_FOUND )) && return 0
  CONF_FOUND=1; d=$(self_dir)
  if [[ -n $CONF_CLI ]]; then CONF=$CONF_CLI
  elif [[ -e $d/$CONF_NAME ]]; then CONF=$d/$CONF_NAME; CONF_LOCAL=1
  else CONF=$CONF_ETC; fi
  if (( CONF_LOCAL )); then
    if [[ -d $d/state || ! -d $STATE_DIR_DEFAULT ]]; then STATE_DIR=$d/state
    else STATE_NOTE="config: the configuration is next to the script, the state stays in $STATE_DIR_DEFAULT (an existing installation) – to keep everything in one folder, move it between two runs: mv $STATE_DIR_DEFAULT $d/state"; fi
  fi
  return 0
}
# config_template [SCRIPT] – every setting of this version with its default, commented out
config_template() {
  local self=${1:-${BASH_SOURCE[0]}}   # this file, also when the tests source it
  printf '%s\n' "# plesk-server-report $VERSION – configuration file" \
    "#" \
    "# Every setting with its default, commented out: the script's defaults apply until you remove" \
    "# the # in front of a setting and change its value. Settings you leave commented out follow the" \
    "# defaults of later versions too. New settings: CHANGELOG.md, or plesk-server-report.sh --print-config." \
    "# This file is loaded as root code (bash syntax): keep it owned by root, chmod 600." \
    "# STATE_DIR: with this file next to the script, the default is ./state next to it." ""
  awk '/^# -+ defaults$/ { on = 1; next } on && /^# -+$/ { exit }
       on { if ($0 ~ /^[A-Z_][A-Z0-9_]*=/) print "#" $0; else print }' "$self"
}
# init_config – --init-config: write the template where find_conf will find it; never overwrite
init_config() {
  local d t
  d=$(self_dir); find_conf
  if [[ -n $CONF_CLI ]]; then t=$CONF_CLI
  elif [[ $d =~ $SYS_BIN_RE ]]; then t=$CONF_ETC
  else t=$d/$CONF_NAME; fi
  if [[ -e $t ]]; then echo "$t exists already – nothing written (plesk-server-report.sh --print-config shows the template)" >&2; return 1; fi
  if [[ -z $CONF_CLI && -e $CONF ]]; then echo "the configuration $CONF is in use – nothing written (plesk-server-report.sh --print-config shows the template)" >&2; return 1; fi
  if ! { config_template >"$t" && chmod 600 "$t"; }; then echo "could not write $t" >&2; return 1; fi
  echo "written: $t (every setting with its default, commented out; chmod 600)"
}
root_only_dir() { [[ -d $1 && -z $(find "$1" -maxdepth 0 \( ! -user root -o -perm /022 \) 2>/dev/null) ]]; }
# maybe_create_conf – the first run of a new installation outside the system folders writes the
# configuration next to the script, so that one folder holds script, configuration and state
maybe_create_conf() {
  local d
  d=$(self_dir)
  [[ -z $CONF_CLI && ! -e $d/$CONF_NAME && ! -e $CONF_ETC && ! -d $STATE_DIR_DEFAULT ]] || return 0
  [[ $d =~ $SYS_BIN_RE ]] && return 0
  is_root || return 0
  root_only_dir "$d" || return 0      # else someone else could swap the file
  # exported: the run may start itself again under a time limit (init), and that run should say so
  config_template >"$d/$CONF_NAME" 2>/dev/null && chmod 600 "$d/$CONF_NAME" && export PSR_CONF_CREATED=1
  return 0
}
# cron_note – does a cron line or systemd unit run this copy of the script? A note if not: a test
# run without the cron job yet, or a cron line still pointing to an old path after a move (then no
# report would come at all). Only cron files and units in /etc are read; nothing is changed.
script_self() { readlink -f "$0" 2>/dev/null || echo "$0"; }
CRON_FILES="/etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/root /var/spool/cron/root /etc/systemd/system/*.service"
cron_note() {
  local self f l w ws found="" other=""
  self=$(script_self)
  # shellcheck disable=SC2086  # the globs in CRON_FILES are expanded here on purpose
  for f in $CRON_FILES; do
    [[ -f $f ]] || continue
    while IFS= read -r l; do
      read -r -a ws <<<"$l"
      for w in "${ws[@]}"; do
        [[ $w == *=/* ]] && w=${w#*=}       # ExecStart=/path
        w=${w%%[;&|]*}
        [[ $w == /* ]] || continue
        if [[ $(readlink -f "$w" 2>/dev/null) == "$self" ]]; then found=$f; break 3
        elif [[ ${w##*/} == plesk-server-report.sh ]]; then other="$f runs $w"; fi
      done
    done < <(grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null)
  done
  [[ -n $found ]] && return 0
  if [[ -n $other ]]; then
    note "cron: no cron line runs this copy ($self) – $other; moved the script, or is this a second copy? Change the path there, or add a line for this copy"
  else
    note "cron: no cron line or systemd unit runs $self – reports come only when you start it. Hourly (set your own schedule): echo '5 * * * * root $self' > /etc/cron.d/plesk-server-report"
  fi
  return 0
}
# keep_first_report – the first report lists everything as it was found (the baseline): kept as
# first-report.txt, unlike the reports in out/, which are deleted after LOCAL_KEEP_DAYS. Not in the
# state folder, which may be deleted: next to the script in a one-folder installation, else in the
# backup folder next to the script (with the kept versions). Never replaced – after a reset of the
# state the original stays. One kept in the state folder by 1.15.x moves there.
first_report_path() {
  local self; self=$(script_self)
  if (( CONF_LOCAL )); then echo "${self%/*}/first-report.txt"; else echo "$(backup_dir "$self")/first-report.txt"; fi
}
keep_first_report() {
  local f d src old=$STATE_DIR/first-report.txt moved
  f=$(first_report_path); d=${f%/*}
  [[ -e $f ]] && return 0
  # moved from the usual layout into one folder: it came along in the backup folder
  moved=$(backup_dir "$(script_self)")/first-report.txt
  [[ $moved != "$f" && -s $moved ]] && old=$moved
  if [[ -s $old ]]; then src=$old
  elif (( FIRST_RUN )) && [[ -s $REPORT ]]; then src=$REPORT
  else return 0; fi
  if [[ ! -d $d ]]; then mkdir -p "$d" 2>/dev/null && chmod 700 "$d" || return 0; fi
  root_only_dir "$d" || return 0       # else someone else could swap the file
  if cp "$src" "$f.tmp" 2>/dev/null && chmod 600 "$f.tmp" && mv -f "$f.tmp" "$f"; then
    [[ $src == "$old" ]] && rm -f "$old"
  else rm -f "$f.tmp"; fi
  return 0
}
# check_state_dir – STATE_DIR must be this script's own folder: new, empty, or marked. A folder
# with other files (STATE_DIR=/root, a typo) is refused – the state files would be spread among
# them, and deleting the state folder would delete them too. A state folder of a version before
# the mark is recognised by its files and marked.
mark_state_dir() {
  [[ -e $STATE_DIR/$STATE_MARK ]] || echo "state folder of plesk-server-report – the whole folder may be deleted (README.txt)" >"$STATE_DIR/$STATE_MARK"
}
check_state_dir() {
  [[ -e $STATE_DIR/$STATE_MARK ]] && return 0
  if [[ -d $STATE_DIR && -n $(ls -A "$STATE_DIR" 2>/dev/null) ]] &&
     ! [[ -e $STATE_DIR/last_run || -e $STATE_DIR/daily_date || -d $STATE_DIR/offsets || -e $STATE_DIR/README.txt ||
          -e $STATE_DIR/lock || -e $STATE_DIR/plesk-server-report.sh.old ]]; then
    local m="refusing to run – STATE_DIR=$STATE_DIR contains other files and is not a state folder of this script. Use a new or empty folder, e.g. STATE_DIR=$STATE_DIR/plesk-server-report (in $CONF)"
    echo "plesk-server-report: $m" >&2
    logger -t plesk-server-report "$m" 2>/dev/null
    DONE=1; exit 1
  fi
  return 0
}

# load_conf – the configuration is bash code run as root: whoever can write it gets root. If it
# belongs to another user or group/others may write it, the script refuses to run at all –
# a warning in the report would come too late, after the code already ran. The message goes
# to stderr (cron mails it to root) and to the system log.
load_conf() {
  find_conf
  [[ -e $CONF ]] || return 0
  if [[ -n $(find -L "$CONF" -maxdepth 0 \( ! -user root -o -perm /022 \) 2>/dev/null) ]]; then
    local m
    m="refusing to run – $CONF is $(stat -L -c '%U:%G %A' "$CONF" 2>/dev/null). It is loaded as root code; whoever can write it gets root. Fix: chown root:root $CONF; chmod 600 $CONF"
    echo "plesk-server-report: $m" >&2
    logger -t plesk-server-report "$m" 2>/dev/null
    DONE=1; exit 1
  fi
  # shellcheck source=/dev/null  # the configuration file is not in the repository, so ShellCheck cannot follow it
  [[ -r $CONF ]] && . "$CONF"
  return 0
}

on_exit() {
  local rc=$?
  if [[ -n ${RUNFILE:-} ]] && can_write_state; then
    if (( DONE )); then rm -f "$RUNFILE"
    else
      printf '%s\t%s\t%s\t%s\t%s\n' "$$" "${RUN_START:-}" "${NOW:-}" "${STEP:-}" "$rc" >"$RUNFILE"
      logger -t plesk-server-report "run aborted (exit code $rc) during: ${STEP:-?}" 2>/dev/null
      # Ctrl-C says nothing about the check that was running: the next run includes it again
      if (( rc == 130 )) && [[ ${STEP:-} == daily:* && -s $STATE_DIR/daily_unfinished ]]; then sed -i '$d' "$STATE_DIR/daily_unfinished"; fi
    fi
  fi
  [[ -n ${TMPD:-} ]] && rm -rf "$TMPD"
}

# rebooted_since TIME – true if the server was started after TIME (seconds since 1970)
STAT_FILE=/proc/stat; UNFINISHED=""
rebooted_since() {
  local b=""
  [[ -r $STAT_FILE ]] && b=$(awk '$1 == "btime" { print $2; exit }' "$STAT_FILE")
  [[ $1 =~ ^[0-9]{1,12}$ && $b =~ ^[0-9]{1,12}$ ]] && (( 10#$1 < 10#$b ))
}
# unfinished_report STEP – what became of the report of a run that ended during STEP
unfinished_report() {
  if [[ $1 == upload ]]; then echo "the report was finished, but may not have been uploaded completely (local copy: $OUT_DIR)"
  else echo "that report is missing"; fi
}
init() {
  local opid="" ostart="" onow="" ostep="" orc="" why
  load_conf
  (( JSON_CLI )) && JSON_REPORT=1; JSON_STDOUT=$JSON_CLI   # --json: this run, and print it instead of the text
  if [[ -z $STATE_DIR || $STATE_DIR == / ]]; then
    echo "plesk-server-report: STATE_DIR must not be empty or / – check $CONF" >&2
    logger -t plesk-server-report "STATE_DIR must not be empty or /" 2>/dev/null
    exit 1
  fi
  [[ -n $REPORT_MAIL_FROM ]] || REPORT_MAIL_FROM="plesk-server-report@$HOST"
  # Unattended runs (cron) are stopped after MAX_RUNTIME, together with everything they started.
  # Interactive runs are not wrapped, so that Ctrl-C keeps working.
  if [[ -z ${PSR_LIMITED:-} && ! -t 0 && -f $0 ]] && (( MAX_RUNTIME > 0 )); then
    export PSR_LIMITED=1
    exec timeout -k 60 "$(( MAX_RUNTIME * 60 ))" "$BASH" "$0" "${ARGS[@]}"
  fi
  renice -n 10 -p $$ >/dev/null 2>&1; ionice -c 2 -n 7 -p $$ >/dev/null 2>&1   # low priority
  OUT_DIR=$STATE_DIR/out
  check_state_dir
  FIRST_RUN=0; [[ -e $STATE_DIR/last_run ]] || FIRST_RUN=1
  mkdir -p "$STATE_DIR/offsets" "$OUT_DIR"
  chmod 700 "$STATE_DIR"
  mark_state_dir
  NOW=$(date '+%Y-%m-%d %H:%M %Z')
  RUN_START=$(date +%s)
  ALERTS=(); ALERT_CHK=()
  trap on_exit EXIT
  trap 'exit 143' TERM HUP
  trap 'exit 130' INT
  exec 9>"$STATE_DIR/lock"
  if flock -n 9; then
    rm -rf "$STATE_DIR"/tmp.*            # left behind by a killed run (safe: we hold the lock)
    if can_write_state; then
      RUNFILE=$STATE_DIR/running
      if [[ -f $RUNFILE ]]; then         # the previous run did not finish
        IFS=$'\t' read -r opid ostart onow ostep orc <"$RUNFILE"
        case $orc in
          "") why="killed" ;;
          124|137|143) why="stopped – time limit MAX_RUNTIME reached, or killed" ;;
          130) why="interrupted with Ctrl-C" ;;
          *) why="exit code $orc" ;;
        esac
        if rebooted_since "$ostart"; then   # no fault of the script: a line in the report, no alert
          UNFINISHED="the run of ${onow:-?} was ended by a reboot of the server during: ${ostep:-?} – $(unfinished_report "$ostep")"
        else
          alert "Script: the run of ${onow:-?} did not finish ($why) during: ${ostep:-?} – $(unfinished_report "$ostep"); see the system log (journalctl -t plesk-server-report)"
        fi
      fi
      step "start"
    fi
  else
    if (( ONLY_MODE || SUMMARY_ONLY )); then
      echo "another run of plesk-server-report is in progress – try again in a few minutes" >&2
      DONE=1; exit 1
    fi
    IFS=$'\t' read -r opid ostart onow ostep orc <"$STATE_DIR/running" 2>/dev/null
    logger -t plesk-server-report "previous run (PID ${opid:-?}) is still running – this run is skipped" 2>/dev/null
    # alert only if that run is really stuck: alive and older than MAX_RUNTIME (or 1 h) + 5 min
    if [[ -z $opid || -z $ostart ]] || ! kill -0 "$opid" 2>/dev/null ||
       (( RUN_START - ostart < ( MAX_RUNTIME > 0 ? MAX_RUNTIME : 60 ) * 60 + 300 )); then
      DONE=1; exit 0
    fi
    LOCKED_OUT=1
    LOCK_ALERT="Script: the previous run (started $onow, PID $opid) is still running after $(( (RUN_START - ostart) / 60 )) min, at: $ostep – this report has no new data; check the process (ps -fp $opid) and what it is waiting for"
  fi
  if (( LOCKED_OUT )); then GEO_OK=0; GEO_NOTE=""; else geo_init; fi
  SINCE=$(cat "$STATE_DIR/last_run" 2>/dev/null || date -d '-1 hour' +%s)
  # temporary files on disk under STATE_DIR (on Debian 13 /tmp is in RAM)
  TMPD=$(mktemp -d "$STATE_DIR/tmp.XXXXXX")
  BODY=$TMPD/body; TMP=$TMPD/tmp; : >"$BODY"
  [[ -n $UNFINISHED ]] && note "$UNFINISHED"
  if (( ONLY_MODE )); then REPORT=$TMPD/report.txt
  else REPORT="$OUT_DIR/report-$(date '+%Y%m%d-%H%M').txt"; fi
  PUBIP6=""
  detect_pubip
  local v
  for v in VHOST_LOGS PLESK_PANEL_LOG MAILNAMES_DIR DKIM_KEY_DIR; do
    [[ -n ${!v} ]] || note "config: $v is empty in $CONF – the checks that need it are skipped"
  done
  [[ -n $REMOTE ]] && (( UPLOAD )) && ! command -v rclone >/dev/null &&
    note "upload: REMOTE is set, but rclone is not installed – reports stay in $OUT_DIR (REMOTE=\"\" in $CONF switches the upload off)"
  [[ -n $REPORT_MAIL_TO ]] && ! command -v sendmail >/dev/null &&
    note "REPORT_MAIL_TO is set, but there is no sendmail command – reports are not mailed"
  if [[ -s $STATE_DIR/upload_failed ]] && ! (( ONLY_MODE || SUMMARY_ONLY )); then
    alert "Script: the upload to $REMOTE fails since $(head -1 "$STATE_DIR/upload_failed") – the reports are missing there (local copies: $OUT_DIR). rclone says: $(sed -n 2p "$STATE_DIR/upload_failed" | grep . || echo "nothing – see journalctl -t plesk-server-report"). Test: rclone lsf $REMOTE"
  fi
  if [[ -f $STATE_DIR/mail_failed ]] && can_write_state; then
    note "mail: sendmail refused the report mail of $(cat "$STATE_DIR/mail_failed") – see journalctl -t plesk-server-report"
    rm -f "$STATE_DIR/mail_failed"
  fi
  local mtl
  for mtl in $MAIL_TRUSTED_LOGINS; do
    [[ $mtl =~ ^[^=@[:space:]]+@[^=[:space:]]+=[0-9A-Fa-f:.]+(/[0-9]+)?$ ]] ||
      note "config: MAIL_TRUSTED_LOGINS entry \"$mtl\" is not mailbox=IP or mailbox=NET/BITS – ignored"
  done
  command -v plesk >/dev/null || note "plesk command not found – domain list from VHOST_LOGS only, domain aliases unknown"
  (( ONLY_MODE || SUMMARY_ONLY )) || cron_note
  [[ -n $STATE_NOTE && $STATE_DIR == "$STATE_DIR_DEFAULT" ]] && note "$STATE_NOTE"   # not with STATE_DIR set in the configuration
  (( ${PSR_CONF_CREATED:-0} )) && note "config: created $CONF – every setting with its default, commented out; the state is kept in $STATE_DIR"
  if (( FIRST_RUN )) && [[ ! -e $CONF ]] && ! (( ONLY_MODE || SUMMARY_ONLY )); then
    note "config: no configuration file – the defaults apply. plesk-server-report.sh --init-config writes one with every setting (commented out)"
  fi
  return 0
}

main() {
  ARGS=("$@")
  parse_args "$@"
  if (( PRINT_CONFIG )); then config_template; return 0; fi
  if (( INIT_CONFIG )); then init_config; return $?; fi
  if (( SELF_UPDATE )); then           # replaces this installation – only when root asks for it
    load_conf
    self_update_1x; return $?
  fi
  if (( SHOW_STATE || DECODE )); then  # read-only: no lock, no state written
    load_conf
    if (( SHOW_STATE )); then show_state; else decode_pseudonyms "${DECODE_ARGS[@]}"; fi
    return
  fi
  if (( TEST_MAIL )); then              # changes no state (ONLY_MODE)
    load_conf
    [[ -n $REPORT_MAIL_FROM ]] || REPORT_MAIL_FROM="plesk-server-report@$HOST"
    ONLY_MODE=1; TMPD=$(mktemp -d) || return 1
    test_mail; local rc=$?
    rm -rf "$TMPD"; return $rc
  fi
  if [[ -n $PSEUDO_FILE ]]; then        # preview: creates mask_key and stores the pseudonyms, so --decode works
    load_conf
    TMPD=$(mktemp -d) || return 1
    MASK_MAILBOXES=1 upload_copy "$PSEUDO_FILE" | xargs cat
    rm -rf "$TMPD"; return 0
  fi
  (( ONLY_MODE || SUMMARY_ONLY )) || maybe_create_conf
  init
  if (( LOCKED_OUT )); then          # previous run stuck: report that instead of staying silent
    alert "$LOCK_ALERT"
    write_report
    (( SUMMARY )) && write_summary "$OUT_DIR/summary.txt"
    upload_report
    mail_reports
    return 0
  fi
  if (( SUMMARY_ONLY )); then
    write_summary "$TMPD/summary.txt"
    if (( JSON_STDOUT )) && [[ -s $TMPD/summary.json ]]; then cat "$TMPD/summary.json"
    elif [[ -s $TMPD/summary.txt ]]; then cat "$TMPD/summary.txt"; else echo "no reports of the last $SUMMARY_HOURS h in $OUT_DIR"; fi
    return 0
  fi
  if (( ONLY_MODE )); then
    local hourly daily
    hourly=$(only_list "$HOURLY_CHECKS"); daily=$(only_list "$DAILY_CHECKS")
    # shellcheck disable=SC2086  # a list of check names, one argument each – split on purpose
    [[ -n $hourly ]] && run_hourly $hourly
    if [[ -n $daily ]]; then
      DALERTS=$TMPD/daily_alerts; DAILY_TEXT=""; DJSON=$TMPD/daily_index
      # shellcheck disable=SC2086  # a list of check names, one argument each – split on purpose
      DAILY_OUT=$TMPD/daily.txt run_daily $daily >"$TMPD/daily.txt" 2>/dev/null
      daily_parts "$TMPD/daily.txt" "$DJSON"
      replay_daily_alerts
    fi
    timeout_alerts
    write_report
    if (( JSON_STDOUT )) && [[ -s $TMPD/report.json ]]; then cat "$TMPD/report.json"; else cat "$REPORT"; fi
    return 0
  fi
  write_state_readme
  # shellcheck disable=SC2086  # a list of check names, one argument each – split on purpose
  run_hourly $HOURLY_CHECKS
  daily_checks
  timeout_alerts
  step "report"
  write_report
  keep_first_report
  (( SUMMARY )) && write_summary "$OUT_DIR/summary.txt"
  step "upload"
  local ut0=$SECONDS
  upload_report
  can_write_state && echo "$(( SECONDS - ut0 ))" >"$STATE_DIR/upload_time"
  step "mail"
  mail_reports
  # -mmin instead of -mtime: "-mtime +7" only matches files at least 8 full days old
  (( LOCAL_KEEP_DAYS > 0 )) && find "$OUT_DIR" \( -name 'report-*.txt' -o -name 'report-*.json' \) -mmin +$(( LOCAL_KEEP_DAYS * 1440 )) -delete
  echo "$RUN_START" >"$STATE_DIR/last_run"
}

# Sourced (by the tests in tests/): define the functions and settings, run nothing.
[[ ${BASH_SOURCE[0]} != "$0" ]] && return 0

INIT_CONFIG=0; PRINT_CONFIG=0; FIRST_RUN=0
SELF_UPDATE=0; LOCKED_OUT=0; DONE=0; STEP=""; RUNFILE=""; SUMMARY_ONLY=0; ONLY_MODE=0; SHOW_STATE=0; TEST_MAIL=0; DECODE=0; DECODE_ARGS=(); PSEUDO_FILE=""; JSON_CLI=0; JSON_STDOUT=0
main "$@"
DONE=1
