# Changelog

All notable changes to `plesk-server-report.sh`. The format follows [Keep a Changelog](https://keepachangelog.com/), versions follow [Semantic Versioning](https://semver.org/). Released versions are on the [releases page](https://github.com/cmelius/plesk-monitoring-server-Report/releases); the version of a running script is shown in the first line of every report and with `--version`.

## [1.24.0] – not yet released (on `main`)

### Added
- **Failed SPF checks have a hint of their own.** Gmail rejected a mail with `5.7.27` ("SPF [example.com] … did not pass") although the SPF record was right, and the report recommended to wait for the IP's reputation to recover. Now it names the domain that was checked – in the example, in the alert (`rejected by: Gmail (SPF check of example.com)`) and in the hint: check that the SPF record includes the server's IP; if it does and this happened once, it was most likely a temporary DNS error at the receiver. When the reply says that DKIM failed too (`5.7.26`), the hint says so. Such rejections now also count when the reply contains none of the other known words.
- **Forwarded mail with an empty sender is recognised (Plesk).** Plesk forwards bounces, and spam posing as one, with `MAILER-DAEMON@<domain>` as the sender instead of an SRS address, so a rejection looked like a mail of the domain itself. It is now marked `forwarded bounce/spam`, with the hint that the spam filter of the address should act before the mail is forwarded. The numbers and alerts stay as they were.
- **Daily hint for BIND on a server without IPv6 (SYSTEM).** From `WARN_NAMED_IPV6` (default 100) failed IPv6 lookups in 24 hours on, the report recommends to run BIND with `-4`. No alert; `0` turns the check off.

### Fixed
- **A certificate only for `webmail.example.com` counted as valid for `example.com`.** Typical case: a website has moved to another hosting provider, but its mail stayed on this server. Plesk then still renews a certificate, which only covers the webmail. The daily checks of certificates and HTTPS looked for the domain anywhere in the names of the certificate and so took it for a certificate of the website. The report said "1 domain(s) with a certificate point elsewhere and were skipped", and the domain was missing from the list "no matching certificate". In the same way, a website on this server whose certificate really doesn't cover it could go unnoticed. Now the name has to match exactly, or by a wildcard of the level above (`*.example.com` for `shop.example.com`).
- **`--self-update --edge` right after a release** called the script on `main` a development version and warned "NOT A RELEASE", although it was the released file. It now compares the two and says `main is the release 1.23.1`.

- **`summary.txt` left out two things the single reports have:** mail logins from datacenters inside `ALLOWED_COUNTRIES` (now summed per mailbox and IP), and how many login attempts used names that don't exist.
- **"Top senders" in the single report** now says, like the summary, that incoming mail is included – the list is not what your server sent.

### Changed
- Report and summary use the same wording: forwarded mail that was rejected, mails above the spam filter's size limit, IMAP/POP3 logins from outside `ALLOWED_COUNTRIES`; the webmail section of the summary is marked as totals like the others. If a script of yours searches these lines, check it.
- Tests: hostile values in the new mail checks, and a test that finds array keys used directly inside `(( ))` in the code – the mistake behind the security fix in 1.23.1.

## [1.23.1] – 2026-12-29

Security fixes. **Please update, on servers with a Bash older than 5.2 (RHEL 8 and 9 and their derivatives, Ubuntu 22.04, Debian 11 and older: `bash --version`) right away.** Reported privately by [jweiland.net](https://jweiland.net), with a detailed analysis – thank you!

### Security
- **A crafted login name in the mail log could run a command as root (Bash before 5.2).** The check for failed logins to mailboxes that don't exist handled login names in a way that is not safe with older Bash versions; now they are only ever treated as text. Reproduced in a test with Bash 4.4, 5.0 and 5.1, not with 5.2; whether Plesk logs such a name unchanged is not known. A similar place in the check for new login shells is hardened too.
- **A named pipe in a plugin or theme folder could block the webshell scan.** For a finding in a plugin or theme the script reads its version from the plugin's main file or `style.css`; a named pipe in that place made it wait until `MAX_RUNTIME` stopped the run, and the daily checks of that day were missing. Now only regular files are read, with a time limit.
- **A folder name could make the script send masses of requests.** The checks `exposed` and `xmlrpc` passed folder names to curl as they are, and curl reads `[1-999999]` or `{a,b}` in a URL as a list. Now every finding is one request (`--globoff`), and the path is percent-encoded.

### Fixed
- **A stopped run no longer costs the daily results.** The daily checks were marked as done before they ran; a run stopped during them (time limit, killed) lost them – the webshell scan too – until the next day. Now the next run repeats them without the check that was running, and an alert names it: `Script: the daily check webshell was skipped – …`. After three stopped runs the script gives up for the day, with an alert, so that the rest of the report still comes. New state file `daily_unfinished`.
- **Exposed files in folders with a space, `?`, `#` or `%` in their name** were asked for under the wrong address, so a publicly reachable file could be reported as not served.

### Changed
- Tests: also run with the Bash of RHEL 8 and 9 (containers in the GitHub workflow); new tests for the points above.

## [1.23.0] – 2026-12-14

### Added
- **Daily check `xmlrpc` (WEB): is `xmlrpc.php` of the WordPress sites open or blocked?** It is a second way in for password guessing – one request can try many passwords (`system.multicall`) – and most sites don't need it; until now the report only showed it during an attack (`xmlrpc.php is NOT blocked`). One harmless request per WordPress site (`system.listMethods`, sent to this server whatever the DNS says): WordPress answering with its list of methods = open; 401/403/404/405 or a fault instead of the list (a plugin that turns XML-RPC off) = blocked. WordPress in the document root or one folder below it. `blocked: 17 | open: 2 – agency.example, blog.example` with a recommendation; no alert. `XMLRPC_CHECK=0` turns it off.

- **Placeholders in upload folders raise no alert.** Many plugins put an `index.php` into their folder in `wp-content/uploads` that only blocks a directory listing – empty (`<?php // Silence is golden.`: Burst Statistics, Solid Security, Smush, WP Migrate DB, WP-Optimize), with a 404 header (BackWPup) or a short message (Enfold). Burst Statistics creates its folder again now and then, and every time the report said `new PHP file(s) in wp-content/uploads – possible malware`. Such files are now recognised by their content and listed apart – `Placeholders that only block a directory listing (no other PHP code – no alert): 1` – when they are at most `UPLOADS_PLACEHOLDER_MAX` bytes (default 512) and contain one PHP block with nothing but comments and `header(…)`, `http_response_code(…)`, `echo`/`print` of one string, `exit`/`die`, with only strings, numbers, `true`/`false` and `$_SERVER['…']` as arguments. A plain allowlist read as text, PHP is never run: a double-quoted string with a `$` in it, backticks, any other variable or function, a nested call or anything after the PHP block, and the alert comes as before. Windows line ends and a BOM are allowed. `UPLOADS_PLACEHOLDER_MAX=0` switches it off. `summary.txt` doesn't count them as new PHP files.

### Changed
- **Suspicious code in a plugin or theme: did it come with an update?** WordPress replaces the whole folder of a plugin or theme when it installs or updates it; an attacker changes or adds single files. For a finding in `wp-content/plugins/<slug>/` or `wp-content/themes/<slug>/` the daily scan now counts how many files of that plugin/theme changed (inode change time – it can't be set back like the file date) within `WEBSHELL_UPDATE_MINUTES` (default 10) of the finding. At least `WEBSHELL_UPDATE_PCT` % (default 90) of its files: the file came with an install or update – the report adds `↳ came with an install or update of the plugin example-import 2.1.0: 240 of 240 files changed within 10 minutes of it`, and the alert is a milder one, `warning` instead of `critical`: `Web: code like a webshell in …, but it came with an install or update of the plugin … – most likely harmless; check it if nobody installed or updated the plugin then`. Otherwise the alert stays as before, and the report adds `↳ not part of an update: only 1 of 240 files of the plugin … changed …`. Ordinary plugin updates don't raise this alert at all: every changed file is scanned, but only one with a backdoor pattern is reported – normal plugin code has none; test code of a bundled library sometimes has (fake payloads). Nothing is skipped: test code shipped with a plugin (`vendor/*/tests/`) is still scanned – its name says nothing about what it is. Version from the plugin's header or the theme's `style.css`. `WEBSHELL_UPDATE_PCT=0` turns it off. Came from the test files of a library shipped with a plugin, after an automatic update.
- **Login POSTs the web server refuses are shown as such.** A `wp-login.php` behind a password protection (`.htaccess`, `AuthType Basic`) or an IP block still gets the bots' POSTs – they never look first – but the web server answers 401/403 before WordPress runs. *WordPress login attacks* now counts them apart, like the refused `xmlrpc.php` requests already were: `wp-login.php: 71, blocked (401/403): 71, successful (302): 0 … – all refused by the web server, none reached WordPress`. `WARN_LOGIN_POSTS` counts only the POSTs that reach WordPress.
- **A new SSH key names the file it is in:** `Access: new SSH key for web7 in /var/www/vhosts/example.com/.ssh/authorized_keys: ED25519 SHA256:… (comment) – added by you?` – so you see right away whether it lies in a web space (changeable by the subscription itself) or in a file only root can change. The baseline is unchanged (account, key, comment), so the update raises no alerts for known keys.
- **Rejections by remote servers count mails, not delivery attempts.** Postfix retries a deferred mail for days, and every attempt is a line in the mail log – one forwarded spam mail stuck in the queue showed up as "16 rejected". The report now counts mails (distinct queue IDs) and gives the attempts apart, with the queue IDs to look them up in the log: `mobil@example.com → user@gmail.com: 1 mail rejected (16 attempts; queue IDs: 4dXq…) (original sender: …)`; the same for *Rejections mentioning blocklist/reputation/spam/rate limit* and *Rejections of forwarded mail*. `summary.txt` counts a mail retried over several runs once, by its queue ID (up to 20 per line listed; reports before 1.23.0 are summed as before). `WARN_BLOCKLIST` and `WARN_FORWARD_REJECT` now compare mails – one mail retried ten times no longer raises the forwarding alert. JSON: `mail_blocklist_rejections` and `mail_forwarded_rejections` count mails; new `mail_blocklist_rejection_attempts` and `mail_forwarded_rejection_attempts`.
- **CPU per system user and top processes name the subscription.** top cuts user names after 8 characters (`sweet-e+`), and a Plesk system user's name often doesn't match its domain. Both lists – and the CPU alert – now show the full user name and the main domain of its web space, with "+N more" when more domains, subdomains or aliases live in it: `CPU: user sweet-energy_x1 (example.com +1 more) is using 83.1 % CPU`. The same lookup as for *Mails sent by scripts* (the user's home under `/var/www/vhosts/<domain>`); users outside the vhosts (root, psaadm, mysql, www-data, popuser …) stay as before.
- **Plesk installer open to everyone: the recommendation says how to restrict or block it** – in the Plesk Firewall's rule *Plesk installer*: your own addresses under *Sources* (only they get in), or *Action* "Deny".

## [1.22.0] – 2026-11-26

Three changes that came out of a discussion on the Plesk forum: the firewall check reads what the kernel does instead of what the Plesk Firewall has stored, SSH logins are checked against the account, and the report shows which nginx actually runs.

### Added
- **SSH login of an account not meant for SSH: a critical alert of its own, also from a known IP.** Until now a successful SSH login only raised an alert when it came from an unknown IP. Now every login is also checked against the account: a system account (UID below `UID_MIN` of `/etc/login.defs`, except root), a login shell that refuses logins (`nologin`, `false`, Plesk's *Forbidden* – sshd still accepts the key, and `ssh -N` opens a tunnel without any shell), or a Plesk system user with a full shell not listed in `ALLOWED_FULL_SHELL_USERS`. The report marks the line (`↳ … is not meant to log in over SSH: …`), the alert reads `Login: SSH login as … – not meant for SSH: …`. SFTP logins of chrooted subscriptions are normal and stay quiet. Suggested on the Plesk forum.
- **Which nginx runs (daily, SYSTEM, after the updates).** The version of the running nginx – for the websites and for the Plesk panel (`sw-cp-server`) –, read from the running program itself, with the package it comes from: Plesk's (`sw-nginx` carries fixes Plesk backports before nginx.org releases a new version), the distribution's, or none (compiled by hand – no updates from anyone). Dynamic modules (`load_module`) are listed with their package; a module without one is up to you. When an update replaced the program on disk but the old one still runs (not restarted), a warning: the fix is installed, not running.
- **Pending updates of Plesk's own packages, listed apart.** Packages from Plesk's repository (`sw-*`, `psa*`, `plesk*`) never count as security updates for apt or dnf – a patched `sw-nginx` was one of the "ordinary" updates. They are now listed under *Plesk packages with an update*, and a pending update of `sw-nginx` or `sw-cp-server` raises a warning.

### Changed
- **The firewall check reads the rules the kernel applies** (`iptables-save`, and `ip6tables-save` when the port listens on IPv6 and the server has a global IPv6 address), not only the list the Plesk Firewall extension has stored. fail2ban, other security tools, scripts and commands by hand put rules there too, and the Plesk Firewall knows nothing about them. A new connection to the port is followed through `INPUT` and the chains it jumps to; rules for certain sources (an address, an `ipset` – shown with its number of entries) decide only for those; what can't be judged from a rule alone (rate limits, `recent`, negations) counts as open rather than closed; the bans of fail2ban (its chains and ipsets `f2b-…`) are not a rule about the port and are left out. When the Plesk Firewall's own rule says the opposite of the kernel (open vs. closed), the report adds a note. Rules in other nftables tables (e.g. firewalld's) are named, not read. Without any iptables rules the Plesk Firewall's rules are used, as before. Suggested on the Plesk forum.
- **Plesk installer reachable from outside:** the recommendation, the report line for a blocked port and the README now give the full command for updates over SSH, Plesk's own: `plesk installer --select-release-latest --upgrade-installed-components` (instead of only `plesk installer`).

## [1.21.0] – 2026-11-24

New checks suggested on the Plesk forum – databases and the installer reachable from outside, SSH access of the Plesk system users, PHP versions without security support. And after a lot of changes in the last weeks – added one by one, not always in the right place – it was time to clean up the structure of the reports: they are now ordered by theme, and `summary.txt` alone is enough for a daily review. 1.20.0 and 1.20.1 were never released; their changes are all in here.

### Added
- **Daily check `php`: PHP versions without security support.** Which PHP version each domain uses (Plesk's database), which versions are installed (`plesk bin php_handler --list`) and which are still the default of a service plan, also a reseller's – every new subscription on that plan gets that version. Each with its installed patch level (e.g. 8.4.28 – updates come with the package updates, see *Updates available*) and the end of its security support: from `PHP_EOL` (your own dates), else from php.net's list of branches (`releases/states.php`, fetched at most once a day and kept in the state folder; only version numbers and dates are read; `PHP_EOL_ONLINE=0` = never), else from a table in the script, else – for a newer 8.x – estimated from php.net's schedule (security fixes until 31 December of 2024 + the minor version) and marked so. An alert only on a change: a domain that newly uses a version without support, or a version in use that loses it – once, not every day. Support ending within 90 days, and unsupported versions only installed or in a plan, are recommendations. Without Plesk, the `php` command's version. `PHP_CHECK=0` switches it off. Suggested on the Plesk forum.
- **Daily check `sshusers`: SSH access of the Plesk system users** (group `psacln`, its GID read from the system). Counts the accounts locked in their web space (`chrootsh`, Debian and RHEL paths), with a full shell, and without SSH (*Forbidden*, `/bin/false`, `nologin`); how many of those with a shell get only SFTP (`ForceCommand` with `sftp-server` or `internal-sftp`, whatever its path). A full shell raises a warning unless the account is listed in `ALLOWED_FULL_SHELL_USERS`. For every full shell, the keys file sshd reads for it is checked: if the account can change it or one of its folders – usually because it lies in the web space, where the PHP of its sites runs as the same user – a warning, also for allowed accounts: a hacked site could add an SSH key. Accounts sshd refuses (`AllowUsers`, `DenyUsers`, `AllowGroups`, `DenyGroups`) are only counted. Reads `sshd -T` per account; when it gives no answer (e.g. an error in `sshd_config`), the report says so. `SSHUSERS_CHECK=0` switches it off.
- **Daily check `firewall`: databases and the Plesk installer reachable from outside.** Whether MySQL/MariaDB and PostgreSQL listen only locally or on public addresses (`ss`; the port is taken from the running database process, so a server on another port than 3306 or 5432 is checked on that one), and what the Plesk Firewall allows (the first rule that covers the port, else the catch-all rule) for them and for the Plesk installer on port 8447 (`plesk ext firewall --list-json`, read only): from everywhere, only from selected addresses, from everyone except some, or nobody. A database that listens on a public address while the firewall lets everyone in raises a warning, with the Plesk setting that keeps MySQL local ("Allow local MySQL server to accept external connections"). The installer runs only while it is used, but Plesk's firewall allows it from everywhere by default – then a recommendation to allow it only from your own addresses or to update over SSH (`WARN_INSTALLER_OPEN=0` keeps only the line). Port 8447 of the installer (`autoinstaller`) is listed by the hourly port check without an alert – it comes back every time *Updates* is opened in the panel; another program on that port still raises one. Without the Plesk Firewall the databases are listed but not rated. A firewall in front of the server, e.g. at the hosting provider, is not visible from the server, and the report says so. `FIREWALL_CHECK=0` switches the check off. Suggested on the Plesk forum.
- **`MAIL_TRUSTED_LOGINS`: servers running customers' applications.** Many customers send mail through their mailbox not only from their devices but from a server of their own: a shop, a CRM or ERP system, a website hosted elsewhere, a scanner or backup job – often rented from a cloud provider in another country. Every mail from there raised "submitted mails after logins from outside … – password compromised?", in every run (seen in practice: a mailbox sending a single mail now and then from an OVH server in France). The only way out was `GEO_TRUSTED_ORGS`, which exempts a whole operator for every mailbox – and attackers rent from the same clouds. `MAIL_TRUSTED_LOGINS="info@example.com=198.51.100.20"` (or `=NET/BITS`, several separated by spaces) trusts exactly the mailbox of that application from that server: no alert for mails sent, IMAP/POP3 logins or webmail from there, and no line in the datacenter list. The same mailbox from another address, or another mailbox from that address, still raises the alert – a stolen password used elsewhere is still noticed. Trusted logins stay listed, marked `[trusted]`; a malformed entry is named in a note.

### Changed
- **The report is ordered by theme: MAIL, ACCESS, WEB, SYSTEM.** Each theme starts with its name framed by lines of `#`, then come the sections of the checks that read the logs since the last run, then `== THEME – daily checks (as of …) ==` with the newest results of its daily checks. The block *DAILY CHECKS* at the end is gone: the PHP versions are under SYSTEM, the firewall check under ACCESS, mailboxes and mail authentication under MAIL. The table in the README ("Example report") shows which check goes where.
- **The alerts at the top are grouped by theme** (`MAIL (3):`, `ACCESS (1):` …), the critical ones first in each theme. The JSON report lists them in the same order.
- **The mail section has four parts:** delivery & spam filter, senders & logins, failed logins, webmail. The system section is called *LOAD, CPU, RAM, FILESYSTEMS* (the theme is SYSTEM).
- **The Plesk panel log is split:** failed panel logins under ACCESS, failed Let's Encrypt renewals under WEB (*CERTIFICATE RENEWALS*). In the JSON report the renewals have the check `certrenew`.
- **`summary.txt` is enough for a review.** It has the same themes, the alerts grouped and sorted the same way, failed panel logins, fail2ban per jail (newest report, most banned at once, banned IPs with earlier logins), failed certificate renewals, and at the end of each theme the newest daily checks. `latest.txt` is no longer needed for the daily review – the example prompt in the README reads only `summary.txt`, goes through the themes in their order and reports daily checks older than 26 hours (they did not run).
- **The daily checks keep an index of their text in every run** (`daily_index.txt`, before only with `JSON_REPORT=1` as `daily_json.txt`), to put each check under its theme. The old file is removed.
- **JSON report:** a check with several headings (`mail`) gives one section per heading; the theme headings are not sections. Schema stays 1.
- **SSH keys are read from the files sshd uses for each account** (`AuthorizedKeysFile` from `sshd -T`, with `%h`, `%u`, `%U`), not only from `~/.ssh/authorized_keys`. A key kept outside the home folder, e.g. in `/etc/ssh/authorized_keys/%u`, was not watched before. After the update such keys show up once as new.
- **Many accounts getting the same login shell in one run raise one alert** instead of one each (more than 5) – e.g. after switching the SSH access of all subscriptions in Plesk. Each account is still listed under *Access & persistence*.
- **README: the one-folder installation is shown in the Quick start**, with its own commands next to the usual layout, and listed in the contents at the top. It was only a link before, easy to miss.

What this means for you – an AI prompt, scripts reading the text report, the first day after the update – is in the README under *Updating to 1.21.0*.

**After the update, `summary.txt` is mixed up for a day:** it reads the reports of the last 24 hours, and the reports from before the update have the old layout. Alerts seen only in those reports are listed under `OTHER` instead of under their theme, and their daily checks are not shown (only those of the new reports). The totals, fail2ban and the panel logins are read from both layouts. After 24 hours all reports have the new layout. To start clean right away, delete the old reports in `/var/lib/plesk-server-report/out` (`report-*.txt`) – the state (offsets, known IPs, baselines) stays as it is.

## [1.19.0] – 2026-11-21

### Added
- **Run time in the report.** `Run time: …` at the end of every report (with the upload time of the previous run – the upload comes after the report is written), and `Daily checks took … (slowest: mailauth 95 s, …)` under DAILY CHECKS. A manual test run after an update repeats the daily checks and takes minutes, mostly waiting for DNS servers and websites; the README now explains that, and how to see what a running run is doing: `cat /var/lib/plesk-server-report/running`.

### Changed
- **Rejections of forwarded mail are counted apart, with the forwarding address and their own alert.** A mail this server forwards (Plesk rewrites its sender with SRS: `SRS0=…@your domain`) was not sent by a customer – but the receiver sees it coming from your IP, so forwarded spam still counts against it. Seen in practice: a spam wave sent through Google Groups reached 14 mailboxes on the server, one of them forwarded to Gmail – Gmail throttled it ("421-4.7.28 … same Message-ID", "unusual rate of mail originating from your DKIM domain [the spammer's domain]"), and the report raised "rejections by remote servers … check the server IP" with Gmail as the one to ask, as if a customer were sending spam. Such rejections are now counted on a line of their own, "Rejections of forwarded mail: N", listed per forwarding address (from `orig_to` in the log, else from Plesk's forwarding settings), target and original sender domain, with up to two examples; the summary adds them up. They raise no rejection alert, but from `WARN_FORWARD_REJECT` (default 10 per run, `0` = never) an alert of their own that names the forwarding address and points to the fix: set its spam filter to delete spam or move it with a copy kept (daily check `forwarding`). New metric `mail_forwarded_rejections`.
- **The daily DNS checks run several domains at a time** (mail authentication and domain DNS, `PAR_JOBS`, default 4, `1` = one after the other). They spend nearly all their time waiting for name servers – on a server with about 40 domains mail authentication took about 3 minutes. Output and alerts come out in the same order as before.
- **More tests: 211 instead of 192.** New tests cover the check of access and persistence (SSH keys, accounts with a login shell, sudo, cron and autostart files, suspicious processes, listening ports, IP addresses – first run, changes, `PERSISTENCE_IGNORE`, `--only`), new PHP files in upload folders (including a file with its date set back) and exposed files in document roots (`.env`, `.git`, dumps, info and admin tools). Measured with bash tracing, the tests now run about 70 % of the script's functions and 64 % of its shell statements (from 66 % and 57 %); most of the log analysis is in awk programs, which this measurement counts as one line each. Five places that would have stopped under `set -e` (a grep without match, a UID without account) now run on – the script itself runs without `set -e`, so this changes nothing in operation.

### Fixed
- **A DNS lookup without answer no longer counts as a missing record** (mail authentication). A timeout or SERVFAIL of the DKIM, DMARC or SPF lookup was taken as "no record": the report showed "DKIM MISSING" for a domain whose key was in DNS (seen on a real server, where one slow run of the daily checks reported it for a domain that had never had a finding) – and with SPF and DKIM both hit, it would have raised a false "neither SPF nor DKIM passes" alert. Such a lookup is now retried once; without an answer the value shows as `?`, the domain is counted as *not rated* (with a line saying so), and it never raises an alert.

## [1.18.0] – 2026-11-20

### Added
- **Daily check `forwarding`: mail forwarding to other providers** (Plesk). A forwarded spam mail leaves from this server, and Gmail, Microsoft & co. rate its IP for it – for every customer. Plesk runs the spam filter before forwarding, and what it does with spam decides (tested with a blocklisted sender): spam that is deleted or moved to the Spam folder is not forwarded, spam that is only marked is. *Move* needs a copy kept in the mailbox; without one (Plesk then offers only *delete* and *mark*) an old *move* setting is listed like *mark*. The check lists every address with forwarding switched on to another provider (forwarding to a mailbox on the same server, and addresses still entered with forwarding switched off, are left out) with its spam action: an address without spam filter raises a warning, one whose spam is only marked (or set to *move* without a copy kept, or without an action) gets a recommendation with the `plesk bin spamassassin` command. It also shows the SpamAssassin size limit (a recommendation at Plesk's default of 256000 bytes: bigger spam passes unchecked) and the DNS blocklist for incoming mail (a recommendation if there is none). With Rspamd (Plesk Email Security) the spam actions are not read. Read only. `FORWARD_CHECK=0` switches it off. README: a new note on forwarding.

### Changed
- **Plesk panel logins now name the user.** The panel's access log has no user name, so the report said "user not logged". Plesk's *Action Log* (Log Browser; database table `log_actions`) records every panel login with IP and user: the report takes the name from there, matched by IP ("Plesk admin from …", and the alert "Plesk panel login as admin from previously unknown IP …"). Without a match it stays "user not logged".
- **fail2ban bans of a known IP name the login that caused them.** The alert listed the mailboxes that had logged in from the banned IP before – not the login that failed. Seen in practice: an office connection with 11 mailboxes banned because of one phone still set up for a mailbox of another, long gone domain. Failed mail logins from IPs with earlier successful logins are now kept for a day (new state file `failed_from_known_ips`), and the ban alert adds them: "failed logins from there: iphone@… ×4 (no such mailbox)" – with the advice to remove that account from the device when no failed login exists as a mailbox.
- **Crashes of the Plesk panel.** Plesk runs its panel (ports 8443/8880) on a nginx of its own, `sw-cp-server`, which nginx2root affects too (Plesk's advisory: `plesk bin http2_pref` covers only the websites). Its error log `/var/log/sw-cp-server/error_log` is now in `CRASH_LOGS`, its crashes – there or as `sw-cp-serverd` in the kernel log – are listed as `plesk-panel`, and they are critical like those of nginx and Apache.

## [1.17.0] – 2026-11-19

### Added
Two checks derived from the nginx vulnerabilities published on 2026-11-18 as **"nginx2root"** ([CVE-2026-123007](https://www.cve.org/CVERecord?id=CVE-2026-123007), with CVE-2026-123634, CVE-2026-123633, CVE-2026-121810 and CVE-2026-113425; [write-up by Xint](https://xint.io/blog/nginx2root-remote-code-execution)): unauthenticated code execution in nginx through HTTP/2, chained with a bug in the kernel's SCTP module to become root. The script can't tell whether an nginx is patched (distributions backport fixes without changing the version) – but it can show the traces such an attack leaves and the door it used to root.
- **Crashing programs** (hourly, *Services*): programs killed by a fatal signal (SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE) – the kernel's segfault lines from the journal, and the lines nginx (`worker process … exited on signal 11`), Apache (`child pid … exit signal Segmentation fault (11)`) and PHP-FPM (`child … exited on signal 11`) write when a worker dies. Probing for an exploit of a memory bug makes the workers crash, so a crash raises an alert – critical for nginx and Apache. A crash seen in both the kernel log and the program's log counts once; a kill (signal 9 or 15: OOM killer, timeout, admin) is no crash. New settings `CRASH_LOGS` (the logs searched) and `IGNORE_CRASHES` (programs listed without an alert, e.g. `php-fpm` with a PHP extension known to crash). The summary lists crashes with the failed services.
- **Daily check `kmodules`: kernel modules of rarely used network protocols** (`RARE_MODULES`, default `sctp dccp tipc rds`). Any process – also a web server worker in an attacker's hands – makes the kernel load them by opening such a socket, and their bugs led to root more than once (nginx2root used SCTP). Per module: loaded (warning), loadable (recommendation with the command to block them: `install … /bin/false` in `/etc/modprobe.d/`), blocked, blacklisted, not installed or built in. Read only – the script blocks nothing. `RARE_MODULES=""` switches the check off.

### Changed
- After `--self-update`, the suggested test command names the script with its full path (`/opt/plesk-server-report/plesk-server-report.sh --only services`) – in a folder of its own the script is not in the `PATH`.
- The note when a cron line runs another copy of the script also fits a second copy, not only a moved one: "moved the script, or is this a second copy? Change the path there, or add a line for this copy".

## [1.16.0] – 2026-11-18

### Changed
- **Previous versions of the script are kept next to it, not in the state folder** ([#3](https://github.com/cmelius/plesk-monitoring-server-Report/issues/3)). The state folder may be deleted at any time – with the kept copy in it, deleting it also took away the way back. `--self-update` now keeps the replaced version as `plesk-server-report-VERSION.sh` (mode 600) in `plesk-server-report-backup/` next to the script, or `backup/` in a one-folder installation; `BACKUP_DIR` names another folder. New setting `SCRIPT_RETENTION` (default 5): how many versions are kept, at least 1. `--self-update --rollback` brings back the newest kept version and keeps the one it replaces; `--self-update --rollback 1.14.0` brings back a specific one. The `plesk-server-report.sh.old` left in the state folder by earlier versions moves there at the next `--self-update` or `--rollback`. README: Updates, Uninstall, switching to one folder.
- **`first-report.txt` is kept outside the state folder too** ([#3](https://github.com/cmelius/plesk-monitoring-server-Report/issues/3)): next to the script in a one-folder installation, else in `plesk-server-report-backup/` next to it (mode 600), never replaced – also not when the state is deleted and the next run is a first run again. One in the state folder moves there with the next run.
- **rc.local explained once:** a failed `rc-local.service` is only a pointer under *Services* ("see rc.local in the daily checks"); the explanation is in the daily check `rc.local`.

### Added
- **A note when no cron job runs the script:** if no cron line (`/etc/crontab`, `/etc/cron.d`, root's crontab) or systemd unit in `/etc` runs this copy, the report says so with the line to add (hourly; set your own schedule) – also when a cron line still points to an old path after the script was moved, where otherwise the reports would simply stop. Nothing is written; the script still doesn't install a cron job itself.
- **Who rejected the mail, and what to do.** Below the examples of rejections the report now names the list or provider recognised in the replies – Trend Micro ERS, Spamhaus, Cloudmark, Proofpoint, Barracuda, SpamCop, Microsoft 365 (including 5.7.511), Outlook.com/Hotmail, GMX/WEB.DE/IONOS, T-Online, Gmail, Yahoo/AOL, Apple iCloud – with where to check the server's IP and how to get it removed – for Trend Micro, Spamhaus, Proofpoint and Cloudmark the link already carries the IP (if it is public – behind NAT the private address would be the wrong one), one click shows the result; the alert names them too. README and CONTRIBUTING: how to send rejections of providers the report doesn't know yet. Found with a rejection by Trend Micro (the IP was on its Dial-up User List) that no public blocklist showed – removed the same day after a short request.
- **README: uninstall step by step** – commands for the usual layout and for everything in one folder, plus what else may be left (a cron line in root's crontab, an own `STATE_DIR`, the rclone remote, the SFTP key on the target server, packages).
- **README: switching to the one-folder installation** – the commands to move script, configuration and state. If only the script and its configuration were moved, the report now says how to move the state as well (`mv … state`) instead of suggesting `STATE_DIR`, and no longer shows that note once `STATE_DIR` is set.

### Fixed
- **A new state folder was refused after `--self-update`** ([#3](https://github.com/cmelius/plesk-monitoring-server-Report/issues/3)). The update put its lock file and the kept copy (`plesk-server-report.sh.old`) into the state folder without marking it as the script's own – if that was the first thing written there, the next run took the folder for a foreign one and refused to start. Now the update checks and marks the folder before it writes (and writes nothing into a folder with other files), and folders left this way by 1.15.0 are accepted. The kept copy is no longer executable (mode 600); `--rollback` gives the script it brings back the owner and mode of the installed one.

Found by running the script on Rocky Linux 9 (without Plesk):
- **EFI variables counted as a filesystem.** `/sys/firmware/efi/efivars` appeared under *Filesystems* – the firmware's variable store, often nearly full, which could raise "Disk … is full". It is left out now, like `tmpfs` and `squashfs`.
- **RHEL family: the number of all pending updates was missing** – only security updates were counted. Now, as on Debian/Ubuntu: "Updates available: N, security updates: M" (`dnf check-update`).
- **RHEL family: "reboot required" after library updates.** The check used only the `needs-restarting` command (yum-utils/dnf-utils), which often isn't installed – then only a newer kernel was noticed. Now `dnf needs-restarting -r` (dnf-plugins-core, usually installed) is asked too, so updated core libraries and services (glibc, openssl, systemd) count as well; without an answer the kernels are compared as before.
- **fail2ban with jails but no bans or failures** showed only "(jails without bans/failures hidden)" – it looked like nothing was there. Now the active jails are named; fail2ban running without any jail raises a warning (nothing is banned).

## [1.15.0] – 2026-11-17

### Added
- **Everything in one folder** ([#3](https://github.com/cmelius/plesk-monitoring-server-Report/issues/3)): the script uses `plesk-server-report.conf` next to itself if it exists, else `/etc/plesk-server-report.conf` as before (`--config FILE` names another one; the same root-only check applies). With the configuration next to the script, the state goes to `state/` next to it – unless an existing installation keeps its state in `/var/lib/plesk-server-report`; `STATE_DIR` overrides both. The first run of a new installation outside the system folders (`/usr/local/sbin` etc.) writes the configuration next to the script: every setting with its default, commented out, `chmod 600`. `--init-config` writes it on request (in a system folder to `/etc`) and never overwrites one; `--print-config` prints the template. README: *Everything in one folder*, *Uninstall*. Existing installations don't change.
- **`first-report.txt`** in the state folder: the report of the first run, which lists everything as it was found – kept, unlike the reports in `out/`. ([#3](https://github.com/cmelius/plesk-monitoring-server-Report/issues/3))
- **The state folder is marked** (`.plesk-server-report-state`), and a `STATE_DIR` that holds other files is refused (e.g. `STATE_DIR=/root` or a typo) – the state files would be spread among them. State folders of earlier versions are recognised and marked. ([#3](https://github.com/cmelius/plesk-monitoring-server-Report/issues/3))
- **Daily check `rclocal`**: whether the deprecated `/etc/rc.local` is in use. systemd runs it only when it exists and is executable, which no current distribution ships – so commands in it raise a warning (an old installer, an online guide? Better a systemd unit; `WARN_RC_LOCAL=0` keeps only the report line); an executable file without commands gets a recommendation (`chmod -x`). README: how to move the commands to a systemd unit. ([#2](https://github.com/cmelius/plesk-monitoring-server-Report/issues/2))
- **`IGNORE_FAILED_UNITS`**: systemd units that raise no alert when they have failed (names or patterns, e.g. `"backup-old.service"`). They are still listed in the report, in a line of their own. ([#2](https://github.com/cmelius/plesk-monitoring-server-Report/issues/2))

### Changed
- A failed **`rc-local.service`** no longer raises an alert (it was even rated critical): it is a line in *Services* – deprecated, how to see why –, and the daily check `rclocal` judges `rc.local` itself (a warning only if it contains commands, then also saying that the service failed). Other failed units raise an alert as before.
- `--self-update --edge` with nothing to install says "your copy is the same as the version on main (newest commit …)" – "the newest version on main (commit …)" read as if the copy came from that commit.

### Fixed
Found by running the script on a desktop with Ubuntu 26.04 – without Plesk, behind a router:
- **Reverse DNS of a private address.** A server whose outgoing address is private (behind NAT: a router, or a cloud provider's 1:1 NAT) got the alert "server IP … has no reverse DNS" – a private address never has one; the public address is elsewhere. The daily check now says so and checks neither PTR nor HELO name; link-local and carrier-grade NAT addresses (`169.254.0.0/16`, `100.64.0.0/10`) count as private too.
- **"fail2ban is not running" when it isn't installed** – and no alert at all when it is installed but stopped. Now: not installed → a warning that nothing bans password guessing (with where to switch it on in Plesk); installed but its server doesn't answer → "fail2ban is not running" (critical, as before), with how to start it and see why it stopped.
- **"Listening ports: could not be read"** on a system that listens only on localhost: an empty list after leaving out loopback was taken for a failed `ss`. Now only no output at all counts as a failure; otherwise the list says `none`.
- *HTTPS* with no domain to check said "0 domain(s) checked, all send HSTS …"; now "0 domain(s) checked".

## [1.14.0] – 2026-11-16

### Added
- **Severity** in the JSON report: every alert has `"severity": "critical"` (signs of a compromise or an outage: outgoing spam, a hijacked mailbox, malware or a backdoor, a failed service, …) or `"warning"`; the run has a `level` (`ok`, `warning`, `critical`). The list of critical alerts is in the README. The text report doesn't change.
- **`--self-update --edge`**: the development version – the script of the newest commit on `main`, for those who want changes before the release. Only installed when GitHub's tests of that commit passed (otherwise it says whether they failed or are still running), and only within the installed major version. Downloaded from that commit, not from the moving branch; checked, the commits since your copy listed, asked, the previous copy kept for `--rollback` – as with a release. `--self-update` without `--edge` goes back to releases with the next one.
- **`summary.json`** (with `JSON_REPORT=1` and `SUMMARY=1`): the JSON reports of the last `SUMMARY_HOURS` condensed – every run with status, level, number of alerts and its figures (for graphs), every alert once with severity, count, first and last time, critical ones first. Uploaded next to `summary.txt`, which doesn't change. `--summary --json` prints it.
- Repository: `SECURITY.md` (private reporting of vulnerabilities), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and a pull request template.

### Note
- The JSON format may still change while the Plesk extension is being developed (README).

## [1.13.0] – 2026-11-15

### Added
- **JSON report (optional, `JSON_REPORT=1`, off by default):** next to every text report a `report-YYYYMMDD-HHMM.json` with the same run in machine-readable form – status, every alert with the check that raised it, a stable key and whether it is new in the last 24 hours, the notes, a few figures for graphs (load, RAM, disk, mail, web) and the text of each check line by line. The newest one is also kept as `latest.json`, locally in `out/` and in the upload. Built for a later Plesk extension (a dashboard page in the panel, no date yet) – and for anyone who wants their own automated evaluation without parsing the text. **The text reports, `summary.txt` and the mails don't change** – with or without the setting; a test checks that the text report is byte-identical. `--json` writes it for one run and, with `--only` or `--no-upload`, prints it instead of the text. With `MASK_MAILBOXES=1` the uploaded JSON is pseudonymised like the text (`"pseudonymised": true`).
- STATE-FILES: `daily_json.txt`, `json_alerts_seen` (only with `JSON_REPORT=1`).

## [1.12.1] – 2026-11-14

### Fixed
- **Greylisting raised the blocklist alert.** A reply like `450 4.2.0 … Greylisted` (postgrey) matched the word "listed" and counted as a rejection for spam or a blocklist. Greylisting only delays the first mail from an unknown server by a few minutes; it is no longer counted.
- **A line break in a folder name hid files from the scans.** The webshell scan, the `.htaccess`/`.user.ini` scan and the scan for PHP files in upload folders passed file names separated by line breaks: a folder named with a line break split the name, so a backdoor inside was not checked. File names are now separated by NUL; a line break in a name is shown as `?`.
- **`UPLOADS_PHP_IGNORE` no longer skips the whole `uploads/borlabs-cookie/` folder** – Borlabs Cookie keeps no PHP there, and a webshell in it went unnoticed. The default is now only Mailchimp for WP's debug log. If you set `UPLOADS_PHP_IGNORE` yourself, check it for whole plugin folders.
- `--self-update` removes control characters from the downloaded CHANGELOG before it shows it, as it did for commit messages already – text from the download can't put terminal control sequences on the screen.
- **"Reboot required" stayed after the reboot** until the next day: the daily checks (where it comes from) ran again after a package update, but not after a reboot. Now the boot ID is part of their stamp, so they run again in the first run after a reboot.
- **`--self-update` showed too much of the CHANGELOG** when the installed version has no section of its own – a number that never became a release, as on a copy taken from `main` (e.g. 1.11.1): it printed everything down to its 80-line limit. It now shows the sections newer than the installed version, and stops at the first one that isn't.

## [1.12.0] – 2026-11-14

### Added
- **`--self-update`**: the script updates itself to the newest **1.x** release – started by hand, as root, in a terminal (never from cron; a git checkout is refused). It downloads the script of the release tag from GitHub into a temporary file next to the installed one, checks it without running it (`bash -n`, its `VERSION` line must be the expected version), shows the CHANGELOG sections since the installed version and asks (`--yes` skips the question). It waits for a running report, keeps the previous version as `plesk-server-report.sh.old` in the state directory and replaces the script with `mv`. `--self-update --rollback` brings the kept version back. With the same version number it compares the files, so a copy taken from `main` before the release is replaced by the release; it lists the commits the release adds to that copy (found by git's checksum of the file, without git installed).
- **Version 2 is not installed by it.** 1.x looks for the newest 1.x release, so 1.x can still get fixes after version 2 is out; a newer major version is only mentioned (by `--self-update` and the daily check). `--self-update --major` is reserved for the switch to version 2 and says that it isn't available yet. The public key that will check the signed version 2 archives is built in already (`RELEASE_KEY`), so that this check won't depend on a download.
- README: *Updates* (with `--self-update`, `curl` for installations up to 1.11.x), *Updating from 1.x*, *Security*, *Check it before you run it as root*; STATE-FILES: `plesk-server-report.sh.old`.

### Changed
- Release key replaced (the previous one was never used to sign a release).
- **Deferred deliveries: attempts and mails.** The table of outgoing deliveries counted deferred *attempts* – Postfix logs one line per retry, so a single mail that a provider kept refusing could show up as dozens. Now the number of distinct mails follows in brackets, e.g. `29 (7 mails)`, in the report and in `summary.txt` (for the summary from the new state file `deferred_mails`).
- The daily update check compares with the newest release of the installed major version (`latest 1.x release`) and names a newer major version separately.
- **Barracuda removed from the default IP blocklists** (`DNSBL_LISTS`). It answers only DNS servers registered with Barracuda, and the registration page has not been reachable for some time. Its `clean` so far came through the hosting provider's resolver (registered there); asked through the server's own resolver, it doesn't answer – the test entry shows `no-answer`. README: how to add it again, and how to send blocklist queries through the system resolver.

### Fixed
- **An installed update left the report only the next day.** The daily checks (pending updates among them) ran once a day, so after `apt upgrade` the update stayed in every report as pending until the next morning. Now they also run again in the next run after the package database changed (`/var/lib/dpkg/status`, or the RPM database).
- **Blocklists are asked through the server's own resolver.** All blocklist lookups (IP and domain) went through the system resolver, which often forwards to the hosting provider's DNS – a shared resolver that Spamhaus and URIBL refuse, so results could be `query-refused` (or, before 1.11.0, a false `clean`). Now `127.0.0.1` is asked when a resolver answers there (on Plesk: BIND), else the system resolver as before; new setting `BLOCKLIST_RESOLVER`. The report says which resolver was asked. The daily checks *HTTPS*, *Server DNS* and *Domain DNS* name their resolver too (`MAILAUTH_RESOLVER`, like *Mail authentication*).

## [1.11.0] – 2026-11-13

### Added
- **Full mailboxes:** mail rejected because a mailbox on this server is full raises an alert in every run, naming the mailbox (Plesk: `4.2.2 Mailbox full` from its mail filter; Dovecot and other local delivery: status `4.2.2`/`5.2.2`, "quota exceeded"; deliveries to other servers are left out).
- **Mailbox fill level** (new daily check `mailboxes`): every mailbox against its size limit, the five fullest listed, a warning from `WARN_MAILBOX_PCT` (new setting, default 95 %, `0` = off). The usage comes from `maildirsize`, the limit on Plesk from its database – the mailbox's own, or the subscription's default –, without Plesk from `maildirsize`.
- **IP blocklists: `clean` only if the list answers.** Each list's test entry `127.0.0.2` (RFC 5782) is asked first; a list that doesn't answer this server (rate limits, a blocked resolver) shows `no-answer` instead of `clean`. README: UCEPROTECT Level 1 as an option.
- **URIBL** (`multi.uribl.com`) added to the domain blocklists (default of `DOMAIN_BLOCKLISTS`); its refusal answer `127.0.0.1` is recognized.
- **Mailboxes without a size limit** (Plesk: mailbox and subscription set to unlimited) are measured too (`du` on the Maildir folder): the report line names the largest one and the total, and one larger than `WARN_MAILBOX_UNLIMITED_GB` raises a warning (new setting, default 5 GB, `0` = off) – it can't become full, but fills the disk and the backups. The line says "unlimited (no size limit set in Plesk)" instead of "without size limit".
- `summary.txt` lists full mailboxes (rejected delivery attempts, first – last) and delivery confirmations sent to other servers – both were only in the single reports and the alerts so far.
- README, *What it found so far*: a full mailbox that rejected mail, and mailboxes without a size limit nobody knew about. Example report and summary show the new lines.
- **Tests** (`tests/`, [bats](https://github.com/bats-core/bats-core)): the mail, panel, web (with ModSecurity), login (SSH and Plesk panel), webmail, backup, fail2ban, mailbox and backdoor checks fed with anonymized logs of a real server, and the daily summary built from a day of its hourly reports, run by the GitHub workflow on every push – once with `mawk` and once with `gawk`. `tests/anonymize.py` anonymizes logs for new fixtures. README: section *Tests*.
- `MAIL_LOG`, `AUTH_LOG` and `BACKUP_LOG_DIR` (new settings, default empty = as before): the mail log, the SSH login log and the Plesk backup logs, for systems that keep them elsewhere.

### Changed
- Every `# shellcheck` directive in the script says why it is there.
- **Hostile log lines:** tabs and control characters are removed from every log line before a check sees it, and from the report, so a login name or user agent can't shift fields or put terminal escape sequences into the report; numbers read from state files are checked before the shell computes with them. Nothing from a log was ever run – a crafted login name stored in a state file could only make a comparison fail. Tested with hostile log lines.
- The script can be loaded with `source` without running (for the tests); its global arrays are declared with `declare -g`. Running it is unchanged.

## [1.10.0] – 2026-11-12

### Added
- **Devices with an outdated mail password – before fail2ban bans them.** Failed logins of one mailbox from an IP that has logged in successfully before (the same mailbox, or another one from the same office connection) raise an alert from `WARN_OLD_PASSWORD` failures in a run (new setting, default 3, `0` = off). Typically a phone or tablet after a password change, which retries until fail2ban bans the whole connection. Until now the report only noticed after the ban.
- **Login names that don't exist** are marked in "Most attacked mailboxes", with their total (Plesk: `authpsa`/`plesk_saslauthd` "No such user", Dovecot "unknown user"). A device still set up for a deleted mailbox is named as such.
- **Refused blocklist lookups of the spam filter:** SpamAssassin results with `URIBL_BLOCKED` and similar rules (`…_BLOCKED…`) are counted, with an alert and the fix. They mean that the DNS resolver – usually the hosting provider's, or a public one – is over the blocklists' free limit, so links in spam are not checked.
- **Plesk's own log** (`PLESK_ERROR_LOG`, new setting, default `/var/log/plesk/panel.log`; new hourly section `PLESK PANEL LOG`, check name `panel`): failed panel logins with login name and top IPs, and **failed automatic certificate renewals** with the reason from Let's Encrypt (DNS pointing elsewhere, domain gone, challenge URL blocked) – an alert per domain, weeks before the certificate expires. The section replaces the bare count of failed panel logins from the access log.
- **`.htaccess`, `.user.ini` and `php.ini`** in the document roots are part of the daily scan for suspicious code: a file loaded before every PHP request (`auto_prepend_file`/`auto_append_file` – Wordfence, NinjaFirewall and Sucuri excepted), PHP executed for image or text files, and the signature of a widespread WordPress malware campaign that blocks every PHP file except its own. The first scan after the update checks all of these files, whatever their date (state file `webshell_conf_full`); later scans only changed ones.
- **Delivery confirmations (DSN) sent to other servers** are counted, with an alert from `WARN_DSN` (new setting, default 1, `0` = off). Spammers request them to verify addresses, and they go to the forged sender; Postfix offers DSN to everyone by default. The README shows the fix from Postfix's documentation (offer DSN to the server itself only).
- **New IP addresses of the server** raise an alert within the hour (access & persistence check, baseline `addrs`): a hosting provider may switch on IPv6 without notice, and Postfix then sends from an address without reverse DNS and SPF entry. Until now only the daily check noticed – after up to a day. Private addresses are listed without alert.
- **Mail logins from datacenters inside `ALLOWED_COUNTRIES`** are listed for information (no alert): mail apps fetching through their servers, VPNs – or a password used from a rented server.
- **Missing DMARC record** is listed as a recommendation in the mail authentication check (no alert).
- README, *What it found so far*: the spam filter that checked no links, and delivery confirmations sent to spammers.

### Changed
- **ShellCheck without a single finding**, checked on every push and pull request by a GitHub workflow (`.github/workflows/check.yml`; badge in the README), together with the shell syntax and that `STATE-FILES.md` is up to date. It uses the ShellCheck preinstalled on GitHub's runners, no third-party actions. Small fixes on the way: quoting, two `local x=$(…)` split so errors are not masked, `tr '[:upper:]' '[:lower:]'`; deliberate cases carry a `# shellcheck disable` comment with the reason.
- The table "Outgoing deliveries per provider" is now called "… per receiving mail server (provider or MX host)": it always grouped by the mail server, not by the recipient's domain, so a spammer's forged domain shows up under the name of its mail server. `summary.txt` reads both names.
- **The daily checks run again after any change of the script or the configuration file**, not only after a new version number. Until now an update from `main` with the same version, or a changed setting, showed the old daily results until the next night. `daily_date` now holds a checksum of both.
- README: the example prompt for the AI review mentions outdated passwords, failed certificate renewals, refused blocklist lookups, delivery confirmations to other servers and new IP addresses of the server – if you use the prompt, update your copy.

## [1.9.0] – 2026-11-11

> **After updating, run the script once by hand:** `plesk-server-report.sh --only services`. From this version on, it refuses to run if `/etc/plesk-server-report.conf` belongs to another user or group/others may write it (see *Changed*). From cron you would only notice that in root's mail, the system log, or by reports that stop coming. A manual run shows the reason and the fix right away. `--version` doesn't help here: it doesn't load the configuration.

### Added
- **Access & persistence check** (hourly, new section `ACCESS & PERSISTENCE`, `PERSISTENCE_CHECK`, `PERSISTENCE_IGNORE`): what an attacker leaves behind to come back or to use the server. The script compares every run with the previous one and lists each change once:
  - **SSH keys** in the `authorized_keys` of every account (with fingerprint and comment), **accounts** with a login shell or UID 0, members of `sudo`/`wheel`/`admin`, **sudoers** files, `/etc/ld.so.preload` (normally absent; rootkits use it) – alert for anything new or changed; a key whose comment changed (same fingerprint) is listed without alert.
  - **Cron jobs** of customers, root and the system, and **autostart files** (`/etc/cron.hourly` … `monthly`, `rc.local`, systemd units in `/etc`) – alert for suspicious content (download piped into a shell, `base64 -d`, reverse shells, programs started from `/tmp`, interpreter one-liners, known miners; the alert quotes the line) and for new entries of root or the system; new customer cron jobs are listed without alert. Passwords in cron lines are masked.
  - **Processes** running from `/tmp`, `/var/tmp`, `/dev/shm` or a web folder, from a file deleted after start (not replaced by an update), from memory only, or posing as a kernel thread – typical for crypto miners and backdoors. Checked live in every run.
  - **Listening TCP ports** (not loopback) – alert for a new port number; the report lists them all in one line.

  The first run stores the current state as baseline (`baseline/` in the state directory, described in [STATE-FILES.md](STATE-FILES.md), shown by `--show-state`; `--only persistence` compares without storing anything). The script only reads: nothing is deleted, blocked or stopped. `summary.txt` has a new section with all changes and findings of the day. README: coverage table, notes, first run, configuration, example report and example prompt updated – if you use the prompt, update your copy.

- README: **Check it before you run it as root** – a prompt to let an AI review the script before the first run, and what it will point out by design (root, the configuration file loaded as code, network connections, what it deletes). The configuration file should be writable by root only (`chmod 600`).
- **The script refuses to run with an unsafe configuration file:** if `/etc/plesk-server-report.conf` belongs to another user or group/others may write it, the script stops before loading it – it is run as root code, so a warning afterwards would come too late. The reason and the fix go to stderr (cron mails it to root) and the system log. `--version`, `--help` and `--state-readme` still work.
- README, *What it found so far*: the switched-off fail2ban jail for Courier and the customer devices it revealed, the spam filter size limit, missing HSTS, unchecked SSH keys, and IPv6 switched on overnight by the hosting provider.

- **Inodes:** the filesystem list shows space and inodes used; running out of inodes (too many small files) raises an alert like a full disk (`WARN_DISK_PCT`).
- **A failed upload raises an alert.** Until now it was only in the system log, and the report that could have said so was not uploaded either. The script remembers the first failure and rclone's message (state file `upload_failed`); every following report alerts – locally, by mail, and in the upload once it works again. A note says so when `REMOTE` is set but rclone is not installed.

### Fixed
- **Kernel security updates were not counted.** The simulated `apt-get upgrade` leaves out updates that need a new package – on Debian and Ubuntu nearly every kernel update. Now simulated with `--with-new-pkgs`. And "reboot required" no longer depends on the distribution's signal alone (`/var/run/reboot-required` on Debian/Ubuntu, `needs-restarting` on the RHEL family – both come from optional packages): where it is missing, a newer kernel in `/boot` than the running one counts.
- **PHP files with their date set back were not found.** The scans for new PHP files in upload folders and for suspicious code looked at the file date only, which malware sets back (PHP `touch()`). They now also use the inode change time, which can't be forged; the report says when a file was found that way.
- Failed SMTP logins with other SASL methods than LOGIN, PLAIN and CRAM-MD5 were not counted.

### Changed
- **PHP fatal errors caused by scanners don't count.** A scanner requesting a theme, plugin or wp-admin file directly produces "Call to undefined function get_header()" and the like. These are listed separately and no longer count towards `WARN_PHP_FATAL`.
- The server's own addresses (localhost, its public IP – webmail and local scripts) are labelled "this server" instead of an unknown country.
- **Exposed files: how to check again after a fix.** The daily list of publicly reachable files and its alert now say that the result is from the daily check and how to recheck right away (`--only exposed`, or delete `daily_date`). The hourly alert for a sensitive file served with 200 says that it is a request from the access log – a past download, not the current state. (Thanks to the first GitHub issue.)
- **Every file the script creates is readable by root only** (`umask 077`). The state directory was already mode 700; now the files in it are 600 as well.
- **Size limits for the DB-IP download:** at most 200 MB compressed and 500 MB unpacked, so that a broken or tampered download can't fill the disk. The real databases are far smaller.
- **The IPv6 reverse DNS alerts say what to do:** add the PTR or AAAA record (and the address to SPF), or send over IPv4 only (`inet_protocols = ipv4`) – and that Plesk may reset that setting after `plesk repair mail` or updates. This happens when the hosting provider switches IPv6 on: Postfix uses it by default.
- README, *Notes and limitations*: FTP logins and uploads are not checked.
- README, *Using another CMS?*: plugins for other software as an idea, depending on interest.
- README, *Check it before you run it as root*: check the lines an AI quotes with `grep` before believing a finding.
- **Daily checks run again right after an update.** Until now the daily checks of the old version were shown until the next night – including its version line (`Script version: … newer than the latest release …`) – and checks new in the update were missing. The script now remembers which version ran the daily checks and repeats them in the first run of a new version.

## [1.8.0] – 2026-11-09

### Added
- **How much mail a foreign login read:** every line under "IMAP/POP3 logins … from outside ALLOWED_COUNTRIES" – and the alert for a new country – now says `no mail read` or e.g. `48.3 MB of mail read` (Courier: IMAP headers and bodies, POP3 downloads; Dovecot: `hdr_bytes`/`body_bytes` and POP3 `retr` of its default logout line). A phone keeping an idle connection open over a VPN reads nothing; an attacker downloads the mailbox. The example prompt says so.
- **Reports by mail** (`REPORT_MAIL_TO`, new setting, default off): the reports can be mailed instead of – or in addition to – the upload. By default a mail goes out when a run has an alert that was not mailed in the last 24 hours, and `summary.txt` once a day (`REPORT_MAIL`, `REPORT_MAIL_HOUR`); `all` mails every report. Sent with the local `sendmail`: to a mailbox on the same server the reports never leave it – no cloud storage needed. The script leaves its own mails out of its mail figures. `--test-mail` sends the newest report right away and shows from the mail log whether it was delivered. A report mail that bounces raises an alert in the next report. README: new section *Reports by mail* (including why the sender belongs on the spam filter whitelist: the reports quote attack paths like `/wp-admin/`, which SpamAssassin counts as spam signals), Privacy and Security updated.
- README, Privacy: the setups ranked from a GDPR point of view – local only, mail to a mailbox on this server, pseudonymised upload, upload with full addresses – and a clear note that the AI review is the most useful and the weakest option for data protection.

## [1.7.0] – 2026-11-08

### Added
- **Pseudonymised mailboxes** (`MASK_MAILBOXES`, new setting, default off): the uploaded reports show every mail address as a stable pseudonym (`mbx-4f2a91@example.com`), computed with a secret key that stays on the server; the local reports stay complete. `--decode` translates a pseudonym – or a whole pasted AI review – back to the real addresses. `--pseudonymise FILE` shows a local report as it would be uploaded, without uploading anything. Key and pseudonym list are described in [STATE-FILES.md](STATE-FILES.md).
- **Update check** (`UPDATE_CHECK`, new setting, default on): once a day the script asks the GitHub API for its latest release and shows `Script version: … – version … is available` in the daily checks. Info only, no alert, nothing is installed. One HTTPS request a day; `UPDATE_CHECK=0` switches it off.
- README: a note in the quick start that the project is young and updated often.
- README: section **Privacy (GDPR)** – which personal data the reports and the state directory contain, how long it is kept, and what to consider when the reports are uploaded or read by an AI.

### Changed
- **Failed logins are counted per mailbox regardless of upper/lower case:** attackers try `Office@example.com` and `office@example.com` separately – that is the same mailbox and now one line under "Most attacked mailboxes" (mail and webmail, also in `summary.txt`).
- **SSH/Plesk login IPs are forgotten** after `KNOWN_LOGIN_IP_DAYS` (new setting, default 90) without a login from them – until now `known_login_ips` was never cleaned up. The file now stores the last login time per IP; existing entries count as seen at the update.

## [1.6.0] – 2026-11-07

### Added
- **Description of the state directory:** every normal run keeps a `README.txt` in `/var/lib/plesk-server-report` that explains each file – what it contains, what it is used for and what happens if you delete it. The same text is in [STATE-FILES.md](STATE-FILES.md) and is printed by `--state-readme`; it comes with the script, so it always matches the installed version.
- **`--show-state`:** prints what the script remembers – known login IPs, client IPs of mail logins, foreign countries per mailbox, log positions – with dates instead of Unix timestamps. Changes nothing.
- The log position files in `offsets/` also store the path of their log, so `--show-state` can name it.

### Changed
- README: the example prompt for AI reviews also covers rejections by the big mail providers, watched recipient domains, IMAP/POP3 logins from new countries and customers banned by fail2ban (with the unban command); recommendations such as missing HSTS are mentioned once at the end instead of as issues. If you use the prompt, update your copy.

## [1.5.0] – 2026-11-06

### Added
- **Alert when fail2ban bans a customer:** the client IPs of successful IMAP/POP3 and SMTP logins are remembered for `KNOWN_MAIL_IP_DAYS` (new setting, default 30; the first run also reads the rotated mail logs). When a jail bans one of them – or an IP with earlier SSH/Plesk logins – the report lists it under FAIL2BAN and raises an alert with the mailbox and the unban command. Until now a banned customer disappeared from the failed-login figures, because their attempts no longer reach the server.

### Fixed
- RHEL-based systems: the daily `dnf` check for pending updates had no time limit (`CMD_TIMEOUT`) and could hang on a slow mirror.
- README: says up front that the script is for Plesk on Linux; the note on RHEL-based systems no longer reads as if the script were updated with `dnf`.
- **Log lines lost at rotation** when the rotated file isn't called `.1`: Plesk's daily maintenance moves the mail log to `maillog.processed` (on every Linux distribution), and logrotate on RHEL-based systems adds a date to the other logs (e.g. `secure-20261106`, where SSH logins are read from). The lines between the last run and the rotation were never read. The rotated file is now found by its inode, whatever its name.

## [1.4.0] – 2026-11-06

### Added
- **HSTS and http→https redirect** (daily, new setting `HTTPS_CHECK`): every domain with a valid certificate that points to this server is checked for a `Strict-Transport-Security` header and a redirect from http to https. Missing ones are listed as a recommendation (`security can be improved`), no alert.

### Changed
- **Backup check in every run** instead of once a day. The daily checks run shortly after midnight, before most backups, so the age shown all day was the one from the previous night's backup, and a failed backup was reported almost a day later. The line now shows the time of the latest backup, e.g. `last run 2026-11-06 03:25 UTC (3 h ago, …)`, in its own BACKUPS section and in `summary.txt`.

## [1.3.0] – 2026-11-06

### Added
- **Country check for IMAP/POP3 logins** (Dovecot and Courier). Logins from outside `ALLOWED_COUNTRIES` are listed in the report and in `summary.txt`. The alert (`mailbox … logged in via IMAP/POP3 from a new country …`) is raised only once per mailbox and country, so holidays don't cause an alert in every run. A country not seen for a mailbox for `IMAP_COUNTRY_KEEP_DAYS` (new setting, default 30) is forgotten, so the next trip alerts again.
- **Rejections by the big providers:** deferrals and bounces with the wording of Gmail, Microsoft, Apple iCloud, Yahoo/AOL, GMX/web.de and T-Online (`likely unsolicited`, `unusual rate`, rate limiting, `4.7.28`, `5.7.26`, `4.7.650`, `local policy` `[CS01]`/`[HM08]`, `[HME1]`, `excessive volume`, `[TSS04]`, `policy restrictions`, DMARC rejections) now count towards `WARN_BLOCKLIST`. Examples show the recipient domain and the remote reply, also in `summary.txt`.
- **Outgoing deliveries per provider** (sent / deferred / bounced) in the report and in `summary.txt`: Microsoft, Google, Apple iCloud, GMX/web.de/IONOS, T-Online, Yahoo/AOL and Strato by their MX hosts, other providers by their MX domain. Shows delivery trouble even when the rejection wording is unknown.
- **`WATCH_RECIPIENT_DOMAINS`** (new setting): business-critical recipient domains, e.g. `invoices.example.com`. Every deferral or bounce to them raises an alert with the remote reply.
- **Spam filter line:** `Spam filter: N mail(s) not scanned` for mails above SpamAssassin's size limit (Plesk: `SA_MAX_MAIL_SIZE`), summed in `summary.txt`. The current limit is shown in MB and bytes, also when all mails were scanned.
- README: quick start at the top. The script works without any configuration.
- README: the example report and the example `summary.txt` show the new parts.

### Fixed
- **Plesk panel logins were never detected.** `panel.log` contains no login events, and a task line with `runTaskUnderLogin=admin` could even be misread as a login. Logins are now read from the panel's access log `/var/log/plesk/httpsd_access_log` (`PLESK_PANEL_LOG` now points there): successful logins with IP and country, an alert for unknown IPs, and a count of failed attempts.
- Courier's SSL services (`courier-imaps`, `courier-pop3s`) were not recognized, so failed logins on ports 993/995 were missing from the IMAP/POP3 count.
- Blocklist/reputation keywords are matched in the remote reply only, not in the mail addresses.

## [1.2.0] – 2026-11-05

### Added
- **Safety limits:** time limits for every external command that can hang (`CMD_TIMEOUT`) and for file-system scans of the web folders (`FIND_TIMEOUT`), a runtime limit for the whole cron run (`MAX_RUNTIME`), at most `MAX_LOG_MB` per log file and run. The script runs with low CPU and I/O priority.
- **No silent failures:** an aborted run, a run that is still hanging or a command that timed out raises a `Script: …` alert. Missing data sources (logs not found, empty paths in the configuration) are shown as ` i ` notes below the STATUS line and in a new SCRIPT NOTES section of `summary.txt`.
- Plausibility check: if the IMAP/POP3 server writes log lines but no login is recognized, a note says the log format is unknown.
- **Courier IMAP/POP3:** failed logins are counted when Plesk uses Courier instead of Dovecot (until now the report showed 0), including top IPs and attacked mailboxes. Dovecot mailboxes are listed too.
- README: note on the `plesk-courierimap` fail2ban jail (Plesk only activates the Dovecot jail by default); example prompt reports `Script:` alerts and script notes.

### Changed
- Temporary files are kept under the state directory instead of `/tmp`, which is in RAM on Debian 13.
- The daily checks are marked as done before they run, so one aborting check can't block all following runs.
- `--only` and `--summary` say so when another run is in progress instead of exiting silently.
- rclone keeps its default retries, which Google Drive's rate limits need. README recommends an own Google client ID for rclone.

## [1.1.1] – 2026-11-04 (released as part of 1.2.0)

### Fixed
- Local reports are deleted after exactly `LOCAL_KEEP_DAYS` days (`find -mtime +7` only matched files at least 8 days old).
- `latest.txt` and `summary.txt` are uploaded as new files instead of being overwritten, so Google Drive keeps no older versions of them for up to 30 days.

## [1.1.0] – 2026-11-04

### Added
- **`summary.txt`:** every run also writes a condensed summary of the last 24 hours (all alerts with count and first/last time, totals, every login and every finding of the normally empty sections) and uploads it next to `latest.txt`. A daily review needs two files instead of every report.
- Option `--summary`.
- README: example prompt for AI reviews searches the two files by name instead of listing the folder.

## [1.0.1] – 2026-11-03 (released as part of 1.1.0)

### Fixed
- The "sent to N recipients" alert only counts mail sent from this server (mailbox login or local script). Incoming mail no longer triggers it, and delivery retries are no longer counted twice.

## [1.0.0] – 2026-11-02

First release, after several days of running on a production server with about 40 domains. Version shown in the report header and with `--version`.

### Changed
- SPF/DKIM check recognizes Plesk domain aliases with the mail service switched off and lists them for information only instead of alerting (SPF `+all` is still reported).

## Before 1.0.0

- **2026-10-30:** script restructured: one function per check (`check_mail`, `check_web`, `check_mailauth`, …) and a short `main()` that defines the order; local variables instead of globals shared between sections. Report output unchanged. New option `--only CHECK,…` runs single checks immediately without changing any state, `--list` shows the names.
- **2026-10-30:** exposed-file scan: clearer wording – files answered with 403 are reported as "blocked by the web server", files that return a server error are listed separately.
- **2026-10-30:** exposed-file scan: blocked findings summarized per domain, SQL files shipped with software (plugin schemas, osTicket/phpBB upgrade scripts) ignored by default; first real run found a public backup archive and leftover installer directories.
- **2026-10-30:** web attack statistics (SQLi, traversal, code execution, XSS, probes for sensitive files with "served and present on disk" detection), traffic peaks and distributed requests, ModSecurity summary per domain, daily scan of document roots for exposed files (with reachability test) and of recently changed PHP files for webshell code.
- **2026-10-30:** fix: link-local IPv6 (`fe80::`) was taken as the server's public IPv6, so every domain got `v6:fail`. Now only a global, non-ULA address counts, and the IPv4 and IPv6 SPF results are evaluated separately.
- **2026-10-30:** server DNS (PTR, forward-confirmed, HELO name, optional IPv6), mail server certificates on all mail ports for the client host name, per-domain DNS (still pointing here, CAA vs. Let's Encrypt, broken DNSSEC/SERVFAIL, Spamhaus DBL/SURBL), SPF hard errors (multiple records, >10 lookups, `+all`), SPF for IPv6.
- **2026-10-30:** SPF/DKIM check queries a public resolver (systemd-resolved returned empty answers for the server's own hostname); alert only when SPF *and* DKIM fail (DMARC logic), single failures listed as recommendations.
- **2026-10-30:** daily SPF/DKIM/DMARC check for all mail domains (DKIM key in DNS compared with the Plesk key, SPF evaluated against this server's IP, MX and DNS hoster shown), paths configurable.
- **2026-10-29:** Roundcube webmail analysis (mails sent per mailbox with real client IP, recipients and geolocation, failed webmail logins, alerts for mass sending, foreign countries and sending after repeated failed logins); issue template for other CMS; optional geolocation (country + network operator, local DB-IP Lite database, monthly refresh) for successful logins and top failed-login IPs, alerts via `ALLOWED_COUNTRIES` for mailboxes, SSH, Plesk panel and WordPress logins from unexpected countries; WordPress login-attack analysis with brute-force success detection; full `PATH` for cron runs (Plesk domain list for the TLS check and the mail queue size were missing under cron).
- **2026-10-26:** first public version.
