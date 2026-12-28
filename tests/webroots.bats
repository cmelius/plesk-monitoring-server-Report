#!/usr/bin/env bats
# check_uploads (new PHP files in wp-content/uploads) and check_exposed (.env, .git, dumps in
# document roots, with the reachability test stubbed)

load helper

setup() {
  load_script
  V="$BATS_TEST_TMPDIR/vhosts"; VHOST_LOGS="$V/system"; mkdir -p "$VHOST_LOGS"
  UP="$V/a.example/httpdocs/wp-content/uploads"; mkdir -p "$UP/2026/11" "$V/system/b.example/wp-content/uploads"
}
newrun() { : >"$BODY"; : >"$DALERTS"; ALERTS=(); }

@test "uploads, first run: existing PHP files listed (not index.php), stamp stored" {
  touch "$UP/index.php" "$UP/2026/11/shell.php" "$UP/2026/11/photo.jpg" "$UP/2026/11/x.phtml"
  touch "$V/system/b.example/wp-content/uploads/ignored.php"     # below system/: not a website
  check_uploads
  run report
  [[ $output == *"First run – existing PHP files (excluding index.php): 2"* ]]
  [[ $output == *"$UP/2026/11/shell.php"* && $output == *"$UP/2026/11/x.phtml"* ]]
  [[ $output != *"$UP/index.php"* && $output != *ignored.php* && $output != *photo.jpg* ]]
  run alerts
  [[ $output == *"Web: 2 PHP file(s) found in wp-content/uploads – check whether legitimate"* ]]
  [ -f "$STATE_DIR/last_scan" ]
}

@test "uploads, next run: only files changed since the last scan, with an alert" {
  touch "$UP/2026/11/old.php"
  check_uploads; newrun
  sleep 1
  touch "$UP/2026/11/new.php"
  check_uploads
  run report
  [[ $output == *"New since last run: 1"* ]]
  [[ $output == *"$UP/2026/11/new.php"* && $output != *old.php* ]]
  run alerts
  [[ $output == *"Web: 1 new PHP file(s) in wp-content/uploads – possible malware"* ]]
}

@test "uploads: a file with its date set back is found by its change time, and said so" {
  check_uploads; newrun
  sleep 1
  touch -d '2020-01-01' "$UP/2026/11/backdated.php"           # mtime old, ctime now
  check_uploads
  run report
  [[ $output == *"New since last run: 1"* ]]
  [[ $output == *"backdated.php  (file date 2020-01-01 is older than its last change – set back"* ]]
}

@test "uploads: UPLOADS_PHP_IGNORE, and a line break in a name shown as ?" {
  mkdir -p "$UP/mailchimp-for-wp"; touch "$UP/mailchimp-for-wp/debug-log.php" "$UP/2026/11/"$'evil\nname.php'
  check_uploads
  run report
  [[ $output == *"existing PHP files (excluding index.php): 1"* ]]
  [[ $output == *"2026/11/evil?name.php"* && $output != *debug-log* ]]
}

@test "uploads: without the vhost log directory skipped, with a note" {
  VHOST_LOGS="$BATS_TEST_TMPDIR/none"
  check_uploads
  run report
  [[ $output == *"skipped – VHOST_LOGS not found"* ]]
  grep -q 'log directory VHOST_LOGS' "$TMPD/notes"
}

@test "uploads with --only: the stamp is not moved" {
  ONLY_MODE=1
  touch "$UP/2026/11/shell.php"
  check_uploads
  [ ! -f "$STATE_DIR/last_scan" ]
}

# --- php_placeholder: files plugins put into their upload folders to block a directory listing
ph() { printf '%b' "$1" >"$BATS_TEST_TMPDIR/p.php"; php_placeholder "$BATS_TEST_TMPDIR/p.php"; }
noph() { if ph "$1"; then echo "taken for a placeholder: $1"; return 1; fi; }   # ("! cmd" fails no test)

@test "placeholder: the variants of real plugins are recognised" {
  ph '<?php'                                                       # WP-Optimize
  ph '<?php\n// Silence is golden.'                                # Solid Security, Burst
  ph '<?php\r\n// Silence is golden.'                              # Smush (Windows line ends)
  ph '<?php\r\n// Silence is golden\r\n?>'                         # WP Migrate DB
  ph "<?php\r\necho 'Sorry, browsing the directory is not allowed!';\r\n?>"          # Enfold (Avia)
  ph "<?php\n header( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\n header( 'Status: 404 Not Found' );\n"   # BackWPup
  ph '\357\273\277<?php /* nothing */ ?>\n\n'                      # BOM, block comment, blanks after ?>
  ph "<?PHP\nhttp_response_code(403);\nexit;\n# done"
  ph "<?php header('HTTP/1.1 403 Forbidden', true, 403); die('No access');"
  ph "<?php print('x'); exit()"                                    # no ; before the end
  ph '<?php header("HTTP/1.0 404 Not Found"); exit("Forbidden \\"here\\"");'   # "…" without $
}

@test "placeholder: anything that can run code is not one" {
  noph "<?php header(system('id'));"                                # nested call
  noph "<?php header(\$_GET['x']);"                                 # other variable
  noph '<?php echo "{$x()}";'                                       # double quotes evaluate code
  noph '<?php header("Location: $u");'                              # a variable in "…"
  noph '<?php echo "\\$";'                                           # even an escaped $: not worth the risk
  noph '<?php echo `id`;'                                           # backticks run a command
  noph "<?php eval(\$_POST['a']);"
  noph "<?php // Silence is golden.\nsystem('id');"                 # code after a comment
  noph "<?php exit(system('id'));"
  noph "<?php ?>\n<?php system('id');"                              # a second PHP block
  noph "<?php ?>\n<b>hello</b>"                                     # text after the block
  noph "<?php\n#[Attr]\nfunction f(){}"                             # an attribute, not a comment
  noph "<?= 'x' ?>"                                                 # short echo tag
  noph "<?php /* unterminated"
  noph "<?php echo 'unterminated;"
  noph "<?php echo '?>'; system('id');"                             # ?> in a string ends the check
  noph "<?php echo 'a' . 'b';"                                      # echo: one string only
  noph "GIF89a<?php system('id');"                                  # not starting with <?php
  noph ''
}

@test "placeholder: size limit, 0 switches it off, a symlink is never one" {
  ph "<?php // $(printf 'x%.0s' {1..400})"
  noph "<?php // $(printf 'x%.0s' {1..600})"
  UPLOADS_PLACEHOLDER_MAX=0
  noph '<?php'
  UPLOADS_PLACEHOLDER_MAX=512
  printf '<?php' >"$BATS_TEST_TMPDIR/t.php"; ln -s "$BATS_TEST_TMPDIR/t.php" "$BATS_TEST_TMPDIR/l.php"
  if php_placeholder "$BATS_TEST_TMPDIR/l.php"; then false; fi
}

@test "uploads: placeholders are listed apart without an alert, real files still raise it" {
  check_uploads; newrun
  sleep 1
  mkdir -p "$UP/burst-sessions" "$UP/backwpup-1-backups"
  printf '<?php\n// Silence is golden.\n' >"$UP/burst-sessions/index.php"
  printf "<?php\n header( 'Status: 404 Not Found' );\n" >"$UP/backwpup-1-backups/index.php"
  check_uploads
  run report
  [[ $output == *"New since last run: 0"* ]]
  [[ $output == *"Placeholders that only block a directory listing (no other PHP code – no alert): 2"* ]]
  [[ $output == *"    $UP/burst-sessions/index.php"* && $output == *"    $UP/backwpup-1-backups/index.php"* ]]
  run alerts
  [ -z "$output" ]
  newrun; sleep 1
  printf "<?php system(\$_GET['c']);\n" >"$UP/burst-sessions/index.php"
  check_uploads
  run report
  [[ $output == *"New since last run: 1"* && $output == *"  $UP/burst-sessions/index.php"* && $output != *Placeholders* ]]
  run alerts
  [[ $output == *"Web: 1 new PHP file(s) in wp-content/uploads – possible malware"* ]]
}

@test "uploads: UPLOADS_PLACEHOLDER_MAX=0 – a placeholder raises the alert as before" {
  UPLOADS_PLACEHOLDER_MAX=0
  check_uploads; newrun
  sleep 1
  mkdir -p "$UP/burst-sessions"; printf '<?php\n// Silence is golden.\n' >"$UP/burst-sessions/index.php"
  check_uploads
  run alerts
  [[ $output == *"Web: 1 new PHP file(s) in wp-content/uploads – possible malware"* ]]
}

@test "summary: placeholder lines are not counted as new PHP files" {
  check_uploads; newrun
  sleep 1
  mkdir -p "$UP/smush"; printf '<?php\n// Silence is golden.\n' >"$UP/smush/index.php"
  check_uploads
  run awk '/^  \//' "$BODY"
  [ -z "$output" ]
}

# --- check_exposed: the HTTP code per path comes from a map instead of curl
exposed_setup() {
  R="$BATS_TEST_TMPDIR/www/a.example"; mkdir -p "$R"
  docroots() { printf 'a.example\t%s\n' "$R"; }
  CODES="$BATS_TEST_TMPDIR/codes"; : >"$CODES"
  curl() { local u=${*: -1}; u=${u#https://a.example}; awk -v p="$u" '$1 == p {print $2; f=1} END {if (!f) print 404}' "$CODES"; }
}
code() { printf '%s %s\n' "$1" "$2" >>"$CODES"; }

@test "exposed: a publicly reachable .env raises an alert, blocked and missing ones are counted" {
  exposed_setup
  echo 'DB_PASSWORD=x' >"$R/.env"; mkdir -p "$R/.git"; echo x >"$R/dump.sql"; echo x >"$R/backup-2026.zip"
  code /.env 200; code /.git/HEAD 403; code /backup-2026.zip 403
  run check_exposed
  [[ $output == *"  a.example/.env – PUBLICLY REACHABLE (HTTP 200)"* ]]
  [[ $output == *"  a.example: 2 file(s) found but blocked by the web server (HTTP 403)"* ]]
  [[ $output == *"  a.example: 1 file(s) found, not served (server error/no answer), e.g. /dump.sql (HTTP 404)"* ]]
  [[ $output == *"1 document root(s) scanned, 4 finding(s)"* ]]
  [[ $output == *"check again right away"*"--only exposed"* ]]
  grep -q "Web: a.example exposes /.env publicly (HTTP 200)" "$DALERTS"
}

@test "exposed: node_modules, caches and EXPOSED_FILES_IGNORE are left out" {
  exposed_setup
  mkdir -p "$R/node_modules/pkg" "$R/wp-content/cache" "$R/wp-content/plugins/shop/sql"
  touch "$R/node_modules/pkg/.env" "$R/wp-content/cache/db.sql" "$R/wp-content/plugins/shop/sql/schema.sql"
  run check_exposed
  [[ $output == *"1 document root(s) scanned, 0 finding(s)"* ]]
  [ ! -s "$DALERTS" ]
}

@test "exposed: info and admin tools, wp-config copies and keys are found" {
  exposed_setup
  touch "$R/phpinfo.php" "$R/adminer-4.8.php" "$R/wp-config.php.bak" "$R/wp-config.php~" "$R/id_rsa" "$R/.htpasswd"
  touch "$R/wp-config.php" "$R/index.php"                       # the real ones: not findings
  code /phpinfo.php 200
  run check_exposed
  [[ $output == *"6 finding(s)"* ]]
  [[ $output == *"a.example/phpinfo.php – PUBLICLY REACHABLE"* ]]
}

@test "exposed: a folder name with URL ranges or special characters is one request for that very path" {
  exposed_setup
  curl() { printf '%s\n' "$*" >>"$BATS_TEST_TMPDIR/calls"; printf 404; }
  mkdir -p "$R/[1-999999]" "$R/{a,b}" "$R/a?b#c d" "$R/ü"
  touch "$R/[1-999999]/.env" "$R/{a,b}/.env" "$R/a?b#c d/.env" "$R/ü/.env"
  run check_exposed
  [ "$(wc -l <"$BATS_TEST_TMPDIR/calls")" -eq 4 ]
  [ "$(grep -c -- '--globoff' "$BATS_TEST_TMPDIR/calls")" -eq 4 ]
  grep -qF 'https://a.example/%5B1-999999%5D/.env' "$BATS_TEST_TMPDIR/calls"
  grep -qF 'https://a.example/%7Ba%2Cb%7D/.env' "$BATS_TEST_TMPDIR/calls"
  grep -qF 'https://a.example/a%3Fb%23c%20d/.env' "$BATS_TEST_TMPDIR/calls"
  grep -qF 'https://a.example/%C3%BC/.env' "$BATS_TEST_TMPDIR/calls"
}
