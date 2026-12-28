#!/usr/bin/env bats
# check_webshell: PHP backdoors and PHP settings in .htaccess, also behind odd folder names

load helper

setup() {
  load_script
  W="$BATS_TEST_TMPDIR/www"; mkdir -p "$W/d1"
  docroots() { printf 'd1.example\t%s\n' "$W/d1"; }
  # the backdoor line is put together at run time, so that virus scanners don't flag the repository
  BACKDOOR=$(printf '<?php %s(%s($%s["x"])); ?>' "ev""al" "base64_""decode" "_PO""ST")
}

@test "a folder name with a line break hides neither a PHP backdoor nor a .htaccess backdoor" {
  local d="$W/d1/a"$'\n'"b"
  mkdir -p "$d"; printf '%s\n' "$BACKDOOR" >"$d/x.php"; cp "$FIX/htaccess/prepend/.htaccess" "$d/"
  run check_webshell
  [[ $output == *"  $W/d1/a?b/x.php (file date"* ]]
  [[ $output == *"  $W/d1/a?b/.htaccess: "* ]]
  [[ $output == *"1 document root(s) scanned, 2 suspicious file(s)"* ]]
}

@test "a normal file with the backdoor is found, an ordinary one not" {
  printf '%s\n' "$BACKDOOR" >"$W/d1/bad.php"; printf '<?php echo "hello"; ?>\n' >"$W/d1/good.php"
  run check_webshell
  [[ $output == *"$W/d1/bad.php (file date"* ]]
  [[ $output != *good.php* ]]
}

@test "a finding that came with a plugin update: milder alert, plugin and version named" {
  local p="$W/d1/wp-content/plugins/demo"
  mkdir -p "$p/vendor/lib/tests"
  printf '<?php\n/*\n * Plugin Name: Demo\n * Version: 4.2.1\n */\n' >"$p/demo.php"
  for i in 1 2 3 4 5 6 7 8; do printf '<?php echo %s;\n' "$i" >"$p/f$i.php"; done
  printf '%s\n' "$BACKDOOR" >"$p/vendor/lib/tests/ClientTest.php"
  run check_webshell
  [[ $output == *"    ↳ came with an install or update of the plugin demo 4.2.1: 10 of 10 files changed within 10 minutes of it"* ]]
  [[ $output == *"1 document root(s) scanned, 1 suspicious file(s)"* ]]
  a=$(alerts | grep -v '^$')
  [[ $a == "Web: code like a webshell in $p/vendor/lib/tests/ClientTest.php, but it came with an install or update of the plugin demo 4.2.1 (10 of 10 files changed at the same time) – most likely harmless; check it if nobody installed or updated the plugin then" ]]
  [[ $(alert_severity "$a") == warning ]]
}

@test "a single changed file in a plugin: critical alert as before, marked as not part of an update" {
  local p="$W/d1/wp-content/plugins/demo"
  mkdir -p "$p"
  printf '<?php\n/* Plugin Name: Demo\n   Version: 1.0 */\n' >"$p/demo.php"
  for i in 1 2 3 4 5 6 7 8; do printf '<?php echo %s;\n' "$i" >"$p/f$i.php"; done
  sleep 2
  printf '%s\n' "$BACKDOOR" >"$p/f9.php"
  WEBSHELL_UPDATE_MINUTES=0
  check_webshell >"$TMPD/out"
  [[ $(cat "$TMPD/out") == *"    ↳ not part of an update: only 1 of 10 files of the plugin demo 1.0 changed within 0 minutes of it"* ]]
  a=$(alerts | grep -v '^$')
  [[ $a == "Web: suspicious code in recently changed file $p/f9.php – check it (webshell/backdoor?)" ]]
  [[ $(alert_severity "$a") == critical ]]
}

@test "theme: version from style.css; WEBSHELL_UPDATE_PCT=0 turns the update check off" {
  local t="$W/d1/wp-content/themes/shiny"
  mkdir -p "$t"
  printf '/*\nTheme Name: Shiny\nVersion: 2.0\n*/\n' >"$t/style.css"
  printf '%s\n' "$BACKDOOR" >"$t/functions.php"
  run check_webshell
  [[ $output == *"the theme shiny 2.0: 2 of 2 files"* ]]
  WEBSHELL_UPDATE_PCT=0
  : >"$DALERTS"; rm -f "$STATE_DIR"/webshell_scan
  check_webshell >"$TMPD/out"
  [[ $(cat "$TMPD/out") != *"↳"* ]]
  a=$(alerts | grep -v '^$')
  [[ $a == "Web: suspicious code in recently changed file $t/functions.php"* ]]
}

@test "named pipes in a plugin or theme folder don't block the scan" {
  local p="$W/d1/wp-content/plugins/demo" t="$W/d1/wp-content/themes/shiny" pid i
  mkdir -p "$p" "$t"
  printf '<?php\n/* Plugin Name: Demo\n   Version: 1.0 */\n' >"$p/demo.php"
  printf '%s\n' "$BACKDOOR" >"$p/bad.php"; mkfifo "$p/a.php"
  printf '%s\n' "$BACKDOOR" >"$t/functions.php"; mkfifo "$t/style.css"
  check_webshell >"$TMPD/out" 3>&- &
  pid=$!
  for i in {1..100}; do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$pid" 2>/dev/null; then   # hangs: open the pipes for writing, so that the readers end
    : <>"$p/a.php"; pkill -P "$pid" || true; kill "$pid"; false
  fi
  grep -qF "$p/bad.php (file date" "$TMPD/out"
  grep -qF "$t/functions.php (file date" "$TMPD/out"
  grep -qF "the plugin demo 1.0:" "$TMPD/out"
}
