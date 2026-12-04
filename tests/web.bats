#!/usr/bin/env bats
# check_web on anonymized vhost logs (VHOST_LOGS/<domain>/logs/)

load helper

setup() { load_script; VHOST_LOGS="$FIX/web"; check_web || true; }

@test "requests and login POSTs per domain" {
  run report
  [[ $output =~ 435\ +0\ +18\ +d1\.example\ +198\.18\.0\.69\ \(136\) ]]
}

@test "scanners calling WordPress files directly are not counted as PHP errors" {
  run report
  [[ $output == *"not counted – scanners calling WordPress files directly"*"d1.example ×2"* ]]
}

@test "sensitive-file probes are counted" {
  run report
  [[ $output == *"sensitive files 15/0"* ]]
}

@test "missing log directory is reported, not an error" {
  : >"$BODY"; VHOST_LOGS="$BATS_TEST_TMPDIR/none"
  run check_web
  [ "$status" -eq 0 ]
  [[ $(report) == *"skipped – log directory not found"* ]]
}

@test "ModSecurity hits per domain with the top rules" {
  run report
  [[ $output == *"16     16  d16.example – 210492  ×8; 210730 COMODO WAF: URL file extension is restricted by policy"* ]]
}

@test "wp-login POSTs refused by the web server (401/403) are counted apart and raise no alert" {
  local d="$BATS_TEST_TMPDIR/vh/protected.example/logs" i
  mkdir -p "$d"
  for ((i = 1; i <= 30; i++)); do
    printf '198.51.100.%d - - [03/Dec/2026:09:00:%02d +0000] "POST /wp-login.php HTTP/1.1" 401 381 "-" "Mozilla/5.0"\n' "$i" "$i"
  done >"$d/access_ssl_log"
  : >"$BODY"; ALERTS=(); WARN_LOGIN_POSTS=10; WARN_LOGIN_DETAIL=20
  VHOST_LOGS="$BATS_TEST_TMPDIR/vh"; check_web || true
  run report
  [[ $output == *"protected.example: 30 POSTs from 30 IPs"* ]]
  [[ $output == *"wp-login.php: 30, blocked (401/403): 30, successful (302): 0 | xmlrpc.php: 0, blocked (4xx): 0 – all refused by the web server, none reached WordPress"* ]]
  run alerts
  [[ $output != *"login attempts"* ]]
}
