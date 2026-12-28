#!/usr/bin/env bats
# check_xmlrpc: is xmlrpc.php of the WordPress sites open or blocked

load helper

setup() {
  load_script
  PUBIP=203.0.113.10; WEB_IGNORE_DOMAINS=""
  local d
  for d in open.example blocked.example auth.example fault.example sub.example gone.example; do mkdir -p "$BATS_TEST_TMPDIR/vh/$d/httpdocs"; done
  for d in open.example blocked.example auth.example fault.example gone.example; do
    touch "$BATS_TEST_TMPDIR/vh/$d/httpdocs/xmlrpc.php"; mkdir -p "$BATS_TEST_TMPDIR/vh/$d/httpdocs/wp-includes"
  done
  mkdir -p "$BATS_TEST_TMPDIR/vh/sub.example/httpdocs/wordpress/wp-includes"; touch "$BATS_TEST_TMPDIR/vh/sub.example/httpdocs/wordpress/xmlrpc.php"
  mkdir -p "$BATS_TEST_TMPDIR/vh/static.example/httpdocs"     # no WordPress
  DOCROOTS_CACHE=""
  for d in open.example blocked.example auth.example fault.example sub.example gone.example static.example; do
    DOCROOTS_CACHE+="$d"$'\t'"$BATS_TEST_TMPDIR/vh/$d/httpdocs"$'\n'
  done
  curl() {
    local url=${!#}
    case $url in
      https://open.example/xmlrpc.php|https://sub.example/wordpress/xmlrpc.php)
        printf '<?xml version="1.0"?><methodResponse><params><param><value><array>…</array></value></param></params></methodResponse>\n200' ;;
      https://blocked.example/xmlrpc.php) printf '<html>403 Forbidden</html>\n403' ;;
      https://auth.example/xmlrpc.php)    printf 'Unauthorized\n401' ;;
      https://fault.example/xmlrpc.php)
        printf '<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>405</int></value></member></struct></value></fault></methodResponse>\n200' ;;
      *) printf '\n000' ;;
    esac
  }
}

@test "open and blocked sites, WordPress in a subfolder, no answer, sites without WordPress left out" {
  run check_xmlrpc
  [[ $output == *"xmlrpc.php (WordPress sites; a second way in for password guessing):"* ]]
  [[ $output == *"  blocked: 3 | open: 2 – open.example, sub.example/wordpress"* ]]
  [[ $output == *"Recommendation: block it where nothing needs it"* ]]
  [[ $output == *"  no answer (timeout, error, redirect elsewhere): gone.example"* ]]
  [[ $output != *static.example* ]]
  [ -z "$(alerts | grep .)" ]
}

@test "all blocked: one line, no recommendation; ignored domains are skipped" {
  WEB_IGNORE_DOMAINS="open.example sub.example gone.example"
  run check_xmlrpc
  [[ $output == *"  blocked: 3 | open: 0 – blocked on all WordPress sites"* ]]
  [[ $output != *Recommendation* ]]
}

@test "no WordPress at all" {
  DOCROOTS_CACHE="static.example"$'\t'"$BATS_TEST_TMPDIR/vh/static.example/httpdocs"
  run check_xmlrpc
  [[ $output == *"  no WordPress site found"* ]]
}

@test "a WordPress folder named like a URL range is one request for that very path" {
  local r="$BATS_TEST_TMPDIR/vh/range.example/httpdocs"
  mkdir -p "$r/[1-999999]/wp-includes"; touch "$r/[1-999999]/xmlrpc.php"
  DOCROOTS_CACHE="range.example"$'\t'"$r"$'\n'
  curl() { printf '%s\n' "$*" >>"$BATS_TEST_TMPDIR/calls"; printf 'Forbidden\n403'; }
  run check_xmlrpc
  [ "$(grep -c 'https://' "$BATS_TEST_TMPDIR/calls")" -eq 1 ]
  grep -q -- '--globoff' "$BATS_TEST_TMPDIR/calls"
  grep -qF 'https://range.example/%5B1-999999%5D/xmlrpc.php' "$BATS_TEST_TMPDIR/calls"
}
