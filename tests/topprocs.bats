#!/usr/bin/env bats
# script_of: which script an interpreter runs, for "Top processes" – never its other arguments

load helper

setup() { load_script; PROC_DIR="$BATS_TEST_TMPDIR/proc"; mkdir -p "$PROC_DIR/7"; }
sc() { local c=$1; shift; printf '%s\0' "$@" >"$PROC_DIR/7/cmdline"; run script_of 7 "$c"; }

@test "the script or module of an interpreter, without its arguments" {
  sc python3 /usr/bin/python3 /opt/x/check.py --password secret;  [ "$output" = /opt/x/check.py ]
  sc python3.13 python3.13 -W ignore -u /opt/x/tool secret;       [ "$output" = /opt/x/tool ]
  sc python3 python3 -m agent.run --key secret;                   [ "$output" = "-m agent.run" ]
  sc php php -d memory_limit=1G -dfoo=bar /var/www/cron.php pw;   [ "$output" = /var/www/cron.php ]
  sc perl perl -w job.pl secret;                                  [ "$output" = job.pl ]
  sc bash bash -e /usr/local/bin/backup.sh secret;                [ "$output" = /usr/local/bin/backup.sh ]
}

@test "inline code, other programs, a process that is gone: nothing" {
  sc python3 python3 -c /secret/code.py;     [ -z "$output" ]
  sc bash bash -lc /secret/run.sh;           [ -z "$output" ]
  sc perl perl -lane /secret/x.pl;           [ -z "$output" ]
  sc php php -r /secret/x.php;               [ -z "$output" ]
  sc php php '-rfoo();' /secret/x.php;       [ -z "$output" ]
  sc python3 python3 -Bc 'x()' /secret/x.py; [ -z "$output" ]
  sc python3 python3 '-cx()' /secret/x.py;   [ -z "$output" ]
  sc perl perl '-ex()' /secret/x.pl;         [ -z "$output" ]
  sc node node --eval=x /secret/x.js;        [ -z "$output" ]
  sc python3 python3 tool /secret/token;     [ -z "$output" ]
  sc mariadbd mariadbd /etc/my.cnf;          [ -z "$output" ]
  sc php-fpm "php-fpm: pool x";              [ -z "$output" ]
  run script_of 99999 python3;               [ "$status" -eq 0 ]; [ -z "$output" ]
}

@test "hostile arguments stay out of the report and run nothing" {
  cd "$BATS_TEST_TMPDIR"
  local w
  for w in '/x/$(touch pwned).py' '/x/`touch pwned`' $'/x/a\e[2J.py' $'/x/a\nCPU: fake.py' '/x/a b.py' '/x/a[$(touch pwned)]'; do
    sc python3 python3 "$w"; [ "$status" -eq 0 ]; [ -z "$output" ]
  done
  sc python3 python3 "/$(printf 'a%.0s' {1..300}).py"; [ "${#output}" -le 82 ]
  sc 'python3$(touch pwned)' x /y.py; [ -z "$output" ]
  [ ! -e pwned ]
}
