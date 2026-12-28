#!/usr/bin/env bats
# daily_checks: once a day from the cache – again after the package database changed

load helper

setup() {
  load_script
  PKG_DB="$BATS_TEST_TMPDIR/status"; echo pkgs >"$PKG_DB"; touch -d '2 hours ago' "$PKG_DB"
  CONF=/nonexistent
  BOOT_ID_FILE="$BATS_TEST_TMPDIR/boot_id"; echo boot-1 >"$BOOT_ID_FILE"
  RUNS="$BATS_TEST_TMPDIR/runs"; : >"$RUNS"
  run_daily() { echo run >>"$RUNS"; echo "Updates available: 1, security updates: 1"; }
}

@test "second run of the day: the cached daily checks" {
  daily_checks; rm -rf "$TMPD/parts"; daily_checks; assemble_body
  [ "$(wc -l <"$RUNS")" -eq 1 ]
  grep -q 'Updates available: 1' "$BODY"
  grep -q '^== SYSTEM – daily checks' "$BODY"
}

@test "after apt upgrade (package database changed): the daily checks run again" {
  daily_checks
  touch "$PKG_DB"
  daily_checks
  [ "$(wc -l <"$RUNS")" -eq 2 ]
}

@test "after a reboot (new boot ID): the daily checks run again" {
  daily_checks
  echo boot-2 >"$BOOT_ID_FILE"
  daily_checks
  [ "$(wc -l <"$RUNS")" -eq 2 ]
}

# --- a run stopped during a daily check; the real run_daily with three small checks
aborted_setup() {
  source "$BATS_TEST_DIRNAME/../plesk-server-report.sh"; load_script
  CONF=/nonexistent; DAILY_CHECKS="one two three"; ONLY_MODE=0
  detect_pubip6() { :; }; check_enabled() { return 0; }; check_needs_dig() { return 1; }
  check_one() { echo "ONE done"; }; check_three() { echo "THREE done"; }
  check_two() { kill -9 "$BASHPID"; }              # the run dies here, like after MAX_RUNTIME
}

@test "a run stopped during a daily check: the next run has all others, and an alert for that one" {
  aborted_setup
  ( daily_checks ) || true
  [ "$(tail -1 "$STATE_DIR/daily_unfinished")" = two ]
  daily_checks
  grep -q 'ONE done' "$STATE_DIR/daily.txt"; grep -q 'THREE done' "$STATE_DIR/daily.txt"
  grep -q 'Check two: skipped' "$STATE_DIR/daily.txt"
  [[ $(alerts) == *"Script: the daily check two was skipped"* ]]
  [ ! -e "$STATE_DIR/daily_unfinished" ]
  check_two() { echo "TWO done"; }                 # repeated by hand: every check again
  rm "$STATE_DIR/daily_date"; daily_checks
  grep -q 'TWO done' "$STATE_DIR/daily.txt"
  [[ $(cat "$DALERTS") != *skipped* ]]
}

@test "daily checks stopped again and again: given up after 3 runs, with an alert" {
  aborted_setup
  check_one() { kill -9 "$BASHPID"; }; check_three() { kill -9 "$BASHPID"; }
  for i in 1 2 3; do ( daily_checks ) || true; done
  daily_checks                                     # survives: no fourth try
  [[ $(alerts) == *"Script: the daily checks could not finish today – 3 runs were stopped during them (one three two)"* ]]
}
