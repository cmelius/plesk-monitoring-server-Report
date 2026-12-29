#!/usr/bin/env bats
# write_summary from the hourly reports of a real server (anonymized): 21 reports, of which 19
# are within the 24 hours before the newest (one of the others exactly 24 hours before). The
# reports were written by 1.11.0 and converted to the theme layout of 1.21.0 (sections moved, not
# changed). summary-real.txt is the summary the server wrote (anonymized, layout of 1.11.0);
# summary-expected.txt is what this version writes from the same reports.

load helper

setup() {
  load_script
  OUT_DIR="$BATS_TEST_TMPDIR/out"; mkdir -p "$OUT_DIR"; cp "$FIX"/summary/reports/report-*.txt "$OUT_DIR/"
  # file times as on the server, relative to now: the newest report is from just now
  local now newest f b t
  now=$(date +%s); newest=$(date -u -d '2026-11-13 06:05' +%s)
  for f in "$OUT_DIR"/report-*.txt; do
    b=${f##*/report-}; b=${b%.txt}
    t=$(date -u -d "${b:0:4}-${b:4:2}-${b:6:2} ${b:9:2}:${b:11:2}" +%s)
    touch -d "@$(( now - (newest - t) ))" "$f"
  done
  HOST=host.example.com; SUMMARY_HOURS=24
  write_summary "$BATS_TEST_TMPDIR/summary.txt" || true
}

section() { sed -n "/^== $1/,/^\$/p" "$2"; }

@test "runs and alerts are the same as in the summary the server wrote" {
  [ "$(section RUNS "$BATS_TEST_TMPDIR/summary.txt")" = "$(section RUNS "$FIX/summary/summary-real.txt")" ]
  # the same alert lines – now grouped by theme, so in another order
  alines() { section ALERTS "$1" | grep '^  ' | sort; }
  [ "$(alines "$BATS_TEST_TMPDIR/summary.txt")" = "$(alines "$FIX/summary/summary-real.txt")" ]
}

@test "only the reports of the last 24 hours" {
  run head -1 "$BATS_TEST_TMPDIR/summary.txt"
  [[ $output == *"last 24 h: 19 report(s), 2026-11-12 07:00 UTC to 2026-11-13 06:05 UTC"* ]]
}

@test "the whole summary is unchanged (update summary-expected.txt on purpose)" {
  run diff <(tail -n +2 "$BATS_TEST_TMPDIR/summary.txt") "$FIX/summary/summary-expected.txt"
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "deferred mails of the day from the state file: a mail retried in many runs counts once" {
  now=$(date +%s)
  printf '%s\td123.example\tAAA111\n%s\td123.example\tAAA111\n%s\td123.example\tBBB222\n%s\td123.example\tOLD000\n' \
    $((now - 7200)) $((now - 3600)) $((now - 60)) $((now - 90000)) >"$STATE_DIR/deferred_mails"
  write_summary "$BATS_TEST_TMPDIR/summary2.txt" || true
  run grep -E '^  d123.example ' "$BATS_TEST_TMPDIR/summary2.txt"
  [[ $output =~ /\ [0-9]+\ \(2\ mails\)\ / ]]
}

@test "rejections of forwarded mail (reports before 1.23.0): summed over the runs, with examples" {
  local a b
  a=$(ls "$OUT_DIR"/report-*.txt | tail -1); b=$(ls "$OUT_DIR"/report-*.txt | tail -2 | head -1)
  for f in "$a" "$b"; do
    sed -i '/^Rejections mentioning/a Rejections of forwarded mail: 2 (forwarding here, sender rewritten with SRS – not sent by a customer, but forwarded spam still counts against this server IP)\n  mobil@example.com → user@gmail.com: 2 rejected (original sender: spam.example)\n  example (forwarded): Nov 19 15:28:39 gmail.com: host alt1.gmail-smtp-in.l.google.com[192.0.2.27] said: 421-4.7.28 unusual rate' "$f"
  done
  write_summary "$BATS_TEST_TMPDIR/summary3.txt" || true
  run cat "$BATS_TEST_TMPDIR/summary3.txt"
  [[ $output == *"Rejections of forwarded mail: 4 mails (forwarding here, sender rewritten with SRS – not sent by a customer, but forwarded spam still counts against this server's IP)"* ]]
  [[ $output == *"  mobil@example.com → user@gmail.com: 4 mails rejected (original sender: spam.example)"* ]]
  [[ $output == *"  example, forwarded (2026-11-13 "*"): Nov 19 15:28:39 gmail.com: "*"unusual rate"* ]]
  [[ $output == *"Rejections mentioning blocklist/reputation/spam/rate limit: 1"* ]]
}

@test "rejections (1.23.0): a mail retried over several runs counts once, the attempts are summed" {
  local a b
  a=$(ls "$OUT_DIR"/report-*.txt | tail -1); b=$(ls "$OUT_DIR"/report-*.txt | tail -2 | head -1)
  sed -i 's/^Rejections mentioning.*/Rejections mentioning blocklist\/reputation\/spam\/rate limit: 1 mail (6 attempts; queue IDs: AA01)/' "$a"
  sed -i 's/^Rejections mentioning.*/Rejections mentioning blocklist\/reputation\/spam\/rate limit: 2 mails (10 attempts; queue IDs: AA01, BB02)/' "$b"
  for f in "$a" "$b"; do
    sed -i '/^Rejections mentioning/a Rejections of forwarded mail: 1 mail (8 attempts) (forwarding here, sender rewritten with SRS – not sent by a customer, but forwarded spam still counts against this server IP)\n  mobil@example.com → user@gmail.com: 1 mail rejected (8 attempts; queue IDs: FY01) (original sender: spam.example)' "$f"
  done
  write_summary "$BATS_TEST_TMPDIR/summary4.txt" || true
  run cat "$BATS_TEST_TMPDIR/summary4.txt"
  [[ $output == *"Rejections mentioning blocklist/reputation/spam/rate limit: "*" mails ("*" attempts)"* ]]
  [[ $output == *"Rejections of forwarded mail: 1 mail (16 attempts) (forwarding here"* ]]
  [[ $output == *"  mobil@example.com → user@gmail.com: 1 mail rejected (16 attempts) (original sender: spam.example)"* ]]
}

@test "CPU per user with its web space (1.23.0): the whole name is the key" {
  sed -i 's/^     3\.3 %  root$/    50.5 %  sweet-energy_x1 (example.com +1 more)\n     3.3 %  root/' "$OUT_DIR/report-20261113-0405.txt"
  write_summary "$BATS_TEST_TMPDIR/summary2.txt" || true
  run grep -F "50.5 %  sweet-energy_x1 (example.com +1 more) (2026-11-13 04:05 UTC)" "$BATS_TEST_TMPDIR/summary2.txt"
  [ "$status" -eq 0 ]
}

@test "mail logins from datacenters and login names that don't exist: summed over the runs, hostile names stay text" {
  local f p='$(touch pwned)@d1.example' i=0
  cd "$BATS_TEST_TMPDIR"; rm -f "$OUT_DIR"/report-*.txt
  for f in 0100 0300; do
    i=$(( i + 1 ))
    printf '%s\n' "Server report host – 2026-11-13 ${f:0:2}:${f:2:2} UTC – plesk-server-report v1.24.0" 'STATUS: OK' '' \
      '== MAIL: senders & logins ==' 'Mail logins from datacenters inside ALLOWED_COUNTRIES (info: x):' \
      "       $i  $p  from 192.0.2.120 (DE, Example Cloud Ltd [datacenter])  – IMAP/POP3" '' \
      '== MAIL: failed logins ==' 'Failed mail logins: SMTP 1 | IMAP/POP3 0 – top IPs:' \
      "  Login names that don't exist: $(( i * 10 )) ($(( i * 15 )) attempts) – guessed by attackers" >"$OUT_DIR/report-20261113-$f.txt"
  done
  write_summary "$BATS_TEST_TMPDIR/s.txt" || true
  run cat "$BATS_TEST_TMPDIR/s.txt"
  [[ $output == *"       3  $p  from 192.0.2.120 (DE, Example Cloud Ltd [datacenter])  – IMAP/POP3"* ]]
  [[ $output == *"Login names that don't exist: 45 attempts in total, most names in one run: 20 (2026-11-13 03:00 UTC)"* ]]
  [ ! -e pwned ]
}
