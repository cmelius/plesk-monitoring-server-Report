#!/usr/bin/env bats
# Log lines are written by attackers (login names, mail addresses, URLs, user agents).
# Whatever they contain must stay text: no command runs, no terminal control sequence
# reaches the report, no field shifts into a number the shell computes with.

load helper

setup() {
  load_script
  cd "$BATS_TEST_TMPDIR"
  E=$'\e'; TAB=$'\t'
  # payloads: command substitution, backticks, bash arithmetic with array subscript
  P1='$(touch pwned1)'; P2='`touch pwned2`'; P3='x[$(touch pwned3)]'
  {
    for i in 1 2 3 4 5; do
      echo "Nov 12 10:00:0$i host courier-pop3s[1]: LOGIN FAILED, user=$P1$TAB$P3@d1.example, ip=[::ffff:198.18.0.5]"
      echo "Nov 12 10:00:0$i host courier-imapd[1]: LOGIN, user=$P3@d1.example, ip=[::ffff:198.18.0.5], port=[1]"
      echo "Nov 12 10:00:0$i host postfix/cleanup[1]: A$i: milter-reject: END-OF-MESSAGE from unknown[198.18.0.6]: 4.2.2 Mailbox full; from=<$P2@d2.example> to=<$P3$TAB$P1@d1.example> proto=ESMTP helo=<x>"
      echo "Nov 12 10:00:0$i host postfix/smtpd[1]: B$i: client=unknown[198.18.0.7], sasl_method=LOGIN, sasl_username=$P3$TAB${E}]0;owned$E\\"
      echo "Nov 12 10:00:0$i host authpsa[1]: No such user '$P1$E[2J$P3' in mail authorization database"
    done
  } >mail.log
  {
    echo "Nov 12 10:00:01 host sshd[1]: Invalid user $P1$TAB$P3 from 198.18.0.8 port 1"
    echo "Nov 12 10:00:02 host sshd[1]: Accepted password for $P3$E[31m from 198.18.0.9 port 1 ssh2"
  } >auth.log
  mkdir -p web/d1.example/logs
  for i in 1 2 3; do
    echo "198.18.0.10 - - [12/Nov/2026:10:00:0$i +0000] \"POST /wp-login.php?$P1 HTTP/1.1\" 200 1 \"-\" \"$P3$E[2J$TAB$P2\""
  done >web/d1.example/logs/access_ssl_log
  echo "[Thu Nov 12 10:00:00 2026] [php:error] PHP Fatal error: $P1$E[2J$P3" >web/d1.example/logs/error_log
  echo "[2026-11-12 10:00:00.000] 1:1 ERR [panel] Failed login attempt with username '$P3$E[2J$TAB$P1' from 198.18.0.11" >panel.log
}

@test "hostile log lines run nothing and leave no control characters in the report" {
  MAIL_LOG=$PWD/mail.log; AUTH_LOG=$PWD/auth.log; PLESK_PANEL_LOG=/nonexistent
  VHOST_LOGS=$PWD/web; PLESK_ERROR_LOG=$PWD/panel.log
  REPORT=$PWD/report.txt; HOST=host; NOW=now; GEO_NOTE=""
  { check_mail || true; check_logins || true; check_web || true; check_panel || true
    # second run: the logins of the first are in the state files now
    : >"$BODY"; check_mail || true; check_logins || true; } 2>errors
  run grep -E 'syntax error|bad substitution|command not found' errors
  [ -z "$output" ]                                              # no payload reached the shell's arithmetic
  write_report
  run bash -c 'ls pwned* 2>/dev/null'
  [ -z "$output" ]                                              # nothing was executed
  run bash -c "LC_ALL=C grep -c \$'[\\x01-\\x08\\x0b-\\x1f\\x7f]' report.txt"
  [ "$output" = 0 ]                                             # no ESC, no stray control chars
  grep -q 'touch pwned' report.txt                              # the payloads are reported as text
}

@test "hostile values in SPF rejections and forwarded mails run nothing" {
  WARN_BLOCKLIST=1
  { for d in "$P1" "$P2" "$P3" "x.example] $P1 [y" "$P1$TAB$P3.example" "a.example$E[2J"; do
      i=$(( ${i:-0} + 1 ))
      echo "Nov 12 10:00:0$i host postfix/pickup[1]: C$i: uid=30 from=<MAILER-DAEMON@$d>"
      echo "Nov 12 10:00:0$i host postfix/pickup[1]: D$i: uid=$P3 from=<MAILER-DAEMON@$d>"
      for q in "C$i" "D$i"; do
        echo "Nov 12 10:00:0$i host postfix/smtp[1]: $q: to=<$P3@gmail.com>, relay=x[192.0.2.26]:25, dsn=5.7.27, status=bounced (host x[192.0.2.26] said: 550-5.7.27 DKIM = did not pass SPF [$d] with ip: [192.0.2.10] = did not pass - gsmtp)"
      done
      echo "Nov 12 10:00:0$i host postfix/qmgr[1]: E$i: from=<SRS0=ab12=JI=$d=x@d1.example>, size=1, nrcpt=1 (queue active)"
      echo "Nov 12 10:00:0$i host postfix/smtp[1]: E$i: to=<$P1@gmail.com>, relay=x[192.0.2.26]:25, dsn=5.7.27, status=bounced (host x[192.0.2.26] said: 550-5.7.27 SPF [$d] with ip: [192.0.2.10] = did not pass - gsmtp)"
    done; } >spf.log
  { MAIL_LOG=$PWD/spf.log; check_mail || true; } 2>errors
  run cat errors; [[ $output != *"syntax error"* && $output != *"bad substitution"* && $output != *"command not found"* ]]
  run bash -c 'ls pwned* 2>/dev/null'
  [ -z "$output" ]
  # a domain that is none never gets into the hints or the alert
  run grep -E 'SPF check' "$BODY"
  [[ $output == *"SPF check failed"* ]]
  ! grep -oE 'SPF check of [^ ]+' "$BODY" | grep -vE '^SPF check of [a-z0-9.-]+\)?$'
  ! alerts | grep -q 'touch pwned'
}

# Bash before 5.2 expands an array key inside (( )) a second time: arr[$key] runs a $(command) in
# the key. ${arr[$key]} is safe. The tests of CI may run with a newer Bash, so look at the code too.
@test "no array key from a variable directly inside (( ))" {
  local re='\(\([^)#]*(^|[^{A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\["?\$'
  grep -qE "$re" <<<'n=$(( n + NOU[$who] ))'          # the pattern finds the mistake …
  ! grep -qE "$re" <<<'n=$(( n + ${NOU[$who]} ))'     # … and accepts the fix
  run grep -nE "$re" "$BATS_TEST_DIRNAME/../plesk-server-report.sh"
  [ -z "$output" ]
}

@test "array keys with a command stay text: assignment, reading, unset, sum" {
  local -A a=(); local k n=0
  for k in "$P1" "$P2" "$P3"; do a[$k]=1; done
  for k in "${!a[@]}"; do n=$(( n + ${a[$k]:-0} )); a[$k]=$(( ${a[$k]:-0} + 1 )); unset 'a[$k]'; done
  [ "$n" -eq 3 ]
  run bash -c 'ls pwned* 2>/dev/null'
  [ -z "$output" ]
}

@test "hostile names in a certificate run nothing" {
  local W='$(touch pwned)`touch pwned`;touch pwned;a[$(touch pwned)]'
  cert_covers example.com "DNS:$W, DNS:*, DNS:'\"\\, DNS:/etc/*" || true
  cert_covers "$W" "DNS:$W, DNS:example.com" || true
  [ ! -e pwned ]
}
@test "hostile domain names in the mail address check run nothing" {
  local W='$(touch pwned)`touch pwned`;touch pwned;a[$(touch pwned)]'
  MAILNAMES_DIR=$PWD; MAIL_ADDR_KNOWN=1; MAIL_ADDR_DOMS="$W"
  no_mail_addr "$W" 0 || true; no_mail_addr "-e x" 0 || true; no_mail_addr 'x[$(touch pwned)]' 0 || true
  [ ! -e pwned ]
}
@test "hostile process names of listening ports run nothing, also during a shutdown" {
  local W='$(touch pwned)`touch pwned`;touch pwned;a[$(touch pwned)]'
  persist_keys(){ :; }; persist_access(){ :; }; persist_cron(){ :; }; persist_procs(){ echo 1 >"$TMPD/procs_readable"; }; persist_addrs(){ :; }
  PERSISTENCE_IGNORE=""; UPTIME_FILE=$PWD/up; echo "99999.0 1" >up; systemctl(){ cat sys; }; echo running >sys
  ss(){ cat ssout; }
  printf 'State\nLISTEN 0 1 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\nLISTEN 0 1 0.0.0.0:81 0.0.0.0:* users:(("%s",pid=1,fd=3))\n' "$W" >ssout
  check_persistence
  printf 'State\nLISTEN 0 1 0.0.0.0:22 0.0.0.0:* users:(("%s%%n%%s",pid=1,fd=3))\nLISTEN 0 1 0.0.0.0:x[$(touch,pwned)] 0.0.0.0:* users:(("%s",pid=1,fd=3))\n' "$W" "$W" >ssout
  echo stopping >sys; check_persistence
  grep -qF '$(touch pwned)' "$BODY"          # the value arrived – as text
  echo running >sys; check_persistence
  [ ! -e pwned ]
}
@test "hostile content in the state file and /proc values runs nothing" {
  local W='$(touch pwned)`touch pwned`;touch pwned;a[$(touch pwned)]'
  rebooted_since "$W" || true; unfinished_report "$W" >/dev/null
  echo "$W 1" >up; UPTIME_FILE=$PWD/up; booting_or_stopping || true
  printf 'btime %s\n' "$W" >st; STAT_FILE=$PWD/st; rebooted_since 5 || true
  [ ! -e pwned ]
}
