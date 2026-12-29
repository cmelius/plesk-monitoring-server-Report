#!/usr/bin/env bats
# check_mail on anonymized Postfix/Courier/Dovecot logs (MAIL_LOG points to a fixture)

load helper

setup() { load_script; }

# the script runs without errexit; "|| true" keeps it off inside the check
mail_on() { MAIL_LOG="$FIX/mail/$1"; check_mail || true; }

@test "an hour of real traffic: counts and full mailbox" {
  mail_on hour.log
  run report
  [[ $output == *"4837 new lines"* ]]
  [[ $output == *"Delivered: 75 | deferred: 0 | bounced: 0"* ]]
  [[ $output == *"Mailbox full: info@d12.example – 29 delivery attempt(s) rejected"* ]]
  [[ $output == *"Spam filter: blocklist lookups answered (66 mail(s) scanned)"* ]]
  run alerts
  [[ $output == *"mailbox info@d12.example is full – 29 delivery attempt(s)"* ]]
}

@test "full mailbox: Plesk milter and Dovecot LMTP count, remote servers don't" {
  mail_on full.log
  run report
  [[ $output == *"Mailbox full: info@d12.example – 2 delivery"* ]]
  [[ $output == *"Mailbox full: user900@d901.example – 1 delivery"* ]]
  [[ $(grep -c '^Mailbox full:' <<<"$output") -eq 2 ]]
}

@test "device with an outdated password is named before the ban" {
  mail_on tablets.log
  run alerts
  [[ $output == *"170 failed logins of user16@d113.example from 198.18.0.11"* ]]
  [[ $output == *"logged in successfully from there: info@d113.example"* ]]
}

@test "failed logins from a known IP are kept for the fail2ban ban alert" {
  mail_on tablets.log
  grep -q '^198.18.0.11 user16@d113.example 170 [0-9]* [01]$' "$STATE_DIR/failed_from_known_ips"
}

@test "login names that don't exist are counted" {
  mail_on nouser.log
  run report
  [[ $output == *"Login names that don't exist: 8 (8 attempts)"* ]]
}

@test "refused blocklist lookups of the spam filter" {
  mail_on uribl.log
  run report
  [[ $output == *"blocklist lookups refused in 8 of 40 scanned mail(s) – URIBL_BLOCKED ×8"* ]]
  run alerts
  [[ $output == *"SpamAssassin's blocklist lookups are refused"* ]]
}

@test "delivery confirmations to other servers, local ones not counted" {
  mail_on dsn.log
  run report
  [[ $output == *"Delivery confirmations (DSN) sent to other servers: 1 (e.g. to mail.d903.example)"* ]]
  run alerts
  [[ $output == *"1 delivery confirmation(s) (DSN) sent to other servers"* ]]
}

@test "DSN alert can be switched off" {
  WARN_DSN=0
  mail_on dsn.log
  run alerts
  [[ $output != *"DSN"* ]]
}

@test "deferred: attempts and the distinct mails behind them, kept for the summary" {
  mail_on dsn.log
  run report
  [[ $output == *"d903.example               0 / 2 (1 mail) / 0"* ]]
  [ "$(cut -f2,3 "$STATE_DIR/deferred_mails")" = "$(printf 'd903.example\t51B2460193')" ]
}

@test "greylisting is no rejection for spam or a blocklist" {
  printf '%s\n' \
   'Nov 14 10:07:00 host postfix/smtp[1]: AB12345678: to=<info@d20.example>, relay=mail.d20.example[198.18.0.40]:25, delay=1, delays=0/0/0.5/0.1, dsn=4.2.0, status=deferred (host mail.d20.example[198.18.0.40] said: 450 4.2.0 <info@d20.example>: Recipient address rejected: Greylisted, see http://postgrey.schweikert.ch/help/d20.example.html (in reply to RCPT TO command))' \
   'Nov 14 10:08:00 host postfix/smtp[1]: CD12345678: to=<x@d21.example>, relay=mx.d21.example[198.18.0.41]:25, delay=1, delays=0/0/0.5/0.1, dsn=5.7.1, status=bounced (host mx.d21.example[198.18.0.41] said: 554 5.7.1 Service unavailable; Client host [203.0.113.10] blocked using zen.spamhaus.org (in reply to RCPT TO command))' \
   >"$BATS_TEST_TMPDIR/grey.log"
  MAIL_LOG="$BATS_TEST_TMPDIR/grey.log"; check_mail || true
  run report
  [[ $output == *"Rejections mentioning blocklist/reputation/spam/rate limit: 1 mail (queue IDs: CD12345678)"* ]]
  [[ $output != *Greylisted* ]]
  [[ $output == *"zen.spamhaus.org"* ]]
}

@test "rejections: who rejected and how to get the IP removed" {
  PUBIP=203.0.113.10
  mail_on rejections.log
  run report
  [[ $output == *"Rejections mentioning blocklist/reputation/spam/rate limit: 12"* ]]
  [[ $output == *"What to do, by who rejected (the IP is 203.0.113.10):"* ]]
  [[ $output == *"Trend Micro ERS (1×): look the IP up at https://servicecentral.trendmicro.com/en-us/ers/ip-lookup/?ip=203.0.113.10 "*"Dial-up User List"* ]]
  [[ $output == *"Spamhaus (1×): look the IP up at https://check.spamhaus.org/results?query=203.0.113.10 "* ]]
  [[ $output == *"Outlook.com/Hotmail (1×): request removal at https://sender.office.com"* ]]
  [[ $output == *"Microsoft 365 (1×): request removal at https://sender.office.com"* ]]
  [[ $output == *"GMX/WEB.DE/IONOS (1×)"* ]]
  [[ $output == *"T-Online (1×): write to the address named in the rejection"* ]]
  [[ $output == *"Cloudmark (Proofpoint) (1×): request a reset at https://csi.cloudmark.com/en/reset?ip=203.0.113.10 "* ]]
  [[ $output == *"Barracuda (1×)"*"removal-request"* ]]
  [[ $output == *"Gmail (1×): no removal form"* ]]
  [[ $output == *"Apple iCloud (1×)"* ]]
  [[ $output == *"SpamCop (1×): SpamCop takes no removal requests"* ]]
  # a rejection without a known name counts, but gets no hint line
  [ "$(grep -c '^    .*(1×): ' <<<"$output")" -eq 11 ]
  run alerts
  [[ $output == *"Mail: 12 mails rejected by remote servers"*"(rejected by: "*"Trend Micro ERS"*"what to do: see the report)"* ]]
}

@test "rejections without a known sender: the alert text stays as before" {
  printf '%s\n' 'Nov 17 10:01:00 host postfix/smtp[1]: AA00000001: to=<x@d37.example>, relay=mx.d37.example[198.18.1.1]:25, delay=1, delays=0/0/0.5/0.1, dsn=5.7.1, status=bounced (host mx.d37.example[198.18.1.1] said: 550 5.7.1 blocked by local policy (in reply to RCPT TO command))' >"$BATS_TEST_TMPDIR/r.log"
  WARN_BLOCKLIST=1
  MAIL_LOG="$BATS_TEST_TMPDIR/r.log"; check_mail || true
  run report
  [[ $output != *"What to do"* ]]
  run alerts
  [[ $output == *"– check the server IP and the examples" ]]
}

@test "rejection hints without a known or with a private server address: links without the IP" {
  PUBIP=10.0.0.5
  run rej_hint trendmicro
  [[ $output == *"/ers/ip-lookup/ – a listing"* ]]
  PUBIP=""
  run rej_hint spamhaus
  [[ $output == "look the IP up at https://check.spamhaus.org/ – it names"* ]]
  run rej_hint proofpoint
  [[ $output == *"https://www.proofpoint.com/us/ipcheck (IP,"* ]]
}

@test "rejection of a forwarded mail (SRS sender): counted apart, no alert" {
  printf '%s\n' \
   'Nov 19 15:28:30 host postfix/qmgr[1]: FW00000001: from=<SRS0=IPn8=JI=d40.example=chj+bncX@d41.example>, size=9000, nrcpt=1 (queue active)' \
   'Nov 19 15:28:39 host postfix/smtp[1]: FW00000001: to=<user@gmail.com>, relay=alt1.gmail-smtp-in.l.google.com[192.0.2.27]:25, delay=9, delays=0/0/0.5/0.1, dsn=4.7.28, status=deferred (host alt1.gmail-smtp-in.l.google.com[192.0.2.27] said: 421-4.7.28 Gmail has detected an unusual rate of mail originating from your DKIM 421-4.7.28 domain [d40.example 36]. (in reply to end of DATA command))' \
   'Nov 19 15:30:00 host postfix/qmgr[1]: CU00000001: from=<info@d41.example>, size=900, nrcpt=1 (queue active)' \
   'Nov 19 15:30:05 host postfix/smtp[1]: CU00000001: to=<x@d42.example>, relay=mx.d42.example[198.18.1.1]:25, delay=1, delays=0/0/0.5/0.1, dsn=5.7.1, status=bounced (host mx.d42.example[198.18.1.1] said: 554 5.7.1 Client host [203.0.113.10] blocked using zen.spamhaus.org (in reply to RCPT TO command))' \
   >"$BATS_TEST_TMPDIR/fw.log"
  WARN_BLOCKLIST=1
  MAIL_LOG="$BATS_TEST_TMPDIR/fw.log"; check_mail || true
  run report
  [[ $output == *"Rejections mentioning blocklist/reputation/spam/rate limit: 1 mail (queue IDs: CU00000001)"* ]]
  [[ $output == *"Rejections of forwarded mail: 1 mail (forwarding here, sender rewritten with SRS – not sent by a customer"* ]]
  [[ $output == *"  example (forwarded): Nov 19 15:28:39 gmail.com: host alt1.gmail-smtp-in"*"unusual rate"* ]]
  [[ $output != *"Gmail (1×)"* ]]
  run alerts
  [[ $output == *"Mail: 1 mail rejected by remote servers"*"Spamhaus"* ]]
  [[ $output != *Gmail* ]]
}

@test "only forwarded mail rejected: no rejection alert" {
  printf '%s\n' \
   'Nov 19 15:28:30 host postfix/qmgr[1]: FW00000002: from=<SRS0=ab12=JI=d40.example=x@d41.example>, size=9000, nrcpt=1 (queue active)' \
   'Nov 19 15:28:39 host postfix/smtp[1]: FW00000002: to=<user@gmail.com>, relay=alt1.gmail-smtp-in.l.google.com[192.0.2.27]:25, delay=9, delays=0/0/0.5/0.1, dsn=4.7.28, status=deferred (host alt1.gmail-smtp-in.l.google.com[192.0.2.27] said: 421-4.7.28 Gmail has detected this message exceeded its quota for sending messages with the same Message-ID. (in reply to end of DATA command))' \
   >"$BATS_TEST_TMPDIR/fw2.log"
  WARN_BLOCKLIST=1
  MAIL_LOG="$BATS_TEST_TMPDIR/fw2.log"; check_mail || true
  run report
  [[ $output == *"Rejections mentioning blocklist/reputation/spam/rate limit: 0"* ]]
  [[ $output == *"Rejections of forwarded mail: 1 mail"* ]]
  run alerts
  [[ $output != *"rejected by remote servers"* ]]
}

# forwarded mails rejected by Gmail: n mails, sender SRS0 with original domain d40.example
fwd_rejects() {
  local i n=$1 extra=${2:-}
  for ((i = 1; i <= n; i++)); do
    printf 'Nov 19 15:28:%02d host postfix/qmgr[1]: FX%08d: from=<SRS0=ab12=JI=D40.example=chj+bncX@d41.example>, size=9000, nrcpt=1 (queue active)\n' "$i" "$i"
    printf 'Nov 19 15:29:%02d host postfix/smtp[1]: FX%08d: to=<User@gmail.com>,%s relay=alt1.gmail-smtp-in.l.google.com[192.0.2.27]:25, delay=9, delays=0/0/0.5/0.1, dsn=4.7.28, status=deferred (host alt1.gmail-smtp-in.l.google.com[192.0.2.27] said: 421-4.7.28 Gmail has detected this message exceeded its quota for sending messages with the same Message-ID. (in reply to end of DATA command))\n' "$i" "$i" "$extra"
  done
}

@test "forwarded rejections: forwarding address from Plesk, original sender, no alert below WARN_FORWARD_REJECT" {
  fwd_rejects 3 >"$BATS_TEST_TMPDIR/fw3.log"
  plesk() { [[ $* == *mail_redir* ]] && printf 'user@gmail.com\tmobil@d41.example\n'; return 0; }
  WARN_FORWARD_REJECT=10
  MAIL_LOG="$BATS_TEST_TMPDIR/fw3.log"; check_mail || true
  run report
  [[ $output == *"Rejections of forwarded mail: 3 mails (forwarding here, sender rewritten with SRS – not sent by a customer, but forwarded spam still counts against this server's IP"* ]]
  [[ $output == *"  mobil@d41.example → user@gmail.com: 3 mails rejected (queue IDs: FX00000001, FX00000002, FX00000003) (original sender: d40.example)"* ]]
  run alerts
  [[ $output != *"forwarded mails rejected"* ]]
}

@test "forwarded rejections: alert from WARN_FORWARD_REJECT on, forwarding address from orig_to" {
  fwd_rejects 4 ' orig_to=<Mobil@d41.example>,' >"$BATS_TEST_TMPDIR/fw4.log"
  plesk() { echo "plesk must not be asked" >&2; return 1; }
  WARN_FORWARD_REJECT=4
  MAIL_LOG="$BATS_TEST_TMPDIR/fw4.log"; check_mail || true
  run report
  [[ $output == *"  mobil@d41.example → user@gmail.com: 4 mails rejected (queue IDs: "*") (original sender: d40.example)"* ]]
  run alerts
  [[ $output == *"Mail: 4 forwarded mails rejected by other providers (mobil@d41.example → user@gmail.com ×4 (original sender: d40.example)) – forwarded spam counts against this server's IP"*"--only forwarding"* ]]
  [[ $output != *"rejected by remote servers"* ]]
}

@test "forwarded rejections: WARN_FORWARD_REJECT=0 never alerts; unknown forwarding address said so" {
  fwd_rejects 12 >"$BATS_TEST_TMPDIR/fw12.log"
  plesk() { return 0; }
  WARN_FORWARD_REJECT=0
  MAIL_LOG="$BATS_TEST_TMPDIR/fw12.log"; check_mail || true
  run report
  [[ $output == *"  forwarding address unknown → user@gmail.com: 12 mails rejected (queue IDs: "*") (original sender: d40.example)"* ]]
  run alerts
  [[ $output != *"forwarded mails rejected"* ]]
}

@test "forwarded rejections: one mail retried 16 times is 1 mail in 16 attempts, no alert" {
  local i
  for ((i = 1; i <= 16; i++)); do
    printf 'Nov 19 %02d:00:00 host postfix/qmgr[1]: FY00000001: from=<SRS0=ab12=JI=d40.example=x@d41.example>, size=9000, nrcpt=1 (queue active)\n' "$i"
    printf 'Nov 19 %02d:00:09 host postfix/smtp[1]: FY00000001: to=<user@gmail.com>, orig_to=<mobil@d41.example>, relay=alt1.gmail-smtp-in.l.google.com[192.0.2.27]:25, delay=9, delays=0/0/0.5/0.1, dsn=4.7.28, status=deferred (host alt1.gmail-smtp-in.l.google.com[192.0.2.27] said: 421-4.7.28 Gmail has detected an unusual rate of mail. (in reply to end of DATA command))\n' "$i"
  done >"$BATS_TEST_TMPDIR/fw16.log"
  WARN_FORWARD_REJECT=10
  MAIL_LOG="$BATS_TEST_TMPDIR/fw16.log"; check_mail || true
  run report
  [[ $output == *"Rejections of forwarded mail: 1 mail (16 attempts) (forwarding here"* ]]
  [[ $output == *"  mobil@d41.example → user@gmail.com: 1 mail rejected (16 attempts; queue IDs: FY00000001) (original sender: d40.example)"* ]]
  run alerts
  [[ $output != *"forwarded mail"* ]]
}

@test "mails_attempts: wording, attempts only when more, queue IDs capped at 20" {
  [ "$(mails_attempts 0 0)" = 0 ]
  [ "$(mails_attempts 1 1)" = "1 mail" ]
  [ "$(mails_attempts 2 5 "" rejected)" = "2 mails rejected (5 attempts)" ]
  [ "$(mails_attempts 1 3 "Q1")" = "1 mail (3 attempts; queue IDs: Q1)" ]
  run mails_attempts 22 22 "$(printf 'Q%d ' {1..22})"
  [[ $output == *"queue IDs: Q1, Q2, "*", Q20 +2 more)" ]]
}

# --- MAIL_TRUSTED_LOGINS: a known mailbox/IP pair outside ALLOWED_COUNTRIES raises no country alert
trusted_setup() {
  GEO_OK=1; ALLOWED_COUNTRIES="DE"; GEO_TRUSTED_ORGS=""
  GEO_CACHE[198.51.100.20]="FR|OVH SAS"; GEO_CACHE[198.51.100.30]="FR|OVH SAS"
  STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$STATE_DIR"; echo "app@d1.example DE 1" >"$STATE_DIR/known_imap_countries"
  {
    echo "Nov 21 10:00:01 host postfix/smtpd[1]: AB00000001: client=unknown[198.51.100.20], sasl_method=LOGIN, sasl_username=app@d1.example"
    echo "Nov 21 10:00:02 host courier-imapd[2]: LOGIN, user=app@d1.example, ip=[::ffff:198.51.100.20], port=[1], protocol=IMAP"
    echo "Nov 21 10:00:03 host postfix/smtpd[1]: AB00000002: client=unknown[198.51.100.30], sasl_method=LOGIN, sasl_username=app@d1.example"
    echo "Nov 21 10:00:04 host postfix/smtpd[1]: AB00000003: client=unknown[198.51.100.20], sasl_method=LOGIN, sasl_username=other@d1.example"
  } >"$BATS_TEST_TMPDIR/trusted.log"
  MAIL_LOG="$BATS_TEST_TMPDIR/trusted.log"
}

@test "MAIL_TRUSTED_LOGINS: the trusted pair raises nothing, the same mailbox from another IP and another mailbox from that IP do" {
  trusted_setup
  MAIL_TRUSTED_LOGINS="APP@d1.example=198.51.100.20"
  check_mail || true
  run alerts
  [[ $output == *"Mail: mailbox app@d1.example submitted 1 mails after logins from outside DE: 198.51.100.30 (FR, OVH SAS"* ]]
  [[ $output != *"198.51.100.30 (FR, OVH SAS [datacenter]) 198.51.100.20"* && $output != *"app@d1.example submitted 2"* ]]
  [[ $output == *"Mail: mailbox other@d1.example submitted 1 mails after logins from outside DE: 198.51.100.20"* ]]
  [[ $output != *"app@d1.example logged in via IMAP/POP3 from a new country"* ]]
  run report
  [[ $output == *"198.51.100.20 (FR, OVH SAS [datacenter]) ×1 [trusted]"* ]]
  [[ $output == *"app@d1.example  from 198.51.100.20 (FR, OVH SAS [datacenter])  – trusted (MAIL_TRUSTED_LOGINS)"* ]]
}

@test "MAIL_TRUSTED_LOGINS: a network with /bits; without the setting both alerts come" {
  trusted_setup
  MAIL_TRUSTED_LOGINS="app@d1.example=198.51.100.0/24"
  check_mail || true
  run alerts
  [[ $output != *"mailbox app@d1.example"* ]]
  ALERTS=(); : >"$BODY"; MAIL_TRUSTED_LOGINS=""
  echo "app@d1.example DE 1" >"$STATE_DIR/known_imap_countries"
  check_mail || true
  run alerts
  [[ $output == *"Mail: mailbox app@d1.example submitted 2 mails after logins from outside DE"* ]]
  [[ $output == *"Mail: mailbox app@d1.example logged in via IMAP/POP3 from a new country outside DE: 198.51.100.20"* ]]
}

@test "MAIL_TRUSTED_LOGINS: malformed entries are ignored" {
  run mail_trusted app@d1.example 198.51.100.20
  [ "$status" -ne 0 ]
  MAIL_TRUSTED_LOGINS="198.51.100.20 app@d1.example=nonsense app@d1.example=198.51.100.20"
  mail_trusted app@d1.example 198.51.100.20
  ! mail_trusted app@d1.example 198.51.100.21
}

# --- failed SPF check at the receiver, and a forwarded mail with an empty sender (Plesk)
spf_reply='550-5.7.27 Your email has been blocked because the sender is unauthenticated. 550-5.7.27 Gmail requires all senders to authenticate with either SPF or DKIM. 550-5.7.27  Authentication results: 550-5.7.27  SPF [example.de] with ip: [192.0.2.10] = did not pass 550-5.7.27  For instructions, see the help page. a1-2.3 - gsmtp (in reply to end of DATA command)'
spf_bounce() {   # spf_bounce QUEUE-ID [REPLY]
  printf '%s\n' "Dec 29 03:12:09 host postfix/smtp[5]: $1: to=<user@gmail.com>, relay=gmail-smtp-in.l.google.com[192.0.2.26]:25, delay=1.2, delays=0.1/0/0.5/0.6, dsn=5.7.27, status=bounced (host gmail-smtp-in.l.google.com[192.0.2.26] said: ${2:-$spf_reply})"
}
mail_lines() { cat >"$BATS_TEST_TMPDIR/m.log"; MAIL_LOG="$BATS_TEST_TMPDIR/m.log"; WARN_BLOCKLIST=1; check_mail || true; }
null_forward() {   # the lines Plesk logs when it forwards a mail with an empty sender; $1 = uid
  printf '%s\n' \
    'Dec 29 03:12:05 host psa-pc-remote[1]: AAAA111111: from=<> to=<mobil@example.de>' \
    'Dec 29 03:12:06 host spamd[2]: spamd: clean message (4.5/5.0) for mobil@example.de:30 in 0.9 seconds, 5120 bytes.' \
    "Dec 29 03:12:07 host plesk-sendmail[3]: S123: py-limit-out: stderr: INFO:__main__:Envelope sender was changed from 'MAILER-DAEMON' to 'MAILER-DAEMON@example.de'" \
    "Dec 29 03:12:07 host postfix/pickup[4]: BBBB222222: uid=${1:-30} from=<MAILER-DAEMON@example.de>"
}

@test "SPF check failed at Gmail: the domain is named, with its own hint instead of the reputation hint" {
  mail_lines < <(spf_bounce CCCC333333)
  run report
  [[ $output == *"  example: Dec 29 03:12:09 gmail.com (SPF check of example.de failed): host gmail-smtp-in"* ]]
  [[ $output == *"    Gmail (SPF check of example.de) (1×): Check the SPF record of example.de includes this server's IP; if it does and this happened once, it was most likely a temporary DNS error at the receiver – only act if it repeats."* ]]
  [[ $output != *"no removal form"* ]]
  [[ $output != *"forwarded bounce/spam"* ]]
  [[ $output != *"DKIM did not pass either"* ]]
  run alerts
  [[ $output == *"Mail: 1 mail rejected by remote servers"*"(rejected by: Gmail (SPF check of example.de) – what to do: see the report)"* ]]
}

@test "SPF check failed: recognized without the word blocked, with DKIM, and without a usable domain" {
  mail_lines < <(spf_bounce CCCC000001 '550-5.7.27 Authentication results: 550-5.7.27  SPF [one.example] with ip: [192.0.2.10] = did not pass - gsmtp'
    spf_bounce CCCC000002 '550-5.7.26 DKIM = did not pass 550-5.7.26 SPF [two.example] with ip: [192.0.2.10] = did not pass - gsmtp'
    spf_bounce CCCC000003 '550-5.7.27 SPF [$(id)] with ip: [192.0.2.10] = did not pass - gsmtp')
  run report
  [[ $output == *"mentioning blocklist/reputation/spam/rate limit: 3 mails"* ]]
  [[ $output == *"Gmail (SPF check of one.example) (1×): Check the SPF record of one.example"* ]]
  [[ $output == *"Gmail (SPF check of two.example) (1×): "*"only act if it repeats. DKIM did not pass either"* ]]
  [[ $output == *"Gmail (SPF check) (1×): Check the SPF record of the sender domain includes"* ]]
}

@test "5.7.27 without SPF (RFC 7505: the sender domain takes no mail) is no SPF rejection" {
  mail_lines < <(spf_bounce CCCC000004 '550 5.7.27 Sender address has null MX' | sed 's/gmail-smtp-in.l.google.com/mx.example.net/g')
  run report
  [[ $output == *"mentioning blocklist/reputation/spam/rate limit: 0"* ]]
  [[ $output != *"SPF check"* ]]
}

@test "forwarded mail with an empty sender: marked as forwarded bounce/spam, without the address" {
  mail_lines < <(null_forward; spf_bounce BBBB222222)
  run report
  [[ $output == *"gmail.com (SPF check of example.de failed; forwarded bounce/spam): host"* ]]
  [[ $output == *"  forwarded bounce/spam: 1 of these mails had an empty sender"*"should act before the mail is forwarded"* ]]
  [[ $output == *"mentioning blocklist/reputation/spam/rate limit: 1 mail"* ]]
  [[ $output != *"mobil@example.de"* ]]
  [[ $output != *"user@gmail.com"* ]]
}

@test "the same sender from a website's script is no forwarded mail" {
  mail_lines < <(null_forward 10001; spf_bounce BBBB222222)
  run report
  [[ $output == *"SPF check of example.de failed): host"* ]]
  [[ $output != *"forwarded bounce/spam"* ]]
}

@test "SPF check failed for a mail forwarded with SRS: hint below the forwarded mails" {
  mail_lines < <(echo 'Dec 29 03:12:08 host postfix/qmgr[1]: DDDD444444: from=<SRS0=ab12=JI=orig.example=x@example.de>, size=9000, nrcpt=1 (queue active)'
    spf_bounce DDDD444444)
  run report
  [[ $output == *"  example (forwarded): Dec 29 03:12:09 gmail.com (SPF check of example.de failed): host"* ]]
  [[ $output == *"  SPF check of example.de failed (1×): Check the SPF record of example.de"* ]]
  [ -z "$(alerts | grep 'rejected by remote')" ]
}
