#!/usr/bin/env bats
# cert_covers, check_certificates and check_https: is the certificate valid for the domain itself?

load helper

info() { printf 'notAfter=%s\nissuer=C = US, O = Let'"'"'s Encrypt, CN = R12\nX509v3 Subject Alternative Name: \n    %s\n' "$(LC_ALL=C date -u -d '+80 days' '+%b %e %T %Y GMT')" "$1"; }

setup() {
  load_script
  HOST=host.example.net; CONF=/nonexistent
  site_domains() { printf '%s\n' site.example moved.example; }
  cert_scan() { :; }
  CERT_INFO=([site.example]="$(info 'DNS:site.example, DNS:webmail.site.example, DNS:www.site.example')"
             [moved.example]="$(info 'DNS:webmail.moved.example')")
  DIGQ() { [[ $2 == site.example ]] && echo "$PUBIP" || echo 198.51.100.7; }
  https_head() { if [[ $1 == https:* ]]; then printf 'HTTP/2 200\nStrict-Transport-Security: max-age=1\n'; else printf 'HTTP/1.1 301\nLocation: https://%s/\n' "$2"; fi; }
}

@test "names: the domain itself or a wildcard, not a part of another name" {
  cert_covers example.com 'DNS:www.example.com, DNS:Example.com'
  cert_covers shop.example.com 'DNS:*.example.com, DNS:example.com'
  run cert_covers example.com 'DNS:webmail.example.com'; [ "$status" -ne 0 ]
  run cert_covers example.com 'DNS:example.com.example.net, DNS:my-example.com'; [ "$status" -ne 0 ]
  run cert_covers example.com 'DNS:*.example.com'; [ "$status" -ne 0 ]
  run cert_covers example.com 'DNS:*.company.example'; [ "$status" -ne 0 ]
  run cert_covers a.shop.example.com 'DNS:*.example.com'; [ "$status" -ne 0 ]
  run cert_covers example.com ''; [ "$status" -ne 0 ]
  cd "$BATS_TEST_TMPDIR"; run cert_covers example.com 'DNS:$(touch pwned), DNS:x[$(touch pwned)]'; [ "$status" -ne 0 ]; [ ! -e pwned ]
}

@test "website moved away, certificate only for webmail: no matching certificate, not counted for HTTPS" {
  run check_certificates
  [[ $output == *"no matching certificate (e.g. no SSL, mail-only, redirect): moved.example" ]]
  run check_https
  [[ $output == *"1 domain(s) checked, all send HSTS and redirect http to https"* ]]
  [[ $output != *"point elsewhere and were skipped"* ]]
}

@test "a certificate for the domain, which points elsewhere: still skipped with a note" {
  CERT_INFO[moved.example]="$(info 'DNS:moved.example')"
  run check_https
  [[ $output == *"1 domain(s) with a certificate point elsewhere and were skipped"* ]]
}

# aliases: DIGQ says where they point, openssl which names the certificate has
aliases() {
  plesk() { case $* in *"FROM domain_aliases a"*"a.web = 'true' AND a.status = 0"*) cat "$BATS_TEST_TMPDIR/aliases" ;; esac; }
  DIGQ() { [[ $2 == away.example ]] && echo 198.51.100.7 || echo "$PUBIP"; }
  timeout() { shift; "$@"; }
  openssl() { if [[ $1 == s_client ]]; then echo "$5"; else local n; read -r n; case $n in
    good.example) info 'DNS:site.example, DNS:good.example' ;; silent.example) : ;; *) info 'DNS:site.example' ;; esac; fi; }
}

@test "aliases: missing in the certificate, no answer; one pointing elsewhere is left out" {
  aliases; printf '%s\tsite.example\n' good.example bad.example silent.example away.example >"$BATS_TEST_TMPDIR/aliases"
  run check_certificates
  [[ $output == *"visitors get a browser warning on https: bad.example (alias of site.example)"$'\n'* ]]
  [[ $output == *"alias without an answer on https: silent.example (alias of site.example)"* ]]
  [[ $output != *away.example* && $output != *good.example* ]]
  [ ! -s "$DALERTS" ]
}

@test "aliases: all covered; no alias, or no Plesk: no line" {
  aliases; printf 'good.example\tsite.example\n' >"$BATS_TEST_TMPDIR/aliases"
  run check_certificates
  [[ $output == *"1 domain alias(es) pointing here, all covered by a certificate"* ]]
  : >"$BATS_TEST_TMPDIR/aliases"
  run check_certificates
  [[ $output != *alias* ]]
  unset -f plesk
  run check_certificates
  [[ $output != *alias* ]]
}

@test "aliases: hostile names reach neither dig nor openssl and run nothing" {
  aliases; cd "$BATS_TEST_TMPDIR"
  DIGQ() { echo "$2" >>asked; echo "$PUBIP"; }
  printf '%s\tsite.example\n' '@198.51.100.9' '-f/etc/passwd' '+short' '$(touch pwned)' 'a[$(touch pwned)]' '*' >aliases
  run check_certificates
  [ ! -e asked ]; [ ! -e pwned ]
}
