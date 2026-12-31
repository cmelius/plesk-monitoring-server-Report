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
