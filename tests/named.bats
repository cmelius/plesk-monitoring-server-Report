#!/usr/bin/env bats
# check_named: BIND asking name servers over IPv6 on a server without IPv6 – a hint, no alert

load helper

setup() {
  load_script
  WARN_NAMED_IPV6=100
  has_ipv6() { return 1; }
  named_args() { echo "/usr/sbin/named -f -u bind"; }
  journalctl() { local i
    for (( i = 0; i < ${N:-0}; i++ )); do echo "network unreachable resolving 'www.example.com/A/IN': 2001:db8::53#53"; done
    echo "network unreachable resolving 'www.example.com/A/IN': 192.0.2.53#53"
    echo "zone example.com/IN: loaded serial 2026122901"; }
}

@test "many failed IPv6 lookups without IPv6: recommendation, no alert" {
  N=100 check_named >"$BODY"
  run report
  [[ $output == *"DNS server (BIND): 100 failed lookup(s) over IPv6 in 24 h, the server has no IPv6"* ]]
  [[ $output == *"Recommendation: let BIND use IPv4 only – add -4 to OPTIONS in /etc/"* ]]
  [ -z "$(cat "$DALERTS")" ]
}

@test "single messages: only the number" {
  N=99 check_named >"$BODY"
  run report
  [[ $output == *"99 failed lookup(s)"* ]]
  [[ $output != *"Recommendation"* ]]
}

@test "BIND already on IPv4, a server with IPv6, no BIND: no recommendation" {
  export N=500
  named_args() { echo "/usr/sbin/named -f -u bind -4"; }
  run check_named; [[ $output == *"uses IPv4 only (-4)"* && $output != *Recommendation* ]]
  named_args() { echo "/usr/sbin/named -f -u bind"; }
  has_ipv6() { return 0; }
  run check_named; [[ $output == *"the server has IPv6"* && $output != *Recommendation* ]]
  named_args() { :; }
  run check_named; [[ $output == *"not running here"* && $output != *Recommendation* ]]
}

@test "WARN_NAMED_IPV6=0 switches the check off" {
  check_enabled named
  WARN_NAMED_IPV6=0
  ! check_enabled named
}
