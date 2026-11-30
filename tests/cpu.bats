#!/usr/bin/env bats
# CPU per system user and top processes: the user's full name and its Plesk subscription
# (top cuts user names after 8 characters)

load helper

setup() {
  load_script
  PROC_DIR="$BATS_TEST_TMPDIR/proc"; mkdir -p "$PROC_DIR"/{101,102,103,104}
  VHOST_LOGS=/var/www/vhosts/system
  DOCROOTS_CACHE=$'example.com\t/var/www/vhosts/example.com/httpdocs\nshop.example.com\t/var/www/vhosts/example.com/shop\nexample.org\t/var/www/vhosts/example.org/httpdocs\nexample.net\t/var/www/vhosts/example.net/httpdocs'
  stat() { case $3 in */101) echo 10020 ;; */102) echo 10034 ;; */103) echo 0 ;; */104) echo 27 ;; *) return 1 ;; esac; }
  getent() {
    case "$1 $2" in
      "passwd 10020") echo "sweet-energy_x1:x:10020:1002::/var/www/vhosts/example.com:/usr/local/psa/bin/chrootsh" ;;
      "passwd 10034") echo "web7:x:10034:1002::/var/www/vhosts/example.org:/bin/false" ;;
      "passwd 0")     echo "root:x:0:0:root:/root:/bin/bash" ;;
      "passwd 27")    echo "mysql:x:27:27::/var/lib/mysql:/usr/sbin/nologin" ;;
      *) return 2 ;;
    esac
  }
  top() {
    local hdr='  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND'
    printf 'top - 10:00:00 up 1 day\n%%Cpu(s): 1.0 us\n\n%s\n' "$hdr"
    printf 'top - 10:00:03 up 1 day\n%%Cpu(s): 90.0 us\n\n%s\n' "$hdr"
    printf '  101 sweet-e+  20   0  300000  90000  9000 R  83.1   1.0   1:00.00 php-fpm\n'
    printf '  102 web7      20   0  300000  90000  9000 S  12.0   1.0   0:10.00 php-fpm\n'
    printf '  104 mysql     20   0  300000  90000  9000 S   5.0   1.0   0:10.00 mariadbd\n'
    printf '  103 root      20   0  300000  90000  9000 S   2.0   1.0   0:10.00 fail2ban-server\n'
    printf '  999 gone-us+  20   0  300000  90000  9000 S   1.5   1.0   0:10.00 php\n'
  }
  nproc() { echo 4; }
  uptime() { echo "up 1 day"; }
  free() { printf 'Mem: 16000 1000 1000 0 1000 12000\nSwap: 0 0 0\n'; }
  df() { :; }
  WARN_CPU_USER_PCT=80
}

@test "vhost_site: main domain of the web space, other domains counted, nothing outside the vhosts" {
  [ "$(vhost_site /var/www/vhosts/example.com)" = "example.com +1 more" ]
  [ "$(vhost_site /var/www/vhosts/example.org)" = "example.org" ]
  [ -z "$(vhost_site /var/lib/mysql)" ]
  [ -z "$(vhost_site /var/www/vhosts/system)" ]
  [ -z "$(vhost_site "")" ]
}

@test "CPU per user and top processes: full user name with its subscription, system users as before" {
  check_system
  run report
  [[ $output == *"83.1 %  sweet-energy_x1 (example.com +1 more)"* ]]
  [[ $output == *"12.0 %  web7 (example.org)"* ]]
  [[ $output == *"5.0 %  mysql"$'\n'* ]]
  [[ $output == *"83.1 %  sweet-energy_x1 php-fpm  (example.com +1 more)"* ]]
  [[ $output == *"2.0 %  root         fail2ban-server"$'\n'* ]]
  [[ $output == *"1.5 %  gone-us+     php"$'\n'* ]]          # process gone: the name as top shows it
  run alerts
  [[ $output == *"CPU: user sweet-energy_x1 (example.com +1 more) is using 83.1 % CPU"* ]]
}
