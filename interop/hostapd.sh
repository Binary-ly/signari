#!/usr/bin/env bash
# Disposable Debian 13 guest only. See the hostapd record in release/evidence.
# The guest starts with no wireless hardware. No namespace has an uplink.
set -Eeuo pipefail
umask 077
[[ "$EUID" == 0 && "${SIGNARI_WIFI_TEST:-}" == 1 && "${1:-}" = /* && -x "$1" ]]
systemd-detect-virt --vm --quiet
command -v iw >/dev/null
[[ ! -d /sys/module/mac80211_hwsim && -z "$(iw phy)" ]]
engine=$1
case "${2:-required}" in
  required) mode=2 ;;
  optional) mode=1 ;;
  *) echo "Use required or optional" >&2; exit 1 ;;
esac
echo "hostapd dynamic_vlan=$mode"
export LC_ALL=C.UTF-8 PATH="/usr/lib/postgresql/17/bin:$PATH" GOMAXPROCS=1
cd /tmp
work=$(mktemp -d)
pg=$(mktemp -d)
chown postgres "$pg"
as_pg() { runuser -u postgres -- "$@"; }
lab="sg$$"
ap=$lab-ap
sta=$lab-sta
names=()
loaded=false
cleanup() {
  local pid ns result=$?
  trap - ERR
  set +e
  for pid in "${client_pid:-}" "${ap_pid:-}" "${engine_pid:-}"; do
    [[ -n "$pid" ]] || continue
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [[ -f "$pg/data/postmaster.pid" ]]; then
    as_pg pg_ctl -D "$pg/data" -m fast -w stop >/dev/null || return 1
  fi
  for ns in "${names[@]}"; do ip netns del "$ns" || result=1; done
  if $loaded; then modprobe -r mac80211_hwsim || result=1; fi
  cd /tmp || exit 1
  rm -rf -- "$work" "$pg" || result=1
  exit "$result"
}
trap cleanup EXIT
trap 'echo "Network fixture failed at line $LINENO" >&2' ERR
fail() { echo "$1" >&2; exit 1; }
in_ap() { ip netns exec "$ap" "$@"; }
peer() { ip netns exec "$sta" "$@"; }
dpkg-query -W hostapd wpasupplicant postgresql-17
uname -r

# One private network namespace per endpoint. All four addresses share
# one subnet, so the station must reach the intended network at layer two.
for ns in "$ap" "$sta" "$lab-20" "$lab-30" "$lab-40"; do
  ip netns add "$ns"
  names+=("$ns")
  ip -n "$ns" link set lo up
done
for vlan in 20 30 40; do
  ip -n "$ap" link add "br$vlan" type bridge
  ip -n "$ap" link set "br$vlan" up
  ip -n "$ap" link add "port$vlan" type veth peer name dest netns "$lab-$vlan"
  ip -n "$ap" link set "port$vlan" master "br$vlan" up
  ip -n "$lab-$vlan" addr add "192.0.2.$vlan/24" dev dest
  ip -n "$lab-$vlan" link set dest up
  # Address .40 belongs to an untagged default bridge, never a RADIUS VLAN.
  if [[ "$vlan" != 40 ]]; then echo "$vlan ap$vlan br$vlan" >> "$work/vlans"; fi
done
modprobe mac80211_hwsim radios=2
loaded=true
udevadm settle
mapfile -t radios < <(iw phy | awk '/^Wiphy / {print $2}')
[[ "${#radios[@]}" == 2 ]]
for i in 0 1; do
  phy=${radios[$i]}
  [[ "$(basename "$(readlink -f "/sys/class/ieee80211/$phy/device/driver")")" == mac80211_hwsim ]]
  iw phy "$phy" set netns name "${names[$i]}"
done
radio() { ip netns exec "$1" iw dev | awk '/Interface/ {print $2}'; }
wifi=$(radio "$ap")
laptop=$(radio "$sta")
[[ "$wifi" =~ ^[a-zA-Z0-9]+$ && "$laptop" =~ ^[a-zA-Z0-9]+$ ]]

# A fresh, socket-only database. Only provisioning uses the database owner.
as_pg initdb --no-sync -D "$pg/data" --auth-local=trust --auth-host=reject --locale=C -E UTF8 >/dev/null
as_pg pg_ctl -D "$pg/data" -l "$pg/log" -o "-c listen_addresses='' -k $pg" -w start >/dev/null
db="postgres://postgres@/postgres?host=$pg"
SIGNARI_DSN="$db" "$engine" migrate bootstrap >/dev/null
export SIGNARI_DSN="postgres://signari_engine@/postgres?host=$pg"
export SIGNARI_ROOT_KEY_FILE="$work/root.key"
openssl rand -base64 32 > "$SIGNARI_ROOT_KEY_FILE"
cli() { "$engine" "$@" >/dev/null; }
cli migrate up
cli instance create -issuer https://id.signari.test -name "Wireless test"
query() { psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c "SET ROLE signari_maintenance; $1"; }
org=$(query "INSERT INTO core.organizations (instance_id,slug,display_name)
  SELECT id,'office','Office' FROM core.instances RETURNING id")
[[ "$org" =~ ^[a-f0-9-]{36}$ ]]
person=employee@example.test
cli user create -org "$org" -email "$person" -password "$(openssl rand -hex 24)"
openssl rand -hex 32 > "$work/shared"
cli radius add-client -org "$org" -name office -network 127.0.0.1/32 -secret-file "$work/shared"
for team in staff visitors; do cli group create -org "$org" -group "$team"; done
member() { cli group member -org "$org" -email-member "$person" -group "$@"; }
member staff
member visitors
cli radius authorize -org "$org" -group staff -vlan 20 -priority 10
cli radius authorize -org "$org" -group visitors -vlan 30 -priority 1
echo 'Registered the access point and two groups on the same account'

# Issuer and peer share a disposable CA. Only the email SAN names the
# account. The same client certificate is used for every connection.
cd "$work"
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -subj /CN=lab-ca -days 1 -keyout ca.key -out ca.pem 2>/dev/null
leaf() {
  openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -subj "/CN=$1.example.test" -keyout "$1.key" -out "$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=%sAuth\n' "$2" "$3" > ext
  openssl x509 -req -in "$1.csr" -days 1 -extfile ext -CA ca.pem -CAkey ca.key \
    -set_serial "$4" -out "$1.pem" 2>/dev/null
}
leaf radius DNS:radius.example.test server 1
leaf laptop "email:$person" client 2
export SIGNARI_RADIUS_ADDR=127.0.0.1:1812 SIGNARI_RADIUS_ORG_ID="$org"
export SIGNARI_EAP_TLS_CERT="$work/radius.pem" SIGNARI_EAP_TLS_KEY="$work/radius.key"
export SIGNARI_EAP_CLIENT_CA="$work/ca.pem" SIGNARI_EAP_IDENTITY_FROM=email
ip netns exec "$ap" "$engine" serve -addr 127.0.0.1:8080 >engine.log 2>&1 &
engine_pid=$!
for _ in {1..50}; do
  if in_ap curl --max-time 1 -fs http://127.0.0.1:8080/readyz >/dev/null; then break; fi
  sleep .2
done
in_ap curl -fs --max-time 2 http://127.0.0.1:8080/readyz >/dev/null || fail 'Signari is not ready'
cat >access.conf <<CFG
interface=$wifi
driver=nl80211
ssid=SignariFixture
hw_mode=g
channel=1
ctrl_interface=$work/ap
ieee8021x=1
own_ip_addr=127.0.0.1
auth_server_addr=127.0.0.1
auth_server_port=1812
auth_server_shared_secret=$(cat shared)
wpa=2
wpa_key_mgmt=WPA-EAP
rsn_pairwise=CCMP
disable_pmksa_caching=1
bridge=br40
dynamic_vlan=$mode
vlan_file=$work/vlans
CFG
cat >peer.conf <<CFG
ctrl_interface=$work/peer
network={
    ssid="SignariFixture"
    scan_freq=2412
    key_mgmt=WPA-EAP
    proto=RSN
    pairwise=CCMP
    eap=TLS
    identity="anonymous@example.test"
    ca_cert="$work/ca.pem"
    domain_match="radius.example.test"
    client_cert="$work/laptop.pem"
    private_key="$work/laptop.key"
    phase1="tls_disable_tlsv1_3=0"
}
CFG
ip netns exec "$ap" hostapd access.conf >ap.log 2>&1 &
ap_pid=$!
for _ in {1..40}; do
  if grep -q 'AP-ENABLED' ap.log; then break; fi
  sleep .2
done
grep -q 'AP-ENABLED' ap.log || fail 'Access point did not start'
for vlan in 20 30; do
  in_ap ip link show "ap$vlan" | grep -q "master br$vlan " || fail "Missing bridge for VLAN $vlan"
done
in_ap ip link show "$wifi" | grep -q 'master br40 ' || fail 'Missing default bridge'
echo 'hostapd ready with two VLANs and an untagged default bridge'
ip -n "$sta" link set "$laptop" up
ip -n "$sta" addr add 192.0.2.10/24 dev "$laptop"
station=$(peer cat "/sys/class/net/$laptop/address")
ap_client() { in_ap hostapd_cli -p "$work/ap" -i "$wifi" "$@"; }
count_replies() {
  ap_client mib | awk -F= -v field="radiusAuthClientAccess$1" '$1 == field {print $2}'
}
stop_peer() {
  kill "$client_pid"
  wait "$client_pid" || true
  client_pid=
  for _ in {1..30}; do
    if ! ap_client sta "$station" | grep -q 'AUTHORIZED'; then return; fi
    sleep .1
  done
  fail 'Previous association still authorized'
}
audit() {
  query "SELECT count(*) FROM core.audit_events WHERE detail->>'via'='eap-tls'
    AND detail->>'certificate_serial'='2' AND subject_id=(SELECT id FROM core.users
      WHERE org_id='$org' AND email='$person') AND $1"
}
check_traffic() {
  local target=$1 other rc
  peer ping -n -c 1 -W 2 "192.0.2.$target" >/dev/null || fail "No traffic to .$target"
  for other in 20 30 40; do
    if [[ "$target" == "$other" ]]; then continue; fi
    rc=0
    peer ping -n -c 1 -W 1 "192.0.2.$other" >/dev/null || rc=$?
    [[ "$rc" == 1 ]] || fail "Expected no reply from .$other"
  done
}
connect() {
  local expected=$1 before info accepts rejects
  before=$(audit "event_type='login.succeeded'")
  accepts=$(count_replies Accepts)
  rejects=$(count_replies Rejects)
  [[ "$accepts" =~ ^[0-9]+$ && "$rejects" =~ ^[0-9]+$ ]] || fail 'Missing RADIUS reply counters'
  ip netns exec "$sta" wpa_supplicant -D nl80211 -i "$laptop" -c peer.conf >client.log 2>&1 &
  client_pid=$!
  for _ in {1..100}; do
    if grep -Eq 'CTRL-EVENT-(CONNECTED|EAP-FAILURE|DISCONNECTED)' client.log; then break; fi
    sleep .15
  done
  if [[ "$expected" == inactive ]]; then
    grep -q 'CTRL-EVENT-EAP-FAILURE' client.log || fail 'Expected an explicit EAP refusal'
    ! grep -q 'CTRL-EVENT-CONNECTED' client.log || fail 'Inactive account connected'
    [[ "$(audit "event_type='login.succeeded'")" == "$before" ]]
    [[ "$(audit "event_type='login.failed' AND detail->>'reason'='inactive'")" == 1 ]]
    [[ "$(count_replies Rejects)" == "$((rejects+1))" && "$(count_replies Accepts)" == "$accepts" ]]
    echo 'Inactive account explicitly refused and recorded'
  elif [[ "$expected" == unassigned && "$mode" == 2 ]]; then
    grep -Eq 'CTRL-EVENT-(EAP-FAILURE|DISCONNECTED)' client.log || fail 'Expected the access point to refuse a missing VLAN'
    ! grep -q 'CTRL-EVENT-CONNECTED' client.log || fail 'Connected without a required VLAN'
    [[ "$(audit "event_type='login.succeeded'")" == "$((before+1))" ]]
    [[ "$(count_replies Accepts)" == "$((accepts+1))" && "$(count_replies Rejects)" == "$rejects" ]]
    echo 'Active account without a VLAN accepted by Signari, refused by the access point'
  else
    grep -q 'CTRL-EVENT-EAP-SUCCESS' client.log || fail 'Client did not receive EAP success'
    grep -q 'CTRL-EVENT-CONNECTED' client.log || fail 'Client did not connect'
    info=$(ap_client sta "$station")
    grep -Fq '[AUTHORIZED]' <<<"$info" || fail 'Port is not authorized'
    [[ "$(audit "event_type='login.succeeded'")" == "$((before+1))" ]]
    [[ "$(count_replies Accepts)" == "$((accepts+1))" && "$(count_replies Rejects)" == "$rejects" ]]
    if [[ "$expected" == unassigned ]]; then
      if grep -Eq '^vlan_id=[1-9]' <<<"$info"; then fail 'Unexpected VLAN without a group'; fi
      check_traffic 40
      echo 'Active account without a VLAN reached only the untagged default network'
    else
      grep -Fxq "vlan_id=$expected" <<<"$info" || fail 'Wrong VLAN in station record'
      check_traffic "$expected"
      echo "EAP success, authorized on VLAN $expected, reached only .$expected"
    fi
  fi
  stop_peer
}
connect 20
member staff -remove
connect 30
member visitors -remove
connect unassigned
member staff
connect 20
status() { [[ "$(query "UPDATE core.users SET status='$1' WHERE org_id='$org' AND email='$person' RETURNING status")" == "$1" ]]; }
status deactivated
connect inactive
status active
connect 20
echo 'PASS: six fresh attempts, one certificate, one running listener and access point'
