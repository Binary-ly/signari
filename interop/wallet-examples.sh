#!/usr/bin/env bash
# Run only on the disposable issuer in the browser workflow.
set -euo pipefail
work=${1:?missing fixture directory}
org=${2:?missing fixture organisation}
[[ "${SIGNARI_ISSUER:-}" == https://localhost:8443 ]]
[[ "${SIGNARI_DSN:-}" == postgres://signari_engine@127.0.0.1:5432/console_browser ||
   "${SIGNARI_DSN:-}" == postgres://signari_engine@/console_browser_*\?host=* ]]
unset SIGNARI_TEST_PASSWORD SIGNARI_TEST_UPSTREAM_PASSWORD
holder=holder@example.com
"$work/signari" user create -org "$org" -email "$holder" -password "$(openssl rand -hex 24)" >/dev/null

# Compare the fixed argument vectors below with the guide. Never run text
# from Markdown. Keep both the operator's environment and stdin private.
cli() {
  env -i PATH="$PATH" python3 interop/wallet-guide.py "$@" || return 1
  "$work/signari" "$@"
}
cli client create -org "$org" -client-id wallet -public -name 'Example wallet' \
  -redirect https://wallet.example.com/callback >/dev/null
cli client set-grants -client-id wallet -grant-types urn:ietf:params:oauth:grant-type:pre-authorized_code >/dev/null
cli credential define -org "$org" -credential-configuration IdentityCredential \
  -vct https://example.com/identity -always sub -selective email,preferred_username,email_verified -valid-for 720h >/dev/null
cli credential define -org "$org" -credential-configuration StaffBadge \
  -vct https://example.com/staff -selective email -valid-for 720h -revocable -deferred >/dev/null

# The two channels are simulated together for the fixture. Only the wallet
# receives the offer and transaction code. The CLI owns approval and revocation.
run_wallet() {
  local kind=$1 mode=$2
  args=(-tx-code)
  if [[ $kind == StaffBadge ]]; then args+=(-by-reference); fi
  cli credential offer -org "$org" -email "$holder" -client-id wallet \
    -credential-configuration "$kind" -credential-issuer "$SIGNARI_ISSUER" "${args[@]}" |
    env -i PATH="$PATH" NODE_EXTRA_CA_CERTS="$PWD/deploy/tls/ca.crt" node interop/wallet-examples.mjs "$kind" "$mode" |
    (
      steps=""
      while read -r phase; do
        case "$phase" in
          rotate)
            [[ "$mode" == both && ( -z "$steps" || "$steps" == " rotate" ) ]]
            cli credential encryption-key >/dev/null
            ;;
          approve)
            id=$(cli credential requests -org "$org" | awk '$4=="StaffBadge" && $5=="holder@example.com"{print $1}')
            [[ "$id" =~ ^[a-f0-9-]{36}$ ]]
            cli credential decide -org "$org" -request "$id" -decision approve >/dev/null
            ;;
          revoke)
            id=$(cli credential issued -org "$org" -email "$holder" | awk '$2=="valid" && $3=="StaffBadge"{print $1}')
            [[ "$id" =~ ^[a-f0-9-]{36}$ ]]
            cli credential revoke -org "$org" -credential "$id" >/dev/null
            ;;
          verified) ;;
          *) exit 1 ;;
        esac
        steps="$steps $phase"
      done
      expected=""
      if [[ $mode == both ]]; then expected=" rotate rotate"; fi
      if [[ $kind == StaffBadge ]]; then expected+=" approve revoke"; fi
      [[ "$steps" == "$expected verified" ]]
      echo "Wallet $kind $mode$steps"
    )
}

policy() {
  cli credential encryption-policy -credential-encryption "$1" >/dev/null
  [[ $(cli credential encryption-policy) == "$SIGNARI_ISSUER credential encryption: $1" ]]
}
[[ $(cli credential encryption-policy) == "$SIGNARI_ISSUER credential encryption: optional" ]]
run_wallet IdentityCredential optional
run_wallet StaffBadge optional
cli credential encryption-key >/dev/null
policy request
run_wallet IdentityCredential request
policy both
run_wallet IdentityCredential both
run_wallet StaffBadge both
policy optional
