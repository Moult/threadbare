# "Keep me signed in" on the login form gives the session cookie an expiry; without it the cookie ends with the browser
source "$(dirname "$0")/../lib.sh"; start alice
# expiry JAR: when the session cookie in a curl cookie jar expires (0: when the browser closes)
expiry() { grep PHPSESSID "$1" | tail -1 | awk '{print $5}'; }
signin() { rm -f "$(J $1)"; local t=$(csrf $1 login); shift; C -b "$(J alice)" -c "$(J alice)" -o /dev/null --data-urlencode "csrf=$t" --data-urlencode "username=alice" --data-urlencode "password=pw-alice-long" "$@" "$B/login"; }
check "the login form offers it" "$(C $B/login | grep -c 'name="remember"')" 1
unlimit; signin alice
check "logged in without it" "$(page alice notifications | grep -c alice)" 1
check "the cookie ends with the browser" "$(expiry "$(J alice)")" 0
unlimit; signin alice --data-urlencode "remember=1"
check "logged in with it" "$(page alice notifications | grep -c alice)" 1
days=$(( ($(expiry "$(J alice)") - $(date +%s) + 3600) / 86400 ))
check "the cookie lasts 30 days" "$days" 30
check "and is still kept from scripts and other sites" "$(grep -c '#HttpOnly_.*PHPSESSID' "$(J alice)")" 1
check "it isn't sent again on every page" "$(C -b "$(J alice)" -D - -o /dev/null $B/ | grep -ci '^Set-Cookie: PHPSESSID')" 0
# A day later the cookie is sent again with a new expiry, so someone who keeps visiting stays signed in
id=$(grep PHPSESSID "$(J alice)" | tail -1 | awk '{print $7}')
sed -i -E "s/remember\|i:[0-9]+;/remember|i:$(( $(date +%s) - 90000 ));/" "$WORK/sessions/sess_$id"
check "it is renewed after a day" "$(C -b "$(J alice)" -D - -o /dev/null $B/ | grep -i '^Set-Cookie: PHPSESSID' | grep -ci 'expires=')" 1
check "and then not again" "$(C -b "$(J alice)" -D - -o /dev/null $B/ | grep -ci '^Set-Cookie: PHPSESSID')" 0
P alice logout >/dev/null
check "logging out still ends it" "$(page alice notifications | grep -c 'G.day there')" 0
unlimit; signin alice
check "logging in again without it goes back to a browser-length cookie" "$(expiry "$(J alice)")" 0
finish
