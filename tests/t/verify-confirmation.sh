# An account is verified when the button on the emailed link's page is pressed, not when the link is opened
source "$(dirname "$0")/../lib.sh"; start
rm -f "$(J new)"; t=$(csrf new login); unlimit
C -b "$(J new)" -c "$(J new)" -o /dev/null --data-urlencode csrf=$t -d username=newbie -d password=longenough \
    -d password2=longenough -d email=newbie@example.invalid -d answer=black "$B/register"
code=$(lastmail verify)
verified() { q "SELECT is_verified FROM users WHERE username = 'newbie'"; }
check "the link asks, naming the account" "$(C "$B/verify/$code" | grep -c '<strong>newbie</strong>')" 1
check "opening the link doesn't verify it, as a mail scanner would open it too" "$(verified)" 0
rm -f "$(J v)"; t=$(csrf v verify/$code)
check "pressing the button needs the page's token" "$(C -b "$(J v)" -o /dev/null -w '%{http_code}' -d csrf=wrong "$B/verify/$code") $(verified)" '403 0'
check "pressing the button verifies it" "$(C -b "$(J v)" --data-urlencode csrf=$t "$B/verify/$code" | grep -c 'now verified') $(verified)" '1 1'
check "the code doesn't work twice" "$(C "$B/verify/$code" | grep -c 'incorrect, expired, or already used')" 1
check "a made-up code shows no button" "$(C "$B/verify/nosuchcode" | grep -c 'Verify Account')" 0
finish
