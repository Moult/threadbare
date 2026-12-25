# The same form sent twice in a row is acted on once, and the second is given the first one's answer
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post 'title=Hello' 'content=first' >/dev/null
# send USER TOKEN PATH field=value...: POST with a given CSRF token, printing "status redirect"
send() { local u=$1 t=$2 p=$3; shift 3; local a=(); for kv in "$@"; do a+=(--data-urlencode "$kv"); done
    C -b "$(J $u)" -c "$(J $u)" -o "$WORK/body" -w '%{http_code} %{redirect_url}' --data-urlencode "csrf=$t" "${a[@]}" "$B/$p"; }

unlimit; t=$(csrf bob login)
first=$(send bob $t vote post_id=1 vote=1 page=1)
check "a reaction sent twice gets the same answer" "$(send bob $t vote post_id=1 vote=1 page=1)" "$first"
check "and stays, where a second press used to take it back" "$(q 'SELECT COUNT(*) FROM votes')" 1
check "sent again from a new page it is taken back as before" "$(P bob vote post_id=1 vote=1 page=1) $(q 'SELECT COUNT(*) FROM votes')" '303 0'

unlimit; t=$(csrf bob login); mails=$(wc -l < "$WORK/mail.log")
first=$(send bob $t thread/1 'content=a reply')
check "a reply sent twice gets the same answer" "$(send bob $t thread/1 'content=a reply')" "$first"
check "is posted once" "$(q "SELECT COUNT(*) FROM posts WHERE content = 'a reply'")" 1
check "and emailed once" "$(( $(wc -l < "$WORK/mail.log") - mails ))" 1
check "someone else sending the same form is refused" "$(send alice $t thread/1 'content=a reply' | cut -d' ' -f1)" 403
check "a different form with the same token is acted on" "$(send bob $t thread/1 'content=another reply' | cut -d' ' -f1) $(q "SELECT COUNT(*) FROM posts WHERE content = 'another reply'")" '303 1'

# Someone not logged in: a password reset, whose code can only be used once
unlimit; rm -f "$(J guest)"; t=$(csrf guest reset); mails=$(wc -l < "$WORK/mail.log")
send guest $t reset email=alice@example.invalid >/dev/null
check "a reset request sent twice shows that it was sent" "$(send guest $t reset email=alice@example.invalid | cut -d' ' -f1) $(grep -c 'sent you a password reset email' "$WORK/body")" '200 1'
check "and sends one email" "$(( $(wc -l < "$WORK/mail.log") - mails ))" 1
code=$(lastmail reset); t=$(csrf guest reset/$code)
send guest $t reset/$code password=a-new-long-password password2=a-new-long-password >/dev/null
check "the new password sent twice shows it was changed" "$(send guest $t reset/$code password=a-new-long-password password2=a-new-long-password | cut -d' ' -f1) $(grep -c 'Your password has been updated' "$WORK/body")" '200 1'

# Only for a moment: ten seconds later the same form is acted on again
unlimit; t=$(csrf bob login)
send bob $t vote post_id=1 vote=1 page=1 >/dev/null
id=$(grep PHPSESSID "$(J bob)" | tail -1 | awk '{print $7}')
sed -i -E "s/(\"time\";i:)[0-9]+/\1$(( $(date +%s) - 11 ))/" "$WORK/sessions/sess_$id"
send bob $t vote post_id=1 vote=1 page=1 >/dev/null
check "after ten seconds the same form counts again" "$(q 'SELECT COUNT(*) FROM votes')" 0

check "every page loads the script that switches a sent form's buttons off" "$(C $B/ | grep -c 'src="[^"]*site.js?v=[0-9]*" defer')" 1
check "which is served" "$(status bob site.js)" 200
check "and is the only script of the forum's own on a page" "$(page bob thread/1 | grep -o 'src="[^"]*\.js[^"]*"' | grep -v -c 'site.js\|marked.min.js\|purify.min.js')" 0
v=$(C $B/ | grep -o 'site.js?v=[0-9]*' | sed 's/.*=//')
check "the script and stylesheet are asked for by when they last changed" "$(C $B/ | grep -c "style.css?v=$v\"")" 1
touch -d '2030-01-01' "$APP/www/style.css"
check "so a change to either gives pages a new address for both" "$(C -b "$(J bob)" $B/ | grep -c "site.js?v=$(date -d '2030-01-01' +%s)\"")" 1
finish
