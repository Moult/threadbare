# A new email address is used only once confirmed, within a day, and a taken one is refused
source "$(dirname "$0")/../lib.sh"; start bob
code=$(mkcode bob profile)
check "taken address -> no 500" "$(P bob profile/edit/$code email=alice@example.invalid bio=hi)" 200
check "taken address not saved" "$(q "select email from users where username='bob'")" bob@example.invalid
P bob profile/edit/$code email=new@example.invalid bio=hello >/dev/null
check "bio saved" "$(q "select bio from users where username='bob'")" hello
check "new address not applied before confirmation" "$(q "select email from users where username='bob'")" bob@example.invalid
check "confirmation mailed to new address" "$(tail -1 $WORK/mail.log | grep -c 'new@example.invalid')" 1
link=$(tail -1 $WORK/mail.log | grep -o 'http[^ "\\]*' | head -1); path=${link#$B/}
check "confirmation link asks, naming the address" "$(page bob $path | grep -c '<strong>new@example.invalid</strong>')" 1
check "opening the link doesn't apply it, as a mail scanner would open it too" "$(q "select email from users where username='bob'")" bob@example.invalid
check "pressing the button does" "$(P bob $path)" 200
check "new address applied after confirmation" "$(q "select email from users where username='bob'")" new@example.invalid
check "the code doesn't work twice" "$(page bob $path | grep -c 'incorrect, already used')" 1
rm -f "$(J out)"; t=$(csrf out $path)
check "it needs the page's token" "$(C -b "$(J out)" -o /dev/null -w '%{http_code}' -d csrf=wrong "$B/$path")" 403
check "unchanged email needs no confirmation" "$(code2=$(mkcode bob profile); P bob profile/edit/$code2 email=new@example.invalid bio=again >/dev/null; q "select bio from users where username='bob'")" again
code3=$(mkcode bob profile); P bob profile/edit/$code3 email=newer@example.invalid bio=later >/dev/null
link=$(tail -1 $WORK/mail.log | grep -o 'http[^ "\\]*' | head -1); path=${link#$B/}
sql "UPDATE users SET pending_email_ts = pending_email_ts - 2*86400 WHERE username = 'bob'"
P bob $path >/dev/null
check "2-day-old confirmation link rejected" "$(q "select email from users where username='bob'")" new@example.invalid
code4=$(mkcode bob profile); P bob profile/edit/$code4 email=last@example.invalid bio=last >/dev/null
link=$(tail -1 $WORK/mail.log | grep -o 'http[^ "\\]*' | head -1); path=${link#$B/}
rm -f "$(J anon)"; t=$(csrf anon $path)
check "it can be confirmed without being logged in" "$(C -b "$(J anon)" -o /dev/null -w '%{http_code}' --data-urlencode csrf=$t "$B/$path"; q "select email from users where username='bob'")" 200last@example.invalid
finish
