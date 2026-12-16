# Limits by visitor don't slow someone with many addresses. So logins are also limited per account (10 in 15
# minutes), and password reset and verification emails per email address (3 an hour), wherever they come from.
source "$(dirname "$0")/../lib.sh"; start
sed -i "s/'adminUsernames'/'clientIpHeader' => 'X-Forwarded-For', 'adminUsernames'/" "$APP/config.php"
t=$(csrf g login)
# post N PATH field=value...: POST as a visitor from address 192.0.2.N, printing the status
post() { local n=$1 path=$2; shift 2; local a=(); for kv in "$@"; do a+=(--data-urlencode "$kv"); done
    C -b "$(J g)" -c "$(J g)" -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: 192.0.2.$n" --data-urlencode "csrf=$t" --data-urlencode "attempt=$n" "${a[@]}" "$B/$path"; }

for i in $(seq 10); do last=$(post $i login username=alice password=wrong-password); done
check "ten wrong logins for an account, each from a new address" "$last" 400
check "the eleventh is refused" "$(post 11 login username=alice password=wrong-password)" 429
check "in any case" "$(post 12 login username=ALICE password=wrong-password)" 429
check "even with the right password" "$(post 13 login username=alice password=pw-alice-long)" 429
check "other accounts aren't affected" "$(post 14 login username=bob password=pw-bob-long)" 303

for i in $(seq 3); do last=$(post 2$i reset email=alice@example.invalid); done
check "three reset emails for an address, each from a new address" "$last" 200
check "the fourth is refused" "$(post 24 reset email=Alice@example.invalid)" 429
check "three were sent" "$(grep -c 'reset/' "$WORK/mail.log")" 3
check "other addresses aren't affected" "$(post 25 reset email=bob@example.invalid)" 200

sql "UPDATE users SET is_verified = 0 WHERE username = 'mallory'"
for i in $(seq 3); do last=$(post 3$i verify email=mallory@example.invalid); done
check "three verification emails for an address" "$last" 200
check "the fourth is refused" "$(post 34 verify email=mallory@example.invalid)" 429
finish
