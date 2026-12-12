# Foo@example.org and foo@example.org are one address: one account, however it's typed when logging in,
# resetting a password or changing a profile
source "$(dirname "$0")/../lib.sh"; start bob
reg() { P guest register "username=$1" password=longenough password2=longenough "email=$2" answer=black; }
check "sign up with a mixed-case address" "$(reg carol Carol@Example.org)" 200
check "the address is kept as typed" "$(q "SELECT email FROM users WHERE username = 'carol'")" Carol@Example.org
check "the same address in another case is refused" "$(reg carol2 carol@example.org)" 400
check "and can't be put in beside it" "$(sql "INSERT INTO users(username, password, email, is_verified) VALUES('carol3', 'x', 'CAROL@example.org', 1)" 2>&1 | grep -c 'UNIQUE constraint failed')" 1
sql "UPDATE users SET is_verified = 1 WHERE username = 'carol'"
rm -f "$(J c)"; t=$(csrf c login); unlimit
C -b "$(J c)" -c "$(J c)" -o /dev/null --data-urlencode csrf=$t -d username=CAROL@EXAMPLE.ORG -d password=longenough "$B/login"
check "log in with the address in any case" "$(status c post)" 200
rm -f "$(J r)"; t=$(csrf r reset); unlimit
C -b "$(J r)" -c "$(J r)" -o /dev/null --data-urlencode csrf=$t -d email=carol@EXAMPLE.org "$B/reset"
check "a reset link is sent to the address as it was registered" "$(tail -1 "$WORK/mail.log" | grep -c '"Carol@Example.org".*reset/')" 1
code=$(mkcode bob profile)
P bob profile/edit/$code email=CAROL@example.org bio=hi >/dev/null
check "a profile can't take someone's address in another case" "$(q "SELECT COALESCE(pending_email, 'none') FROM users WHERE username = 'bob'")" none
check "logins by address use the index" "$(q "EXPLAIN QUERY PLAN SELECT id FROM users WHERE LOWER(email) = LOWER('x')" >/dev/null; php -r '$db = new PDO("sqlite:" . $argv[1]); echo implode(" ", array_column($db->query("EXPLAIN QUERY PLAN SELECT id FROM users WHERE LOWER(email) = LOWER(\"x\")")->fetchAll(), "detail"));' "$DB" | grep -c 'users_email_lower')" 1
finish
