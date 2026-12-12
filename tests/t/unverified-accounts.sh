# Anyone can sign up with someone else's address, so an account nobody has verified gets no @mention emails, isn't
# suggested for mentions, and is removed a week after its last verification email
source "$(dirname "$0")/../lib.sh"; start alice
reg() { P guest register "username=$1" password=longenough password2=longenough "email=$2" answer=black; }
mailed() { grep -c "$1" "$WORK/mail.log"; }
check "sign up with a victim's address" "$(reg eve victim@example.org)" 200
before=$(mailed victim@example.org)
P alice post title=Hello 'content=hi @eve and @bob' >/dev/null
check "the mention emails bob" "$(tail -1 "$WORK/mail.log" | grep -c 'bob@example.invalid')" 1
check "but not the unverified account" "$(( $(mailed victim@example.org) - before ))" 0
check "which isn't suggested for mentions" "$(page alice mention/@ev)" '[]'
sql "UPDATE users SET is_verified = 1 WHERE username = 'eve'"
check "once verified it is suggested" "$(page alice mention/@ev)" '["eve"]'
P alice thread/1 'content=again @eve' >/dev/null
check "and emailed" "$(tail -1 "$WORK/mail.log" | grep -c 'victim@example.org')" 1
sql "UPDATE users SET is_verified = 0 WHERE username = 'eve'"

# Removal happens when someone next signs up
sql "UPDATE verifications SET ts_created = ts_created - 6 * 86400"
reg fresh fresh@example.org >/dev/null
check "a 6-day-old sign-up is kept" "$(q "SELECT COUNT(*) FROM users WHERE username = 'eve'")" 1
sql "UPDATE verifications SET ts_created = ts_created - 2 * 86400 WHERE user_id = (SELECT id FROM users WHERE username = 'eve')"
sql "INSERT INTO users(username, password, email, is_verified) VALUES('imported', 'x', 'imported@example.org', 0)"
sql "INSERT INTO threads(title, user_id, ts_created, ts_updated) VALUES('Old', (SELECT id FROM users WHERE username = 'imported'), 1, 1)"
sql "INSERT INTO posts(thread_id, user_id, content, ts_created, ts_updated) VALUES(2, (SELECT id FROM users WHERE username = 'imported'), 'old post', 1, 1)"
check "an 8-day-old one frees its name and address for the next sign-up" "$(reg eve victim@example.org)" 200
check "which replaces it" "$(q "SELECT COUNT(*) FROM users WHERE username = 'eve'")" 1
check "the fresh sign-up is kept" "$(q "SELECT COUNT(*) FROM users WHERE username = 'fresh'")" 1
check "an unverified account with posts is kept" "$(q "SELECT COUNT(*) FROM posts WHERE content = 'old post'")" 1
check "verified accounts are kept" "$(q "SELECT COUNT(*) FROM users WHERE is_verified = 1")" 4
finish
