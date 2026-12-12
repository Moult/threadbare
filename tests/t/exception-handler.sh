# An unexpected error is logged and shown as the forum's error page, never as PHP's own output.
# EXPECT_FATAL: this test makes the errors it looks for.
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post title=Hello content=x >/dev/null
sql "DROP TABLE votes"   # Voting now fails in the database
unlimit; t=$(csrf bob login)
out=$(C -b "$(J bob)" -c "$(J bob)" -w '\n%{http_code}' --data-urlencode "csrf=$t" -d post_id=1 -d vote=1 "$B/vote")
check "a database error is a 500" "$(echo "$out" | tail -1)" 500
check "shown as the forum's error page" "$(echo "$out" | grep -c '<title>Test Forum</title>\|Everything is broken')" 2
check "which still knows who's logged in" "$(echo "$out" | grep -c 'bob</a>')" 1
check "and says nothing about the error" "$(echo "$out" | grep -ci 'exception\|votes\|app.php')" 0
check "the error is logged" "$(grep -c 'Uncaught PDOException: .*no such table: votes.* in .*app.php:[0-9]* via prepare() < addVote()' "$WORK/php-errors.log")" 1
check "without PHP's own fatal error" "$(grep -c 'PHP Fatal' "$WORK/php-errors.log")" 0
sql "DROP TABLE users"   # Now every page fails, JSON ones too
check "a page that fails before it starts is a 500" "$(status bob mention/@ali)" 500
check "as HTML" "$(C -b "$(J bob)" -D - -o /dev/null "$B/mention/@ali" | grep -ci '^Content-Type: text/html')" 1
finish
