# "Mark all as read" on the front page clears every (New) for the person who pressed it, and nobody else
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post 'title=First' 'content=op' >/dev/null
P alice post 'title=Second' 'content=op' >/dev/null
news() { page $1 '' | grep -c '(New)'; }
check "bob has two unread threads" "$(news bob)" 2
check "and a button to mark them read" "$(page bob '' | grep -c 'action="[^"]*/read"')" 1
check "a guest has no such button" "$(C "$B/" | grep -c 'action="[^"]*/read"')" 0
check "a guest is sent to log in" "$(C -o /dev/null -w '%{http_code} %{redirect_url}' -X POST "$B/read")" "303 $B/login"
check "refused without a CSRF token" "$(C -b "$(J bob)" -o /dev/null -w '%{http_code}' -X POST "$B/read")" 403
check "still two unread" "$(news bob)" 2
check "pressing it goes back to the front page" "$(P bob read)" 303
check "bob has nothing unread" "$(news bob)" 0
check "every thread is marked for bob" "$(q "select count(*) from thread_reads where user_id = (select id from users where username = 'bob')")" 2
sql "UPDATE thread_reads SET last_read_at = last_read_at - 100 WHERE thread_id = 1"
check "a thread with a reply since is unread again" "$(news bob)" 1
check "pressing it again marks that one too" "$(P bob read) $(news bob)" "303 0"
check "it is not a page to visit" "$(status bob read)" 404
finish
