# The link in a notification email takes someone signed in to the first post made since they last read the thread
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post 'title=Long thread' 'content=op' >/dev/null
for i in $(seq 2 30); do sql "INSERT INTO posts(thread_id, user_id, content, ts_created, ts_updated) VALUES(1, 1, 'post $i', 0, 0)"; done
to() { C -b "$(J $1)" -o /dev/null -w '%{http_code} %{redirect_url}' "$B/thread/1/latest"; }
check "the email's link is the thread's latest" "$(P bob thread/1 'content=hello' >/dev/null; grep -c "$B/thread/1/latest" "$WORK/mail.log")" 1
check "someone who never opened the thread gets the last page" "$(to alice)" "303 $B/thread/1/p2"
check "and so does a guest" "$(C -o /dev/null -w '%{http_code} %{redirect_url}' "$B/thread/1/latest")" "303 $B/thread/1/p2"
page alice thread/1 >/dev/null # alice reads it
check "nothing new since: the last page" "$(to alice)" "303 $B/thread/1/p2"
sql "UPDATE posts SET ts_created = 0"; sql "UPDATE thread_reads SET last_read_at = last_read_at - 100"
sql "INSERT INTO posts(thread_id, user_id, content, ts_created, ts_updated) VALUES(1, 2, 'new one', strftime('%s','now') - 50, 0)"
sql "INSERT INTO posts(thread_id, user_id, content, ts_created, ts_updated) VALUES(1, 2, 'new two', strftime('%s','now') - 40, 0)"
check "two new posts: the first of them" "$(to alice)" "303 $B/thread/1/p2#32"
sql "UPDATE posts SET ts_created = strftime('%s','now') - 60 WHERE id = 20"
check "a new post on an earlier page: that page" "$(to alice)" "303 $B/thread/1/p1#20"
sql "UPDATE posts SET is_approved = 0, user_id = 3 WHERE id = 20"
check "a held post isn't where others are taken" "$(to alice)" "303 $B/thread/1/p2#32"
page alice thread/1/p2 >/dev/null
check "read again: back to the last page" "$(to alice)" "303 $B/thread/1/p2"
finish
