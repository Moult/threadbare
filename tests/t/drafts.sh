# A refused reply comes back filled in, and the pages carry what the browser's drafts (site.js) go by
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post 'title=Hello' 'content=first' >/dev/null
long="start of a long reply $(printf 'x%.0s' $(seq 30000))"
html=$(C -b "$(J bob)" --data-urlencode "csrf=$(csrf bob login)" --data-urlencode "content=$long" "$B/thread/1")
check "a refused reply is refused" "$(echo "$html" | grep -c 'must not be blank or exceed')" 1
check "and comes back in the box" "$(echo "$html" | grep -c '<textarea name="content" id="content">start of a long reply')" 1
check "what comes back is escaped" "$(C -b "$(J bob)" --data-urlencode "csrf=$(csrf bob login)" --data-urlencode "content=</textarea><b>$long" "$B/thread/1" | grep -c '<textarea name="content" id="content">&lt;/textarea&gt;&lt;b&gt;')" 1

uid=$(q "SELECT id FROM users WHERE username = 'bob'")
check "the reply form names its draft and whose it is" "$(page bob thread/1 | grep -c "data-draft=\"thread/1\" data-draft-user=\"$uid\" data-draft-done=\"\"")" 1
check "so does the new thread form" "$(page bob post | grep -c "data-draft=\"post\" data-draft-user=\"$uid\"")" 1
P bob thread/1 'content=a reply' >/dev/null
check "after a reply the next thread page says its draft is done" "$(page bob thread/1 | grep -c 'data-draft-done="thread/1"')" 1
check "once only" "$(page bob thread/1 | grep -c 'data-draft-done=""')" 1
check "an accepted reply isn't put back" "$(page bob thread/1 | grep -c '<textarea name="content" id="content"></textarea>')" 1
P bob post 'title=Another' 'content=body' >/dev/null
check "after a new thread, that the new thread draft is done" "$(page bob thread/2 | grep -c 'data-draft-done="post"')" 1
P bob thread/1 "content=$long" >/dev/null
check "a refused reply's draft is not done" "$(page bob thread/1 | grep -c 'data-draft-done=""')" 1
check "someone not logged in gets no draft form" "$(C $B/thread/1 | grep -c 'data-draft')" 0
finish
