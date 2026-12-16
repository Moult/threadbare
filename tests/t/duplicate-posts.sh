# A reply or new thread sent twice (the button pressed again while the first is being answered) is posted once
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post 'title=Hello' 'content=first' >/dev/null; P bob thread/1 'content=bob here' >/dev/null
mails=$(wc -l < "$WORK/mail.log")
check "a reply is accepted" "$(P alice thread/1 'content=same words')" 303
check "and so is the same reply sent again" "$(P alice thread/1 'content=same words')" 303
check "but it is posted once" "$(q "SELECT COUNT(*) FROM posts WHERE content = 'same words'")" 1
check "and emailed once" "$(( $(wc -l < "$WORK/mail.log") - mails ))" 1
check "the second leads to the first" "$(C -b "$(J alice)" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$(csrf alice login)" --data-urlencode 'content=same words' "$B/thread/1")" "${B}/thread/1/p1#3"
P bob thread/1 'content=same words' >/dev/null
check "someone else can say the same" "$(q "SELECT COUNT(*) FROM posts WHERE content = 'same words'")" 2
P alice post 'title=Other' 'content=other' >/dev/null; P alice thread/2 'content=same words' >/dev/null
check "and it can be said in another thread" "$(q "SELECT COUNT(*) FROM posts WHERE content = 'same words'")" 3
sql "UPDATE posts SET ts_created = ts_created - 301"
P alice thread/1 'content=same words' >/dev/null
check "or again after five minutes" "$(q "SELECT COUNT(*) FROM posts WHERE content = 'same words'")" 4
P alice post 'title=Twice' 'content=twice' >/dev/null
check "a new thread sent again is accepted" "$(P alice post 'title=Twice' 'content=twice')" 303
check "but made once" "$(q "SELECT COUNT(*) FROM threads WHERE title = 'Twice'")" 1
P alice post 'title=Twice more' 'content=twice' >/dev/null
check "a different title is a different thread" "$(q "SELECT COUNT(*) FROM threads WHERE title LIKE 'Twice%'")" 2
finish
