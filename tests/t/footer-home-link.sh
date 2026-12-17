# The bottom of every page links back to the front page, so a long thread needn't be scrolled back up
source "$(dirname "$0")/../lib.sh"; start alice
P alice post 'title=A thread' 'content=op' >/dev/null
foot() { sed -n '/<footer>/,/<\/footer>/p' | grep -c "<a href=\"$B/\">.*Home</a>"; }
check "a thread's footer links Home" "$(page alice thread/1 | foot)" 1
check "and for a guest" "$(C "$B/thread/1" | foot)" 1
check "the login page's footer too" "$(C "$B/login" | foot)" 1
finish
