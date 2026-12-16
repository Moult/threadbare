# Reacting without loading the page again is a script on top of the ordinary form, which still works by itself
source "$(dirname "$0")/../lib.sh"; start alice bob
P alice post 'title=Hello' 'content=first' >/dev/null
check "the thread page loads the script for someone who can react" "$(page bob thread/1 | grep -c 'src="[^"]*site.js"')" 1
check "and the script handles the reaction buttons" "$(C $B/site.js | grep -c 'vote-form')" 1
check "the buttons are still a form that posts to /vote" "$(page bob thread/1 | grep -c '<form action="[^"]*vote" method="post" class="vote-form">')" 1
check "which answers with the thread page, as the script expects" "$(C -b "$(J bob)" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$(csrf bob login)" -d post_id=1 -d vote=1 -d page=1 "$B/vote")" "$B/thread/1/p1#1"
html=$(page bob thread/1)
check "where the post's line has the pressed button" "$(echo "$html" | grep 'name="vote" value="1"' | grep -c 'aria-pressed="true"')" 1
check "inside the post's metadata, which the script swaps in" "$(echo "$html" | tr -d '\n' | grep -c '<a id="1"></a>.*<span class="metadata">.*class="vote-form"')" 1
finish
