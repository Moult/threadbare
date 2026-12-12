# A bare link to a video becomes a player, and with a query string still plays: the & in its address is escaped
# once, not twice
source "$(dirname "$0")/../lib.sh"; start alice
P alice post title=Video 'content=https://media.example.invalid/clip.mp4?token=a&size=b' >/dev/null
check "the link becomes a player" "$(page guest thread/1 | grep -c '<video width="100%" controls="1"><source src=')" 1
check "its address is escaped once" "$(page guest thread/1 | grep -c '<source src="https://media.example.invalid/clip.mp4?token=a&amp;size=b" type="video/mp4"')" 1
check "not twice" "$(page guest thread/1 | grep -c 'amp;amp;')" 0
P alice thread/1 'content=https://media.example.invalid/x.mp4?a="><script>alert(1)</script>' >/dev/null
check "and can't break out of the attribute" "$(page guest thread/1 | grep -c '<script>alert')" 0
finish
