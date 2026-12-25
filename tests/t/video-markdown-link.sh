# A Markdown link to a video, as the upload button writes one, becomes a player too; other links stay links
source "$(dirname "$0")/../lib.sh"; start alice
P alice post title=Video 'content=[clip.mp4](https://media.example.invalid/files/ab/clip.mp4)' >/dev/null
check "the link becomes a player" "$(page guest thread/1 | grep -c '<video width="100%" controls="1"><source src="https://media.example.invalid/files/ab/clip.mp4" type="video/mp4"')" 1
P alice thread/1 'content=[notes](https://media.example.invalid/notes.pdf) and [not a video](https://media.example.invalid/mp4)' >/dev/null
check "other links stay links" "$(page guest thread/1 | grep -c '<a href="https://media.example.invalid/notes.pdf" rel="nofollow">notes</a>')" 1
check "a path merely ending in mp4 isn't a video" "$(page guest thread/1 | grep -c '<a href="https://media.example.invalid/mp4" rel="nofollow">')" 1
P alice thread/1 'content=[x](https://media.example.invalid/x.mp4?a="><script>alert(1)</script>)' >/dev/null
check "and can't break out of the attribute" "$(page guest thread/1 | grep -c '<script>alert')" 0
P alice thread/1 'content=[Watch the walkthrough](https://media.example.invalid/walk.mp4) and [![thumb](https://media.example.invalid/t.png)](https://media.example.invalid/thumb.mp4)' >/dev/null
check "a link with words of its own stays a link" "$(page guest thread/1 | grep -c '<a href="https://media.example.invalid/walk.mp4" rel="nofollow">Watch the walkthrough</a>')" 1
check "and so does one around a picture" "$(page guest thread/1 | grep -c '<a href="https://media.example.invalid/thumb.mp4" rel="nofollow"><img src="https://media.example.invalid/t.png"')" 1
P alice thread/1 'content=![clip.mp4](https://media.example.invalid/pic.mp4)' >/dev/null
check "an image is still an image, whatever its address ends in" "$(page guest thread/1 | grep -c '<img src="https://media.example.invalid/pic.mp4" alt="clip.mp4"')" 1
P alice thread/1 'content=[a.mp4](mailto:someone@example.invalid.mp4) and [b.mp4](javascript:alert(1)//b.mp4) and [c.mp4](/files/ab/c.mp4)' >/dev/null
check "only web addresses become players" "$(page guest thread/1 | grep -c '<source src="\(mailto\|javascript\)')" 0
check "one on this forum, without a host, does" "$(page guest thread/1 | grep -c '<source src="/files/ab/c.mp4" type="video/mp4"')" 1
check "none of this trips PHP up" "$(grep -c 'Warning\|Deprecated' "$WORK/php-errors.log")" 0
finish
