# A Markdown link to a video, as the upload button writes one, becomes a player too; other links stay links
source "$(dirname "$0")/../lib.sh"; start alice
P alice post title=Video 'content=[clip.mp4](https://media.example.invalid/files/ab/clip.mp4)' >/dev/null
check "the link becomes a player" "$(page guest thread/1 | grep -c '<video width="100%" controls="1"><source src="https://media.example.invalid/files/ab/clip.mp4" type="video/mp4"')" 1
P alice thread/1 'content=[notes](https://media.example.invalid/notes.pdf) and [not a video](https://media.example.invalid/mp4)' >/dev/null
check "other links stay links" "$(page guest thread/1 | grep -c '<a href="https://media.example.invalid/notes.pdf" rel="nofollow">notes</a>')" 1
check "a path merely ending in mp4 isn't a video" "$(page guest thread/1 | grep -c '<a href="https://media.example.invalid/mp4" rel="nofollow">')" 1
P alice thread/1 'content=[x](https://media.example.invalid/x.mp4?a="><script>alert(1)</script>)' >/dev/null
check "and can't break out of the attribute" "$(page guest thread/1 | grep -c '<script>alert')" 0
finish
