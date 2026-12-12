# The session cookie is SameSite=Lax: a Strict one isn't sent when someone follows a link from their email, so the
# emailed profile link and notification links would show them logged out. (curl ignores SameSite, so this only
# checks what the browser is told.)
source "$(dirname "$0")/../lib.sh"; start
cookie=$(C -D - -o /dev/null $B/login | grep -i '^Set-Cookie: PHPSESSID')
check "session cookie is SameSite=Lax" "$(echo "$cookie" | grep -ci 'SameSite=Lax')" 1
check "and still HttpOnly" "$(echo "$cookie" | grep -ci 'HttpOnly')" 1
finish
