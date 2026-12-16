# The forum works when baseurl is a subdirectory (example.com/forum/): pages are found, and links, redirects and
# the scripts' requests stay under it. Templates are found whatever directory PHP runs in.
source "$(dirname "$0")/../lib.sh"; start
sed -i "s#'baseurl' => '$B/'#'baseurl' => '$B/forum/'#" "$APP/config.php"
SITE=$B; B=$B/forum
unlimit() { C -o /dev/null "$SITE/__test/clear-rate-limits"; }
check "the front page" "$(status guest '')" 200
check "without its trailing slash" "$(C -o /dev/null -w '%{http_code}' "$SITE/forum")" 200
check "a page under it" "$(status guest tags)" 200
check "a directory that only starts the same isn't the forum" "$(C -o /dev/null -w '%{http_code}' "$SITE/forumtags")" 404
login alice
check "logging in works" "$(status alice post)" 200
check "posting redirects to the thread under the subdirectory" "$(unlimit; t=$(csrf alice login); C -b "$(J alice)" -c "$(J alice)" -o /dev/null -w '%{redirect_url}' --data-urlencode csrf=$t -d title=Hello -d content=x "$B/post")" "$B/thread/1"
check "the thread is there" "$(page guest thread/1 | grep -c "<title>Hello</title>")" 1
check "its links stay under the subdirectory" "$(page guest thread/1 | grep -o 'href="[^"]*"' | grep -c "href=\"$SITE/[^f]")" 0
check "mention lookups answer there" "$(page alice mention/1/@ali)" '["alice"]'
check "site.js asks the forum, not the top of the site" "$(grep -c 'location.origin\|fetch(`/\|fetch("/' "$APP/www/site.js")" 0
check "and finds the forum from its own address" "$(grep -c 'new URL(".", document.currentScript.src)' "$APP/www/site.js")" 1
finish
