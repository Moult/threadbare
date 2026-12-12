# The Content-Security-Policy stops a page's forms and <base> being pointed elsewhere, and the forum being framed.
# Forms may go to DuckDuckGo, as the search form redirects there and some browsers check where a form ends up.
source "$(dirname "$0")/../lib.sh"; start
csp=$(C -D - -o /dev/null $B/ | grep -i '^Content-Security-Policy:')
check "base-uri" "$(echo "$csp" | grep -c "; base-uri 'none';")" 1
check "form-action" "$(echo "$csp" | grep -c "; form-action 'self' https://duckduckgo.com;")" 1
check "frame-ancestors" "$(echo "$csp" | grep -c "; frame-ancestors 'none';")" 1
check "search still redirects to DuckDuckGo" "$(C -o /dev/null -w '%{redirect_url}' "$B/search?q=x" | grep -c '^https://duckduckgo.com/')" 1
finish
