# Links to other sites send only the forum's origin as the referrer, never the page's full address
source "$(dirname "$0")/../lib.sh"; start
check "Referrer-Policy" "$(C -D - -o /dev/null $B/ | grep -ci '^Referrer-Policy: strict-origin-when-cross-origin')" 1
finish
