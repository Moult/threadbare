# {{ and }} in a thread title are shown as typed: not as &#123;&#123;, and not filled in as a template variable
source "$(dirname "$0")/../lib.sh"; start alice
P alice post 'title=Use {{username}} here' content=x >/dev/null
for path in thread/1 ''; do
    check "/$path shows the braces" "$(page guest "$path" | grep -c 'Use &#123;&#123;username&#125;&#125; here' | sed 's/[1-9]/yes/')" yes
    check "/$path doesn't escape them twice" "$(page guest "$path" | grep -c 'amp;#123;')" 0
    check "/$path doesn't fill them in" "$(page alice "$path" | grep -c 'Use alice here')" 0
done
finish
