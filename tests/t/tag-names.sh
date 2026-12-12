# A tag with - or _ in its name can be browsed, and lists only its own threads
source "$(dirname "$0")/../lib.sh"; start alice
sed -i "s/'tags' => \[/'tags' => ['how-to', 'how_to', /" "$APP/config.php"
P alice post 'title=Hyphen thread' content=x 'tags[]=how-to' >/dev/null
P alice post 'title=Underscore thread' content=x 'tags[]=how_to' >/dev/null
check "a tag with a hyphen can be browsed" "$(status guest tag/how-to)" 200
check "and lists its thread" "$(page guest tag/how-to | grep -c 'Hyphen thread')" 1
check "a tag with an underscore lists its thread" "$(page guest tag/how_to | grep -c 'Underscore thread')" 1
check "but not the thread of a tag one character different" "$(page guest tag/how_to | grep -c 'Hyphen thread')" 0
check "its pages are counted the same way" "$(status guest tag/how_to/p2)" 404
check "a tag that isn't configured is still a 404" "$(status guest tag/how-2)" 404
check "the template says what a tag's name may hold" "$(php -r '$c = include $argv[1]; echo count(preg_grep("/^[A-Za-z0-9_-]{1,50}$/", $c["tags"])) === count($c["tags"]) ? "ok" : "bad";' "$ROOT/config.php.template")" ok
finish
