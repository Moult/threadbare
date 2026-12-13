# Over HTTPS the forum sends a plain Strict-Transport-Security header: includeSubDomains and preload commit the whole
# domain, so they're only sent when config.php asks for them
source "$(dirname "$0")/../lib.sh"; start
hsts() { C -D - -o /dev/null "$@" $B/ | grep -i '^Strict-Transport-Security:' | tr -d '\r'; }
check "no header over HTTP" "$(hsts)" ''
check "plain max-age by default" "$(hsts -H 'X-Test-Https: on')" 'Strict-Transport-Security: max-age=31536000'
sed -i "s/^];/    'hsts' => 'max-age=63072000; includeSubDomains; preload',\n];/" "$APP/config.php"
check "config.php can add to it" "$(hsts -H 'X-Test-Https: on')" 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'
sed -i "s/'hsts' => '[^']*'/'hsts' => ''/" "$APP/config.php"
check "or turn it off" "$(hsts -H 'X-Test-Https: on')" ''
check "the template's default is plain" "$(php -r '$c = include $argv[1]; echo $c["hsts"];' "$ROOT/config.php.template")" 'max-age=31536000'
finish
