# Attach files with and without JavaScript; reject types that aren't allowed
source "$(dirname "$0")/../lib.sh"; start alice
printf 'hello' > "$WORK/a.txt"; printf '<html><body>x</body></html>' > "$WORK/x.html"
up() { local t=$(csrf alice upload); C -b "$(J alice)" -c "$(J alice)" -F csrf=$t "$@" "$B/upload"; }
check "upload form" "$(status alice upload)" 200
check "text file accepted" "$(up -o /dev/null -w '%{http_code}' -F attachment=@"$WORK/a.txt")" 200
check "stored under uploads/" "$(find "$APP/uploads" -name '*.txt' | wc -l | tr -d ' ')" 1
url=$(up -F useJS=true -F attachment=@"$WORK/a.txt" | php -r 'echo json_decode(stream_get_contents(STDIN))->url;')
check "JavaScript upload returns a /files/ URL" "$(echo "$url" | grep -c "^$B/files/")" 1
check "HTML file refused" "$(up -o /dev/null -w '%{http_code}' -F attachment=@"$WORK/x.html")" 403
printf 'GIF89a\001\000\001\000\200\000\000\000\000\000\377\377\377!\371\004\001\000\000\000\000,\000\000\000\000\001\000\001\000\000\002\002D\001\000;' > "$WORK/a.gif"
url=$(up -F useJS=true -F attachment=@"$WORK/a.gif" | php -r 'echo json_decode(stream_get_contents(STDIN))->url ?? "";')
check "a GIF is accepted and stored as .gif" "$(echo "$url" | grep -c "^$B/files/.*\.gif$") $(find "$APP/uploads" -name '*.gif' | wc -l | tr -d ' ')" '1 1'
cp "$WORK/x.html" "$WORK/fake.gif"
check "a file only named .gif is refused" "$(up -o /dev/null -w '%{http_code}' -F attachment=@"$WORK/fake.gif")" 403
check "the upload form offers .gif" "$(page alice upload | grep -c 'accept="[^"]*\.gif')" 1
check "and so does the README's nginx example, which is what serves it" "$(grep -c 'location ~ ^/files/.*(jpg|png|gif)' "$ROOT/README.md")" 1
check "guests cannot upload" "$(C -o /dev/null -w '%{http_code}' "$B/upload")" 303
finish
