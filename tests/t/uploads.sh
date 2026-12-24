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
check "and so does the README's nginx example, which is what serves it" "$(grep -c 'location ~ ^/files/.*(jpg|png|gif' "$ROOT/README.md")" 1
# More kinds of file: each is stored under the extension of what it is
kind() { unlimit; sql "DELETE FROM uploads"; up -F useJS=true -F "attachment=@$WORK/$1" | php -r '$url = json_decode(stream_get_contents(STDIN))->url ?? NULL; echo $url ? pathinfo($url, PATHINFO_EXTENSION) : "refused";'; }
printf 'RIFF\x1a\x00\x00\x00WEBPVP8L\x0d\x00\x00\x00\x2f\x00\x00\x00\x10\x07\x10\x11\x11\x88\x88\xfe\x07\x00' > "$WORK/a.webp"
printf '\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free' > "$WORK/a.mp4"
printf '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>' > "$WORK/a.svg"
printf 'BLENDER-v300RENDH\x00\x00\x00' > "$WORK/a.blend"
printf 'hello' | gzip > "$WORK/a.gz"; cp "$WORK/a.gz" "$WORK/packed.blend"
printf 'PK\x03\x04\x14\x00\x00\x00\x08\x00junkjunkjunk' > "$WORK/a.docx"; cp "$WORK/a.docx" "$WORK/a.xlsx"; cp "$WORK/a.docx" "$WORK/a.ods"
printf '7z\xbc\xaf\x27\x1c\x00\x04abcdefghijklmnop' > "$WORK/a.7z"
printf 'Rar!\x1a\x07\x01\x00abcdefgh' > "$WORK/a.rar"
for f in a.webp a.mp4 a.svg a.blend packed.blend a.gz a.docx a.xlsx a.ods a.7z a.rar; do
    check "$f is stored as .${f##*.}" "$(kind $f)" "${f##*.}"
done
cp "$WORK/a.txt" "$WORK/text.blend"; cp "$WORK/a.txt" "$WORK/text.docx"
check "text named .blend is stored as the text it is" "$(kind text.blend)" txt
check "text named .docx is stored as the text it is" "$(kind text.docx)" txt
printf '#!/usr/bin/env python3\nimport os\nprint(os.getcwd())\n' > "$WORK/script.txt"; cp "$WORK/script.txt" "$WORK/script.py"
printf '{"a": [1, 2, 3], "b": "c"}\n' > "$WORK/data.txt"
check "a script saved as .txt is stored as text" "$(kind script.txt)" txt
check "and so is JSON saved as .txt" "$(kind data.txt)" txt
cp "$WORK/x.html" "$WORK/page.txt"
check "a web page saved as .txt is stored as text, which is how it is served" "$(kind page.txt)" txt
cp "$WORK/x.html" "$WORK/page.svg"; printf '<?xml version="1.0"?><html><script>1</script></html>' > "$WORK/xml.svg"
check "a web page named .svg is refused" "$(kind page.svg)" refused
check "XML that isn't an SVG is refused" "$(kind xml.svg)" refused
cp "$WORK/a.7z" "$WORK/renamed.png"
check "a file's name can't make it an image" "$(kind renamed.png)" 7z
check "the upload form offers the new kinds" "$(page alice upload | grep -c 'accept="[^"]*\.mp4[^"]*\.blend[^"]*\.xlsx')" 1
check "the README's nginx example shows images in the page" "$(grep -c 'location ~ ^/files/.*(jpg|png|gif|webp|bmp|ico|svg))' "$ROOT/README.md")" 1
check "and video, without the sandbox Chrome won't play it in" "$(grep -A4 'location ~ ^/files/.*\\.mp4)' "$ROOT/README.md" | grep -c "Content-Security-Policy \"default-src 'none'; media-src 'self'\"")" 1
check "and serves every other kind as a download" "$(grep -c 'location ~ ^/files/.*(pdf|txt|zip|ifc|rar|7z|gz|blend|docx|xlsx|odt|ods|odp)' "$ROOT/README.md")" 1
check "guests cannot upload" "$(C -o /dev/null -w '%{http_code}' "$B/upload")" 303
finish
