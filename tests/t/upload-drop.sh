# Dropping files onto the box is a script on top of the upload page, which still works by itself
source "$(dirname "$0")/../lib.sh"; start alice
P alice post 'title=Hello' 'content=first' >/dev/null
js=$(C "$B/site.js")
check "the script takes files dropped on the box" "$(echo "$js" | grep -c 'addEventListener("drop"')" 1
check "and leaves other things dragged there, such as text, to the browser" "$(echo "$js" | grep -c 'includes("Files")')" 1
check "a picked file and a dropped one are sent the same way" "$(echo "$js" | grep -c 'uploadFile(')" 3
check "to the address that answers a script with the file's link" "$(echo "$js" | grep -c 'fetch(baseurl + "upload"')" 1
printf 'hello' > "$WORK/a.txt"
t=$(csrf alice upload)
answer=$(C -b "$(J alice)" -c "$(J alice)" -F csrf=$t -F useJS=true -F attachment=@"$WORK/a.txt" "$B/upload")
check "which also gives the token for the next file, so several can be dropped at once" "$(echo "$answer" | php -r '$a = json_decode(stream_get_contents(STDIN)); echo (int) ($a->success && preg_match("/^[0-9a-f]+$/", $a->csrf) && str_contains($a->url, "/files/"));')" 1
t2=$(echo "$answer" | php -r 'echo json_decode(stream_get_contents(STDIN))->csrf;')
check "and that token is accepted" "$(C -b "$(J alice)" -c "$(J alice)" -F csrf=$t2 -F useJS=true -F attachment=@"$WORK/a.txt" "$B/upload" | grep -c '"success":true')" 1
check "the reply box is still an ordinary form with a link to the upload page" "$(page alice thread/1 | grep -c '<a href="[^"]*upload" id="upload-link">')" 1
check "and so is the new thread page" "$(page alice post | grep -c '<a href="[^"]*upload" id="upload-link">')" 1
finish
