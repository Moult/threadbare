# A picture can be an avatar: it's shrunk to 64 pixels square, shown wherever the coloured initial was, replaced,
# removed (by its owner or an admin) and deleted with its owner. Without GD, everyone keeps their initial.
source "$(dirname "$0")/../lib.sh"; start alice bob admin
check "guests can't change a picture" "$(C -o /dev/null -w '%{http_code}' "$B/profile/avatar")" 303
alice=$(q "SELECT id FROM users WHERE username = 'alice'")
up() { unlimit; local u=$1 t=$(csrf $1 profile/avatar); shift; C -b "$(J $u)" -c "$(J $u)" -o /dev/null -w '%{http_code}' -F csrf=$t "$@" "$B/profile/avatar"; }

if ! php -r 'exit(function_exists("imagecreatefromstring") ? 0 : 1);'; then
    check "without GD the page says pictures can't be taken" "$(page alice profile/avatar | grep -c 'needs its GD extension')" 1
    printf 'x' > "$WORK/a.png"
    check "and an upload is refused" "$(up alice -F avatar=@"$WORK/a.png")" 403
    finish
fi

# A 300 x 200 picture, and a PNG that says it's 5000 x 5000 (only its heading is read, so it needn't be all there)
php -r '$i = imagecreatetruecolor(300, 200); imagefill($i, 0, 0, imagecolorallocate($i, 200, 30, 30)); imagepng($i, $argv[1]);' "$WORK/photo.png"
php -r '$ihdr = "IHDR" . pack("NNCCCCC", 5000, 5000, 8, 2, 0, 0, 0);
    file_put_contents($argv[1], "\x89PNG\r\n\x1a\n" . pack("N", 13) . $ihdr . pack("N", crc32($ihdr)) . pack("N", 0) . "IEND" . pack("N", crc32("IEND")));' "$WORK/huge.png"
printf 'not a picture' > "$WORK/fake.png"

P alice post title=Hello content=first >/dev/null
P bob thread/1 content=reply >/dev/null
P alice vote post_id=2 vote=1 page=1 >/dev/null
C -o /dev/null "$B/"; C -o /dev/null "$B/thread/1"     # guests fill the cache

check "the picture page has an upload form" "$(page alice profile/avatar | grep -c 'name="avatar"')" 1
check "a picture is accepted" "$(up alice -F avatar=@"$WORK/photo.png")" 303
first=$(q "SELECT avatar FROM users WHERE id = $alice")
check "it's saved under uploads/avatars/, named for its owner" "$(echo "$first" | grep -c "^avatars/$alice-[0-9a-f]*\.\(webp\|png\)$")" 1
check "64 pixels square" "$(php -r '$s = getimagesize($argv[1]); echo $s[0] . "x" . $s[1];' "$APP/uploads/$first")" 64x64
check "and is a few KB" "$([ "$(wc -c < "$APP/uploads/$first")" -lt 10000 ] && echo yes)" yes
img="src=\"$B/files/$first\""
check "the front page shows it, though guests had it cached" "$(C "$B/" | grep -c "$img")" 1
check "so does the thread, beside the post and the reaction" "$(C "$B/thread/1" | grep -o "$img" | wc -l | tr -d ' ')" 2
check "and the profile" "$(C "$B/profile/$alice" | grep -c "$img")" 2
check "bob, without one, still has his initial" "$(C "$B/thread/1" | grep -c '<span class="avatar avatar-[a-z]*">B</span>')" 1

check "a file that isn't a picture is refused" "$(up alice -F avatar=@"$WORK/fake.png")" 400
check "so is a picture too big to open" "$(up alice -F avatar=@"$WORK/huge.png")" 400
check "and the picture is unchanged" "$(q "SELECT avatar FROM users WHERE id = $alice")" "$first"

up alice -F avatar=@"$WORK/photo.png" >/dev/null
second=$(q "SELECT avatar FROM users WHERE id = $alice")
check "a new picture gets a new name, so browsers don't keep showing the old one" "$([ "$second" != "$first" ] && echo yes)" yes
check "and the old file is deleted" "$([ -f "$APP/uploads/$first" ] || echo gone)" gone

check "bob can't remove alice's picture" "$(P bob profile/avatar remove=1 user_id=$alice)" 303
check "it's still there" "$(q "SELECT avatar FROM users WHERE id = $alice")" "$second"
check "an admin is offered to remove it" "$(page admin profile/$alice | grep -c 'name="remove"')" 1
check "and can" "$(P admin profile/avatar remove=1 user_id=$alice)" 303
check "which deletes its file" "$(q "SELECT avatar IS NULL FROM users WHERE id = $alice") $([ -f "$APP/uploads/$second" ] || echo gone)" '1 gone'
check "and puts back her initial" "$(C "$B/thread/1" | grep -c '<span class="avatar avatar-[a-z]*">A</span>')" 1

up alice -F avatar=@"$WORK/photo.png" >/dev/null
third=$(q "SELECT avatar FROM users WHERE id = $alice")
P alice profile/avatar remove=1 >/dev/null
check "she can remove her own" "$(q "SELECT avatar IS NULL FROM users WHERE id = $alice") $([ -f "$APP/uploads/$third" ] || echo gone)" '1 gone'

up bob -F avatar=@"$WORK/photo.png" >/dev/null
bobs=$(q "SELECT avatar FROM users WHERE username = 'bob'")
P admin profile/delete/bob confirm=yes >/dev/null
check "deleting a user deletes their picture" "$([ -n "$bobs" ] && [ ! -f "$APP/uploads/$bobs" ] && echo yes)" yes

php -r '$db = new PDO("sqlite:" . $argv[1]);
  $db->prepare("INSERT INTO users(username, password, email, is_verified) VALUES(?, ?, ?, 1)")->execute(["newbie", password_hash("pw-newbie-long", PASSWORD_DEFAULT), "newbie@example.invalid"]);' "$DB"
login newbie
check "a user awaiting approval is told they can add one later" "$(page newbie profile/avatar | grep -c 'once an admin has approved')" 1
check "and can't upload one" "$(up newbie -F avatar=@"$WORK/photo.png")" 403
check "nor is anything saved" "$(ls "$APP/uploads/avatars" | grep -c "^$(q "SELECT id FROM users WHERE username = 'newbie'")-")" 0
finish
