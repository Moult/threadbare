# When hCaptcha can't be reached forms are refused, and when Akismet can't be reached posts go unchecked. Both are
# logged, so the cause can be found. Without an Akismet key, Akismet isn't called at all.
source "$(dirname "$0")/../lib.sh"
export https_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9  # the server can't reach hCaptcha
start
php -r '$db = new PDO("sqlite:" . $argv[1]);
    $db->prepare("INSERT INTO users(username, password, email, is_verified) VALUES(?, ?, ?, 1)")->execute(["carol", password_hash("pw-carol-long", PASSWORD_BCRYPT, ["cost" => 4]), "carol@example.invalid"]);' "$DB"
login carol
logged() { grep -c "$1" "$WORK/php-errors.log"; }
check "an untrusted user's post is accepted while Akismet is down" "$(P carol post 'title=Hello there' content=hello)" 303
check "and logged as unchecked" "$(logged 'Akismet could not be asked, so a post went unchecked')" 2   # title and body
sed -i "s/'akismetKey' => 'test-key'/'akismetKey' => ''/" "$APP/config.php"
check "without a key posts are accepted" "$(P carol thread/1 content=again)" 303
check "and Akismet isn't asked" "$(logged 'Akismet')" 2

php -r '$f = $argv[1]; file_put_contents($f, str_replace("{\n    return;", "{", file_get_contents($f)));' "$APP/app.php"  # the real checkCaptcha()
unlimit; t=$(csrf guest reset)
check "a form is refused while hCaptcha is down" "$(C -b "$(J guest)" -c "$(J guest)" -o /dev/null -w '%{http_code}' --data-urlencode "csrf=$t" -d email=alice@example.invalid -d h-captcha-response=x "$B/reset")" 403
check "and logged" "$(logged 'hCaptcha could not be asked, so a form was refused: .')" 1
check "no PHP warning" "$(logged 'PHP Warning')" 0
finish
