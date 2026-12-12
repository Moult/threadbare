# An email SendGrid doesn't send is logged with the reason: a notification that fails is otherwise never noticed
source "$(dirname "$0")/../lib.sh"
export https_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9  # the server can't reach SendGrid
start alice bob
cp "$ROOT/app.php" "$APP/app.php"  # the real sendEmail() rather than the test stub
P alice post title=Hello content=x >/dev/null
check "a reply is posted though its notification can't be sent" "$(P bob thread/1 content=reply)" 303
check "and the failure is logged with a reason" "$(grep -c 'SendGrid did not send an email (HTTP 0): .' "$WORK/php-errors.log")" 1
check "no PHP warning or deprecation" "$(grep -c 'PHP Warning\|PHP Deprecated' "$WORK/php-errors.log")" 0
finish
