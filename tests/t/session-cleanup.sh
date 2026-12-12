# Session files unused for 30 days are deleted by the forum itself, as Debian and Ubuntu turn PHP's clean-up off and
# only clean their own session directory. It runs on about one visit in a thousand; on every one here.
source "$(dirname "$0")/../lib.sh"; start
check "the forum sets how often" "$(grep -c "ini_set('session.gc_divisor', 1000);" "$APP/app.php")" 1
sed -i "s/ini_set('session.gc_divisor', 1000);/ini_set('session.gc_divisor', 1);/" "$APP/app.php"
touch -d '31 days ago' "$WORK/sessions/sess_stale"
touch -d '29 days ago' "$WORK/sessions/sess_recent"
login alice
check "a session unused for 31 days is deleted" "$([ -e "$WORK/sessions/sess_stale" ] && echo kept || echo deleted)" deleted
check "one used 29 days ago is kept" "$([ -e "$WORK/sessions/sess_recent" ] && echo kept || echo deleted)" kept
check "and the visitor's own session works" "$(status alice post)" 200
finish
