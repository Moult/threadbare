# The database is in data/, not beside the code, so the directory holding app.php and config.php needn't be writable
source "$(dirname "$0")/../lib.sh"; start alice
P alice post title=Hello content=x >/dev/null
check "the forum uses data/threadbare.db" "$(q 'SELECT COUNT(*) FROM threads')" 1
check "nothing is written beside the code" "$(ls "$APP" | grep -c 'threadbare.db')" 0
check "the repository has an empty data/" "$(ls -A "$ROOT/data" | grep -v threadbare.db | tr "\n" " ")" ".gitkeep "
check "the README's setup command puts it there" "$(grep -c 'sqlite3 data/threadbare.db < db.sql' "$ROOT/README.md")" 1
finish
