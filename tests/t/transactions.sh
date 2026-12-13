# Deleting a post or a user, moving a post and approving a user each change several things. If one of those changes
# fails, none of them is kept. EXPECT_FATAL: a trigger makes one write fail partway through each.
source "$(dirname "$0")/../lib.sh"; start admin alice bob
php -r '$db = new PDO("sqlite:" . $argv[1]);
    $db->prepare("INSERT INTO users(username, password, email, is_verified) VALUES(?, ?, ?, 1)")->execute(["carol", password_hash("pw-carol-long", PASSWORD_BCRYPT, ["cost" => 4]), "carol@example.invalid"]);' "$DB"
login carol
P alice post title=Hello content=first >/dev/null   # thread 1, post 1
P bob thread/1 content=second >/dev/null            # post 2
P carol thread/1 content=held >/dev/null            # post 3, awaiting approval
mkdir -p "$APP/uploads/aa/bb"; echo x > "$APP/uploads/aa/bb/file.txt"
sql "INSERT INTO uploads(path, user_id, ts_created) VALUES('aa/bb/file.txt', 2, 1)"
state() { q "SELECT (SELECT COUNT(*) FROM threads) || ' threads, ' || (SELECT COUNT(*) FROM posts) || ' posts, ' || (SELECT COUNT(*) FROM posts WHERE thread_id = 1) || ' in thread 1, ' || (SELECT COUNT(*) FROM posts WHERE is_approved = 0) || ' held, ' || (SELECT COUNT(*) FROM users) || ' users, ' || (SELECT COUNT(*) FROM users WHERE is_approved = 1) || ' approved'"; }
before=$(state)
check "starting state" "$before" '1 threads, 3 posts, 3 in thread 1, 1 held, 5 users, 0 approved'

sql "CREATE TRIGGER fail_threads BEFORE UPDATE ON threads BEGIN SELECT RAISE(ABORT, 'test failure'); END"
check "deleting a post fails when its thread can't be updated" "$(P alice post/delete/1)" 500
check "and the post is kept" "$(state)" "$before"
check "moving a post to a new thread fails" "$(P admin post/move/2 thread_id=0)" 500
check "leaving the post where it was and no new thread" "$(state)" "$before"
m=$(cat "$WORK/mail.log" | wc -l)
check "approving a user fails" "$(P admin approvals/approve/5)" 500
check "leaving the user and their post unapproved" "$(state)" "$before"
check "and nobody emailed about the post" "$(( $(cat "$WORK/mail.log" | wc -l) - m ))" 0
sql "DROP TRIGGER fail_threads"

sql "CREATE TRIGGER fail_users BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'test failure'); END"
check "deleting a user fails when the account can't be deleted" "$(P admin profile/delete/alice confirm=yes)" 500
check "and their posts are kept" "$(state)" "$before"
check "and their uploaded file" "$([ -e "$APP/uploads/aa/bb/file.txt" ] && echo kept)" kept
sql "DROP TRIGGER fail_users"

check "approving works once nothing fails" "$(P admin approvals/approve/5)" 303
check "moving too" "$(P admin post/move/2 thread_id=0)" 303
check "and deleting a post" "$(P alice post/delete/1)" 303
check "and deleting a user, files included" "$(P admin profile/delete/alice confirm=yes >/dev/null; [ -e "$APP/uploads/aa/bb/file.txt" ] || echo deleted)" deleted
check "final state" "$(state)" '2 threads, 2 posts, 1 in thread 1, 0 held, 4 users, 1 approved'
check "no transaction left open" "$(sql "BEGIN IMMEDIATE; COMMIT" 2>&1)" ''
finish
