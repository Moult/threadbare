# A thread is made together with its first post. If the post can't be saved, no thread is left behind without one.
# EXPECT_FATAL: a trigger makes saving the post fail.
source "$(dirname "$0")/../lib.sh"; start alice
sql "CREATE TRIGGER fail_posts BEFORE INSERT ON posts BEGIN SELECT RAISE(ABORT, 'test failure'); END"
check "starting a thread fails when its post can't be saved" "$(P alice post title=Hello content=first)" 500
check "and leaves no thread" "$(q 'SELECT COUNT(*) FROM threads')" 0
sql "DROP TRIGGER fail_posts"
check "it works once nothing fails" "$(P alice post title=Hello content=first)" 303
check "making the thread and its post" "$(q "SELECT (SELECT COUNT(*) FROM threads) || ' ' || (SELECT COUNT(*) FROM posts)")" '1 1'
check "no transaction left open" "$(sql "BEGIN IMMEDIATE; COMMIT" 2>&1)" ''
finish
