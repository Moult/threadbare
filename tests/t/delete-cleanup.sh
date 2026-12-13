# Deleting a thread or a user deletes the record of who had read what.
source "$(dirname "$0")/../lib.sh"; start admin alice bob
P alice post title=One content=x >/dev/null                                                # thread 1
P bob thread/1 content=reply >/dev/null
P alice post title=Two content=y >/dev/null                                                # thread 2
page bob thread/1 >/dev/null; page alice thread/1 >/dev/null; page bob thread/2 >/dev/null
check "reading a thread is recorded" "$(q 'SELECT COUNT(*) FROM thread_reads WHERE thread_id = 1')" 2
P admin profile/delete/bob confirm=yes >/dev/null
check "deleting a user deletes their read marks" "$(q 'SELECT COUNT(*) FROM thread_reads')" 1
P admin thread/delete/1 >/dev/null
check "deleting a thread deletes its read marks" "$(q 'SELECT COUNT(*) FROM thread_reads')" 0
finish
