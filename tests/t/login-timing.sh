# Logging in as an unknown account takes as long as a wrong password, so timing doesn't reveal which accounts exist
export TEST_HASH_COST=9  # the other tests hash too quickly to time
source "$(dirname "$0")/../lib.sh"; start
attempt() { unlimit; local t=$(csrf guest login); C -b "$(J guest)" -c "$(J guest)" -o /dev/null -w '%{time_total}\n' --data-urlencode "csrf=$t" --data-urlencode "username=$1" --data-urlencode password=wrong-password-x "$B/login"; }
# The two are timed in turn and the fastest of each compared, so that other tests running at the same time,
# which slow some attempts and not others, don't decide the result
for i in 1 2 3 4 5; do attempt alice >> "$WORK/known"; attempt nobody-here >> "$WORK/unknown"; done
known=$(sort -n "$WORK/known" | head -1); unknown=$(sort -n "$WORK/unknown" | head -1)
echo "  fastest wrong password ${known}s, fastest unknown account ${unknown}s"
check "unknown account is at least half as slow as a wrong password" "$(awk -v k="$known" -v u="$unknown" 'BEGIN { print (u * 2 >= k) ? "y" : "n" }')" y
finish
