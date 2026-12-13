# An admin's own emailed codes work while they're logged in, as well as usernames in place of a code
source "$(dirname "$0")/../lib.sh"; start admin alice
P admin profile/edit email=admin@example.invalid >/dev/null
code=$(lastmail profile/edit)
check "profile code emailed to the admin" "$([ -n "$code" ] && echo yes)" yes
check "the admin's own code opens the edit form" "$(page admin profile/edit/$code | grep -c 'name="bio"')" 1
check "and saves" "$(P admin profile/edit/$code email=admin@example.invalid 'bio=By code' >/dev/null; q "SELECT bio FROM users WHERE username = 'admin'")" 'By code'
check "a username still works for an admin" "$(page admin profile/edit/alice | grep -c 'name="bio"')" 1
check "someone else's code doesn't" "$(page admin profile/edit/$(mkcode alice profile) | grep -c 'name="bio"')" 0
check "a made-up code doesn't" "$(page admin profile/edit/nosuchcode | grep -c 'name="bio"')" 0
check "a username doesn't work for anyone else" "$(page alice profile/edit/admin | grep -c 'name="bio"')" 0
finish
