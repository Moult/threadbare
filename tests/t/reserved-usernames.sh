# Admin and trusted rights go by username, so a name config.php lists can't be signed up for: on a fresh install,
# or after an admin's account is deleted, whoever registered it first would become an admin
source "$(dirname "$0")/../lib.sh"; start
sed -i "s/'adminUsernames' => \['admin'\]/'adminUsernames' => ['admin', 'root']/; s/'mallory'\]/'mallory', 'helper']/" "$APP/config.php"
reg() { P guest register "username=$1" password=longenough password2=longenough "email=$1@example.org" answer=black; }
check "an admin name that isn't registered is refused" "$(reg root)" 400
check "in any case" "$(reg RooT)" 400
check "a trusted name is refused" "$(reg helper)" 400
check "no account created" "$(q 'SELECT COUNT(*) FROM users')" 4
check "the reason doesn't say the name is special" "$(rm -f "$(J g2)"; t=$(csrf g2 login); unlimit; C -b "$(J g2)" --data-urlencode csrf=$t -d username=root -d password=longenough -d password2=longenough -d email=r@example.org -d answer=black $B/register | grep -c 'may already be registered')" 1
check "other names still register" "$(reg rooty)" 200
finish
