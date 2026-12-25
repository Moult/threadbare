<?php

$config = require_once (__DIR__ . '/config.php');
require_once (__DIR__ . '/Parsedown.php');

// Whatever goes wrong unexpectedly (the database staying locked, say) is logged, and the visitor gets the error page
// rather than PHP's own output. The log names where it happened, without the arguments, which can hold passwords.
set_exception_handler(function ($e) use ($config) {
    $via = implode(' < ', array_map(fn($frame) => $frame['function'] . '()', array_slice($e->getTrace(), 0, 10)));
    error_log('Uncaught ' . get_class($e) . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine() . ($via ? " via $via" : ''));
    if (headers_sent())
        exit;
    header('Content-Type: text/html; charset=UTF-8'); // Some pages had said JSON
    render(500, '500', $GLOBALS['data'] ?? ['baseurl' => $config['baseurl'], 'html_title' => $config['websiteTitle'], 'h1' => $config['websiteTitle']]);
});

// https://www.php.net/manual/en/session.security.ini.php
ini_set('session.cookie_lifetime', 0);
ini_set('session.use_cookies', 1);
ini_set('session.use_only_cookies', 1);
ini_set('session.use_strict_mode', 1);
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_secure', str_starts_with($config['baseurl'], 'https'));
ini_set('session.cookie_samesite', 'Lax'); // Not Strict, which browsers leave out when a link is followed from an email
ini_set('session.use_trans_sid', 0);
ini_set('session.cache_limiter', 'nocache');
ini_set('session.save_handler', 'files'); // The check below looks for the session's file
ini_set('session.save_path', $config['sessionSavePath']);
// PHP only deletes old session files if asked to: Debian and Ubuntu turn that off and clean just their own directory.
// So about one visit in a thousand with a session deletes the files of sessions unused for 30 days, which is also how
// long someone stays logged in without visiting (the default is 24 minutes).
ini_set('session.gc_maxlifetime', 30 * 86400);
ini_set('session.gc_probability', 1);
ini_set('session.gc_divisor', 1000);

// Each new session is a file, and a client that never keeps its cookie (most bots) would get one per request. So a
// session is only picked up here if the visitor already has one; pages with a form start one, further down.
$sessionId = $_COOKIE[session_name()] ?? NULL;
if (is_string($sessionId) && preg_match('/^[A-Za-z0-9,-]{1,128}$/', $sessionId) && is_file($config['sessionSavePath'] . '/sess_' . $sessionId)) {
    session_start();
    if (!empty($_SESSION['remember']) && $_SESSION['remember'] < time() - 86400)
        keepSessionCookie(); // Once a day, so someone who keeps visiting stays signed in
} else {
    $_SESSION = [];
    header('Cache-Control: no-store, no-cache, must-revalidate'); // As session_start() sends
}

if (empty($_SESSION['csrf']) || !is_array($_SESSION['csrf'])) {
    $_SESSION['csrf'] = [];
}

header("Content-Security-Policy: default-src 'self'; script-src 'self' https://hcaptcha.com https://*.hcaptcha.com; frame-src 'self' https://hcaptcha.com https://*.hcaptcha.com https://www.youtube.com; style-src 'self' https://hcaptcha.com https://*.hcaptcha.com; connect-src 'self' https://hcaptcha.com https://*.hcaptcha.com; img-src * data: blob:; media-src 'self' " . $config['cspUrls'] . "; base-uri 'none'; form-action 'self' https://duckduckgo.com; frame-ancestors 'none';"); // The search form redirects to DuckDuckGo
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
$hsts = $config['hsts'] ?? 'max-age=31536000';
if ($hsts !== '' && !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
    header('Strict-Transport-Security: ' . $hsts);
}
header('Referrer-Policy: strict-origin-when-cross-origin'); // Other sites learn the forum's address, not which page
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

$baseurl = $config['baseurl'];
$perPage = 25;
$db = new \PDO('sqlite:' . __DIR__ . '/data/threadbare.db'); // In a directory of its own, as PHP must be able to write to it
// WAL lets pages be read while something is written, and a request waits at most 5s for a write lock rather than 60s
$db->exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
$method = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?? ''; // Route on the path only, so ?utm_source= etc. don't 404
$basePath = rtrim(parse_url($baseurl, PHP_URL_PATH) ?? '', '/'); // '/forum' when the forum is at example.com/forum/
if ($basePath !== '' && ($uri === $basePath || str_starts_with($uri, $basePath . '/')))
    $uri = substr($uri, strlen($basePath));
$uri = trim($uri, '/');
// The stylesheet and script are asked for by when they last changed, so a browser or a CDN that kept the old ones
// never pairs them with a new page: a page and its script must agree on what the page's forms send.
$assets = max((int) @filemtime(__DIR__ . '/www/style.css'), (int) @filemtime(__DIR__ . '/www/site.js'));
$data = ['baseurl' => $baseurl, 'assets' => $assets, 'csrf' => $_SESSION['csrf'], 'captcha' => $config['hCaptchaSiteKey'], 'html_title' => $config['websiteTitle'], 'h1' => $config['websiteTitle'], 'blurb' => $config['blurb'], 'maxUploadMb' => $config['maxUploadMb']];
if (isset($_SESSION['username'])) {
    $data['is_logged_in'] = TRUE;
    $data['username'] = $_SESSION['username'];
    $data['user_id'] = $_SESSION['user_id'];
} else {
    $data['is_logged_in'] = FALSE;
}
if (isAdmin($config)) {
    $data['is_admin'] = TRUE;
    $data['pending_count'] = (int) $db->query('SELECT COUNT(*) FROM posts WHERE is_approved = 0')->fetchColumn();
    $data['flagged_count'] = (int) $db->query('SELECT COUNT(DISTINCT post_id) FROM votes WHERE value = -1')->fetchColumn();
}

function isAdmin($config)
{
    return isset($_SESSION['username']) && in_array($_SESSION['username'], $config['adminUsernames']);
}

function generateCsrf(&$data)
{
    $_SESSION['csrf'][] = $data['csrf'] = bin2hex(random_bytes(32));
    if (count($_SESSION['csrf']) > 50) {
        array_shift($_SESSION['csrf']);
    }
}

function checkCsrf(&$data)
{
    if (!isset($_POST['csrf']))
        render(403, '403', $data);
    foreach ($_SESSION['csrf'] as $csrf) {
        if (hash_equals($csrf, $_POST['csrf'])) {
            generateCsrf($data);
            return;
        }
    }
    render(403, '403', $data);
}

// The visitor's address. Behind a CDN or reverse proxy REMOTE_ADDR is the proxy's, so it comes from the header the proxy sets
function clientIp($config)
{
    $header = $config['clientIpHeader'] ?? '';
    if ($header !== '') {
        $addresses = explode(',', $_SERVER['HTTP_' . strtoupper(str_replace('-', '_', $header))] ?? '');
        $ip = trim(end($addresses)); // The last one is the address the proxy saw; earlier ones are whatever the client sent
        if (filter_var($ip, FILTER_VALIDATE_IP))
            return $ip;
    }
    return $_SERVER['REMOTE_ADDR'];
}

// Who rate limits count: an IPv6 visitor by their /64, as one connection usually has all of it
function clientKey($config)
{
    $ip = clientIp($config);
    return str_contains($ip, ':') ? bin2hex(substr(inet_pton($ip), 0, 8)) : $ip;
}

// Up to 100 new sessions per visitor in 10 minutes, enough for many people sharing an address
function startSession($config, $data)
{
    $key = 'ratelimit_' . md5($config['salt'] . clientKey($config) . 'session');
    apcu_add($key, 0, 600);
    if (apcu_inc($key) > 100)
        render(429, '429', $data);
    session_start();
    $_SESSION['csrf'] = [];
}

// Counts attempts by the visitor's address, or by $who when given: an account or an email address, which someone
// with many addresses could otherwise keep trying
function checkRateLimit($config, $data, $key = 'login', $limit = 3, $window = 300, $who = NULL)
{
    if (isset($_SESSION['username']) && in_array($_SESSION['username'], $config['adminUsernames']))
        return;
    $now = time();
    $rateKey = 'ratelimit_' . md5($config['salt'] . ($who ?? clientKey($config)) . $key);
    $record = apcu_fetch($rateKey);
    if (!$record) {
        $record = ['attempts' => 1, 'time' => $now];
    } elseif ($now - $record['time'] < $window) {
        $record['attempts']++;
        if ($record['attempts'] > $limit)
            render(429, '429', $data);
    } else {
        $record = ['attempts' => 1, 'time' => $now];
    }
    apcu_store($rateKey, $record, $window);
}

function logout()
{
    unset($_SESSION['username']);
    unset($_SESSION['user_id']);
    $_SESSION['csrf'] = [];
    session_unset();
    session_destroy();
}

function getSessionToken($db)
{
    $query = $db->prepare('SELECT session_token FROM users WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $_SESSION['user_id']);
    $query->execute();
    return $query->fetchColumn(0);
}

function checkSessionToken($baseurl, $db)
{
    if (isset($_SESSION['username']) && (empty($_SESSION['token']) || $_SESSION['token'] !== getSessionToken($db)))
    {
        logout();
        redirect($baseurl . 'login');
    }
}

function regenerateSessionToken($db, $userId)
{
    $token = bin2hex(random_bytes(32));
    $query = $db->prepare('UPDATE users SET session_token = :session_token WHERE id = :id');
    $query->bindValue(':id', $userId);
    $query->bindValue(':session_token', $token);
    $query->execute();
    // Keep the current session only if it belongs to that user (e.g. not an admin editing someone else)
    if (isset($_SESSION['user_id']) && (int) $_SESSION['user_id'] === (int) $userId)
        $_SESSION['token'] = $token;
}

// Returns FALSE unless hCaptcha confirms the response, including when it can't be reached
function checkCaptcha($config)
{
    $request = ['secret' => $config['hCaptchaSecretKey'], 'response' => $_POST['h-captcha-response'] ?? ''];
    $verify = curl_init();
    curl_setopt($verify, CURLOPT_URL, 'https://hcaptcha.com/siteverify');
    curl_setopt($verify, CURLOPT_POST, true);
    curl_setopt($verify, CURLOPT_POSTFIELDS, http_build_query($request));
    curl_setopt($verify, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($verify, CURLOPT_CONNECTTIMEOUT, 5); // A request waiting on a slow service holds a PHP worker
    curl_setopt($verify, CURLOPT_TIMEOUT, 10);
    $response = curl_exec($verify);
    $responseData = json_decode((string) $response);
    if (!isset($responseData->success)) // Sign-ups and resets are refused until it's back, so say why
        error_log('hCaptcha could not be asked, so a form was refused: ' . (curl_error($verify) ?: 'unexpected answer'));
    return !empty($responseData->success);
}

function validateLogin($db)
{
    if (isset($_POST['username']) && isset($_POST['password']) && strlen($_POST['username']) <= 50) {
        $query = $db->prepare('SELECT id, username, password FROM users WHERE (username = :username OR LOWER(email) = LOWER(:email)) AND is_verified = 1');
        $query->bindParam(':username', $_POST['username']);
        $query->bindParam(':email', $_POST['username']);
        $query->execute();
        $row = $query->fetch();
        if (!$row) {
            password_hash($_POST['password'], PASSWORD_DEFAULT); // As slow as a wrong password, so timing doesn't reveal which accounts exist
            return FALSE;
        }
        if (password_verify($_POST['password'], $row['password']))
            return $row;
    }
    return FALSE;
}

// "Keep me signed in". The session cookie otherwise has no expiry, so the browser drops it when it closes. This sends
// it again with one: 30 days, which is how long the server keeps a session that isn't used (session.gc_maxlifetime).
function keepSessionCookie()
{
    $params = session_get_cookie_params();
    setcookie(session_name(), session_id(), [
        'expires' => time() + 30 * 86400,
        'path' => $params['path'],
        'domain' => $params['domain'],
        'secure' => $params['secure'],
        'httponly' => $params['httponly'],
        'samesite' => $params['samesite'],
    ]);
    $_SESSION['remember'] = time(); // When the cookie was last sent
}

function login($db, $user)
{
    session_regenerate_id(TRUE);
    unset($_SESSION['remember']);
    if (!empty($_POST['remember']))
        keepSessionCookie();
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['username'] = $user['username'];
    $_SESSION['token'] = getSessionToken($db);
    if (!$_SESSION['token']) {
        regenerateSessionToken($db, $user['id']);
    }
}

function validateProfile($config, $baseurl, $db, $userId)
{
    $errors = [];
    if (!isset($_POST['email']) || !is_string($_POST['email']) || strlen($_POST['email']) < 3 || strlen($_POST['email']) > 50) {
        $errors[] = 'Email needs to be at least 3-50 characters long.';
    }
    if (isset($_POST['email'])) {
        $email = filter_var($_POST['email'], FILTER_SANITIZE_EMAIL);
        $_POST['email'] = $email;
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Email is not valid.';
        } else if (isEmailTaken($db, $email, $userId)) {
            $errors[] = 'Email is already in use.';
        }
    }
    if (!isset($_POST['bio']) || !is_string($_POST['bio']) || strlen($_POST['bio']) > 500) {
        $errors[] = 'Bio must not exceed 500 characters.';
    } else if (!in_array($_SESSION['username'], $config['adminUsernames']) && !in_array($_SESSION['username'], $config['trustedUsernames']) && isSpam($config, $baseurl, $_POST['bio'])) {
        $errors[] = 'Bio looks spamlike. Please reach out for help in the live chat.';
    }
    return $errors;
}

function validatePassword()
{
    $errors = [];
    $fields = ['password', 'password2'];
    foreach ($fields as $field) {
        if (!isset($_POST[$field]) || !is_string($_POST[$field]) || strlen($_POST[$field]) < 8 || strlen($_POST[$field]) > 50) {
            $errors[] = ucfirst(trim($field, '2')) . ' needs to be 8-50 characters long.';
        }
    }
    if (isset($_POST['password']) && isset($_POST['password2']) && $_POST['password'] !== $_POST['password2']) {
        $errors[] = 'Passwords do not match.';
    }
    return $errors;
}

function validateRegistration($config, $db)
{
    $errors = [];
    $fields = ['username', 'password', 'password2', 'email', 'answer'];
    foreach ($fields as $field) {
        $min = in_array($field, ['password', 'password2']) ? 8 : 3;
        if (!isset($_POST[$field]) || !is_string($_POST[$field]) || strlen($_POST[$field]) < $min || strlen($_POST[$field]) > 50) {
            $errors[] = ucfirst(trim($field, '2')) . " needs to be $min-50 characters long.";
        }
        if (isset($_POST[$field])) {
            $_POST[$field] = str_replace(["\r", "\n"], '', $_POST[$field]);
        }
    }
    if (isset($_POST['username']) && !preg_match('/^[a-zA-Z0-9_-]+$/', $_POST['username'])) {
        $errors[] = 'Username can only contain letters, numbers, underscores, and hyphens.';
    }
    if (isset($_POST['password']) && isset($_POST['password2']) && $_POST['password'] !== $_POST['password2']) {
        $errors[] = 'Passwords do not match.';
    }
    if (isset($_POST['email'])) {
        $email = filter_var($_POST['email'], FILTER_SANITIZE_EMAIL);
        $_POST['email'] = $email;
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Email is not valid.';
        }
    }
    if (isset($_POST['answer']) && strtolower($_POST['answer']) != strtolower($config['iqAnswer'])) {
        $errors[] = 'The answer is wrong.';
    }
    // A name config.php gives admin or trusted rights to can't be signed up for, or whoever got there first would have them
    $reserved = array_map('strtolower', array_merge($config['adminUsernames'], $config['trustedUsernames']));
    if (isset($_POST['username']) && is_string($_POST['username']) && in_array(strtolower($_POST['username']), $reserved)) {
        $errors[] = 'Username or email may already be registered.';
    }
    if (isset($_POST['username']) && isset($_POST['email'])) {
        // Usernames differing only in case would look alike and share @mentions
        // Nor can two accounts have addresses differing only in case
        $query = $db->prepare('SELECT COUNT(id) FROM users WHERE LOWER(username) = LOWER(:username) OR LOWER(email) = LOWER(:email)');
        $query->bindParam(':username', $_POST['username']);
        $query->bindParam(':email', $_POST['email']);
        $query->execute();
        if ($query->fetchColumn() !== 0) {
            $errors[] = 'Username or email may already be registered.';
        }
    }
    return $errors;
}

// Runs $work as a single change to the database: if any of it fails, none of it is kept. One may run inside another.
function transaction($db, $work)
{
    static $depth = 0;
    if ($depth === 0)
        $db->exec('BEGIN IMMEDIATE'); // Waits its turn to write now, as a transaction that reads first can't wait later
    $depth++;
    try {
        $result = $work();
    } catch (Throwable $e) {
        if (--$depth === 0)
            $db->exec('ROLLBACK');
        throw $e;
    }
    if (--$depth === 0)
        $db->exec('COMMIT');
    return $result;
}

function deleteUser($db, $id)
{
    $paths = transaction($db, function () use ($db, $id) {
        // Remove posts one by one so threads with other people's replies pass to them instead of cascading away
        $query = $db->prepare('SELECT id, thread_id FROM posts WHERE user_id = :user_id');
        $query->bindValue(':user_id', $id);
        $query->execute();
        foreach ($query->fetchAll() as $row) {
            removePost($db, $row['id'], $row['thread_id']);
        }

        $query = $db->prepare('SELECT path FROM uploads WHERE user_id = :user_id UNION ALL SELECT avatar FROM users WHERE id = :user_id AND avatar IS NOT NULL');
        $query->bindValue(':user_id', $id);
        $query->execute();
        $paths = $query->fetchAll(PDO::FETCH_COLUMN, 0);

        $query = $db->prepare('DELETE FROM users WHERE id = :id LIMIT 1');
        $query->bindValue(':id', $id);
        $query->execute();
        return $paths;
    });

    // Remove the user's uploaded files, once it's certain the user is gone; their rows went with the user
    foreach ($paths as $path) {
        @unlink(__DIR__ . '/uploads/' . $path);
    }
}

// Sign-ups nobody verified within a week are removed, so they don't hold a username or an email address for good.
// A week counts from the last verification email, and an account with posts (an imported one, say) is never removed.
function deleteStaleSignups($db)
{
    $query = $db->prepare('DELETE FROM users WHERE is_verified = 0
        AND id NOT IN (SELECT user_id FROM verifications WHERE ts_created > :since)
        AND NOT EXISTS (SELECT 1 FROM posts WHERE user_id = users.id)');
    $query->bindValue(':since', time() - 7 * 86400);
    $query->execute();
}

function addUser($db)
{
    $query = $db->prepare('INSERT INTO users(username, password, email, is_verified) VALUES(:username, :password, :email, 0)');
    $query->bindValue(':username', $_POST['username']);
    $query->bindValue(':password', password_hash($_POST['password'], PASSWORD_DEFAULT));
    $query->bindValue(':email', $_POST['email']);
    $query->execute();
    return $db->lastInsertId();
}

function getUserByEmail($db, $email)
{
    $email = substr(trim($email), 0, 50);
    $query = $db->prepare('SELECT id, email FROM users WHERE LOWER(email) = LOWER(:email)');
    $query->bindValue(':email', $email);
    $query->execute();
    return $query->fetch();
}

// $purpose is 'verify', 'reset' or 'profile'; a code only works for its purpose, for a day
function generateVerification($db, $userId, $purpose)
{
    // Replace only a code for the same purpose: asking for, say, a verification email mustn't cancel a reset link
    $query = $db->prepare('DELETE FROM verifications WHERE user_id = :user_id AND purpose = :purpose');
    $query->bindValue(':user_id', $userId);
    $query->bindValue(':purpose', $purpose);
    $query->execute();

    $code = bin2hex(random_bytes(32));
    $query = $db->prepare('INSERT INTO verifications(code, user_id, purpose, ts_created) VALUES(:code, :user_id, :purpose, :ts_created)');
    $query->bindValue(':code', $code);
    $query->bindValue(':user_id', $userId);
    $query->bindValue(':purpose', $purpose);
    $query->bindValue(':ts_created', time());
    $query->execute();
    return $code;
}

function sendEmail($config, $to, $subject, $content)
{
    try {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, 'https://api.sendgrid.com/v3/mail/send');
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 5); // A request waiting on a slow service holds a PHP worker
        curl_setopt($ch, CURLOPT_TIMEOUT, 10);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, 'POST');
        curl_setopt($ch, CURLOPT_HTTPHEADER, [
            'Authorization: Bearer ' . $config['sendGridKey'], 'Content-Type: application/json'
        ]);
        $data = [
            "personalizations" => $to,
            "from" => ["email" => $config['emailFrom'], "name" => $config['websiteTitle']],
            "reply_to" => ["email" => $config['emailFrom'], "name" => $config['websiteTitle']],
            "subject" => $subject,
            "content" => [["type" => "text/plain", "value" => $content]]
        ];
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
        $response = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        if ($status !== 202) // Nobody is told when a notification isn't sent, so the log is the only place to see it
            error_log('SendGrid did not send an email (HTTP ' . $status . '): ' . (curl_error($ch) ?: substr((string) $response, 0, 300)));
        return ($status === 202);
    } catch (Exception $e) {
        return FALSE;
    }
}

function sendVerificationEmail($config, $email, $code)
{
    $email = filter_var($email, FILTER_SANITIZE_EMAIL);
    $url = $config['baseurl'] . 'verify/' . $code;
    $content = "Welcome to the forums!\n\nYou've just registered a new account. If this wasn't you, ignore this email. Click this link to verify your account:\n\n" . $url;
    $to = [["to" => [["email" => $email]]]];
    return sendEmail($config, $to, 'Verify your ' . $config['websiteTitle'] . ' Account', $content);
}

function sendResetEmail($config, $email, $code)
{
    $email = filter_var($email, FILTER_SANITIZE_EMAIL);
    $url = $config['baseurl'] . 'reset/' . $code;
    $content = "To reset your password, click the link below. If this wasn't you, ignore this email.\n\n" . $url;
    $to = [["to" => [["email" => $email]]]];
    return sendEmail($config, $to, 'Reset ' . $config['websiteTitle'] . ' Password', $content);
}

function sendProfileEmail($config, $email, $code)
{
    $email = filter_var($email, FILTER_SANITIZE_EMAIL);
    $url = $config['baseurl'] . 'profile/edit/' . $code;
    $content = "To edit your user profile, click the link below. If this wasn't you, ignore this email.\n\n" . $url;
    $to = [["to" => [["email" => $email]]]];
    return sendEmail($config, $to, 'Edit ' . $config['websiteTitle'] . ' Profile', $content);
}

function sendEmailChangeEmail($config, $email, $code)
{
    $email = filter_var($email, FILTER_SANITIZE_EMAIL);
    $url = $config['baseurl'] . 'email/' . $code;
    $content = "To use this address for your account, click the link below. If this wasn't you, ignore this email.\n\n" . $url;
    $to = [["to" => [["email" => $email]]]];
    return sendEmail($config, $to, 'Confirm your ' . $config['websiteTitle'] . ' email', $content);
}

function sendNotificationEmails($config, $db, $threadId, $userId, $poster, $postContent)
{
    $emails = [];
    $query = $db->prepare('SELECT title FROM threads WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $threadId);
    $query->execute();
    $title = $query->fetchColumn(0);

    $query = $db->prepare('SELECT email FROM users WHERE id = :user_id LIMIT 1');
    $query->bindValue(':user_id', $userId);
    $query->execute();
    $myEmail = $query->fetchColumn(0);

    // Mentions: only the first 20 people, as each is a lookup and an email
    preg_match_all('/@([a-zA-Z0-9_-]{1,50})/', $postContent, $matches);
    if (!empty($matches[1])) {
        $usernames = array_slice(array_unique(array_map('strtolower', $matches[1])), 0, 20);
        foreach ($usernames as $username) {
            // Only verified accounts: an unverified one may carry the address of someone who never signed up
            $query = $db->prepare('SELECT email FROM users WHERE LOWER(username) = LOWER(:username) AND notifications = 1 AND is_verified = 1 LIMIT 1');
            $query->bindValue(':username', $username, PDO::PARAM_STR);
            $query->execute();
            $email = $query->fetchColumn();
            $filteredEmail = filter_var(trim($email), FILTER_SANITIZE_EMAIL);
            if (filter_var($filteredEmail, FILTER_VALIDATE_EMAIL) && strcasecmp($filteredEmail, $myEmail) !== 0) {
                $emails[] = $email;
            }
        }
    }

    // Those in thread
    $query = $db->prepare('SELECT DISTINCT u.email FROM posts AS p LEFT JOIN users AS u ON p.user_id = u.id WHERE p.thread_id = :thread_id AND p.is_approved = 1 AND u.notifications = 1');
    $query->bindValue(':thread_id', $threadId);
    $query->execute();
    $rawEmails = $query->fetchAll(PDO::FETCH_COLUMN, 0);

    foreach ($rawEmails as $email) {
        $filteredEmail = filter_var(trim($email), FILTER_SANITIZE_EMAIL);
        if (filter_var($filteredEmail, FILTER_VALIDATE_EMAIL) && strcasecmp($filteredEmail, $myEmail) !== 0) {
            $emails[] = $filteredEmail;
        }
    }
    if (!$emails)
        return;

    $url = $config['baseurl'] . 'thread/' . $threadId . '/latest';
    $url2 = $config['baseurl'] . 'notifications';
    $title = preg_replace('/[\x00-\x1F\x7F]/u', '', $title);
    $poster = preg_replace('/[\x00-\x1F\x7F]/u', '', $poster);
    $content = $poster . ' has posted on the thread "' . $title . '". Check it out!' . "\n\n" . $url;
    $content .= "\n\n" . "If you don't want notifications, sign in then visit this page:" . "\n\n" . $url2;
    $subject = '[' . $config['websiteTitle'] . '] ' . $poster . ' commented on ' . $title;
    $to = [];
    foreach (array_unique($emails) as $email) {
        $to[] = ["to" => [["email" => $email]]];
    }
    $sent = TRUE;
    foreach (array_chunk($to, 1000) as $batch) { // SendGrid refuses a message to more than 1000
        $sent = sendEmail($config, $batch, $subject, $content) && $sent;
    }
    return $sent;
}

function checkVerificationCode($config, $db, $code, $purpose)
{
    $query = $db->prepare('SELECT user_id FROM verifications WHERE code = :code AND purpose = :purpose AND ts_created > :since LIMIT 1');
    $query->bindValue(':code', $code);
    $query->bindValue(':purpose', $purpose);
    $query->bindValue(':since', time() - 86400);
    $query->execute();
    $userId = $query->fetchColumn(0);
    // A code only works for its owner: being logged in as someone else doesn't make it yours
    if ($userId && (!isset($_SESSION['user_id']) || (int) $userId === (int) $_SESSION['user_id']))
        return $userId;
    if (!isAdmin($config))
        return FALSE;
    // An admin can also give anyone's username in place of a code
    $query = $db->prepare('SELECT id FROM users WHERE username = :code LIMIT 1');
    $query->bindValue(':code', $code);
    $query->execute();
    return $query->fetchColumn(0);
}

function isEmailTaken($db, $email, $userId)
{
    $query = $db->prepare('SELECT COUNT(id) FROM users WHERE LOWER(email) = LOWER(:email) AND id != :id');
    $query->bindValue(':email', $email);
    $query->bindValue(':id', $userId);
    $query->execute();
    return $query->fetchColumn() > 0;
}

function updateProfile($db, $id)
{
    $query = $db->prepare('UPDATE users SET bio = :bio WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $id);
    $query->bindValue(':bio', $_POST['bio']);
    $query->execute();

    $query = $db->prepare('DELETE FROM verifications WHERE user_id = :user_id');
    $query->bindValue(':user_id', $id);
    $query->execute();
}

function isEmailChanged($db, $id, $email)
{
    $query = $db->prepare('SELECT email FROM users WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $id);
    $query->execute();
    return $query->fetchColumn() !== $email;
}

// Holds the new address as pending until confirmed; returns the code to confirm it
function requestEmailChange($db, $id, $email)
{
    $code = bin2hex(random_bytes(32));
    $query = $db->prepare('UPDATE users SET pending_email = :email, pending_email_code = :code, pending_email_ts = :ts WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $id);
    $query->bindValue(':email', $email);
    $query->bindValue(':code', $code);
    $query->bindValue(':ts', time());
    $query->execute();
    return $code;
}

// The account and new address a confirmation code is for, or FALSE if the code doesn't work
function getPendingEmail($db, $code)
{
    $query = $db->prepare('SELECT id, pending_email FROM users WHERE pending_email_code = :code AND pending_email_ts > :since LIMIT 1');
    $query->bindValue(':code', $code);
    $query->bindValue(':since', time() - 86400); // Like other emailed codes, it works for a day
    $query->execute();
    $row = $query->fetch();
    if (!$row || isEmailTaken($db, $row['pending_email'], $row['id']))
        return FALSE;
    return $row;
}

function confirmEmail($db, $code)
{
    $row = getPendingEmail($db, $code);
    if (!$row)
        return FALSE;

    $query = $db->prepare('UPDATE users SET email = pending_email, pending_email = NULL, pending_email_code = NULL, pending_email_ts = NULL WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $row['id']);
    $query->execute();
    return TRUE;
}

function updatePassword($db, $id)
{
    $query = $db->prepare('UPDATE users SET password = :password WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $id);
    $query->bindValue(':password', password_hash($_POST['password'], PASSWORD_DEFAULT));
    $query->execute();

    $query = $db->prepare('DELETE FROM verifications WHERE user_id = :user_id');
    $query->bindValue(':user_id', $id);
    $query->execute();
}

function updatePost($db, $id)
{
    $query = $db->prepare('UPDATE posts SET content = :content, html = :html, ts_updated = :ts_updated WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $id);
    $query->bindValue(':content', $_POST['content']);
    $query->bindValue(':html', renderPost($_POST['content']));
    $query->bindValue(':ts_updated', time());
    $query->execute();
}

function movePost($db, $id, $threadId)
{
    transaction($db, function () use ($db, $id, $threadId) {
        $oldThreadId = getThreadId($db, $id);
        $query = $db->prepare('SELECT id FROM threads WHERE id = :thread_id LIMIT 1');
        $query->bindValue(':thread_id', $threadId);
        $query->execute();
        if (!$query->fetchColumn(0)) {
            $_POST['title'] = 'New Thread';
            $threadId = addThread($db);
        }

        $query = $db->prepare('UPDATE posts SET thread_id = :thread_id WHERE id = :id LIMIT 1');
        $query->bindValue(':id', $id);
        $query->bindValue(':thread_id', $threadId);
        $query->execute();

        // The thread goes to the first approved poster: a held post's author mustn't get it
        $query = $db->prepare('
            SELECT
                (SELECT user_id FROM posts WHERE thread_id = :thread_id ORDER BY is_approved DESC, id ASC LIMIT 1) AS first_user_id,
                (SELECT user_id FROM posts WHERE thread_id = :thread_id AND is_approved = 1 ORDER BY id DESC LIMIT 1) AS last_user_id
        ');
        $query->bindValue(':thread_id', $threadId, PDO::PARAM_INT);
        $query->execute();
        $row = $query->fetch(PDO::FETCH_ASSOC);

        $query = $db->prepare('UPDATE threads SET user_id = :user_id, last_user_id = :last_user_id WHERE id = :thread_id LIMIT 1');
        $query->bindValue(':thread_id', $threadId, PDO::PARAM_INT);
        $query->bindValue(':user_id', $row['first_user_id'], PDO::PARAM_INT);
        $query->bindValue(':last_user_id', $row['last_user_id'], PDO::PARAM_INT);
        $query->execute();

        // Don't leave the old thread behind with no posts
        $query = $db->prepare('DELETE FROM threads WHERE id = :id AND NOT EXISTS (SELECT 1 FROM posts WHERE thread_id = :id)');
        $query->bindValue(':id', $oldThreadId);
        $query->execute();
    });
}

function updateThread($db, $id)
{
    $query = $db->prepare('UPDATE threads SET title = :title, tags = :tags WHERE id = :id');
    $query->bindValue(':title', $_POST['title']);
    $query->bindValue(':tags', isset($_POST['tags']) ? implode(",", $_POST['tags']) : '');
    $query->bindValue(':id', $id);
    $query->execute();
}

// The account a verification code is for, or FALSE if the code doesn't work
function getVerifyingUser($db, $code)
{
    $query = $db->prepare('SELECT users.id, users.username FROM verifications JOIN users ON users.id = verifications.user_id
        WHERE code = :code AND purpose = :purpose AND verifications.ts_created > :since LIMIT 1');
    $query->bindValue(':code', $code);
    $query->bindValue(':purpose', 'verify');
    $query->bindValue(':since', time() - 86400);
    $query->execute();
    return $query->fetch();
}

function verifyUser($db, $code)
{
    $row = getVerifyingUser($db, $code);
    if (!$row)
        return FALSE;

    $query = $db->prepare('DELETE FROM verifications WHERE user_id = :user_id');
    $query->bindValue(':user_id', $row['id']);
    $query->execute();

    $query = $db->prepare('UPDATE users SET is_verified = 1 WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $row['id']);
    $query->execute();
    return TRUE;
}

function validateThread($config, $baseurl, &$errors)
{
    if (!isset($_POST['title']) || !is_string($_POST['title']) || strlen($_POST['title']) < 3 || strlen($_POST['title']) > 100) {
        $errors[] = 'Post title must be 3-100 characters.';
    } else if (isset($_POST['title']) && is_string($_POST['title'])) {
        $_POST['title'] = str_replace(["\r", "\n"], '', $_POST['title']);
        if (!in_array($_SESSION['username'], $config['adminUsernames']) && !in_array($_SESSION['username'], $config['trustedUsernames']) && isSpam($config, $baseurl, $_POST['title'])) {
            $errors[] = 'Thread title looks spamlike. Please reach out for help in the live chat.';
        }
    }
    if (isset($_POST['tags'])) {
        foreach ($_POST['tags'] as $tag) {
            if (!in_array($tag, $config['tags'])) {
                $errors[] = 'Tag is invalid.';
                break;
            }
        }
    }
}

function validatePost($config, $baseurl, &$errors)
{
    if (!isset($_POST['content']) || !is_string($_POST['content']) || strlen($_POST['content']) < 1 || strlen($_POST['content']) > POST_MAX) {
        $errors[] = 'Post content must not be blank or exceed 30,000 characters.';
    } else if (preg_match(POST_TOO_NESTED, $_POST['content']) !== 0 || strlen(renderPost($_POST['content'])) > POST_HTML_MAX) {
        $errors[] = 'Post formatting is too complicated to show. Please simplify it.';
    } else if (!in_array($_SESSION['username'], $config['adminUsernames']) && !in_array($_SESSION['username'], $config['trustedUsernames']) && isSpam($config, $baseurl, $_POST['content'])) {
        $errors[] = 'Post body looks spamlike. Please reach out for help in the live chat.';
    }
}

function addThread($db)
{
    $query = $db->prepare('INSERT INTO threads(title, user_id, ts_created, ts_updated, tags) VALUES(:title, :user_id, :ts_created, :ts_updated, :tags)');
    $query->bindValue(':title', $_POST['title']);
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':ts_created', time());
    $query->bindValue(':ts_updated', time());
    $query->bindValue(':tags', isset($_POST['tags']) ? implode(",", $_POST['tags']) : '');
    $query->execute();
    return $db->lastInsertId();
}

function addPost($db, $threadId, $isApproved)
{
    $query = $db->prepare('INSERT INTO posts(thread_id, user_id, content, html, ts_created, ts_updated, is_approved) VALUES(:thread_id, :user_id, :content, :html, :ts_created, :ts_updated, :is_approved)');
    $query->bindValue(':thread_id', $threadId);
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':content', $_POST['content']);
    $query->bindValue(':html', renderPost($_POST['content']));
    $query->bindValue(':ts_created', time());
    $query->bindValue(':ts_updated', time());
    $query->bindValue(':is_approved', $isApproved ? 1 : 0, PDO::PARAM_INT);
    $query->execute();
    $postId = $db->lastInsertId();
    if (!$isApproved)
        return $postId; // A held post doesn't bump the thread until it's approved

    $query = $db->prepare('UPDATE threads SET last_user_id = :user_id, ts_updated = :ts_updated WHERE id = :thread_id');
    $query->bindValue(':thread_id', $threadId);
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':ts_updated', time());
    $query->execute();
    return $postId;
}

// A form sent twice, by a second press of the button while the first is still being answered, would post twice and email
// everyone twice. So the same words from the same person in the same thread within five minutes are the post already
// made. With a $title it looks for a thread they started with that title and those words instead.
function findDuplicatePost($db, $threadId, $title = NULL)
{
    $sql = 'SELECT p.id, p.thread_id FROM posts AS p';
    if ($title !== NULL)
        $sql .= ' JOIN threads AS t ON t.id = p.thread_id AND t.user_id = p.user_id AND t.title = :title';
    $sql .= ' WHERE p.user_id = :user_id AND p.ts_created > :since AND p.content = :content';
    if ($title === NULL)
        $sql .= ' AND p.thread_id = :thread_id';
    $query = $db->prepare($sql . ' ORDER BY p.id DESC LIMIT 1');
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':since', time() - 300, PDO::PARAM_INT);
    $query->bindValue(':content', $_POST['content']);
    if ($title !== NULL)
        $query->bindValue(':title', $title);
    else
        $query->bindValue(':thread_id', $threadId, PDO::PARAM_INT);
    $query->execute();
    return $query->fetch(PDO::FETCH_ASSOC);
}

// Admins, trusted users and users an admin has approved post straight away; everyone else's posts are held
function isApproved($config, $db)
{
    if (isAdmin($config) || in_array($_SESSION['username'], $config['trustedUsernames']))
        return TRUE;
    $query = $db->prepare('SELECT is_approved FROM users WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $_SESSION['user_id']);
    $query->execute();
    return (bool) $query->fetchColumn();
}

// Tells the admins when a user's first post is held, rather than for every post after it
function sendApprovalRequestEmail($config, $db)
{
    $query = $db->prepare('SELECT COUNT(*) FROM posts WHERE user_id = :user_id AND is_approved = 0');
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->execute();
    if ($query->fetchColumn() !== 1 || !$config['adminUsernames'])
        return;

    $query = $db->prepare('SELECT email FROM users WHERE username IN (' . implode(',', array_fill(0, count($config['adminUsernames']), '?')) . ')');
    $query->execute(array_values($config['adminUsernames']));
    $to = [];
    foreach ($query->fetchAll(PDO::FETCH_COLUMN, 0) as $email) {
        $to[] = ["to" => [["email" => $email]]];
    }
    if (!$to)
        return;
    $username = preg_replace('/[\x00-\x1F\x7F]/u', '', $_SESSION['username']);
    $content = $username . " has posted for the first time. Their posts are hidden until an admin approves them:\n\n" . $config['baseurl'] . 'approvals';
    return sendEmail($config, $to, '[' . $config['websiteTitle'] . '] ' . $username . ' is awaiting approval', $content);
}

// Approves a user and publishes their held posts, bumping those threads and sending the notifications held back with them
function approveUser($config, $db, $userId)
{
    $query = $db->prepare('SELECT username FROM users WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $userId);
    $query->execute();
    $username = $query->fetchColumn();
    if (!$username)
        return;

    $posts = transaction($db, function () use ($db, $userId) {
        $query = $db->prepare('SELECT thread_id, content FROM posts WHERE user_id = :user_id AND is_approved = 0 ORDER BY id ASC');
        $query->bindValue(':user_id', $userId);
        $query->execute();
        $posts = $query->fetchAll(PDO::FETCH_ASSOC);

        $query = $db->prepare('UPDATE users SET is_approved = 1 WHERE id = :id LIMIT 1');
        $query->bindValue(':id', $userId);
        $query->execute();
        $query = $db->prepare('UPDATE posts SET is_approved = 1 WHERE user_id = :user_id AND is_approved = 0');
        $query->bindValue(':user_id', $userId);
        $query->execute();

        foreach (array_unique(array_column($posts, 'thread_id')) as $threadId) {
            $query = $db->prepare('UPDATE threads SET ts_updated = :ts_updated,
                last_user_id = (SELECT user_id FROM posts WHERE thread_id = :thread_id AND is_approved = 1 ORDER BY id DESC LIMIT 1)
                WHERE id = :thread_id');
            $query->bindValue(':thread_id', $threadId, PDO::PARAM_INT);
            $query->bindValue(':ts_updated', time());
            $query->execute();
        }
        return $posts;
    });
    foreach ($posts as $post) { // Emails go out once the posts are certain to be published
        sendNotificationEmails($config, $db, $post['thread_id'], $userId, $username, $post['content']);
    }
}

// Posts people have flagged, most flagged first. Who flagged them isn't shown, not even to admins
function getFlaggedPosts($db, $perPage)
{
    $query = $db->query('
        SELECT p.id, p.content, p.thread_id, p.user_id, p.ts_created, u.username, t.title, COUNT(*) AS flags,
            (SELECT COUNT(*) FROM posts WHERE thread_id = p.thread_id AND id <= p.id) AS place
        FROM votes AS v
        JOIN posts AS p ON v.post_id = p.id
        JOIN users AS u ON p.user_id = u.id
        JOIN threads AS t ON p.thread_id = t.id
        WHERE v.value = -1
        GROUP BY p.id
        ORDER BY flags DESC, p.id DESC
        LIMIT 100'); // A page an admin can work through, however many there are
    $results = [];
    while ($row = $query->fetch(PDO::FETCH_ASSOC)) {
        $row['ts_created'] = date('j M Y H:i', $row['ts_created']);
        $row['page'] = (int) ceil($row['place'] / $perPage); // Of its thread as an admin sees it, held posts included
        $results[] = $row;
    }
    return $results;
}

function getPendingPosts($db, $perPage)
{
    $query = $db->query('
        SELECT p.id, p.content, p.thread_id, p.user_id, p.ts_created, u.username, u.email, t.title,
            (SELECT COUNT(*) FROM posts WHERE thread_id = p.thread_id AND id <= p.id) AS place
        FROM posts AS p
        JOIN users AS u ON p.user_id = u.id
        JOIN threads AS t ON p.thread_id = t.id
        WHERE p.is_approved = 0
        ORDER BY p.id ASC
        LIMIT 100'); // A page an admin can work through, even during a wave of spam
    $results = [];
    while ($row = $query->fetch(PDO::FETCH_ASSOC)) {
        $row['ts_created'] = date('j M Y H:i', $row['ts_created']);
        $row['page'] = (int) ceil($row['place'] / $perPage); // Of its thread as an admin sees it, held posts included
        $results[] = $row;
    }
    return $results;
}

function addVote($db, $postId, $vote)
{
    $stmt = $db->prepare('SELECT value FROM votes WHERE user_id = :user_id AND post_id = :post_id');
    $stmt->bindValue(':user_id', $_SESSION['user_id'], PDO::PARAM_INT);
    $stmt->bindValue(':post_id', $postId, PDO::PARAM_INT);
    $stmt->execute();
    $current = $stmt->fetchColumn();

    if ($current === false) {
        $stmt = $db->prepare('INSERT INTO votes (user_id, post_id, value) VALUES (:user_id, :post_id, :value)');
        $stmt->bindValue(':user_id', $_SESSION['user_id'], PDO::PARAM_INT);
        $stmt->bindValue(':post_id', $postId, PDO::PARAM_INT);
        $stmt->bindValue(':value', $vote, PDO::PARAM_INT);
        $stmt->execute();
    } elseif ((int) $current === $vote) {
        $stmt = $db->prepare('DELETE FROM votes WHERE user_id = :user_id AND post_id = :post_id');
        $stmt->bindValue(':user_id', $_SESSION['user_id'], PDO::PARAM_INT);
        $stmt->bindValue(':post_id', $postId, PDO::PARAM_INT);
        $stmt->execute();
    } else {
        $stmt = $db->prepare('UPDATE votes SET value = :value WHERE user_id = :user_id AND post_id = :post_id');
        $stmt->bindValue(':user_id', $_SESSION['user_id'], PDO::PARAM_INT);
        $stmt->bindValue(':post_id', $postId, PDO::PARAM_INT);
        $stmt->bindValue(':value', $vote, PDO::PARAM_INT);
        $stmt->execute();
    }
}

function redirect($url)
{
    header('Location: ' . $url, TRUE, 303);
    exit;
}

function getLatestPosts($db, $userId, $perPage = 20)
{
    $results = [];
    $query = $db->prepare('
        SELECT t.id, t.title, t.user_id, u.username, u.avatar, p.ts_updated
        FROM posts AS p
        LEFT JOIN threads AS t ON p.thread_id = t.id
        LEFT JOIN users AS u ON t.user_id = u.id
        WHERE p.user_id = :user_id AND p.is_approved = 1
        GROUP BY p.id ORDER BY p.id DESC
        LIMIT :limit
    ');
    $query->bindValue(':limit', $perPage, PDO::PARAM_INT);
    $query->bindValue(':user_id', $userId);
    $query->execute();
    while ($row = $query->fetch()) {
        $results[] = [
            'id' => $row['id'],
            'title' => $row['title'],
            'user_id' => $row['user_id'],
            'username' => $row['username'],
            'ts_updated' => timeAgo($row['ts_updated']),
        ] + avatarFields($row['username'], $row['avatar']);
    }
    return $results;
}

function getProfile($db, $id, &$data)
{
    $query = $db->prepare('SELECT username, email, bio, avatar FROM users WHERE id = :id');
    $query->bindValue(':id', $id);
    $query->execute();
    $row = $query->fetch();
    if (!$row)
        render(404, '404', $data);
    $data['profile_username'] = $row[0];
    $data['email'] = $row[1];
    $data['bio'] = $row[2] ?? '';
    $data['profile_has_avatar'] = $row[3] !== NULL;
    $data['profile_avatar'] = [avatarFields($row[0], $row[3])]; // A list of one, so the template shows it as it shows any other
}

function getThreads($db, $page = 1, $perPage = 20, $tag = NULL)
{
    $results = [];
    // Threads are picked before their posts are counted, as counting first would count every post in the forum
    $sql = 'SELECT t.id, t.title, r.last_read_at, t.user_id, u.username, t.last_user_id, lu.username AS last_username, u.email, u.avatar, t.ts_created, t.ts_updated, t.tags,
            (SELECT COUNT(*) FROM posts WHERE thread_id = t.id AND is_approved = 1) AS total_posts
        FROM threads AS t
        LEFT JOIN users AS u ON t.user_id = u.id
        LEFT JOIN users AS lu ON t.last_user_id = lu.id
        LEFT JOIN thread_reads AS r ON r.thread_id = t.id AND r.user_id = :user_id
        WHERE EXISTS (SELECT 1 FROM posts WHERE thread_id = t.id AND is_approved = 1)'; // A held new thread has no approved posts
    if ($tag !== NULL) {
        $sql .= " AND ',' || t.tags || ',' LIKE :tag ESCAPE '\\'"; // Whole tags only: intro must not match introduction
    }
    $sql .= ' ORDER BY t.ts_updated DESC LIMIT :limit OFFSET :offset';
    $query = $db->prepare($sql);
    if ($tag !== NULL) {
        $query->bindValue(':tag', '%,' . str_replace('_', '\_', $tag) . ',%', PDO::PARAM_STR); // _ is a LIKE wildcard
    }
    $query->bindValue(':limit', $perPage, PDO::PARAM_INT);
    $query->bindValue(':offset', ($page - 1) * $perPage, PDO::PARAM_INT);
    if (isset($_SESSION['username'])) {
        $query->bindValue(':user_id', $_SESSION['user_id']);
    } else {
        $query->bindValue(':user_id', 0);
    }
    $query->execute();
    while ($row = $query->fetch()) {
        $results[] = [
            'id' => $row['id'],
            'title' => $row['title'],
            'user_id' => $row['user_id'],
            'username' => $row['username'],
            'last_username' => $row['last_username'],
            'last_user_id' => $row['last_user_id'],
            'total_posts' => $row['total_posts'] - 1,
            'last_page' => ceil($row['total_posts'] / $perPage),
            'is_unread' => isset($_SESSION['username']) && (!$row['last_read_at'] || $row['last_read_at'] < $row['ts_updated']),
            'ts_updated' => timeAgo($row['ts_updated']),
            'tags' => implode(', ', explode(',', $row['tags'])),
        ] + avatarFields($row['username'], $row['avatar']);
    }
    return $results;
}

function getTotalThreads($db, $tag = NULL)
{
    $approved = 'EXISTS (SELECT 1 FROM posts WHERE thread_id = threads.id AND is_approved = 1)';
    if ($tag === NULL)
        return (int) $db->query("SELECT COUNT(*) FROM threads WHERE $approved")->fetchColumn();
    $query = $db->prepare("SELECT COUNT(*) FROM threads WHERE ',' || tags || ',' LIKE :tag ESCAPE '\\' AND $approved");
    $query->bindValue(':tag', '%,' . str_replace('_', '\_', $tag) . ',%', PDO::PARAM_STR); // _ is a LIKE wildcard
    $query->execute();
    return (int) $query->fetchColumn();
}

// Posts in a thread that the viewer can see: held posts only by their author and admins
function getTotalPosts($config, $db, int $threadId): int
{
    $query = $db->prepare('SELECT COUNT(*) FROM posts WHERE thread_id = :thread_id AND (is_approved = 1 OR user_id = :user_id OR :is_admin = 1)');
    $query->bindValue(':thread_id', $threadId);
    $query->bindValue(':user_id', $_SESSION['user_id'] ?? 0);
    $query->bindValue(':is_admin', isAdmin($config) ? 1 : 0, PDO::PARAM_INT);
    $query->execute();
    return $query->fetchColumn(0);
}

function getPaginationPages(int $currentPage, int $totalPages): array
{
    $pages = [];
    // Always show first 3
    for ($i = 1; $i <= min(3, $totalPages); $i++) {
        $pages[] = $i;
    }
    // Pages around current
    for ($i = $currentPage - 2; $i <= $currentPage + 2; $i++) {
        if ($i > 3 && $i < $totalPages - 2) {
            $pages[] = $i;
        }
    }
    // Last 3 pages
    for ($i = max($totalPages - 2, 4); $i <= $totalPages; $i++) {
        $pages[] = $i;
    }
    $pages = array_unique($pages);
    sort($pages);

    $pagesWithGaps = [];
    $prev = 0;
    foreach ($pages as $page) {
        if ($prev && $page > $prev + 1) {
            $pagesWithGaps[] = ['page' => FALSE];
        }
        $pagesWithGaps[] = ['page' => $page, 'is_active' => $page === $currentPage];
        $prev = $page;
    }
    $pagesWithGaps[0]['is_first'] = TRUE;
    return $pagesWithGaps;
}

function timeAgo(int $timestamp): string
{
    $diff = time() - $timestamp;
    if ($diff < 60)
        return 'just now';
    if ($diff < 3600)
        return floor($diff / 60) . ' minute' . ($diff < 120 ? '' : 's') . ' ago';
    if ($diff < 86400)
        return floor($diff / 3600) . ' hour' . ($diff < 7200 ? '' : 's') . ' ago';
    if ($diff < 604800)
        return floor($diff / 86400) . ' day' . ($diff < 172800 ? '' : 's') . ' ago';
    if ($diff < 2419200)
        return floor($diff / 604800) . ' week' . ($diff < 1209600 ? '' : 's') . ' ago';
    if ($diff < 29030400)
        return floor($diff / 2592000) . ' month' . ($diff < 5184000 ? '' : 's') . ' ago';
    return floor($diff / 29030400) . ' year' . ($diff < 58060800 ? '' : 's') . ' ago';
}

function getThread($config, $db, $threadId, $page, $perPage, &$data)
{
    $query = $db->prepare('
        SELECT t.id, t.title, t.user_id, u.username, t.ts_created, t.ts_updated, t.tags
        FROM threads AS t LEFT JOIN users AS u ON t.user_id = u.id WHERE t.id = :id LIMIT 1');
    $query->bindValue(':id', $threadId);
    $query->execute();
    $row = $query->fetch();
    if (!$row || getTotalPosts($config, $db, $threadId) === 0)
        render(404, '404', $data);
    $data['title'] = $row['title'];
    $data['tags'] = explode(',', $row['tags']);
    $data['all_tags'] = [];
    foreach ($config['tags'] as $tag) {
        $data['all_tags'][] = ["tag" => $tag, "is_checked" => in_array($tag, $data['tags'])];
    }
    $data['can_edit'] = isset($_SESSION['user_id']) ? $row['user_id'] === $_SESSION['user_id'] || in_array($_SESSION['username'], $config['adminUsernames']) : FALSE;
    $data['posts'] = [];

    $query = $db->prepare('
        SELECT p.id, p.content, p.html, p.thread_id, p.user_id, u.username, u.email, u.avatar, p.ts_created, p.ts_updated, p.is_approved,
            SUM(CASE WHEN v.value = -1 THEN 1 ELSE 0 END) AS flags,
            MAX(CASE WHEN v.user_id = :user_id THEN v.value ELSE NULL END) AS user_vote
        FROM posts AS p
        LEFT JOIN users AS u ON p.user_id = u.id
        LEFT JOIN votes AS v ON p.id = v.post_id
        WHERE p.thread_id = :id AND (p.is_approved = 1 OR p.user_id = :user_id OR :is_admin = 1)
        GROUP BY p.id
        ORDER BY p.id ASC
        LIMIT :limit OFFSET :offset
    ');
    $query->bindValue(':id', $threadId);
    $query->bindValue(':user_id', $_SESSION['user_id'] ?? 0);
    $query->bindValue(':is_admin', isAdmin($config) ? 1 : 0, PDO::PARAM_INT);
    $query->bindValue(':limit', $perPage, PDO::PARAM_INT);
    $query->bindValue(':offset', ($page - 1) * $perPage, PDO::PARAM_INT);
    $query->execute();
    foreach ($query->fetchAll() as $row) {
        $content = $row['html'] ?? storePostHtml($db, $row['id'], $row['content']);
        unset($row['html']);
        $row['can_vote'] = !empty($_SESSION['user_id']) && $_SESSION['user_id'] !== $row['user_id'] && $row['is_approved'];
        $row['is_pending'] = !$row['is_approved'];
        $row['user_vote_is_upvoted'] = $row['user_vote'] === 1;
        $row['user_vote_is_downvoted'] = $row['user_vote'] === -1;
        $row['flags'] = isAdmin($config) ? $row['flags'] : 0; // Flags are anonymous, and only admins see how many
        $row['ts_updated'] = $row['ts_updated'] > $row['ts_created'] + 5 ? date('j M Y', $row['ts_updated']) : '';
        $row['ts_created'] = date('j M Y', $row['ts_created']);
        $row = avatarFields($row['username'], $row['avatar']) + $row; // Its avatar from now on is the colour, its picture avatar_file
        $row['content'] = $content;
        $row['can_edit'] = isset($_SESSION['user_id']) ? $row['user_id'] === $_SESSION['user_id'] || in_array($_SESSION['username'], $config['adminUsernames']) : FALSE;
        $data['posts'][] = $row;
    }
    addReactions($db, $data['posts']);
}

// Lists who reacted to each post, in the order they reacted. Flags (down votes) are left out: they're anonymous
function addReactions($db, &$posts)
{
    $index = [];
    foreach ($posts as $i => $post) {
        $posts[$i]['reactions'] = [];
        $index[$post['id']] = $i;
    }
    if (!$index)
        return;
    $query = $db->prepare('
        SELECT v.post_id, u.id AS user_id, u.username, u.avatar FROM votes AS v JOIN users AS u ON v.user_id = u.id
        WHERE v.value = 1 AND v.post_id IN (' . implode(',', array_fill(0, count($index), '?')) . ') ORDER BY v.rowid');
    $query->execute(array_keys($index));
    while ($row = $query->fetch()) {
        $posts[$index[$row['post_id']]]['reactions'][] = [
            'user_id' => $row['user_id'],
            'username' => $row['username'],
        ] + avatarFields($row['username'], $row['avatar']);
    }
    foreach ($posts as $i => $post) {
        $posts[$i]['has_reactions'] = (bool) $post['reactions'];
    }
}

const POST_MAX = 30000; // A post's Markdown, in bytes: about 5,000 English words
// Quotes and lists inside one another, opened on one line: > > > > or 1. 1. 1. Each level costs the renderer memory
// for all the levels inside it, so a line of thousands would use up all PHP is allowed before POST_HTML_MAX is reached.
const POST_TOO_NESTED = '/^[ \t]*+(?:(?:>|[-*+](?=[ \t])|[0-9]{1,9}+[.)](?=[ \t]))[ \t]*+){31}/m'; // A rule, ----------, is no list
const POST_HTML_MAX = 300000; // A post's HTML, ten times its longest Markdown; some Markdown (30000 >s) makes far more

// Posts are rendered when they're saved, as some Markdown takes a while. To render them again, for instance after
// changing how they render, set posts.html to NULL: each is then rendered and saved the next time it's shown.
function storePostHtml($db, $id, $content)
{
    $html = renderPost($content);
    $query = $db->prepare('UPDATE posts SET html = :html WHERE id = :id');
    $query->bindValue(':html', $html);
    $query->bindValue(':id', $id);
    $query->execute();
    return $html;
}

function renderPost($content)
{
    $Parsedown = new ForumMarkdown();
    $Parsedown->setSafeMode(true);
    return postProcessMentions($Parsedown->text(preProcessMentions($content)));
}

function preProcessMentions($html)
{
    return preg_replace_callback('/(^|[\s(])@([a-zA-Z0-9_-]{3,50})\b/', function ($matches) {
        return $matches[1] . '**@' . $matches[2] . '**';
    }, $html);
}

function postProcessMentions($html)
{
    return preg_replace_callback('/<strong>@([a-zA-Z0-9_-]{3,50})<\/strong>/', function ($matches) {
        return '<span class="usertag">@' . htmlspecialchars($matches[1]) . '</span>';
    }, $html);
}

function getPost($config, $db, $id)
{
    if (in_array($_SESSION['username'], $config['adminUsernames'])) {
        $query = $db->prepare('SELECT content, thread_id FROM posts WHERE id = :id LIMIT 1');
    } else {
        $query = $db->prepare('SELECT content, thread_id FROM posts WHERE id = :id AND user_id = :user_id LIMIT 1');
        $query->bindValue(':user_id', $_SESSION['user_id']);
    }
    $query->bindValue(':id', $id);
    $query->execute();
    return $query->fetch();
}

function deletePost($config, $db, $id)
{
    if (in_array($_SESSION['username'], $config['adminUsernames'])) {
        $query = $db->prepare('SELECT thread_id FROM posts WHERE id = :id LIMIT 1');
    } else {
        $query = $db->prepare('SELECT thread_id FROM posts WHERE id = :id AND user_id = :user_id LIMIT 1');
        $query->bindValue(':user_id', $_SESSION['user_id']);
    }
    $query->bindValue(':id', $id);
    $query->execute();
    $threadId = $query->fetchColumn(0);

    if (!$threadId)
        return;
    removePost($db, $id, $threadId);
}

// Delete a post, then hand its thread to the first remaining poster, or delete the thread if it is now empty
function removePost($db, $id, $threadId)
{
    transaction($db, function () use ($db, $id, $threadId) {
        $query = $db->prepare('DELETE FROM posts WHERE id = :id LIMIT 1');
        $query->bindValue(':id', $id);
        $query->execute();

        // The thread goes to the first approved poster: a held post's author mustn't get it
        $query = $db->prepare('
            SELECT
                (SELECT user_id FROM posts WHERE thread_id = :thread_id ORDER BY is_approved DESC, id ASC LIMIT 1) AS first_user_id,
                (SELECT user_id FROM posts WHERE thread_id = :thread_id AND is_approved = 1 ORDER BY id DESC LIMIT 1) AS last_user_id
        ');
        $query->bindValue(':thread_id', $threadId, PDO::PARAM_INT);
        $query->execute();
        $row = $query->fetch(PDO::FETCH_ASSOC);

        if ($row['first_user_id']) { // Kept even if only held posts remain, as those may yet be approved
            $query = $db->prepare('UPDATE threads SET user_id = :user_id, last_user_id = :last_user_id WHERE id = :thread_id LIMIT 1');
            $query->bindValue(':thread_id', $threadId, PDO::PARAM_INT);
            $query->bindValue(':user_id', $row['first_user_id'], PDO::PARAM_INT);
            $query->bindValue(':last_user_id', $row['last_user_id'], PDO::PARAM_INT);
            $query->execute();
        } else {
            $query = $db->prepare('DELETE FROM threads WHERE id = :id LIMIT 1');
            $query->bindValue(':id', $threadId);
            $query->execute();
        }
    });
}

function deleteThread($config, $db, $id)
{
    if (in_array($_SESSION['username'], $config['adminUsernames'])) {
        $query = $db->prepare('DELETE FROM threads WHERE id = :id LIMIT 1');
    } else {
        // Authors may only delete threads nobody else has replied to
        $query = $db->prepare('DELETE FROM threads WHERE id = :id AND user_id = :user_id
            AND NOT EXISTS (SELECT 1 FROM posts WHERE thread_id = :id AND user_id != :user_id) LIMIT 1');
        $query->bindValue(':user_id', $_SESSION['user_id']);
    }
    $query->bindValue(':id', $id);
    $query->execute();
    return $query->rowCount() > 0;
}

function handleUpload($config, $db, $data)
{
    if (!isset($_FILES['attachment']) || $_FILES['attachment']['error'] !== UPLOAD_ERR_OK)
        render(400, '400', $data);

    $file = $_FILES['attachment'];

    if ($file['size'] > $config['maxUploadMb'] * 1024 * 1024) {
        render(400, '400', $data);
    }

    // What a file is comes from its content, not its name. These are the kinds that can be told from content alone.
    $allowedTypes = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/gif' => 'gif',
        'image/webp' => 'webp',
        'image/bmp' => 'bmp',
        'image/x-ms-bmp' => 'bmp',
        'image/vnd.microsoft.icon' => 'ico',
        'image/x-icon' => 'ico',
        'image/svg+xml' => 'svg',
        'video/mp4' => 'mp4',
        'application/pdf' => 'pdf',
        'text/plain' => 'txt',  // including .ifc
        'application/zip' => 'zip',
        'application/x-zip-compressed' => 'zip',
        'application/x-rar' => 'rar',
        'application/vnd.rar' => 'rar',
        'application/x-7z-compressed' => '7z',
        'application/gzip' => 'gz',
        'application/x-gzip' => 'gz',
        'application/x-blender' => 'blend',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'docx',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' => 'xlsx',
        'application/vnd.oasis.opendocument.text' => 'odt',
        'application/vnd.oasis.opendocument.spreadsheet' => 'ods',
        'application/vnd.oasis.opendocument.presentation' => 'odp',
    ];
    // Some kinds look like another from their content: a .docx is a zip, a saved-compressed .blend is a gzip, and an
    // .svg without its XML heading is text. For these the name is believed, if the file starts the way such a file does.
    $zip = ["PK\x03\x04"];
    $namedTypes = [
        'docx' => $zip, 'xlsx' => $zip, 'odt' => $zip, 'ods' => $zip, 'odp' => $zip,
        'blend' => ['BLENDER', "\x1f\x8b", "\x28\xb5\x2f\xfd"], // as it is, gzipped, or zstd-compressed
        'svg' => ['<svg', '<?xml', '<!--', '<!DOCTYPE svg'],
    ];

    $originalExt = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($file['tmp_name']);
    $start = ltrim((string) file_get_contents($file['tmp_name'], FALSE, NULL, 0, 2048));

    $ext = NULL;
    foreach ($namedTypes[$originalExt] ?? [] as $signature) {
        if (str_starts_with($start, $signature) && ($originalExt !== 'svg' || stripos($start, '<svg') !== FALSE))
            $ext = $originalExt;
    }
    if ($ext !== NULL) {
        // Named for what it starts as
    } elseif ($originalExt === 'ifc' && ($mime === 'text/plain' || $mime === 'application/octet-stream')) {
        $ext = 'ifc';
    } elseif (isset($allowedTypes[$mime])) {
        $ext = $allowedTypes[$mime];
    } elseif ($originalExt === 'txt' && (str_starts_with($mime, 'text/') || $mime === 'application/json')) {
        $ext = 'txt'; // A script, CSV, JSON or patch saved as .txt is recognised as what it holds, but is still text
    } else {
        render(403, '403', $data);
    }

    if ($ext === 'ifc') {
        $contents = file_get_contents($file['tmp_name']);
        if (!str_starts_with(trim($contents), 'ISO-10303-21;'))
            render(400, '400', $data);
    }

    $filename = bin2hex(random_bytes(16)) . '.' . $ext;
    $subdir = substr($filename, 0, 2) . '/' . substr($filename, 2, 2);
    $uploadDir = realpath(__DIR__ . '/uploads') . '/' . $subdir;
    if (!is_dir($uploadDir)) {
        mkdir($uploadDir, 0755, TRUE);
    }
    if (!move_uploaded_file($file['tmp_name'], $uploadDir . DIRECTORY_SEPARATOR . $filename))
        render(500, '500', $data);

    $query = $db->prepare('INSERT INTO uploads(path, user_id, ts_created) VALUES(:path, :user_id, :ts_created)');
    $query->bindValue(':path', $subdir . '/' . $filename);
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':ts_created', time());
    $query->execute();
    return $subdir . '/' . $filename;
}

// The first post the viewer can see that was made after they last opened the thread, if they have opened it and there is one
function getFirstUnreadPost($config, PDO $db, int $threadId)
{
    $query = $db->prepare('SELECT MIN(p.id) FROM posts AS p
        JOIN thread_reads AS r ON r.thread_id = p.thread_id AND r.user_id = :user_id
        WHERE p.thread_id = :thread_id AND p.ts_created > r.last_read_at AND (p.is_approved = 1 OR p.user_id = :user_id OR :is_admin = 1)');
    $query->execute([':thread_id' => $threadId, ':user_id' => $_SESSION['user_id'], ':is_admin' => isAdmin($config) ? 1 : 0]);
    return $query->fetchColumn();
}

function markThreadAsRead(PDO $db, int $threadId): void
{
    $now = time();
    $query = $db->prepare('INSERT INTO thread_reads (user_id, thread_id, last_read_at)
        VALUES (:user_id, :thread_id, :now)
        ON CONFLICT(user_id, thread_id) DO UPDATE SET last_read_at = :now');
    $query->execute([
        ':user_id' => $_SESSION['user_id'],
        ':thread_id' => $threadId,
        ':now' => $now,
    ]);
}

function getThreadId(PDO $db, int $postId): int
{
    $query = $db->prepare('SELECT thread_id FROM posts WHERE id = :id');
    $query->execute([':id' => $postId]);
    return (int) $query->fetchColumn();
}

function isSpam($config, $baseurl, $content)
{
    if ($config['akismetKey'] === '') // Not used
        return false;
    $request = 'api_key=' . urlencode($config['akismetKey'])
        . '&blog=' . urlencode($baseurl)
        . '&user_ip=' . urlencode(clientIp($config))
        . '&user_agent=' . urlencode($_SERVER['HTTP_USER_AGENT'] ?? '')
        . '&referrer=' . urlencode($_SERVER['HTTP_REFERER'] ?? '')
        . '&comment_type=comment'
        . '&comment_author=' . urlencode($_SESSION['username'])
        . '&comment_content=' . urlencode($content);

    $host = $http_host = 'rest.akismet.com';
    $path = '/1.1/comment-check';
    $port = 443;
    $akismet_ua = 'WordPress/4.4.1 | Akismet/3.1.7';
    $content_length = strlen($request);
    $http_request = "POST $path HTTP/1.0\r\n";
    $http_request .= "Host: $host\r\n";
    $http_request .= "Content-Type: application/x-www-form-urlencoded\r\n";
    $http_request .= "Content-Length: {$content_length}\r\n";
    $http_request .= "User-Agent: {$akismet_ua}\r\n";
    $http_request .= "\r\n";
    $http_request .= $request;

    $response = '';
    if (false != ($fs = @fsockopen('ssl://' . $http_host, $port, $errno, $errstr, 5))) {
        stream_set_timeout($fs, 10);
        $deadline = time() + 10; // However slowly Akismet answers, as a request waiting on it holds a PHP worker
        fwrite($fs, $http_request);
        while (!feof($fs) && time() < $deadline && !stream_get_meta_data($fs)['timed_out']) {
            $response .= fgets($fs, 1160);  // One TCP-IP packet
        }
        fclose($fs);
        $response = explode("\r\n\r\n", $response, 2);
    }
    if ('true' === ($response[1] ?? '')) // Unset when Akismet couldn't be reached
        return true;
    if ('false' !== ($response[1] ?? '')) // Posts aren't refused while it's down, so say they went unchecked
        error_log('Akismet could not be asked, so a post went unchecked: ' . (($errstr ?? '') ?: 'unexpected answer ' . substr($response[1] ?? '', 0, 100)));
    return false;
}

function tryRenderFromCache($key): void
{
    if (!empty($_SESSION['user_id']))
        return;
    $html = apcu_fetch('html_' . $key);
    if ($html !== false) {
        echo $html;
        exit;
    }
}

function saveCache($key, string $html, int $ttl = 900): void
{
    apcu_store('html_' . $key, $html, $ttl);
}

const MAX_PAGE = 999; // The routes take page numbers of up to three digits

// Cached pages are named for what they are ('index/p2', 'thread/5/p1'), so the pages a change affects are deleted
// by name rather than by listing the whole cache to find them, which gets slower as the cache grows.
// $groups are 'index' (the front page) and 'thread/N'; every page of each is deleted.
function invalidateCache($groups)
{
    $keys = [];
    foreach ($groups as $group) {
        for ($page = 1; $page <= MAX_PAGE; $page++) {
            $keys[] = 'html_' . $group . '/p' . $page;
        }
    }
    apcu_delete($keys);
}

// Every cached page, for the rare change that can touch any thread. This does walk the cache, a few entries at a time.
function invalidateAllCache()
{
    apcu_delete(new APCUIterator('/^html_/', APC_ITER_KEY));
}

function avatar(string $username): string
{
    $colors = ['coral', 'denim', 'amber', 'teal', 'violet', 'sage', 'maroon', 'sunflower', 'ocean', 'charcoal'];
    $index = crc32($username) % count($colors);
    return 'avatar-' . $colors[$index];
}

// What a template needs to show someone's avatar: their picture if they have one, otherwise a coloured initial.
// avatar_file is always set, if only to '', so a list's item never shows the picture of the page it is on.
function avatarFields(string $username, ?string $file): array
{
    return ['avatar' => avatar($username), 'initial' => strtoupper($username[0]), 'avatar_file' => $file ?? ''];
}

const AVATAR_SIZE = 64; // Pixels square: twice the largest an avatar is shown, so it's sharp on high-density screens
const AVATAR_MAX_PIXELS = 4096 * 4096; // Decoding takes 4 bytes a pixel, so at most 64 MB; a 12 MP phone photo fits

// Pictures are made small when they're uploaded, so an avatar costs a few KB however big the photo was
function canMakeAvatars(): bool
{
    return function_exists('imagecreatefromstring') && (function_exists('imagewebp') || function_exists('imagepng'));
}

// Crops an uploaded picture to its centre square and shrinks it to AVATAR_SIZE, as a new file under uploads/avatars/.
// Returns its path under uploads/, or NULL if it isn't a picture that can be used. Drawing it again also leaves
// behind what the original carried, such as where a photo was taken. Each picture gets a new name: browsers keep
// files for a week, so a picture that changed under the same name would go on showing the old one.
function makeAvatar(int $userId, string $tmp): ?string
{
    $info = @getimagesize($tmp);
    if (!$info || !in_array($info[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_GIF, IMAGETYPE_WEBP], TRUE))
        return NULL;
    if ($info[0] < 1 || $info[1] < 1 || $info[0] * $info[1] > AVATAR_MAX_PIXELS) // Checked before decoding it
        return NULL;
    $source = @imagecreatefromstring((string) file_get_contents($tmp));
    if (!$source)
        return NULL;
    $width = imagesx($source);
    $height = imagesy($source);
    $side = min($width, $height);
    $avatar = imagecreatetruecolor(AVATAR_SIZE, AVATAR_SIZE);
    imagealphablending($avatar, FALSE); // Keeps transparency, which shows the coloured box behind it
    imagesavealpha($avatar, TRUE);
    imagefill($avatar, 0, 0, imagecolorallocatealpha($avatar, 0, 0, 0, 127));
    imagecopyresampled($avatar, $source, 0, 0, intdiv($width - $side, 2), intdiv($height - $side, 2), AVATAR_SIZE, AVATAR_SIZE, $side, $side);
    unset($source);
    // Phones save photos sideways, saying which way is up. Turned once it is small, which is less work than turning
    // the photo itself, and the middle square is the same square either way up.
    if ($info[2] === IMAGETYPE_JPEG && function_exists('exif_read_data')) {
        $angle = [3 => 180, 6 => 270, 8 => 90][(int) (@exif_read_data($tmp)['Orientation'] ?? 1)] ?? 0;
        if ($angle)
            $avatar = imagerotate($avatar, $angle, 0) ?: $avatar;
    }

    $ext = function_exists('imagewebp') ? 'webp' : 'png';
    $path = 'avatars/' . $userId . '-' . bin2hex(random_bytes(8)) . '.' . $ext;
    if (!is_dir(__DIR__ . '/uploads/avatars'))
        mkdir(__DIR__ . '/uploads/avatars', 0755, TRUE);
    $saved = $ext === 'webp' ? imagewebp($avatar, __DIR__ . '/uploads/' . $path, 85) : imagepng($avatar, __DIR__ . '/uploads/' . $path, 9);
    if (!$saved)
        throw new RuntimeException('Could not save an avatar to uploads/' . $path);
    return $path;
}

// Gives a user a new picture, or none with NULL, and deletes the old one's file once the database no longer names it
function setAvatar($db, int $userId, ?string $path): void
{
    [$old, $found] = transaction($db, function () use ($db, $userId, $path) {
        $query = $db->prepare('SELECT avatar FROM users WHERE id = :id');
        $query->execute([':id' => $userId]);
        $old = $query->fetchColumn();
        $query = $db->prepare('UPDATE users SET avatar = :avatar WHERE id = :id');
        $query->execute([':avatar' => $path, ':id' => $userId]);
        return [$old, $query->rowCount() > 0];
    });
    if ($old)
        @unlink(__DIR__ . '/uploads/' . $old);
    if (!$found && $path) // The user was deleted meanwhile
        @unlink(__DIR__ . '/uploads/' . $path);
}

function render_template($template, $data) {
    $template = preg_replace_callback('/{{#(\w+)}}(.*?){{\/\1}}/s', function($m) use ($data) { // {{#var}}
        $value = $data[$m[1]] ?? null;
        if (is_array($value)) {
            $out = '';
            foreach ($value as $item) {
                $newData = is_array($item) ? array_replace($data, $item) : array_replace($data, ['.' => $item]);
                $out .= render_template($m[2], $newData);
            }
            return $out;
        } elseif ($value) {
            return render_template($m[2], $data);
        }
        return '';
    }, $template);
    $template = preg_replace_callback('/{{\^(\w+)}}(.*?){{\/\1}}/s', function($m) use ($data) { // {{^var}}
        return empty($data[$m[1]]) ? render_template($m[2], $data) : '';
    }, $template);
    $template = preg_replace_callback('/{{{(\w+)}}}/', function($m) use ($data) { // {{{var}}}
        return str_replace(['{{', '}}'], ['&#123;&#123;', '&#125;&#125;'], $data[$m[1]] ?? '');
    }, $template);
    $template = preg_replace_callback('/{{(\w+|.)}}/', function($m) use ($data) { // {{var}}
        $value = htmlentities($data[$m[1]] ?? '', ENT_QUOTES, 'UTF-8');
        return str_replace(['{{', '}}'], ['&#123;&#123;', '&#125;&#125;'], $value); // After escaping, or the & is escaped too
    }, $template);
    return $template;
}

function render($code, $template, $data, $cacheKey = NULL)
{
    http_response_code($code);
    $html = render_template(file_get_contents(__DIR__ . '/templates/header.mustache'), $data);
    $html .= render_template(file_get_contents(__DIR__ . '/templates/' . $template . '.mustache'), $data);
    $html .= render_template(file_get_contents(__DIR__ . '/templates/footer.mustache'), $data);
    echo $html;
    if ($cacheKey && empty($_SESSION['user_id']))
        saveCache($cacheKey, $html);
    exit;
}

class ForumMarkdown extends Parsedown
{
    private $inImage = FALSE;

    protected function inlineImage($excerpt)
    {
        $this->inImage = TRUE; // Parsedown reads an image as a link first, and that link is never a video player
        try {
            $element = parent::inlineImage($excerpt);
        } finally {
            $this->inImage = FALSE;
        }
        if ($element) {
            $element['element']['attributes']['loading'] = 'lazy';
        }
        return $element;
    }

    protected function inlineLink($excerpt)
    {
        $element = parent::inlineLink($excerpt);
        if (!$element)
            return $element;
        // [clip.mp4](https://...) is a player too, as the upload button writes a video that way. Only when the link's
        // text is a video's name: a link with words or a picture of its own stays a link, and keeps them.
        $text = (string) ($element['element']['handler']['argument'] ?? '');
        if (!$this->inImage && $this->videoType($text) && ($video = $this->videoPlayer($element)))
            return $video;
        $element['element']['attributes']['rel'] = 'nofollow';
        return $element;
    }

    // The type of the video a name or path ends as, or NULL: clip.mp4 is one, /mp4 is not
    private function videoType($name)
    {
        $mime = ['mp4' => 'video/mp4', 'webm' => 'video/webm', 'ogg' => 'video/ogg'];
        return $mime[strtolower(pathinfo('x' . trim($name), PATHINFO_EXTENSION))] ?? NULL;
    }

    // A link to a video file, as a player in its place; NULL for any other link
    private function videoPlayer($element)
    {
        $href = $element['element']['attributes']['href'];
        $url = parse_url($href);
        // Web addresses only, with a host or without. Parsedown checks the address of a link or an image, but not of
        // anything else, so a mailto: or javascript: one must not get this far.
        if (!$url || !in_array(strtolower($url['scheme'] ?? 'http'), ['http', 'https'], TRUE))
            return NULL;
        $mimetype = $this->videoType($url['path'] ?? ''); // No path in http://example.com
        if (!$mimetype)
            return NULL;
        return [
            'extent' => $element['extent'],
            'position' => $element['position'] ?? NULL,
            'element' => [
                'name' => 'video',
                'attributes' => ['width' => '100%', 'controls' => true],
                'element' => [ // Parsedown escapes the attributes
                    'name' => 'source',
                    'attributes' => ['src' => $href, 'type' => $mimetype],
                ],
            ],
        ];
    }

    protected function inlineUrl($excerpt)
    {
        $element = parent::inlineUrl($excerpt);
        if (!$element)
            return $element;
        $youtubePattern = '~(?:https?://)?(?:www\.)?(?:m\.)?(?:youtube\.com/watch\?v=|youtu\.be/|youtube\.com/embed/|youtube\.com/shorts/)([A-Za-z0-9_-]{11})~i';
        if (preg_match($youtubePattern, $element['element']['attributes']['href'], $matches)) {
            $videoId = htmlspecialchars($matches[1], ENT_QUOTES, 'UTF-8');
            return [
                'extent' => $element['extent'],
                'position' => $element['position'],
                'element' => [
                    'name' => 'iframe',
                    'attributes' => ['src' => 'https://www.youtube.com/embed/' . $videoId, 'frameborder' => '0', 'allowfullscreen' => TRUE],
                    'handler' => 'line',
                    'text' => '',
                ],
            ];
        }
        if ($video = $this->videoPlayer($element))
            return $video;
        $element['element']['attributes']['rel'] = 'nofollow';
        return $element;
    }
}

// A form needs a session to remember its CSRF token. These are the pages with a form that someone not logged in can reach.
const FORM_PAGES = '/^(login|reset|reset\/[A-Za-z0-9]{1,100}|verify|verify\/[A-Za-z0-9]{1,100}|email\/[A-Za-z0-9]{1,100})$/';
if (session_status() !== PHP_SESSION_ACTIVE && $method === 'GET' && preg_match(FORM_PAGES, $uri))
    startSession($config, $data);

// A form sent twice in a row, by the button being pressed again before the answer arrived, is acted on once: the
// second is given the answer the first got. Otherwise the second can undo the first (a reaction), fail where the first
// worked (a captcha or a code can be used once, so the person is shown an error for something that succeeded), or do it
// all again. PHP holds the session while a request runs, so the second waits for the first to finish. Only the exact
// same form matches, CSRF token included, and every page shown has a new token, so nobody else can ask for the answer
// and a form filled in again is not mistaken for a repeat. Uploads are left out: their content isn't in $_POST.
if (isset($_SESSION['last_post']) && $_SESSION['last_post']['time'] < time() - 10)
    unset($_SESSION['last_post']);
if ($method === 'POST' && $uri !== 'upload' && $uri !== 'profile/avatar' && session_status() === PHP_SESSION_ACTIVE && is_string($_POST['csrf'] ?? NULL)) {
    $sent = hash('sha256', $uri . "\n" . serialize($_POST));
    $last = $_SESSION['last_post'] ?? NULL;
    if ($last && hash_equals($last['sent'], $sent)) {
        http_response_code($last['code']);
        if ($last['location'] !== NULL)
            header('Location: ' . $last['location']);
        echo $last['body'];
        exit;
    }
    ob_start();
    register_shutdown_function(function () use ($sent) {
        $body = (string) ob_get_contents();
        $code = http_response_code();
        if (session_status() !== PHP_SESSION_ACTIVE || $code >= 500 || strlen($body) > 200000) // Logged out, failed, or too big to keep
            return;
        $location = NULL;
        foreach (headers_list() as $header) {
            if (stripos($header, 'Location:') === 0)
                $location = trim(substr($header, 9));
        }
        $_SESSION['last_post'] = ['sent' => $sent, 'time' => time(), 'code' => $code, 'location' => $location, 'body' => $body];
    });
}

if (session_status() === PHP_SESSION_ACTIVE) // No session, no forms, so no token
    generateCsrf($data);
checkSessionToken($baseurl, $db);

// Fields are strings, except the tags[] checkboxes; anything else would hit a TypeError (500) further on
foreach ([$_GET, $_POST] as $fields) {
    foreach ($fields as $name => $value) {
        if ($name === 'tags' ? !is_array($value) : !is_string($value))
            render(400, '400', $data);
    }
}

$queryString = [];
if ($method === 'GET' && preg_match('/^(p[0-9]{1,3})?$/', $uri, $queryString)) {
    $page = (count($queryString) === 2) ? (int) substr($queryString[1], 1) : 1;
    $cacheKey = 'index/p' . $page;
    tryRenderFromCache($cacheKey);
    $totalPages = ceil(getTotalThreads($db) / $perPage);
    if ($page < 1 || $page > max(1, $totalPages)) // Only real pages, so there's a bounded set of them to cache
        render(404, '404', $data);
    $data['threads'] = getThreads($db, $page, $perPage);
    $data['has_pagination'] = $totalPages > 1;
    $data['pages'] = getPaginationPages($page, $totalPages);
    render(200, 'index', $data, $cacheKey);
} else if ($method === 'GET' && $uri === 'tags') {
    $data['tags'] = $config['tags'];
    render(200, 'tags', $data);
} else if ($method === 'GET' && preg_match('/^tag\/([A-Za-z0-9_-]{1,50})\/?(p[0-9]{1,3})?$/', $uri, $queryString)) {
    $data['tag'] = $queryString[1];
    if (!in_array($data['tag'], $config['tags']))
        render(404, '404', $data);
    $page = (count($queryString) === 3) ? (int) substr($queryString[2], 1) : 1;
    $totalPages = ceil(getTotalThreads($db, $data['tag']) / $perPage);
    if ($page < 1 || $page > max(1, $totalPages)) // Before listing the threads, so a missing page costs only the count
        render(404, '404', $data);
    $data['threads'] = getThreads($db, $page, $perPage, $data['tag']);
    $data['has_pagination'] = $totalPages > 1;
    $data['pages'] = getPaginationPages($page, $totalPages);
    render(200, 'index', $data);
} else if ($method === 'GET' && $uri === 'login') {
    $data['iq_question'] = $config['iqQuestion'];
    render(200, 'login', $data);
} else if ($method === 'POST' && $uri === 'login') {
    checkCsrf($data);
    checkRateLimit($config, $data, 'login', 5, 300);
    checkRateLimit($config, $data, 'login-account', 10, 900, strtolower($_POST['username'] ?? '')); // From any address
    $user = validateLogin($db);
    if ($user !== FALSE) {
        login($db, $user);
        redirect($baseurl);
    }
    $data['has_login_error'] = TRUE;
    $data['username'] = isset($_POST['username']) ? $_POST['username'] : '';
    $data['iq_question'] = $config['iqQuestion'];
    render(400, 'login', $data);
} else if ($method === 'POST' && $uri === 'register') {
    checkCsrf($data);
    checkRateLimit($config, $data, 'register', 5, 300);
    if (checkCaptcha($config) === FALSE)
        render(403, '403', $data);
    deleteStaleSignups($db);
    $data['errors'] = validateRegistration($config, $db);
    if (count($data['errors']) === 0) {
        $userId = addUser($db);
        $code = generateVerification($db, $userId, 'verify');
        if (sendVerificationEmail($config, $_POST['email'], $code) === FALSE)
            render(500, '500', $data);
        $data['is_sent'] = TRUE;
        render(200, 'verify', $data);
    }
    $data['has_register_errors'] = TRUE;
    $data['username'] = isset($_POST['username']) ? $_POST['username'] : '';
    $data['email'] = isset($_POST['email']) ? $_POST['email'] : '';
    $data['answer'] = isset($_POST['answer']) ? $_POST['answer'] : '';
    $data['iq_question'] = $config['iqQuestion'];
    render(400, 'login', $data);
} else if ($method === 'GET' && $uri === 'reset') {
    render(200, 'reset', $data);
} else if ($method === 'POST' && $uri === 'reset') {
    checkCsrf($data);
    checkRateLimit($config, $data, 'reset', 3, 300);
    if (checkCaptcha($config) === FALSE)
        render(403, '403', $data);
    checkRateLimit($config, $data, 'reset-address', 3, 3600, strtolower(trim($_POST['email'] ?? ''))); // From any address
    $user = getUserByEmail($db, empty($_POST['email']) ? '' : $_POST['email']);
    if ($user) {
        $code = generateVerification($db, $user['id'], 'reset');
        if (sendResetEmail($config, $user['email'], $code) === FALSE)
            render(500, '500', $data);
    }
    $data['is_sent'] = TRUE;
    render(200, 'reset', $data);
} else if ($method === 'GET' && preg_match('/^reset\/([A-Za-z0-9]{1,100})$/', $uri, $queryString)) {
    $data['code'] = $queryString[1];
    $data['is_valid_code'] = (bool) checkVerificationCode($config, $db, $queryString[1], 'reset');
    render(200, 'reset', $data);
} else if ($method === 'POST' && preg_match('/^reset\/([A-Za-z0-9]{1,100})$/', $uri, $queryString)) {
    checkCsrf($data);
    checkRateLimit($config, $data, 'reset', 3, 300);
    $data['code'] = $queryString[1];
    $userId = checkVerificationCode($config, $db, $queryString[1], 'reset');
    $data['is_valid_code'] = (bool) $userId;
    if ($data['is_valid_code']) {
        $data['errors'] = validatePassword();
        if (count($data['errors']) === 0) {
            updatePassword($db, $userId);
            regenerateSessionToken($db, $userId);
            $data['is_success'] = TRUE;
        }
    }
    render(200, 'reset', $data);
} else if ($method === 'GET' && $uri === 'verify') {
    render(200, 'verify', $data);
} else if ($method === 'POST' && $uri === 'verify') {
    checkCsrf($data);
    checkRateLimit($config, $data, 'verify', 3, 300);
    if (checkCaptcha($config) === FALSE)
        render(403, '403', $data);
    checkRateLimit($config, $data, 'verify-address', 3, 3600, strtolower(trim($_POST['email'] ?? ''))); // From any address
    $user = getUserByEmail($db, empty($_POST['email']) ? '' : $_POST['email']);
    if ($user) {
        $code = generateVerification($db, $user['id'], 'verify');
        if (sendVerificationEmail($config, $user['email'], $code) === FALSE)
            render(500, '500', $data);
    }
    $data['is_sent'] = TRUE;
    render(200, 'verify', $data);
} else if ($method === 'GET' && preg_match('/^verify\/([A-Za-z0-9]{1,100})$/', $uri, $queryString)) {
    // Following the link only asks: mail scanners open links, so the account is verified when the button is pressed
    $pending = getVerifyingUser($db, $queryString[1]);
    $data['code'] = $queryString[1];
    $data['is_pending'] = (bool) $pending;
    $data['pending_username'] = $pending ? $pending['username'] : '';
    render(200, 'verify', $data);
} else if ($method === 'POST' && preg_match('/^verify\/([A-Za-z0-9]{1,100})$/', $uri, $queryString)) {
    checkCsrf($data);
    $data['code'] = $queryString[1];
    $data['is_success'] = verifyUser($db, $queryString[1]);
    render(200, 'verify', $data);
} else if ($method === 'GET' && preg_match('/^email\/([A-Za-z0-9]{1,100})$/', $uri, $queryString)) {
    // Following the link only asks: mail scanners open links, so the address changes when the button is pressed
    $pending = getPendingEmail($db, $queryString[1]);
    $data['code'] = $queryString[1];
    $data['is_pending'] = (bool) $pending;
    $data['pending_email'] = $pending ? $pending['pending_email'] : '';
    render(200, 'email', $data);
} else if ($method === 'POST' && preg_match('/^email\/([A-Za-z0-9]{1,100})$/', $uri, $queryString)) {
    checkCsrf($data);
    $data['is_success'] = confirmEmail($db, $queryString[1]);
    render(200, 'email', $data);
} else if ($method === 'GET' && preg_match('/^profile\/([0-9]{1,100})$/', $uri, $queryString)) {
    getProfile($db, $queryString[1], $data);
    $Parsedown = new ForumMarkdown();
    $Parsedown->setSafeMode(true);
    $data['bio'] = $Parsedown->text($data['bio']);
    $data['posts'] = getLatestPosts($db, $queryString[1], $perPage);
    $data['can_edit'] = isset($_SESSION['user_id']) ? (int) $queryString[1] === (int) $_SESSION['user_id'] || in_array($_SESSION['username'], $config['adminUsernames']) : FALSE;
    $data['is_own_profile'] = isset($_SESSION['user_id']) && (int) $queryString[1] === (int) $_SESSION['user_id'];
    $data['can_remove_avatar'] = $data['profile_has_avatar'] && !$data['is_own_profile'] && isAdmin($config);
    $data['profile_id'] = (int) $queryString[1];
    render(200, 'profile', $data);
} else if ($method === 'POST' && preg_match('/^profile\/delete\/([A-Za-z0-9_-]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    $userId = checkVerificationCode($config, $db, $queryString[1], 'profile');
    $data['is_valid_code'] = (bool) $userId;
    if ($data['is_valid_code'] && !empty($_POST['confirm'])) {
        deleteUser($db, $userId);
        invalidateAllCache();
        if ((int) $userId === (int) $_SESSION['user_id']) // An admin deleting someone else stays logged in
            logout();
        redirect($baseurl);
    }
    render(403, '403', $data);
} else if ($method === 'GET' && $uri === 'profile/edit') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    render(200, 'profileedit', $data);
} else if ($method === 'POST' && $uri === 'profile/edit') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'profileedit', 3, 300);
    $user = getUserByEmail($db, empty($_POST['email']) ? '' : $_POST['email']);
    if ($user && (int) $user['id'] === (int) $_SESSION['user_id']) { // Not anyone else's address, or this could email any member
        $code = generateVerification($db, $user['id'], 'profile');
        if (sendProfileEmail($config, $user['email'], $code) === FALSE)
            render(500, '500', $data);
    }
    $data['is_sent'] = TRUE;
    render(200, 'profileedit', $data);
} else if ($method === 'GET' && preg_match('/^profile\/edit\/([A-Za-z0-9_-]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    $data['code'] = $queryString[1];
    $userId = checkVerificationCode($config, $db, $queryString[1], 'profile');
    $data['is_valid_code'] = (bool) $userId;
    if ($data['is_valid_code']) {
        getProfile($db, $userId, $data);
    }
    render(200, 'profileedit', $data);
} else if ($method === 'POST' && preg_match('/^profile\/edit\/([A-Za-z0-9_-]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'profileedit', 3, 300);
    $data['code'] = $queryString[1];
    $userId = checkVerificationCode($config, $db, $queryString[1], 'profile');
    $data['is_valid_code'] = (bool) $userId;
    if ($data['is_valid_code']) {
        $data['email'] = $_POST['email'];
        $data['bio'] = $_POST['bio'];
        $data['errors'] = validateProfile($config, $baseurl, $db, $userId);
        if (count($data['errors']) === 0) {
            updateProfile($db, $userId);
            regenerateSessionToken($db, $userId);
            if (isEmailChanged($db, $userId, $_POST['email'])) {
                $emailCode = requestEmailChange($db, $userId, $_POST['email']);
                if (sendEmailChangeEmail($config, $_POST['email'], $emailCode) === FALSE)
                    render(500, '500', $data);
                $data['is_email_pending'] = TRUE;
            }
            $data['is_success'] = TRUE;
        } else {
            $data['has_errors'] = TRUE;
        }
    }
    render(200, 'profileedit', $data);
} else if ($method === 'GET' && $uri === 'profile/avatar') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    getProfile($db, $_SESSION['user_id'], $data);
    $data['can_make_avatars'] = canMakeAvatars();
    $data['is_approved'] = isApproved($config, $db);
    render(200, 'avatar', $data);
} else if ($method === 'POST' && $uri === 'profile/avatar') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'avatar', 10, 300);
    // Anyone can remove their own picture, and admins anyone's; a new one is only ever one's own
    $userId = (int) $_SESSION['user_id'];
    if (isset($_POST['remove']) && isset($_POST['user_id']) && isAdmin($config))
        $userId = (int) $_POST['user_id'];
    if (isset($_POST['remove'])) {
        setAvatar($db, $userId, NULL);
        invalidateAllCache(); // An avatar shows on any thread its owner posted or reacted in
        redirect($baseurl . 'profile/' . $userId);
    }
    getProfile($db, $userId, $data);
    $data['can_make_avatars'] = canMakeAvatars();
    $data['is_approved'] = isApproved($config, $db);
    // As with uploads, nothing from users awaiting approval: they'd show beside posts nobody has vetted
    if (!$data['can_make_avatars'] || !$data['is_approved'])
        render(403, 'avatar', $data);
    $file = $_FILES['avatar'] ?? NULL;
    $path = NULL;
    if (is_array($file) && $file['error'] === UPLOAD_ERR_OK && $file['size'] <= $config['maxUploadMb'] * 1024 * 1024)
        $path = makeAvatar($userId, $file['tmp_name']);
    if ($path === NULL) {
        $data['has_error'] = TRUE;
        render(400, 'avatar', $data);
    }
    setAvatar($db, $userId, $path);
    invalidateAllCache();
    redirect($baseurl . 'profile/' . $userId);
} else if ($method === 'POST' && $uri === 'logout') {
    checkCsrf($data);
    logout();
    redirect($baseurl);
} else if ($method === 'GET' && $uri === 'post') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    $data['tags'] = $config['tags'];
    render(200, 'post', $data);
} else if ($method === 'POST' && $uri === 'post') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'post', 5, 10);
    $data['tags'] = $config['tags'];
    $data['errors'] = [];
    validateThread($config, $baseurl, $data['errors']);
    validatePost($config, $baseurl, $data['errors']);
    if (count($data['errors']) === 0) {
        $_SESSION['draft_done'] = 'post'; // The browser's saved draft of it can go: see site.js
        if ($duplicate = findDuplicatePost($db, NULL, $_POST['title'])) // Sent twice: show the thread already made
            redirect($baseurl . 'thread/' . $duplicate['thread_id']);
        checkRateLimit($config, $data, 'post-success', 5, 300);
        $isApproved = isApproved($config, $db);
        // A thread and its first post are made together, so a failure can't leave a thread with no posts
        $threadId = transaction($db, function () use ($db, $isApproved) {
            $threadId = addThread($db);
            addPost($db, $threadId, $isApproved);
            return $threadId;
        });
        if ($isApproved) {
            sendNotificationEmails($config, $db, $threadId, $_SESSION['user_id'], $_SESSION['username'], $_POST['content']);
            invalidateCache(['index']);
        } else {
            sendApprovalRequestEmail($config, $db);
        }
        redirect($baseurl . 'thread/' . $threadId);
    }
    $data['has_errors'] = TRUE;
    $data['title'] = $_POST['title'];
    $data['content'] = $_POST['content'];
    render(400, 'post', $data);
} else if ($method === 'GET' && preg_match('/^thread\/([0-9]{1,50})\/latest$/', $uri, $queryString)) {
    $threadId = (int) $queryString[1];
    // This is the link in a notification email. One email goes to everyone following the thread, so the link can't
    // say where each of them got to: someone signed in is taken to the first post made since they last read it.
    if ($data['is_logged_in'] && ($postId = getFirstUnreadPost($config, $db, $threadId))) {
        $query = $db->prepare('SELECT COUNT(*) FROM posts WHERE thread_id = :thread_id AND id <= :id AND (is_approved = 1 OR user_id = :user_id OR :is_admin = 1)');
        $query->execute([':thread_id' => $threadId, ':id' => $postId, ':user_id' => $_SESSION['user_id'], ':is_admin' => isAdmin($config) ? 1 : 0]);
        redirect($baseurl . 'thread/' . $threadId . '/p' . ceil($query->fetchColumn() / $perPage) . '#' . $postId);
    }
    $totalPages = ceil(getTotalPosts($config, $db, $threadId) / $perPage);
    redirect($baseurl . 'thread/' . $threadId . '/p' . $totalPages);
} else if ($method === 'GET' && preg_match('/^thread\/([0-9]{1,50})(\/(p[0-9]{1,3})?)?$/', $uri, $queryString)) {
    $page = (count($queryString) === 4) ? (int) substr($queryString[3], 1) : 1;
    $threadId = (int) $queryString[1];
    $cacheKey = 'thread/' . $threadId . '/p' . $page;
    tryRenderFromCache($cacheKey);
    $totalPages = ceil(getTotalPosts($config, $db, $threadId) / $perPage);
    if ($page < 1 || $page > max(1, $totalPages)) // Only real pages, so there's a bounded set of them to cache
        render(404, '404', $data);
    getThread($config, $db, $threadId, $page, $perPage, $data);
    $data['page'] = $page;
    $data['has_pagination'] = $totalPages > 1;
    $data['pages'] = getPaginationPages($page, $totalPages);
    if ($data['is_logged_in']) {
        markThreadAsRead($db, $threadId);
        $data['draft_done'] = $_SESSION['draft_done'] ?? ''; // A post was just accepted: said once, to the page after it
        unset($_SESSION['draft_done']);
    }
    $data['id'] = $threadId;
    $data['html_title'] = $data['title'];
    render(200, 'thread', $data, $cacheKey);
} else if ($method === 'POST' && preg_match('/^thread\/([0-9]{1,50})(\/(p[0-9]{1,3})?)?$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'post', 5, 10); // Attempts too, as checking one for spam calls Akismet
    $page = (count($queryString) === 4) ? (int) substr($queryString[3], 1) : 1;
    $threadId = (int) $queryString[1];
    if (getTotalPosts($config, $db, $threadId) === 0) // Missing, or a held thread the user can't see
        render(404, '404', $data);
    $data['errors'] = [];
    validatePost($config, $baseurl, $data['errors']);
    if (count($data['errors']) === 0) {
        $_SESSION['draft_done'] = 'thread/' . $threadId; // The browser's saved draft of it can go: see site.js
        if ($duplicate = findDuplicatePost($db, $threadId)) { // Sent twice: show the reply already made
            $totalPages = ceil(getTotalPosts($config, $db, $threadId) / $perPage);
            redirect($baseurl . 'thread/' . $threadId . '/p' . $totalPages . '#' . $duplicate['id']);
        }
        checkRateLimit($config, $data, 'post-success', 5, 300);
        if (isApproved($config, $db)) {
            $postId = addPost($db, $threadId, TRUE);
            sendNotificationEmails($config, $db, $threadId, $_SESSION['user_id'], $_SESSION['username'], $_POST['content']);
            invalidateCache(['index', 'thread/' . $threadId]); // Every page, as a reply can add a page to the page links
        } else {
            $postId = addPost($db, $threadId, FALSE);
            sendApprovalRequestEmail($config, $db);
        }
        $totalPages = ceil(getTotalPosts($config, $db, $threadId) / $perPage);
        redirect($baseurl . 'thread/' . $threadId . '/p' . $totalPages . '#' . $postId);
    }
    $data['has_errors'] = TRUE;
    $data['reply_content'] = is_string($_POST['content'] ?? NULL) ? $_POST['content'] : ''; // Not lost for being refused
    getThread($config, $db, $threadId, $page, $perPage, $data);
    $data['id'] = $threadId;
    $totalPages = ceil(getTotalPosts($config, $db, $threadId) / $perPage);
    $data['page'] = $page;
    $data['has_pagination'] = $totalPages > 1;
    $data['pages'] = getPaginationPages($page, $totalPages);
    $data['html_title'] = $data['title'];
    render(400, 'thread', $data);
} else if (in_array($method, ['GET', 'POST']) && preg_match('/^thread\/edit\/([0-9]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    $threadId = (int) $queryString[1];
    getThread($config, $db, $threadId, 1, 1, $data);
    if (!$data['can_edit'])
        render(403, '403', $data);
    $data['id'] = $threadId;
    if ($method === 'GET')
        render(200, 'threadedit', $data);
    $data['title'] = $_POST['title'];
    $data['errors'] = [];
    checkCsrf($data);
    checkRateLimit($config, $data, 'post', 5, 10); // Attempts too, as checking one for spam calls Akismet
    validateThread($config, $baseurl, $data['errors']);
    if (count($data['errors']) === 0) {
        checkRateLimit($config, $data, 'threadedit', 5, 300);
        updateThread($db, $threadId);
        invalidateCache(['index', 'thread/' . $threadId]);
        redirect($baseurl . 'thread/' . $threadId);
    }
    $data['has_errors'] = TRUE;
    render(400, 'threadedit', $data);
} else if (in_array($method, ['GET', 'POST']) && preg_match('/^post\/edit\/([0-9]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    $postId = (int) $queryString[1];
    $post = getPost($config, $db, $postId);
    if (!$post)
        render(404, '404', $data);
    $data['id'] = $postId;
    $data['can_move'] = in_array($_SESSION['username'], $config['adminUsernames']);
    if ($method === 'GET') {
        $data['content'] = $post['content'];
        render(200, 'postedit', $data);
    }
    $data['content'] = $_POST['content'];
    $data['errors'] = [];
    checkCsrf($data);
    checkRateLimit($config, $data, 'post', 5, 10); // Attempts too, as checking one for spam calls Akismet
    validatePost($config, $baseurl, $data['errors']);
    if (count($data['errors']) === 0) {
        checkRateLimit($config, $data, 'postedit', 5, 300);
        updatePost($db, $postId);
        invalidateCache(['thread/' . $post['thread_id']]);
        redirect($baseurl . 'thread/' . $post['thread_id']);
    }
    $data['has_errors'] = TRUE;
    render(400, 'postedit', $data);
} else if ($method === 'POST' && preg_match('/^thread\/delete\/([0-9]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'threaddelete', 5, 300);
    $threadId = (int) $queryString[1];
    if (!deleteThread($config, $db, $threadId))
        render(403, '403', $data);
    invalidateCache(['index', 'thread/' . $threadId]);
    redirect($baseurl);
} else if ($method === 'POST' && preg_match('/^post\/delete\/([0-9]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'postdelete', 5, 300);
    $postId = (int) $queryString[1];
    $threadId = getThreadId($db, $postId);
    deletePost($config, $db, $postId);
    invalidateCache(['index', 'thread/' . $threadId]);
    redirect($baseurl . 'thread/' . $threadId . '/latest');
} else if ($method === 'POST' && preg_match('/^post\/move\/([0-9]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'] || !in_array($_SESSION['username'], $config['adminUsernames']))
        redirect($baseurl . 'login');
    checkCsrf($data);
    $postId = (int) $queryString[1];
    $oldThreadId = getThreadId($db, $postId);
    $newThreadId = (int) $_POST['thread_id'];
    // A held thread must stay hidden until it's approved, so nothing can be moved into it
    $query = $db->prepare('SELECT 1 FROM threads WHERE id = :id AND NOT EXISTS (SELECT 1 FROM posts WHERE thread_id = :id AND is_approved = 1)');
    $query->bindValue(':id', $newThreadId);
    $query->execute();
    if ($query->fetchColumn())
        render(400, '400', $data);
    movePost($db, $postId, $newThreadId);
    invalidateCache(['index', 'thread/' . $oldThreadId, 'thread/' . $newThreadId]);
    redirect($baseurl);
} else if ($method === 'GET' && $uri === 'approvals') {
    if (!isAdmin($config))
        render(403, '403', $data);
    $data['pending'] = getPendingPosts($db, $perPage);
    $data['flagged'] = getFlaggedPosts($db, $perPage);
    $data['more_pending'] = $data['pending_count'] > count($data['pending']);
    $data['more_flagged'] = $data['flagged_count'] > count($data['flagged']);
    render(200, 'approvals', $data);
} else if ($method === 'POST' && preg_match('/^approvals\/(approve|reject-post|delete-user|dismiss-flags)\/([0-9]{1,100})$/', $uri, $queryString)) {
    if (!isAdmin($config))
        render(403, '403', $data);
    checkCsrf($data);
    $id = (int) $queryString[2];
    if ($queryString[1] === 'approve') {
        approveUser($config, $db, $id);
    } else if ($queryString[1] === 'reject-post') {
        $query = $db->prepare('SELECT thread_id FROM posts WHERE id = :id AND is_approved = 0 LIMIT 1');
        $query->bindValue(':id', $id);
        $query->execute();
        $threadId = $query->fetchColumn();
        if ($threadId)
            removePost($db, $id, $threadId);
    } else if ($queryString[1] === 'dismiss-flags') {
        $query = $db->prepare('DELETE FROM votes WHERE post_id = :id AND value = -1');
        $query->bindValue(':id', $id);
        $query->execute();
    } else {
        // Only for accounts awaiting approval: other accounts are deleted from their profile
        $query = $db->prepare('SELECT username FROM users WHERE id = :id AND is_approved = 0 LIMIT 1');
        $query->bindValue(':id', $id);
        $query->execute();
        $username = $query->fetchColumn();
        if ($username && !in_array($username, $config['adminUsernames']) && !in_array($username, $config['trustedUsernames']))
            deleteUser($db, $id);
    }
    invalidateAllCache();
    redirect($baseurl . 'approvals');
} else if ($method === 'GET' && $uri === 'upload') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    render(200, 'upload', $data);
} else if ($method === 'POST' && $uri === 'upload') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'upload', 10, 300);
    // Files nobody has vetted could fill the disk: none from users awaiting approval, and 20 a day from anyone else
    if (!isApproved($config, $db))
        render(403, '403', $data);
    $query = $db->prepare('SELECT COUNT(*) FROM uploads WHERE user_id = :user_id AND ts_created > :since');
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':since', time() - 86400);
    $query->execute();
    if ($query->fetchColumn() >= 20 && !isAdmin($config))
        render(429, '429', $data);
    $data['filename'] = handleUpload($config, $db, $data);
    if (!isset($_POST['useJS']))
        render(200, 'upload', $data);
    http_response_code(201);
    header('Content-Type: application/json');
    echo json_encode(['success' => true, 'url' => $baseurl . 'files/' . $data['filename'], 'csrf' => $data['csrf']]);
    exit;
} else if ($method === 'POST' && $uri === 'vote') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'vote', 30, 60);
    // The thread page's buttons are named for what they do and carry the post they do it to: like=12, flag=12.
    // post_id with vote=1 or vote=-1 is how pages loaded before that send it.
    $vote = isset($_POST['vote']) && is_string($_POST['vote']) ? (int) $_POST['vote'] : 0;
    $postId = isset($_POST['post_id']) && is_string($_POST['post_id']) ? (int) $_POST['post_id'] : 0;
    foreach (['like' => 1, 'flag' => -1] as $name => $value) {
        if (isset($_POST[$name]) && is_string($_POST[$name])) {
            $vote = $value;
            $postId = (int) $_POST[$name];
        }
    }
    $query = $db->prepare('SELECT id FROM posts WHERE id = :id AND user_id != :user_id AND is_approved = 1 LIMIT 1');
    $query->bindValue(':user_id', $_SESSION['user_id']);
    $query->bindValue(':id', $postId);
    $query->execute();
    if (!$query->fetch())
        redirect($baseurl . 'login');
    $page = isset($_POST['page']) ? (int) $_POST['page'] : 1;
    if (in_array($vote, [-1, 1])) {
        addVote($db, $postId, $vote);
    }
    $threadId = getThreadId($db, $postId);
    invalidateCache(['thread/' . $threadId]);
    redirect($baseurl . 'thread/' . $threadId . '/p' . $page . '#' . $postId);
} else if ($method === 'GET' && preg_match('/^mention(\/[0-9]{1,50})?\/@([A-Za-z0-9_-]{1,100})$/', $uri, $queryString)) {
    if (!$data['is_logged_in'])
        render(403, '403', $data);
    checkRateLimit($config, $data, 'mention', 60, 60); // Plenty for autocomplete as someone types
    header('Content-Type: application/json');
    $query = str_replace('_', '\_', $queryString[2]) . '%'; // _ is a LIKE wildcard but valid in usernames
    $results = [];
    if ($queryString[1] !== '') {
        // Prioritise usernames in thread
        $stmt = $db->prepare("SELECT DISTINCT u.username FROM posts AS p LEFT JOIN users AS u ON p.user_id = u.id WHERE p.thread_id = :thread_id AND p.is_approved = 1 AND u.username LIKE :query ESCAPE '\\' ORDER BY u.username LIMIT 5");
        $stmt->bindValue(':thread_id', substr($queryString[1], 1));
        $stmt->bindValue(':query', $query);
        $stmt->execute();
        $results = $stmt->fetchAll(PDO::FETCH_COLUMN, 0);
    }
    // Not people with posts awaiting approval, as those accounts are often spam, nor sign-ups nobody has verified
    $stmt = $db->prepare("SELECT username FROM users WHERE username LIKE :query ESCAPE '\\' AND is_verified = 1
        AND NOT EXISTS (SELECT 1 FROM posts WHERE user_id = users.id AND is_approved = 0) ORDER BY username LIMIT 5");
    $stmt->bindValue(':query', $query);
    $stmt->execute();
    echo json_encode(array_slice(array_values(array_unique(array_merge($results, $stmt->fetchAll(PDO::FETCH_COLUMN, 0)))), 0, 5));
} else if (in_array($method, ['GET', 'POST']) && $uri === 'notifications') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    if ($method === 'POST') {
        checkCsrf($data);
        checkRateLimit($config, $data, 'notifications', 10, 60);
        $query = $db->prepare('UPDATE users SET notifications = NOT notifications WHERE id = :id LIMIT 1');
        $query->bindValue(':id', $_SESSION['user_id'], PDO::PARAM_INT);
        $query->execute();
        $data['is_updated'] = TRUE;
    }
    $query = $db->prepare('SELECT notifications FROM users WHERE id = :id LIMIT 1');
    $query->bindValue(':id', $_SESSION['user_id'], PDO::PARAM_INT);
    $query->execute();
    $data['is_on'] = (bool) $query->fetchColumn();
    render(200, 'notifications', $data);
} else if ($method === 'POST' && $uri === 'read') {
    if (!$data['is_logged_in'])
        redirect($baseurl . 'login');
    checkCsrf($data);
    checkRateLimit($config, $data, 'read', 10, 60);
    // Every thread is marked, not only those on the page: WHERE TRUE is how SQLite tells this ON CONFLICT from a join's ON
    $query = $db->prepare('INSERT INTO thread_reads (user_id, thread_id, last_read_at)
        SELECT :user_id, id, :now FROM threads WHERE TRUE
        ON CONFLICT(user_id, thread_id) DO UPDATE SET last_read_at = :now');
    $query->execute([':user_id' => $_SESSION['user_id'], ':now' => time()]);
    redirect($baseurl);
} else if ($method === 'GET' && str_starts_with($uri, 'search')) {
    redirect('https://duckduckgo.com/?q=' . urlencode('site:' . $baseurl . ' ' . trim($_GET['q'] ?? '')));
} else {
    render(404, '404', $data);
}
