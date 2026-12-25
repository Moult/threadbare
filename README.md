# Threadbare

Threadbare is a [frugal](https://idlewords.com/talks/website_obesity.htm) PHP + SQLite based forum.

Threadbare is:

 - Free software (AGPL-3.0-or-later)
 - 400KB. For context, PHPBB is 35MB, Flarum is 65MB, Discourse is ... you don't want to know (hint: 130MB excluding dependencies)
 - A single PHP (i.e. easy to host) file about a thousand lines long with zero boilerplate or design patterns.
 - Uses SQLite. Unless you have a thousand new posts a day, you're not going to notice.
 - 100% works without [JavaScript](https://tonsky.me/blog/js-bloat/). Conservatively optionally enhanced with up to 70KB (before gzip) on the heaviest page.
 - Very semantic HTML. Best viewed in [elinks](https://thinkmoult.com/using-elinks-browse-web.html).
 - Heaviest page load in 25 milliseconds. 2ms if cached. Basically like a static website.
 - Opinionated. There are no settings.
 - Relies on SendGrid for email and hCaptcha / Akismet for bots.
 - Secure. I think. I hope. Let me know if it isn't.

Threadbare is not:

 - It isn't a fully featured forum. If you're looking for plugins, themes, and a hundred dials, this isn't it.
 - No logging and community metrics.
 - Non-hierarchical. It's just threads and posts. No categories or subcategories. It has tags though.
 - No private messages or gamification. Take a deep breath. Enjoy the open-air prose.
 - Not tested. Let me know if you find any issues.

Features:

 - Threads! Posts! Add, edit, delete.
 - Threads can be tagged. Browse threads by tag.
 - Kudos +1 or -1 on posts.
 - Coloured automatic avatar, or a picture of your own. Pictures are cropped and shrunk to 64 pixels square when they're uploaded, so each is a few KB, and they're served from the forum itself (no Gravatar requests with leaked email hashes, eh?).
 - Decoupled UI. Have whatever theme you want I guess?
 - Mobile friendly.
 - File uploads.
 - Live post preview.
 - Auto embed video links. Lazy load images.
 - Markdown formatting in posts.
 - Email notifications on new replies.
 - User mentions with tab autocomplete and email notifications.
 - Basic user profile with Markdown bio and latest posts.
 - Login, sign up, email validation, reset password, edit profile, delete account.
 - Captcha and Akismet.
 - New users' posts are held until an admin approves them, so spam sign-ups never reach the forum. Admins see the queue in the header and get an email when someone new posts.
 - Admins can edit / delete all posts / users and bypass rate limits. Admins can also move posts to other threads or split into a new thread. Trusted users bypass spam filters.
 - Aggressive caching for guests (using APCu cache).
 - Pagination.
 - Last read stats, last reply.

## Setup

Your PHP needs:

 - curl (for hCaptcha and SendGrid)
 - SQLite (for database)
 - apcu\_cache (for cache)
 - gd, with WebP or PNG support (for profile pictures; without it everyone keeps their coloured initial)

A database made before profile pictures needs their column: `sqlite3 data/threadbare.db < migrations/avatars.sql`.

PHP needs to write to `data/` (SQLite keeps its `-wal` and `-shm` files beside the database), to `uploads/` and to the `sessionSavePath` directory. Everything else, the code and `config.php` included, can be read-only to it.

The largest file that can be uploaded is `maxUploadMb` in `config.php`, but PHP and nginx have limits of their own that must be at least as large: `upload_max_filesize` and `post_max_size` in `php.ini` (2M and 8M by default) and `client_max_body_size` in nginx (1m by default). A file over any of them is refused.

Set up database and configuration:

```
$ sqlite3 data/threadbare.db < db.sql
$ cp config.php.template config.php
$ vim config.php # Add your API keys and set website URL
```

To make yourself an admin, sign up on the forum first, then add your username to `adminUsernames` in `config.php`. The names in `adminUsernames` and `trustedUsernames` can't be signed up for, so that nobody else can claim one.

Rate limits count visitors by IP address (IPv6 by /64). If the site is behind a CDN or reverse proxy, set `clientIpHeader` in `config.php` to the header the proxy puts the visitor's address in, or every visitor shares the proxy's limits.

Cached pages and rate limit counters share APCu's memory, which is 32 MB by default. When it fills, APCu can throw everything away, rate limit counters included. Give it room for every page a guest can load (about 12 KB each) by setting `apc.shm_size=256M` in `php.ini`.

Sessions are files in `sessionSavePath`. The forum deletes those unused for 30 days itself, so no cron job is needed, and someone who doesn't visit for 30 days is logged out.

Nginx:

```
server {
    listen       80;
    server_name  example.com;
    return 301 https://$host$request_uri;
}

server {
    listen       443 ssl;
    server_name  example.com;
    ssl_certificate      /path/to/fullchain.pem;
    ssl_certificate_key  /path/to/privkey.pem;
    root         /path/to/threadbare/www;
    index index.html index.htm index.php;

    location / {
        try_files $uri $uri/ /index.php$is_args$args;
    }

    location ~ \.php$ {
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_pass unix:/var/run/php/php-fpm.sock;
        fastcgi_index index.php;
        include fastcgi.conf;
    }

    # Uploads, of the kinds that can be uploaded. nginx serves them, so they get none of the headers the forum sends:
    # these stop a browser guessing a file's type, and stop a file running scripts as if it were a page of the forum.
    location ~ ^/files/([a-zA-Z0-9/_-]+\.(jpg|png|gif|webp|bmp|ico|svg))$ {
        alias /path/to/threadbare/uploads/$1;
        add_header Cache-Control "public, max-age=604800";
        add_header X-Content-Type-Options "nosniff";
        add_header Content-Security-Policy "sandbox";
    }

    # Chrome won't play a video sent with "sandbox", so a video gets a policy that lets it load itself and nothing else
    location ~ ^/files/([a-zA-Z0-9/_-]+\.mp4)$ {
        alias /path/to/threadbare/uploads/$1;
        add_header Cache-Control "public, max-age=604800";
        add_header X-Content-Type-Options "nosniff";
        add_header Content-Security-Policy "default-src 'none'; media-src 'self'";
    }

    # Anything that isn't an image or a video is downloaded rather than opened
    location ~ ^/files/([a-zA-Z0-9/_-]+\.(pdf|txt|zip|ifc|rar|7z|gz|blend|docx|xlsx|odt|ods|odp))$ {
        alias /path/to/threadbare/uploads/$1;
        add_header Cache-Control "public, max-age=604800";
        add_header X-Content-Type-Options "nosniff";
        add_header Content-Security-Policy "sandbox";
        add_header Content-Disposition "attachment";
    }
}
```

## Backups

Back up the database, `uploads/` and `config.php`. Don't copy the database file while the forum is running: it is in WAL mode, where recent changes are in `threadbare.db-wal`, and a copy taken mid-write can be corrupt. Let SQLite make the copy instead:

```
$ sqlite3 threadbare.db ".backup '/path/to/backups/threadbare-$(date +%F).db'"
```

`VACUUM INTO '/path/to/backup.db'` does the same and compacts the copy. Either can run while the forum is in use. To restore, stop PHP, delete `threadbare.db-wal` and `threadbare.db-shm`, and put the backup in place of `threadbare.db`.

## Tests

```
$ tests/run.sh            # all tests
$ tests/run.sh auth       # just tests/t/auth.sh
$ VERBOSE=1 tests/run.sh  # show every check
```

Each test in `tests/t/` gets a fresh copy of the forum in a temporary directory, served by PHP's built-in server and driven with curl. Tests run side by side, each on its own port (from 8099 up). Email goes to a log file, hCaptcha always passes, Akismet is never contacted and passwords are hashed cheaply, so no API keys are needed and the suite takes a few seconds. APCu is used if loaded (with `apc.enable_cli=1`), otherwise a stand-in is used. GitHub Actions runs the tests on PHP 8.1-8.5 for every push and pull request.

## Logs

The forum keeps no log of its own. What goes wrong is written to PHP's error log (`error_log` in `php.ini`, or php-fpm's `php_admin_value[error_log]`), so set `log_errors = On` and `display_errors = Off`, and look at it now and then:

 - A line starting `SendGrid did not send an email` means an email wasn't sent, with SendGrid's reason. Sign-ups and password resets show an error page when this happens, but reply notifications fail silently, so it is worth an alert, e.g. a cron job that mails you when `grep -c 'SendGrid did not send' /path/to/php-error.log` goes up.
 - `PHP Fatal error` and `PHP Warning` lines are bugs or a broken setup (a database that can't be written, a missing extension).
