# Domain Security Check

Check a company domain: SPF, DKIM, DMARC, MTA-STS, HTTPS certificate and website security headers, with a grade and plain-English fixes. Passive checks only (public DNS + one HTTPS request).

## Use it

Needs PHP 8.1+ with curl. Put the folder on a PHP host (or run `php -S localhost:8000` inside it) and open `index.html`. The script writes small cache/rate-limit files to `data/` next to it. Set `ALLOWED_ORIGINS` (comma-separated) to restrict which sites may call it.

Try the hosted version: **[FarSec Domain Security Check](https://farsec.com.pk/security-check.html)**.

## Files

- `index.html`: the page
- `check.js`: the logic
- `check.php`: the small server endpoint

## Limits

This is a quick self-check, not a full assessment. For an expert review see [FarSec services](https://farsec.com.pk/services.html).

## About

Built and maintained by [FarSec Cyber Security](https://farsec.com.pk): security, IT and AI automation for businesses in Pakistan, the Gulf and worldwide. More free tools: [farsec.com.pk/free-tools.html](https://farsec.com.pk/free-tools.html).

## Licence

MIT
