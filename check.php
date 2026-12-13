<?php
// FarSec free Domain Security Check.
// Used by assets/js/check.js on /security-check.html.
// POST {"domain":"example.com"} -> JSON list of passive checks (public DNS records + one HTTPS request to the homepage).
// Safety: domain names only, public IPs only (pinned with CURLOPT_RESOLVE, no DNS rebinding), ports 80/443 only,
// short timeouts, small download cap, rate limits per IP and per day. Nothing is attacked or probed beyond what a browser does.
// Data kept: the checked domain, time and grade in data/logs/checks-YYYYMM.jsonl (no IP, no personal data).

declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

const PER_IP_HOUR = 10;
const PER_DAY = 500;
const UA = 'FarSec-DomainCheck/1.0 (+https://farsec.com.pk/security-check.html)';

$app = __DIR__ . '/data';

function out(int $code, array $data): never {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') out(405, ['error' => 'POST only']);
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '' && !in_array($origin, array_filter(array_map('trim', explode(',', (string)(getenv('ALLOWED_ORIGINS') ?: '')))), true) && getenv('ALLOWED_ORIGINS')) {
    out(403, ['error' => 'Bad origin']);
}

// ---- Rate limits ----
$ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
$rateDir = $app . '/rate';
if (!is_dir($rateDir)) @mkdir($rateDir, 0700, true);
$now = time();
function hits(string $file, int $window, int $now): array {
    if (!is_file($file)) return [];
    return array_values(array_filter(array_map('intval', explode(',', (string)@file_get_contents($file))),
        fn($t) => $t > $now - $window));
}
$ipFile = $rateDir . '/chk-' . substr(hash('sha256', $ip . '|farsec-check'), 0, 16);
$dayFile = $rateDir . '/chk-day-' . gmdate('Ymd');
$ipHits = hits($ipFile, 3600, $now);
$dayHits = hits($dayFile, 86400, $now);
if (count($ipHits) >= PER_IP_HOUR) out(429, ['error' => 'You have run many checks this hour. Please try again later, or email info@farsec.com.pk.']);
if (count($dayHits) >= PER_DAY) out(429, ['error' => 'The checker is busy today. Please try again tomorrow, or email info@farsec.com.pk.']);

// ---- Validate the domain ----
$in = json_decode((string)file_get_contents('php://input'), true);
$raw = strtolower(trim((string)($in['domain'] ?? '')));
$raw = preg_replace('#^[a-z]+://#', '', $raw);            // drop scheme
$raw = preg_replace('#[/?\#].*$#', '', $raw);              // drop path, query, fragment
$raw = preg_replace('#^www\.#', '', rtrim($raw, '.'));
if (str_contains($raw, '@')) $raw = substr($raw, strrpos($raw, '@') + 1);   // accept an email address
if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7e]/', $raw)) {
    $raw = (string)idn_to_ascii($raw, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
}
$domain = $raw;
if (!preg_match('/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/', $domain)) {
    out(400, ['error' => 'Please enter a domain name such as yourcompany.com.pk']);
}
if (preg_match('/(^|\.)(localhost|local|internal|lan|home|corp|test|invalid|example|onion)$/', $domain)) {
    out(400, ['error' => 'Please enter a public domain name.']);
}

$ipHits[] = $now; @file_put_contents($ipFile, implode(',', $ipHits), LOCK_EX);
$dayHits[] = $now; @file_put_contents($dayFile, implode(',', $dayHits), LOCK_EX);

// ---- Helpers ----
function txt(string $name): array {
    $r = @dns_get_record($name, DNS_TXT);
    if (!is_array($r)) return [];
    return array_values(array_map(fn($x) => is_array($x['entries'] ?? null) ? implode('', $x['entries']) : (string)($x['txt'] ?? ''), $r));
}
function public_ips(string $host): array {
    $ips = [];
    foreach ((array)@dns_get_record($host, DNS_A) as $r) if (!empty($r['ip'])) $ips[] = $r['ip'];
    foreach ((array)@dns_get_record($host, DNS_AAAA) as $r) if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
    if (!$ips) return [];
    foreach ($ips as $a) {
        if (!filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return ['blocked'];
    }
    return $ips;
}
// One request, pinned to a checked public IP. Returns [status, headers(lowercase => value), location, certExpiry|null, error].
function fetch_head(string $url): array {
    $p = parse_url($url);
    $scheme = $p['scheme'] ?? '';
    $host = strtolower($p['host'] ?? '');
    $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
    if (!in_array($scheme, ['http', 'https'], true) || !in_array($port, [80, 443], true) || $host === '') {
        return [0, [], '', null, 'not allowed'];
    }
    $ips = public_ips($host);
    if (!$ips) return [0, [], '', null, 'no address'];
    if ($ips[0] === 'blocked') return [0, [], '', null, 'not a public address'];
    $pin = str_contains($ips[0], ':') ? '[' . $ips[0] . ']' : $ips[0];
    $headers = [];
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $url,
        CURLOPT_RESOLVE => ["$host:$port:$pin"],
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_USERAGENT => UA,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CERTINFO => true,
        CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$headers) {
            $parts = explode(':', $line, 2);
            if (count($parts) === 2) $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION => function ($c, $chunk) { return 0; },   // headers only: stop at the body
    ]);
    curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_errno($ch);
    $errText = '';
    if ($err && $err !== 23) $errText = in_array($err, [51, 60], true) ? 'certificate' : 'connection';   // 23 = we stopped at the body; 51/60 = bad certificate
    $expiry = null;
    $info = curl_getinfo($ch, CURLINFO_CERTINFO);
    if (is_array($info) && isset($info[0]['Expire date'])) {
        $t = strtotime($info[0]['Expire date']);
        if ($t) $expiry = $t;
    }
    curl_close($ch);
    return [$status, $headers, $headers['location'] ?? '', $expiry, $errText];
}

$checks = [];
function add(array &$checks, string $group, string $name, string $status, string $detail, string $fix = ''): void {
    $checks[] = ['group' => $group, 'name' => $name, 'status' => $status, 'detail' => $detail, 'fix' => $fix];
}

// ---- Email checks ----
$mx = @dns_get_record($domain, DNS_MX);
$hasMx = is_array($mx) && count($mx) > 0;

$spf = array_values(array_filter(txt($domain), fn($t) => stripos($t, 'v=spf1') === 0));
if (count($spf) === 0) {
    add($checks, 'Email', 'SPF record', 'fail', 'No SPF record found. Anyone can send email that claims to come from this domain.', 'Publish one SPF record listing your real mail senders, ending in -all or ~all.');
} elseif (count($spf) > 1) {
    add($checks, 'Email', 'SPF record', 'fail', 'More than one SPF record found. This makes SPF invalid.', 'Merge them into a single SPF record.');
} else {
    $s = $spf[0];
    if (preg_match('/[+?]all\b/i', $s) || !preg_match('/[-~]all\b/i', $s)) {
        add($checks, 'Email', 'SPF record', 'warn', 'An SPF record exists, but it does not end in -all or ~all, so it does not tell receivers to reject other senders.', 'End the SPF record with -all (strict) or ~all.');
    } else {
        $lookups = preg_match_all('/\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)/i', $s);
        if ($lookups > 10) add($checks, 'Email', 'SPF record', 'warn', "SPF uses about $lookups DNS lookups. The limit is 10; above it, SPF can fail.", 'Remove unused senders or flatten the record.');
        else add($checks, 'Email', 'SPF record', 'pass', 'One valid SPF record found.');
    }
}

$dmarc = array_values(array_filter(txt('_dmarc.' . $domain), fn($t) => stripos($t, 'v=DMARC1') === 0));
if (!$dmarc) {
    add($checks, 'Email', 'DMARC policy', 'fail', 'No DMARC record. Receivers have no instruction to block email that fakes this domain.', 'Publish DMARC, start at p=none with reports, then move to quarantine and reject.');
} else {
    preg_match('/\bp\s*=\s*(\w+)/i', $dmarc[0], $m);
    $p = strtolower($m[1] ?? 'none');
    $pct = preg_match('/\bpct\s*=\s*(\d+)/i', $dmarc[0], $mm) ? (int)$mm[1] : 100;
    $rua = stripos($dmarc[0], 'rua=') !== false;
    if ($p === 'reject' && $pct === 100) add($checks, 'Email', 'DMARC policy', 'pass', 'DMARC is at p=reject: fake email using this domain is blocked.' . ($rua ? '' : ' No report address (rua) is set.'));
    elseif ($p === 'quarantine') add($checks, 'Email', 'DMARC policy', 'warn', 'DMARC is at p=quarantine: fake email goes to spam, not blocked.' . ($pct < 100 ? " Only $pct% of mail is covered." : ''), 'Move to p=reject once all genuine senders pass.');
    else add($checks, 'Email', 'DMARC policy', 'warn', 'DMARC is at p=none: it only reports. Fake email using this domain is still delivered.', 'Read the reports, fix genuine senders, then move to quarantine and reject.');
}

$dkimFound = '';
foreach (['selector1', 'selector2', 'google', 'default', 'k1', 's1', 's2', 'dkim', 'mail', 'smtp', 'everlytickey1', 'mandrill', 'zoho'] as $sel) {
    foreach (txt($sel . '._domainkey.' . $domain) as $t) {
        if (stripos($t, 'p=') !== false) { $dkimFound = $sel; break 2; }
    }
    $c = @dns_get_record($sel . '._domainkey.' . $domain, DNS_CNAME);
    if (is_array($c) && $c) { $dkimFound = $sel; break; }
}
if ($dkimFound !== '') add($checks, 'Email', 'DKIM signing', 'pass', "A DKIM key was found (selector \"$dkimFound\").");
else add($checks, 'Email', 'DKIM signing', 'info', 'No DKIM key found under common selector names. DKIM may still be set up under a custom name.', 'Make sure DKIM signing is switched on for every service that sends your email.');

if ($hasMx) {
    $sts = array_values(array_filter(txt('_mta-sts.' . $domain), fn($t) => stripos($t, 'v=STSv1') === 0));
    if ($sts) add($checks, 'Email', 'MTA-STS', 'pass', 'MTA-STS is published, so mail to this domain must use encrypted connections.');
    else add($checks, 'Email', 'MTA-STS', 'info', 'No MTA-STS record. Incoming mail may be sent without encryption if an attacker interferes.', 'Publish an MTA-STS policy and TLS-RPT reporting.');
} else {
    add($checks, 'Email', 'Mail servers', 'info', 'No MX record: this domain does not receive email. If it also sends none, publish SPF "v=spf1 -all" and DMARC p=reject so nobody can fake it.');
}

// ---- Website checks ----
[$hs, $hh, $hloc, $exp, $herr] = fetch_head("https://$domain/");
$finalHeaders = $hh;
$hops = 0;
$host = $domain;
while (in_array($hs, [301, 302, 303, 307, 308], true) && $hloc !== '' && $hops < 3) {
    $next = str_starts_with($hloc, '/') ? "https://$host$hloc" : $hloc;
    $nh = strtolower((string)parse_url($next, PHP_URL_HOST));
    if (parse_url($next, PHP_URL_SCHEME) !== 'https' || ($nh !== $domain && !str_ends_with($nh, '.' . $domain) && $nh !== 'www.' . $domain)) break;
    $host = $nh;
    [$hs, $finalHeaders, $hloc, $e2, $herr2] = fetch_head($next);
    $hops++;
}

if ($herr === 'certificate') {
    add($checks, 'Website', 'HTTPS certificate', 'fail', 'The HTTPS certificate is not valid (expired, wrong name or untrusted). Visitors see a warning.', 'Install a valid certificate (free ones are available) and set it to renew automatically.');
} elseif ($hs === 0) {
    add($checks, 'Website', 'HTTPS', 'warn', 'The website did not answer over HTTPS within a few seconds' . ($herr === 'not a public address' ? ' (the domain does not point to a public address)' : '') . '.', 'Make sure the website is reachable at https://' . $domain . '/');
} else {
    if ($exp) {
        $days = (int)floor(($exp - time()) / 86400);
        if ($days < 14) add($checks, 'Website', 'HTTPS certificate', 'warn', "The HTTPS certificate expires in $days days.", 'Renew it now and switch on automatic renewal.');
        else add($checks, 'Website', 'HTTPS certificate', 'pass', "Valid HTTPS certificate, expires in $days days.");
    } else {
        add($checks, 'Website', 'HTTPS certificate', 'pass', 'Valid HTTPS certificate.');
    }

    [$ps, $ph, $ploc] = fetch_head("http://$domain/");
    if ($ps >= 300 && $ps < 400 && str_starts_with(strtolower($ploc), 'https://')) add($checks, 'Website', 'HTTP to HTTPS redirect', 'pass', 'Plain HTTP visitors are sent to HTTPS.');
    elseif ($ps === 0) add($checks, 'Website', 'HTTP to HTTPS redirect', 'info', 'Plain HTTP did not answer, which is acceptable.');
    else add($checks, 'Website', 'HTTP to HTTPS redirect', 'warn', 'Plain HTTP pages are served without moving visitors to HTTPS.', 'Redirect every http:// request to https://.');

    $h = $finalHeaders;
    $hsts = $h['strict-transport-security'] ?? '';
    if ($hsts !== '' && preg_match('/max-age=(\d+)/i', $hsts, $mh) && (int)$mh[1] >= 15552000) add($checks, 'Website', 'HSTS', 'pass', 'HSTS is on, so browsers always use HTTPS for this site.');
    else add($checks, 'Website', 'HSTS', 'warn', $hsts === '' ? 'No HSTS header. Browsers may still try plain HTTP first.' : 'HSTS is set with a short duration.', 'Add Strict-Transport-Security with max-age of at least 6 months.');

    $csp = $h['content-security-policy'] ?? '';
    if ($csp !== '') add($checks, 'Website', 'Content Security Policy', 'pass', 'A Content Security Policy is set, limiting where scripts can load from.');
    else add($checks, 'Website', 'Content Security Policy', 'warn', 'No Content Security Policy. Injected scripts would run freely if the site has a flaw.', 'Add a Content-Security-Policy header, tested in report-only mode first.');

    $xfo = isset($h['x-frame-options']) || stripos($csp, 'frame-ancestors') !== false;
    add($checks, 'Website', 'Clickjacking protection', $xfo ? 'pass' : 'warn', $xfo ? 'The site cannot be framed by other sites.' : 'Other sites can load this site inside a frame (clickjacking).', $xfo ? '' : "Add X-Frame-Options: DENY or CSP frame-ancestors 'self'.");

    $nos = strtolower($h['x-content-type-options'] ?? '') === 'nosniff';
    add($checks, 'Website', 'X-Content-Type-Options', $nos ? 'pass' : 'info', $nos ? 'Browsers will not guess file types (nosniff).' : 'No X-Content-Type-Options header.', $nos ? '' : 'Add X-Content-Type-Options: nosniff.');

    $ref = $h['referrer-policy'] ?? '';
    add($checks, 'Website', 'Referrer-Policy', $ref !== '' ? 'pass' : 'info', $ref !== '' ? "Referrer-Policy is set ($ref)." : 'No Referrer-Policy header. Full page addresses may be shared with other sites.', $ref !== '' ? '' : 'Add Referrer-Policy: strict-origin-when-cross-origin.');

    $srv = trim(($h['server'] ?? '') . ' ' . ($h['x-powered-by'] ?? ''));
    if (preg_match('#\d+\.\d+#', $srv)) add($checks, 'Website', 'Software versions', 'warn', 'The server announces its software version (' . mb_substr($srv, 0, 60) . '). This helps attackers find known flaws.', 'Hide version numbers in the Server and X-Powered-By headers.');
    else add($checks, 'Website', 'Software versions', 'pass', 'The server does not announce software version numbers.');
}

// ---- Score ----
$weights = ['SPF record' => 15, 'DMARC policy' => 20, 'DKIM signing' => 5, 'MTA-STS' => 3, 'Mail servers' => 0,
            'HTTPS certificate' => 15, 'HTTPS' => 15, 'HTTP to HTTPS redirect' => 7, 'HSTS' => 8, 'Content Security Policy' => 8,
            'Clickjacking protection' => 6, 'X-Content-Type-Options' => 3, 'Referrer-Policy' => 2, 'Software versions' => 5];
$got = 0; $max = 0;
foreach ($checks as $c) {
    $w = $weights[$c['name']] ?? 0;
    if ($w === 0) continue;
    $max += $w;
    $got += match ($c['status']) { 'pass' => $w, 'warn' => $w * 0.4, 'info' => $w * 0.6, default => 0 };
}
$score = $max ? (int)round($got / $max * 100) : 0;
$grade = $score >= 90 ? 'A' : ($score >= 80 ? 'B' : ($score >= 65 ? 'C' : ($score >= 50 ? 'D' : 'F')));

$logDir = $app . '/logs';
if (is_dir($logDir)) {
    @file_put_contents($logDir . '/checks-' . gmdate('Ym') . '.jsonl',
        json_encode(['t' => gmdate('c'), 'domain' => $domain, 'score' => $score]) . "\n", FILE_APPEND | LOCK_EX);
}

out(200, ['domain' => $domain, 'score' => $score, 'grade' => $grade, 'checks' => $checks, 'checked_at' => gmdate('c')]);
