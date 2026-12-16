<?php
/*
 * DNS assistant cases (RFC 7489 DMARC, RFC 8460 TLS-RPT, RFC 7505 null MX) with fake DNS answers.
 * Runs the part of web/index.php between "dns-assistant:begin" and "dns-assistant:end", with the
 * DNS lookup replaced. Run: php tests/dns_assistant_test.php (exit code 1 on failure)
 */
$src = file_get_contents(__DIR__ . '/../web/index.php');
$a = strpos($src, '// dns-assistant:begin'); $b = strpos($src, '// dns-assistant:end');
if ($a === false || $b === false) { fwrite(STDERR, "dns-assistant markers not found in web/index.php\n"); exit(1); }
$code = substr($src, $a, $b - $a);
$s = strpos($code, '  $lookup = function'); $e = strpos($code, "  };\n", $s);
if ($s === false || $e === false) { fwrite(STDERR, "\$lookup not found in the DNS assistant\n"); exit(1); }
$code = substr($code, 0, $s) . '  $lookup = function ($n, $t) use ($FAKE) { return array_key_exists($n, $FAKE[$t]) ? $FAKE[$t][$n] : []; };' . "\n" . substr($code, $e + 5);
function run($FAKE, $mailbox, $all_domains, $external_domains = []) {
  global $code;
  $settings = ['mailbox' => $mailbox];
  eval($code);
  return [array_column($dns, null, 'domain'), $dns_todo];
}
$fail = 0;
function check($name, $cond, $info = '') { global $fail; echo ($cond ? "PASS" : "FAIL"), "  $name", ($cond ? '' : "  -> $info"), "\n"; if (!$cond) { $fail++; } }
function todo($todos, $zone, $name) { foreach ($todos as $t) { if ($t['zone'] === $zone && $t['name'] === $name) { return $t; } } return null; }
$OURS = 'mailto:reports@example.org';
$MX = ['example.org' => ['mx.example.org'], 'tls-dup.example.org' => ['mx'], 'tls-other.example.org' => ['mx'], 'tls-vlate.example.org' => ['mx'],
       'tls-extra.example.org' => ['mx'], 'nullmx.example.org' => [''], 'mxfail.example.org' => null, 'ext.net' => ['mx.ext.net']];
$TXT = [
  '_dmarc.example.org' => ["v=DMARC1; p=reject; sp=reject; rua=$OURS"],
  '_smtp._tls.example.org' => ["v=TLSRPTv1; rua=$OURS"],
  // multi level, nearest has ours, top (example.com) has another address
  '_dmarc.b.example.com' => ["v=DMARC1; p=none; sp=none; rua=$OURS"],
  '_dmarc.example.com' => ['v=DMARC1; p=reject; rua=mailto:dmarc@provider.test'],
  // multi level, both with ours
  '_dmarc.b.example.net' => ["v=DMARC1; p=quarantine; rua=$OURS"],
  '_dmarc.example.net' => ["v=DMARC1; p=reject; sp=quarantine; rua=$OURS"],
  // parent with two records (invalid) -> ignored, the next one up counts
  '_dmarc.twice.example.info' => ["v=DMARC1; p=none; rua=$OURS", "v=DMARC1; p=reject; rua=$OURS"],
  '_dmarc.example.info' => ['v=DMARC1; p=quarantine'],
  // TLS-RPT cases
  '_dmarc.tls-dup.example.org' => ["v=DMARC1; p=reject; rua=$OURS"],
  '_smtp._tls.tls-dup.example.org' => ["v=TLSRPTv1; rua=$OURS", 'v=TLSRPTv1; rua=mailto:tls@provider.test'],
  '_dmarc.tls-other.example.org' => ["v=DMARC1; p=reject; rua=$OURS"],
  '_smtp._tls.tls-other.example.org' => ['v=TLSRPTv1; rua=mailto:tls@provider.test'],
  '_dmarc.tls-vlate.example.org' => ["v=DMARC1; p=reject; rua=$OURS"],
  '_smtp._tls.tls-vlate.example.org' => ["rua=$OURS; v=TLSRPTv1"],
  '_dmarc.tls-extra.example.org' => ["v=DMARC1; p=reject; rua=$OURS"],
  '_smtp._tls.tls-extra.example.org' => ["v=TLSRPTv1; rua=$OURS", 'some-verification=abc'],
  // DMARC duplicates on the domain itself
  '_dmarc.dup.example.org' => ["v=DMARC1; p=none; rua=$OURS", "v=DMARC1; p=none; rua=$OURS"],
  '_dmarc.ext.net' => ['v=DMARC1; p=quarantine'],
];
$FAKE = ['MX' => $MX, 'TXT' => $TXT];
[$r, $t] = run($FAKE, 'reports@example.org', ['example.org', 'info.example.org', 'a.b.example.com', 'a.b.example.net', 'x.twice.example.info',
  'tls-dup.example.org', 'tls-other.example.org', 'tls-vlate.example.org', 'tls-extra.example.org', 'dup.example.org', 'nullmx.example.org', 'mxfail.example.org',
  'sib.example.org'], ['ext.net']);

echo "-- issue #2 scenario\n";
check('info.example.org: DMARC ok via example.org', $r['info.example.org']['dmarc_ok'] && $r['info.example.org']['dmarc_via'] === 'example.org');
check('info.example.org: authorization not needed', !$r['info.example.org']['auth_needed']);
check('info.example.org: no TLS-RPT without MX', !$r['info.example.org']['tls_needed']);
check('info.example.org: no todo', !$r['info.example.org']['todo'], json_encode($r['info.example.org']['todo']));
echo "-- multi level subdomains\n";
$x = $r['a.b.example.com'];
check('a.b.example.com: not covered (top record has another rua)', !$x['dmarc_ok'] && $x['dmarc_via'] === null, json_encode($x));
$td = todo($t, 'a.b.example.com', '_dmarc');
check('a.b.example.com: own record suggested with strictest policy (reject)', $td && $td['value'] === "v=DMARC1; p=reject; rua=$OURS", json_encode($td));
$x = $r['a.b.example.net'];
check('a.b.example.net: covered via b.example.net (both carry ours)', $x['dmarc_ok'] && $x['dmarc_via'] === 'b.example.net', json_encode($x));
check('a.b.example.net: authorization for both example.net and b.example.net', $x['auth_needed'] && todo($t, 'example.org', 'b.example.net._report._dmarc') && todo($t, 'example.org', 'example.net._report._dmarc'));
$x = $r['x.twice.example.info'];
$td = todo($t, 'x.twice.example.info', '_dmarc');
check('x.twice.example.info: invalid parent (2 records) ignored, uses example.info policy', $td && $td['value'] === "v=DMARC1; p=quarantine; rua=$OURS", json_encode($td));
echo "-- TLS-RPT (RFC 8460)\n";
check('two TLSRPTv1 records: invalid', $r['tls-dup.example.org']['tls_state'] === 'invalid' && !$r['tls-dup.example.org']['tls_ok']);
$td = todo($t, 'tls-dup.example.org', '_smtp._tls');
check('two records: one merged record suggested', $td && $td['value'] === "v=TLSRPTv1; rua=$OURS,mailto:tls@provider.test" && $td['action'] === 'edit', json_encode($td));
$td = todo($t, 'tls-other.example.org', '_smtp._tls');
check('other rua only: missing, address added, old one kept', $r['tls-other.example.org']['tls_state'] === 'missing' && $td['value'] === "v=TLSRPTv1; rua=mailto:tls@provider.test,$OURS", json_encode($td));
check('v= not at the start: ignored', $r['tls-vlate.example.org']['tls_state'] === 'missing');
check('unrelated TXT next to one TLSRPT record: ok', $r['tls-extra.example.org']['tls_ok']);
check('null MX: TLS-RPT not needed', !$r['nullmx.example.org']['tls_needed']);
check('MX lookup failed: TLS-RPT still required', $r['mxfail.example.org']['tls_needed'] && !$r['mxfail.example.org']['tls_ok']);
echo "-- DMARC (RFC 7489)\n";
check('two DMARC records: invalid', $r['dup.example.org']['dmarc_state'] === 'invalid');
check('external ext.net: authorization needed', $r['ext.net']['auth_needed'] && todo($t, 'example.org', 'ext.net._report._dmarc'));
$td = todo($t, 'ext.net', '_dmarc');
check('ext.net: rua appended to existing record', $td && $td['value'] === "v=DMARC1; p=quarantine; rua=$OURS", json_encode($td));
check('sib.example.org (no own record, parent example.org): via example.org, ok', $r['sib.example.org']['dmarc_ok']);
check('authorization todo listed once', count(array_filter($t, function ($x) { return $x['name'] === 'example.net._report._dmarc'; })) === 1);

echo "-- mailbox on a subdomain (reports@mail.example.org)\n";
$OURS2 = 'mailto:reports@mail.example.org';
$F2 = ['MX' => ['example.org' => ['mx'], 'a.example.org' => ['mx']], 'TXT' => [
  '_dmarc.example.org' => ["v=DMARC1; p=reject; rua=$OURS2"], '_smtp._tls.example.org' => ["v=TLSRPTv1; rua=$OURS2"],
  '_dmarc.a.example.org' => ["v=DMARC1; p=reject; rua=$OURS2"], '_smtp._tls.a.example.org' => ["v=TLSRPTv1; rua=$OURS2"]]];
[$r2, $t2] = run($F2, 'reports@mail.example.org', ['example.org', 'a.example.org']);
check('example.org with mailbox on mail.example.org: authorization not needed', !$r2['example.org']['auth_needed']);
check('a.example.org (sibling of mail.example.org): authorization suggested (stricter than needed)', $r2['a.example.org']['auth_needed']);
echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit($fail ? 1 : 0);
