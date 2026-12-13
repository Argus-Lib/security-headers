<?php
declare(strict_types=1);
require __DIR__ . '/argus_headers.php';
use ArgusHeaders\Builder;
$v = json_decode(file_get_contents($argv[1]), true);
$fails = 0;
foreach ($v['cases'] as $c) {
    $got = Builder::build($c['options']);
    if ($got != $c['expected']) { echo "  FAIL {$c['name']}\n"; $fails++; }
}
echo $fails === 0 ? "SECURITY-HEADERS (php): all cases passed\n" : "SECURITY-HEADERS (php): failures\n";
exit($fails === 0 ? 0 : 1);
