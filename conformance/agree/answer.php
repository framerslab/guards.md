<?php
// PHP's answer to each line of a file made by lines.py: php answer.php < lines.txt > answers.txt
declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/packages/guards-php/src/Guards.php';

use GuardsMd\Guards;
use GuardsMd\GuardsPolicyParseException;

ini_set('memory_limit', '-1');

function json(mixed $value): string
{
    return json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
}

function text(string $field): string
{
    return json_decode($field, true, 512, JSON_THROW_ON_ERROR);
}

function shown(array $policy): string
{
    return "ok\t" . json(array_values($policy['piiRedaction']['denyPaths'])) . "\t" . json($policy);
}

function judge(string $path, array $patterns): string
{
    return Guards::matchDenyPath($path, $patterns) ? 'closed' : 'open';
}

function answer(array $f): string
{
    $stage = '';
    try {
        if ($f[0] === 'match') {
            return judge($f[2], [$f[1]]);
        }
        $policy = Guards::parsePolicy(text($f[1]));
        if ($f[0] === 'parse') {
            return shown($policy);
        }
        if ($f[0] === 'fmatch') {
            return judge($f[2], $policy['piiRedaction']['denyPaths']);
        }
        $stage = 'lower ';
        $child = text($f[3]);
        $merged = Guards::mergePolicies($policy, $f[0] === 'lower' ? $child : Guards::parsePolicy($child), $f[2]);
        return $f[0] === 'mmatch' ? judge($f[4], $merged['piiRedaction']['denyPaths']) : shown($merged);
    } catch (GuardsPolicyParseException $error) {
        return "error\t" . $stage . $error->policyLine;
    }
}

$lines = explode("\n", (string) stream_get_contents(STDIN));
array_pop($lines);
foreach ($lines as $line) {
    try {
        $said = answer(explode("\t", $line));
    } catch (\Throwable $error) {
        $said = "broke\t" . get_class($error) . ' ' . substr((string) preg_replace('/\s+/', ' ', $error->getMessage()), 0, 160);
    }
    fwrite(STDOUT, $said . "\n");
}
