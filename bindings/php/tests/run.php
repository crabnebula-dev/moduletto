<?php

// Tests of the PHP binding, without dependencies. From bindings/php:
//   cargo build --release -p moduletto-ffi
//   php -d ffi.enable=1 tests/run.php

declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    $prefix = 'Moduletto\\';
    if (str_starts_with($class, $prefix)) {
        require __DIR__ . '/../src/' . substr($class, strlen($prefix)) . '.php';
    }
});

use Moduletto\Moduletto;
use Moduletto\ModulettoException;

$failures = 0;

function check(bool $cond, string $what): void
{
    global $failures;
    if (!$cond) {
        fwrite(STDERR, "FAIL: $what\n");
        $failures++;
    }
}

function throws(callable $f, int $code, string $what): void
{
    try {
        $f();
        check(false, "$what: no exception");
    } catch (ModulettoException $e) {
        check($e->getCode() === $code, "$what: code {$e->getCode()}, expected $code");
    }
}

function seed(int $n): string
{
    return implode('', array_map('chr', range(0, $n - 1)));
}

$kat = json_decode(file_get_contents(__DIR__ . '/../../kat.json'), true);
echo 'moduletto ', Moduletto::version(), "\n";

foreach (Moduletto::kems() as $k) {
    [$ek, $dk] = $k->keygen();
    check(strlen($ek) === $k->encapsulationKeySize && strlen($dk) === $k->decapsulationKeySize, "$k->name sizes");
    $k->checkEncapsulationKey($ek);
    $k->checkDecapsulationKey($dk);
    [$ct, $ss] = $k->encaps($ek);
    check($k->decaps($dk, $ct) === $ss, "$k->name round trip");
    $bad = $ct;
    $bad[0] = chr(ord($bad[0]) ^ 1);
    check($k->decaps($dk, $bad) !== $ss, "$k->name implicit rejection");

    [$ek, $dk] = $k->keygenFromSeed(seed($k->seedSize));
    check(hash('sha256', $ek . $dk) === $kat['sha256'][$k->name], "$k->name known answer");

    throws(fn () => $k->encaps(substr($ek, 1)), Moduletto::ERR_LENGTH, "$k->name short ek");
    throws(fn () => $k->checkEncapsulationKey(str_repeat("\xff", $k->encapsulationKeySize)), Moduletto::ERR_INVALID_KEY, "$k->name bad ek");
    $dk[strlen($dk) - 64] = chr(ord($dk[strlen($dk) - 64]) ^ 1);
    throws(fn () => $k->decaps($dk, $ct), Moduletto::ERR_INVALID_KEY, "$k->name bad dk");
    echo "ok $k->name\n";
}

foreach (Moduletto::signatures() as $s) {
    [$pk, $sk] = $s->keygen();
    check(strlen($pk) === $s->publicKeySize && strlen($sk) === $s->secretKeySize, "$s->name sizes");
    $sig = $s->sign($sk, 'message', 'app');
    check(strlen($sig) === $s->signatureSize, "$s->name signature size");
    check($s->verify($pk, 'message', $sig, 'app'), "$s->name verifies");
    check(!$s->verify($pk, 'message', $sig), "$s->name other context");
    check(!$s->verify($pk, 'messagf', $sig, 'app'), "$s->name other message");
    $sig = $s->sign($sk, '');
    check($s->verify($pk, '', $sig), "$s->name empty message");

    [$pk, $sk] = $s->keygenFromSeed(seed($s->seedSize));
    $sig = $s->sign($sk, $kat['message'], $kat['context'], deterministic: true);
    check(hash('sha256', $pk . $sk . $sig) === $kat['sha256'][$s->name], "$s->name known answer");

    throws(fn () => $s->sign($sk, 'm', str_repeat('x', 256)), Moduletto::ERR_CONTEXT, "$s->name long context");
    throws(fn () => $s->verify($pk, 'm', substr($sig, 1)), Moduletto::ERR_LENGTH, "$s->name short signature");
    echo "ok $s->name\n";
}

if ($failures > 0) {
    fwrite(STDERR, "$failures check(s) failed\n");
    exit(1);
}
echo "all checks passed\n";
