<?php

declare(strict_types=1);

namespace Moduletto;

/**
 * The loaded libmoduletto_ffi, and the buffer handling shared by Kem and
 * Signature. The library is found at $MODULETTO_LIB, next to this package
 * (lib/), or in the repository's target/release.
 *
 * @internal
 */
final class Library
{
    private static ?\FFI $ffi = null;

    public static function ffi(): \FFI
    {
        if (self::$ffi === null) {
            $header = file_get_contents(__DIR__ . '/moduletto.h');
            self::$ffi = \FFI::cdef($header, self::path());
        }
        return self::$ffi;
    }

    private static function path(): string
    {
        $env = getenv('MODULETTO_LIB');
        if (is_string($env) && $env !== '') {
            return $env;
        }
        $name = match (PHP_OS_FAMILY) {
            'Darwin' => 'libmoduletto_ffi.dylib',
            'Windows' => 'moduletto_ffi.dll',
            default => 'libmoduletto_ffi.so',
        };
        foreach ([__DIR__ . '/../lib/' . $name, __DIR__ . '/../../../target/release/' . $name] as $path) {
            if (is_file($path)) {
                return $path;
            }
        }
        throw new \RuntimeException(
            "moduletto: cannot find $name; build it with `cargo build --release -p moduletto-ffi` or set MODULETTO_LIB"
        );
    }

    /** A C string returned by the library, as a PHP string. */
    public static function string(mixed $s): string
    {
        return is_string($s) ? $s : \FFI::string($s);
    }

    /**
     * Call moduletto_<sym>_<suffix>. Each argument is a PHP string (an input,
     * copied into C memory and wiped after the call) or an int (the size of
     * an output). Returns the outputs, in order, as PHP strings.
     *
     * @param list<string|int> $args
     * @return list<string>
     */
    public static function call(string $function, array $args): array
    {
        $ffi = self::ffi();
        $cargs = [];
        $buffers = [];
        $outputs = [];
        foreach ($args as $arg) {
            if (is_int($arg)) {
                $buf = $ffi->new("uint8_t[$arg]");
                $buffers[] = [$buf, $arg];
                $outputs[] = [$buf, $arg];
                array_push($cargs, $buf, $arg);
                continue;
            }
            $n = strlen($arg);
            if ($n === 0) {
                array_push($cargs, null, 0);
                continue;
            }
            $buf = $ffi->new("uint8_t[$n]");
            \FFI::memcpy($buf, $arg, $n);
            $buffers[] = [$buf, $n];
            array_push($cargs, $buf, $n);
        }
        try {
            $rc = $ffi->$function(...$cargs);
            if ($rc !== 0) {
                throw new ModulettoException($rc, self::string($ffi->moduletto_error_message($rc)));
            }
            return array_map(fn ($o) => \FFI::string($o[0], $o[1]), $outputs);
        } finally {
            foreach ($buffers as [$buf, $n]) {
                \FFI::memset($buf, 0, $n);
            }
        }
    }
}
