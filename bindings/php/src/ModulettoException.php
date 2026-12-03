<?php

declare(strict_types=1);

namespace Moduletto;

/** A negative return code of the C ABI; getCode() is one of Moduletto::ERR_*. */
final class ModulettoException extends \RuntimeException
{
    public function __construct(int $code, string $message)
    {
        parent::__construct("moduletto error $code: $message", $code);
    }
}
