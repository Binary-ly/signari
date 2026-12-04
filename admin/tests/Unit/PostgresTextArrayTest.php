<?php

namespace Tests\Unit;

use App\Models\AdminToken;
use PHPUnit\Framework\TestCase;

/**
 * A PostgreSQL text[] read in its text form, as PDO hands it over: elements bare,
 * or in double quotes when they hold a comma, a space, a quote or a brace, with a
 * backslash before a quote or a backslash.
 */
class PostgresTextArrayTest extends TestCase
{
    public function test_a_text_array_is_read_element_by_element(): void
    {
        $this->assertSame([], AdminToken::textArray(null));
        $this->assertSame([], AdminToken::textArray('{}'));
        $this->assertSame(['clients:read'], AdminToken::textArray('{clients:read}'));
        $this->assertSame(['clients:read', 'users:read'], AdminToken::textArray('{clients:read,users:read}'));
        $this->assertSame(
            ['a b', 'c,d', 'say "hi"', 'back\\slash', '{brace}', 'bare'],
            AdminToken::textArray('{"a b","c,d","say \\"hi\\"","back\\\\slash","{brace}",bare}')
        );
        $this->assertSame(['', 'x'], AdminToken::textArray('{"",x}'));
        // A null element is written bare, and the word in quotes.
        $this->assertSame(['a', 'NULL', ''], AdminToken::textArray('{a,NULL,"NULL",""}'));
        $this->assertSame(['last'], AdminToken::textArray('{last,NULL}'));
    }
}
