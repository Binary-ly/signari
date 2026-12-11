<?php

/*
 * Makes filament-enrolment.json: an authenticator app and recovery codes as the PHP
 * console's Filament stores them, under a key made for the fixture, so the Go console's
 * tests sign in with what PHP wrote rather than with what Go wrote and reads back.
 *
 * The secret is TestCase::enrol's, in base32, encrypted as the encrypted cast encrypts it
 * (encryptString). The recovery codes are Filament's form, Str::random(10).'-'.Str::random(10),
 * each hashed with PHP's bcrypt ($2y$) and the list encrypted as the encrypted:array cast
 * stores it (encryptString of its JSON). Run from the repository's root:
 *
 *     php admin-go/tests/testdata/filament-enrolment.php > admin-go/tests/testdata/filament-enrolment.json
 */

require __DIR__.'/../../../admin/vendor/autoload.php';

use Illuminate\Encryption\Encrypter;
use Illuminate\Support\Str;

$key = Encrypter::generateKey('aes-256-cbc');
$crypt = new Encrypter($key, 'aes-256-cbc');

$codes = [];
for ($i = 0; $i < 8; $i++) {
    $codes[] = Str::random(10).'-'.Str::random(10);
}
$hashes = array_map(fn ($code) => password_hash($code, PASSWORD_BCRYPT, ['cost' => 4]), $codes);

echo json_encode([
    'app_key' => 'base64:'.base64_encode($key),
    'secret' => 'JBSWY3DPEHPK3PXP',
    'app_authentication_secret' => $crypt->encryptString('JBSWY3DPEHPK3PXP'),
    'recovery_codes' => $codes,
    'app_authentication_recovery_codes' => $crypt->encryptString(json_encode($hashes)),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n";
