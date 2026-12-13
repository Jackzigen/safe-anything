<?php
$a = openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
$b = openssl_encrypt($data, "aes-128-ecb", $key);
$c = openssl_decrypt($data, 'RC4', $key);
$d = openssl_encrypt($data, 'rc2-cbc', $key, 0, $iv);
$e = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
$f = openssl_encrypt($data, $method, $key);
$g = openssl_encrypt($data, 'aes-128-cbc', $key, 0, $iv);
$h = OPENSSL_ENCRYPT($data, 'rc4', $key);
$i = openssl_encrypt(substr($data, 0, 16), 'des-ede3-cbc', $key, 0, $iv);
$j = openssl_encrypt(data: $data, cipher_algo: 'aes-128-ecb', passphrase: $key);
$k = openssl_encrypt(cipher_algo: 'rc4', data: $data, passphrase: $key);
$l = openssl_encrypt(hash('sha256', 'des-y'), 'aes-256-gcm', $key, 0, $iv, $tag);
$m = openssl_encrypt(data: $data, cipher_algo: 'aes-256-gcm', passphrase: $key, iv: $iv, tag: $tag);
