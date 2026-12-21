<?php

// Retrieve the private AES-256 encryption key
function getEncryptionKey()
{
    $keyPath = 'C:/xampp/FindIt_private/encryption.key';

    if (!is_readable($keyPath)) {
        throw new RuntimeException(
            'Encryption key is unavailable.'
        );
    }

    $key = file_get_contents($keyPath);

    if ($key === false || strlen($key) !== 32) {
        throw new RuntimeException(
            'Invalid encryption key.'
        );
    }

    return $key;
}

// Encrypt sensitive information
function encryptSensitiveData($data)
{
    $cipher = 'aes-256-gcm';

    $key = getEncryptionKey();

    // Generate a unique initialization vector
    $iv = random_bytes(12);

    $tag = '';

    $encrypted = openssl_encrypt(
        $data,
        $cipher,
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        '',
        16
    );

    if ($encrypted === false || strlen($tag) !== 16) {

        throw new RuntimeException(
            'Data encryption failed.'
        );

    }

    // Combine IV, authentication tag and encrypted data
    return base64_encode(
        $iv . $tag . $encrypted
    );
}

// Decrypt sensitive information
function decryptSensitiveData($data)
{
    $cipher = 'aes-256-gcm';

    $key = getEncryptionKey();

    $decoded = base64_decode($data, true);

    if ($decoded === false || strlen($decoded) < 28) {

        throw new RuntimeException(
            'Invalid encrypted data.'
        );

    }

    // Extract IV, authentication tag and ciphertext
    $iv = substr($decoded, 0, 12);

    $tag = substr($decoded, 12, 16);

    $encrypted = substr($decoded, 28);

    $decrypted = openssl_decrypt(
        $encrypted,
        $cipher,
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    if ($decrypted === false) {

        throw new RuntimeException(
            'Data decryption failed.'
        );

    }

    return $decrypted;
}