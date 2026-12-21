
<?php

require_once __DIR__ . '/security.php';

// Generate a CAPTCHA challenge
function generateCaptcha($purpose)
{
    startSecureSession();

    $allowedPurposes = ['register', 'login', 'forgot'];

    if (!in_array($purpose, $allowedPurposes, true)) {
        throw new InvalidArgumentException('Invalid CAPTCHA purpose.');
    }

    $characters = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

    $captcha = '';

    for ($i = 0; $i < 6; $i++) {
        $captcha .= $characters[
            random_int(0, strlen($characters) - 1)
        ];
    }

    $_SESSION['captcha'][$purpose] = [
        'answer' => $captcha,
        'created_at' => time()
    ];

    return $captcha;
}

// Validate CAPTCHA answer
function validateCaptcha($purpose, $answer)
{
    startSecureSession();

    $stored = $_SESSION['captcha'][$purpose] ?? null;

    // CAPTCHA can only be used once
    unset($_SESSION['captcha'][$purpose]);

    if (!is_string($answer) || !is_array($stored)) {
        return false;
    }

    if (
        !isset($stored['answer'], $stored['created_at'])
        || !is_string($stored['answer'])
        || !is_numeric($stored['created_at'])
    ) {
        return false;
    }

    // Expire after five minutes
    if (time() - (int) $stored['created_at'] >= 300) {
        return false;
    }

    $answer = strtoupper(trim($answer));

    if ($answer === '') {
        return false;
    }

    return hash_equals($stored['answer'], $answer);
}
