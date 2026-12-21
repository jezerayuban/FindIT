<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/validation.php';
require_once __DIR__ . '/includes/captcha.php';
require_once __DIR__ . '/includes/auth_guard.php';
require_once __DIR__ . '/includes/otp.php';
require_once __DIR__ . '/includes/login_mailer.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Cache-Control: no-store');
header('Content-Type: application/json; charset=utf-8');

function loginResponse(
    $success,
    $message,
    $extra = [],
    $status = 200
) {
    http_response_code($status);

    echo json_encode(array_merge([
        'success' => $success,
        'message' => $message
    ], $extra));

    exit;
}

function loginInput($field)
{
    $value = $_POST[$field] ?? '';

    return is_string($value) ? $value : '';
}

function processLogin($conn)
{
    $username = strtolower(trim(loginInput('loginUsername')));
    $password = loginInput('loginPwd');
    $captcha = loginInput('captcha_answer');

    if (
        !validateCsrfToken($_POST['csrf_token'] ?? '') ||
        ($_POST['website'] ?? '') !== ''
    ) {
        logAuthActivity(
            $conn,
            'CSRF_REJECTED',
            substr($username, 0, 100),
            null,
            'Invalid login security request'
        );
        return [
            false,
            'Invalid security request. Refresh the page.',
            [],
            403
        ];
    }

    if (validateUsername($username) !== '') {
        return [
            false,
            'Enter a valid username.',
            [],
            400
        ];
    }

    // Consume the CAPTCHA on each eligible attempt.
    $captchaValid = validateCaptcha('login', $captcha);

    $blocked = getIpBlockRemaining($conn);

    if ($blocked > 0) {
        return [
            false,
            'Your IP address is temporarily blocked.',
            ['remaining_seconds' => $blocked],
            429
        ];
    }

    $conn->begin_transaction();

    try {

        $state = getAuthStateForUpdate($conn, $username);
        $remaining = getLockoutRemaining($state);

        if ($remaining > 0) {

            $conn->commit();

            return [
                false,
                'Account temporarily locked.',
                [
                    'remaining_seconds' => $remaining,
                    'attempts' => (int) $state['attempts'],
                    'forgot_password' =>
                        (int) $state['attempts'] >=
                        FORGOT_PASSWORD_ATTEMPTS
                ],
                429
            ];
        }

        $stmt = $conn->prepare(
            "SELECT user_id,
                    full_name,
                    username,
                    email,
                    password,
                    role,
                    email_verified
             FROM users
             WHERE username = ?
             LIMIT 1
             FOR UPDATE"
        );

        $stmt->bind_param('s', $username);
        $stmt->execute();

        $user = $stmt->get_result()->fetch_assoc();

        $stmt->close();

        if (!$captchaValid) {

            logAuthActivity(
                $conn,
                'CAPTCHA_FAILED',
                $username,
                $user ? (int) $user['user_id'] : null,
                'Invalid login CAPTCHA'
            );

            $conn->commit();

            return [
                false,
                'Incorrect CAPTCHA. Please try again.',
                [
                    'attempts' => (int) $state['attempts'],
                    'forgot_password' =>
                        (int) $state['attempts'] >=
                        FORGOT_PASSWORD_ATTEMPTS
                ],
                400
            ];
        }

        // Dummy hash reduces account-enumeration timing differences.
        $dummyHash =
            '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2uheWG/igi.';

        $passwordValid = password_verify(
            strlen($password) <= PASSWORD_MAX
                ? $password
                : '',
            $user['password'] ?? $dummyHash
        );

        if (
            !$user ||
            !$passwordValid ||
            strlen($password) < PASSWORD_MIN ||
            strlen($password) > PASSWORD_MAX ||
            (int) $user['email_verified'] !== 1
        ) {

            $failure = recordAuthFailure(
                $conn,
                $username,
                $state,
                $user ? (int) $user['user_id'] : null
            );

            $ipDuration = enforceIpFailureLimit($conn);

            $conn->commit();

            if (
                $user &&
                (int) $user['email_verified'] === 1 &&
                $failure['locked']
            ) {

                $sent = sendAccountLockoutEmail(
                    $user['email'],
                    $user['full_name'],
                    $failure['remaining_seconds'],
                    $failure['attempts']
                );

                logAuthActivity(
                    $conn,
                    $sent
                        ? 'ALERT_EMAIL_SENT'
                        : 'security_alert_failed',
                    $username,
                    (int) $user['user_id'],
                    'Account lockout notification'
                );
            }

            if ($ipDuration > 0) {

                $failure['remaining_seconds'] =
                    $ipDuration;

                return [
                    false,
                    'Your IP address is temporarily blocked.',
                    $failure,
                    429
                ];
            }

            return [
                false,
                $failure['locked']
                    ? 'Too many failed attempts. Account temporarily locked.'
                    : 'Invalid username or password.',
                $failure,
                $failure['locked'] ? 429 : 401
            ];
        }

        $userId = (int) $user['user_id'];

        $permission = checkOtpResend(
            $conn,
            $userId,
            'login'
        );

        if (!$permission['allowed']) {

            $conn->commit();

            return [
                false,
                $permission['message'],
                [
                    'remaining_seconds' =>
                        $permission['remaining_seconds']
                ],
                429
            ];
        }

        $otp = createOtp($conn, $userId, 'login');
        $otpId = (int) $conn->insert_id;

        if (!sendLoginOtpEmail(
            $user['email'],
            $user['full_name'],
            $otp
        )) {

            $conn->rollback();

            return [
                false,
                'Unable to send the login verification code.',
                [],
                503
            ];
        }

        logAuthActivity(
            $conn,
            'OTP_SENT',
            $username,
            $userId,
            'Login verification code sent'
        );

        $conn->commit();

        // Remove any previous authenticated session.
        $_SESSION = [];

        session_regenerate_id(true);

        // This is NOT an authenticated session.
        $_SESSION['pending_login'] = [
            'user_id' => $userId,
            'username' => $username,
            'otp_id' => $otpId,
            'created_at' => time(),
            'password_version' =>
                hash('sha256', $user['password']),
            'resends' => 0
        ];

        return [
            true,
            'Verification code sent to your email.',
            ['redirect' => 'verify_login.php'],
            200
        ];

    } catch (Throwable $e) {

        $conn->rollback();

        throw $e;
    }
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    loginResponse(false, 'Invalid request method.', [], 405);
}

// Serialize login attempts from the same IP address.
$lockName = hash(
    'sha256',
    'findit-login-ip:' . getClientIp()
);

$hasLock = false;

try {

    $stmt = $conn->prepare(
        "SELECT GET_LOCK(?, 20) AS acquired"
    );

    $stmt->bind_param('s', $lockName);
    $stmt->execute();

    $result = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    $hasLock = (int) $result['acquired'] === 1;

    if (!$hasLock) {

        $response = [
            false,
            'Login temporarily busy. Please try again.',
            [],
            503
        ];

    } else {

        $response = processLogin($conn);
    }

} catch (Throwable $e) {

    error_log('FindIt login error: ' . $e->getCode());

    $response = [
        false,
        'Unable to log in. Please try again later.',
        [],
        500
    ];

} finally {

    if ($hasLock) {

        $stmt = $conn->prepare(
            "SELECT RELEASE_LOCK(?)"
        );

        $stmt->bind_param('s', $lockName);
        $stmt->execute();
        $stmt->close();
    }
}

loginResponse(...$response);