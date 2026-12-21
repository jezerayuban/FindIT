
<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/otp.php';
require_once __DIR__ . '/includes/mailer.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function resendResponse(
    $success,
    $message,
    $remainingSeconds = 0,
    $status = 200
) {
    http_response_code($status);

    echo json_encode([
        'success' => $success,
        'message' => $message,
        'remaining_seconds' => $remainingSeconds
    ]);

    exit;
}

// Only accept POST requests.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    header('Allow: POST');

    resendResponse(
        false,
        'Invalid request method.',
        0,
        405
    );
}

// CSRF protection.
if (!validateCsrfToken($_POST['csrf_token'] ?? null)) {

    resendResponse(
        false,
        'Invalid security token. Please refresh the page.',
        0,
        403
    );
}

// Validate pending registration session.
$pending = $_SESSION['pending_registration'] ?? null;

if (
    !is_array($pending) ||
    empty($pending['user_id']) ||
    empty($pending['email']) ||
    empty($pending['created_at'])
) {

    resendResponse(
        false,
        'No pending registration found.',
        0,
        403
    );
}

// Reject expired pending registration sessions.
if (time() - (int) $pending['created_at'] >= 900) {

    unset($_SESSION['pending_registration']);

    resendResponse(
        false,
        'Registration session expired.',
        0,
        403
    );
}

$userId = (int) $pending['user_id'];

$transactionStarted = false;

try {

    $conn->begin_transaction();
    $transactionStarted = true;

    // Lock the account during the resend operation.
    $stmt = $conn->prepare(
        "SELECT user_id,
                full_name,
                email,
                username,
                email_verified
         FROM users
         WHERE user_id = ?
         LIMIT 1
         FOR UPDATE"
    );

    $stmt->bind_param('i', $userId);
    $stmt->execute();

    $user = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    // Validate account ownership and status.
    if (
        !$user ||
        $user['email'] !== $pending['email'] ||
        (int) $user['email_verified'] !== 0
    ) {

        $conn->rollback();

        unset($_SESSION['pending_registration']);

        resendResponse(
            false,
            'Invalid registration request.',
            0,
            403
        );
    }

    // Enforce cooldown and resend limit.
    $resendCheck = checkOtpResend(
        $conn,
        $userId,
        'register'
    );

    if (!$resendCheck['allowed']) {

        $conn->rollback();

        resendResponse(
            false,
            $resendCheck['message'],
            $resendCheck['remaining_seconds'],
            429
        );
    }

    // Generate new OTP and invalidate previous codes.
    $otp = createOtp(
        $conn,
        $userId,
        'register'
    );

    // Send the new verification code.
    $emailSent = sendOtpEmail(
        $user['email'],
        $user['full_name'],
        $otp
    );

    if (!$emailSent) {

        throw new RuntimeException(
            'OTP email delivery failed.'
        );
    }

    // Record resend activity.
    $username = $user['username'];
    $eventType = 'registration_otp_resend';
    $ipAddress = getClientIp();
    $userAgent = getUserAgent();

    $details =
        'New registration verification code requested.';

    $stmt = $conn->prepare(
        "INSERT INTO activity_log (
            user_id,
            username,
            event_type,
            ip_address,
            user_agent,
            details
        ) VALUES (?, ?, ?, ?, ?, ?)"
    );

    $stmt->bind_param(
        'isssss',
        $userId,
        $username,
        $eventType,
        $ipAddress,
        $userAgent,
        $details
    );

    $stmt->execute();
    $stmt->close();

    // Save all changes.
    $conn->commit();

    $transactionStarted = false;

    resendResponse(
        true,
        'A new verification code has been sent to your email.',
        OTP_RESEND_COOLDOWN
    );

} catch (Throwable $e) {

    if ($transactionStarted) {

        $conn->rollback();

    }

    error_log(
        'FindIt registration OTP resend error: '
        . $e->getCode()
    );

    resendResponse(
        false,
        'Unable to resend verification code. Please try again later.',
        0,
        500
    );
}
