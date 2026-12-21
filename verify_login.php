<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/auth_guard.php';
require_once __DIR__ . '/includes/otp.php';
require_once __DIR__ . '/includes/login_mailer.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Cache-Control: no-store');

$pending = $_SESSION['pending_login'] ?? null;

if (
    !is_array($pending) ||
    empty($pending['user_id']) ||
    empty($pending['otp_id']) ||
    time() - $pending['created_at'] >= OTP_RESEND_WINDOW
) {
    unset($_SESSION['pending_login']);

    header('Location: login_form.php');
    exit;
}

$userId = (int) $pending['user_id'];
$username = $pending['username'];
$otpId = (int) $pending['otp_id'];

$message = '';
$messageType = 'error';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

        http_response_code(403);
        exit('Invalid security request.');

    }

    $action = $_POST['action'] ?? '';

    $conn->begin_transaction();

    try {

        $state = getAuthStateForUpdate(
            $conn,
            $username
        );

        if (
            getLockoutRemaining($state) > 0 ||
            getIpBlockRemaining($conn) > 0
        ) {
            throw new RuntimeException(
                'Authentication is temporarily locked.'
            );
        }

        $stmt = $conn->prepare(
            "SELECT user_id, full_name, username,
                    email, password, role, email_verified
             FROM users
             WHERE user_id = ?
             LIMIT 1
             FOR UPDATE"
        );

        $stmt->bind_param('i', $userId);
        $stmt->execute();

        $user = $stmt->get_result()->fetch_assoc();

        $stmt->close();

        if (
            !$user ||
            (int) $user['email_verified'] !== 1 ||
            strtolower($user['username']) !== $username ||
            !hash_equals(
                $pending['password_version'],
                hash('sha256', $user['password'])
            )
        ) {

            $conn->rollback();

            unset($_SESSION['pending_login']);

            header('Location: login_form.php');
            exit;
        }

        $stmt = $conn->prepare(
            "SELECT otp_id, otp_hash, attempts,
                    expires_at, created_at,
                    used_at, invalidated_at
             FROM otps
             WHERE user_id = ?
             AND purpose = 'login'
             ORDER BY otp_id DESC
             LIMIT 1
             FOR UPDATE"
        );

        $stmt->bind_param('i', $userId);
        $stmt->execute();

        $record = $stmt->get_result()->fetch_assoc();

        $stmt->close();

        // A different login request superseded this session.
        if (
            !$record ||
            (int) $record['otp_id'] !== $otpId ||
            $record['used_at'] !== null
        ) {

            $conn->rollback();

            unset($_SESSION['pending_login']);

            header('Location: login_form.php');
            exit;
        }

        if ($action === 'resend') {

            $permission = checkOtpResend(
                $conn,
                $userId,
                'login'
            );

            if (
                (int) $pending['resends'] >= OTP_RESEND_LIMIT
            ) {

                $message = 'Maximum resend limit reached.';

                $conn->rollback();

            } elseif (!$permission['allowed']) {

                $message = $permission['message'];

                $conn->rollback();

            } else {

                $newOtp = createOtp(
                    $conn,
                    $userId,
                    'login'
                );

                $newOtpId = (int) $conn->insert_id;

                if (!sendLoginOtpEmail(
                    $user['email'],
                    $user['full_name'],
                    $newOtp
                )) {
                    throw new RuntimeException(
                        'Email delivery failed.'
                    );
                }

                logAuthActivity(
                    $conn,
                    'login_otp_resend',
                    $username,
                    $userId,
                    'New login OTP requested'
                );

                $conn->commit();

                $_SESSION['pending_login']['otp_id'] =
                    $newOtpId;

                $_SESSION['pending_login']['resends']++;

                $_SESSION['login_otp_notice'] =
                    'New verification code sent.';

                header('Location: verify_login.php');
                exit;
            }

        } elseif ($action === 'verify') {

            $otp = $_POST['otp'] ?? '';

            if (
                !is_string($otp) ||
                !preg_match('/^[0-9]{6}$/D', $otp)
            ) {

                $message = 'Enter a valid six-digit OTP.';

                $conn->rollback();

            } elseif (
                $record['invalidated_at'] !== null ||
                strtotime($record['expires_at']) <= time() ||
                (int) $record['attempts'] >= OTP_MAX_ATTEMPTS
            ) {

                $stmt = $conn->prepare(
                    "UPDATE otps
                     SET invalidated_at =
                         COALESCE(invalidated_at, NOW())
                     WHERE otp_id = ?"
                );

                $stmt->bind_param('i', $otpId);
                $stmt->execute();
                $stmt->close();

                $conn->commit();

                $message =
                    'Code expired or invalidated. Request a new code.';

            } elseif (
                !password_verify($otp, $record['otp_hash'])
            ) {

                $attempts = (int) $record['attempts'] + 1;

                $remaining = max(
                    0,
                    OTP_MAX_ATTEMPTS - $attempts
                );

                if ($remaining === 0) {

                    $stmt = $conn->prepare(
                        "UPDATE otps
                         SET attempts = ?,
                             invalidated_at = NOW()
                         WHERE otp_id = ?"
                    );

                } else {

                    $stmt = $conn->prepare(
                        "UPDATE otps
                         SET attempts = ?
                         WHERE otp_id = ?"
                    );
                }

                $stmt->bind_param(
                    'ii',
                    $attempts,
                    $otpId
                );

                $stmt->execute();
                $stmt->close();

                logAuthActivity(
                    $conn,
                    'login_otp_failed',
                    $username,
                    $userId,
                    'Incorrect login verification code'
                );

                $conn->commit();

                $message = $remaining > 0
                    ? "Incorrect OTP. $remaining attempt(s) remaining."
                    : 'Maximum OTP attempts reached. Request a new code.';

            } else {

                $stmt = $conn->prepare(
                    "UPDATE otps
                     SET used_at = NOW()
                     WHERE otp_id = ?
                     AND used_at IS NULL
                     AND invalidated_at IS NULL"
                );

                $stmt->bind_param('i', $otpId);
                $stmt->execute();

                if ($stmt->affected_rows !== 1) {
                    throw new RuntimeException(
                        'OTP already consumed.'
                    );
                }

                $stmt->close();

                // Reset only after BOTH password and OTP have been verified.
                clearAuthFailures($conn, $username);

                // Confirm a clean account counter inside the same transaction.
                // getAuthStateForUpdate creates a zeroed row if none exists.
                $resetState = getAuthStateForUpdate($conn, $username);

                if (
                    (int) $resetState['attempts'] !== 0 ||
                    (int) $resetState['lockout_tier'] !== 0 ||
                    getLockoutRemaining($resetState) > 0
                ) {
                    throw new RuntimeException('Login counter reset failed.');
                }

                logAuthActivity(
                    $conn,
                    'login_success',
                    $username,
                    $userId,
                    'Password and OTP verified'
                );

                $conn->commit();

                $_SESSION = [];

                session_regenerate_id(true);

                $_SESSION['user_id'] = $userId;
                $_SESSION['username'] = $user['username'];
                $_SESSION['full_name'] = $user['full_name'];
                $_SESSION['email'] = $user['email'];
                $_SESSION['role'] = $user['role'];
                $_SESSION['last_activity'] = time();
                // Start the fixed deadline immediately after successful login.
                $_SESSION['session_expires_at'] = microtime(true) + SESSION_TIMEOUT;

                generateCsrfToken();

                header('Location: dashboard.php');
                exit;
            }

        } else {

            $conn->rollback();
            $message = 'Invalid verification request.';
        }

    } catch (Throwable $e) {

        $conn->rollback();

        error_log(
            'FindIt login OTP error: ' . $e->getCode()
        );

        $message =
            'Unable to complete verification. Please try again.';
    }
}

if (!empty($_SESSION['login_otp_notice'])) {

    $message = $_SESSION['login_otp_notice'];
    $messageType = 'success';

    unset($_SESSION['login_otp_notice']);
}

$stmt = $conn->prepare(
    "SELECT created_at, expires_at,
            used_at, invalidated_at
     FROM otps
     WHERE otp_id = ?
     AND user_id = ?
     AND purpose = 'login'
     LIMIT 1"
);

$stmt->bind_param('ii', $otpId, $userId);
$stmt->execute();

$record = $stmt->get_result()->fetch_assoc();

$stmt->close();

if (!$record || $record['used_at'] !== null) {

    unset($_SESSION['pending_login']);

    header('Location: login_form.php');
    exit;
}

$remaining = $record['invalidated_at'] !== null
    ? 0
    : max(
        0,
        strtotime($record['expires_at']) - time()
    );

$permission = checkOtpResend(
    $conn,
    $userId,
    'login'
);

$resendRemaining = (int) $permission['remaining_seconds'];

$resendLimitReached =
    (int) $pending['resends'] >= OTP_RESEND_LIMIT;

$csrfToken = generateCsrfToken();

?>
<!DOCTYPE html>
<html lang="en">
<head>

    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>FindIt - Login Verification</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .otp-layout {
            width: min(460px, 92%);
            margin: 65px auto;
        }

        .otp-card {
            background: #10362a;
            border: 1px solid #476c56;
            padding: 30px;
            border-radius: 24px;
            color: #fff;
        }

        .otp-card h2 {
            color: #e4c56c;
            margin: 20px 0 12px;
        }

        .otp-card p {
            line-height: 1.6;
        }

        .otp-input {
            width: 100%;
            box-sizing: border-box;
            padding: 16px;
            margin: 12px 0;
            border: 1px solid #476c56;
            background: #173f31;
            color: #fff;
            border-radius: 10px;
            font-size: 24px;
            text-align: center;
            letter-spacing: 8px;
        }

        .otp-countdown {
            text-align: center;
            color: #e4c56c;
            margin: 12px 0;
        }

        .otp-button {
            width: 100%;
            border: 0;
            border-radius: 10px;
            padding: 14px;
            margin: 6px 0;
            cursor: pointer;
            font-weight: 700;
            background: #e4c56c;
            color: #10362a;
        }

        .otp-button.secondary {
            background: transparent;
            color: #e4c56c;
            border: 1px solid #476c56;
        }

        .otp-button:disabled {
            opacity: .4;
            cursor: not-allowed;
        }

        .otp-message {
            padding: 12px;
            border-radius: 8px;
            margin: 12px 0;
            color: #ffaaaa;
            background: #492f2d;
        }

        .otp-message.success {
            background: #214d35;
            color: #a6efb5;
        }

        .otp-footer {
            text-align: center;
            margin-top: 25px;
            font-size: 12px;
        }

        .otp-card a {
            color: #e4c56c;
        }

    </style>

</head>
<body>

<div class="background-shape shape-one"></div>
<div class="background-shape shape-two"></div>
<div class="background-shape shape-three"></div>

<main class="otp-layout">

    <div class="otp-card">

        <div class="top-brand">
            <div class="brand-logo">FI</div>
            <div>
                <h1>FindIt</h1>
                <p>Campus Lost &amp; Found</p>
            </div>
        </div>

        <h2>Verify your login</h2>

        <p>
            Enter the six-digit verification code sent
            to your registered email address.
        </p>

        <?php if ($message !== ''): ?>

            <div class="otp-message <?= escapeHtml($messageType) ?>"
                 role="status">

                <?= escapeHtml($message) ?>

            </div>

        <?php endif; ?>

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="<?= escapeHtml($csrfToken) ?>">

            <input type="hidden"
                   name="action"
                   value="verify">

            <label for="otp">Verification code *</label>

            <input type="text"
                   class="otp-input"
                   id="otp"
                   name="otp"
                   inputmode="numeric"
                   autocomplete="one-time-code"
                   pattern="[0-9]{6}"
                   maxlength="6"
                   minlength="6"
                   required>

            <div class="otp-countdown"
                 id="otpCountdown"></div>

            <button type="submit"
                    id="verifyButton"
                    class="otp-button"
                    <?= $remaining <= 0 ? 'disabled' : '' ?>>

                Verify and Log In

            </button>

        </form>

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="<?= escapeHtml($csrfToken) ?>">

            <input type="hidden"
                   name="action"
                   value="resend">

            <button type="submit"
                    id="resendButton"
                    class="otp-button secondary"
                    <?= ($resendRemaining > 0 ||
                         $resendLimitReached)
                        ? 'disabled' : '' ?>>

                Resend OTP

            </button>

        </form>

        <p>
            <a href="login_form.php">Back to Log-in</a>
        </p>

    </div>

    <footer class="otp-footer">
        &copy; 2026 FindIt — Campus Lost &amp; Found.
    </footer>

</main>

<script>

const verifyButton =
    document.getElementById("verifyButton");

const resendButton =
    document.getElementById("resendButton");

const countdown =
    document.getElementById("otpCountdown");

const expiresAt =
    Date.now() + <?= (int) $remaining ?> * 1000;

const resendAt =
    Date.now() + <?= (int) $resendRemaining ?> * 1000;

const resendLimitReached =
    <?= $resendLimitReached ? 'true' : 'false' ?>;

function updateTimers() {

    const remaining = Math.max(
        0,
        Math.ceil((expiresAt - Date.now()) / 1000)
    );

    const minutes =
        String(Math.floor(remaining / 60)).padStart(2, "0");

    const seconds =
        String(remaining % 60).padStart(2, "0");

    countdown.textContent = remaining > 0
        ? "Code expires in " + minutes + ":" + seconds
        : "Code expired or unavailable.";

    verifyButton.disabled = remaining <= 0;

    const resendRemaining = Math.max(
        0,
        Math.ceil((resendAt - Date.now()) / 1000)
    );

    resendButton.disabled =
        resendRemaining > 0 || resendLimitReached;

    resendButton.textContent = resendLimitReached
        ? "Resend limit reached"
        : resendRemaining > 0
            ? "Resend OTP (" + resendRemaining + "s)"
            : "Resend OTP";
}

updateTimers();

setInterval(updateTimers, 1000);

</script>

</body>
</html>