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

$message = '';

$recovery = $_SESSION['password_recovery'] ?? null;

if (
    is_array($recovery) &&
    time() - $recovery['created_at'] >= 900
) {
    unset($_SESSION['password_recovery']);
    $recovery = null;
}

if (isset($_GET['restart'])) {
    unset($_SESSION['password_recovery']);
    header('Location: forgot_password.php');
    exit;
}

function recoveryAccount($conn, $username)
{
    $stmt = $conn->prepare(
        "SELECT user_id, username, full_name,
                email, password, email_verified
         FROM users
         WHERE username = ?
         LIMIT 1"
    );

    $stmt->bind_param('s', $username);
    $stmt->execute();

    $user = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    return $user;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

        logAuthActivity(
            $conn,
            'CSRF_REJECTED',
            null
        );

        http_response_code(403);
        exit('Invalid security request.');
    }

    $action = $_POST['action'] ?? '';

    try {

        if ($action === 'identify') {

            $username = $_POST['username'] ?? '';
            $captcha = $_POST['captcha_answer'] ?? '';

            $username = is_string($username)
                ? strtolower(trim($username))
                : '';

            $captcha = is_string($captcha)
                ? $captcha
                : '';

            if (!validateCaptcha('forgot', $captcha)) {

                $message = 'Invalid verification request.';

                logAuthActivity(
                    $conn,
                    'CAPTCHA_FAILED',
                    substr($username, 0, 100)
                );

            } elseif (validateUsername($username) !== '') {

                $message = 'Enter a valid username.';

            } elseif (getIpBlockRemaining($conn) > 0) {

                $message = 'Authentication temporarily blocked.';

            } else {

                $conn->begin_transaction();

                $state = getAuthStateForUpdate(
                    $conn,
                    $username
                );

                $remaining = getLockoutRemaining($state);

                if ($remaining > 0) {

                    $conn->commit();

                    $message =
                        "Account temporarily locked. "
                        . "Try again in $remaining seconds.";

                } else {

                    $user = recoveryAccount(
                        $conn,
                        $username
                    );

                    $_SESSION['password_recovery'] = [
                        'username' => $username,
                        'created_at' => time(),
                        'stage' => 'question'
                    ];

                    logAuthActivity(
                        $conn,
                        'RESET_REQUESTED',
                        $username,
                        $user ? (int) $user['user_id'] : null
                    );

                    $conn->commit();

                    header('Location: forgot_password.php');
                    exit;
                }
            }

        } elseif (
            $action === 'answer' &&
            is_array($recovery) &&
            $recovery['stage'] === 'question'
        ) {

            $username = $recovery['username'];

            $question = (int) ($_POST['question_id'] ?? 0);

            $answer = $_POST['answer'] ?? '';
            $confirm = $_POST['confirm_answer'] ?? '';

            if (
                !is_string($answer) ||
                !is_string($confirm) ||
                !array_key_exists(
                    $question,
                    SECURITY_QUESTIONS
                )
            ) {

                $message = 'Invalid verification request.';

            } elseif (
                validateSecurityAnswer($answer) !== '' ||
                validateSecurityAnswer($confirm) !== ''
            ) {

                $message = 'Enter valid security answers.';

            } elseif (
                strtolower(trim($answer)) !==
                strtolower(trim($confirm))
            ) {

                $message = 'Security answers do not match.';

            } elseif (getIpBlockRemaining($conn) > 0) {

                $message = 'Authentication temporarily blocked.';

            } else {

                $conn->begin_transaction();

                $state = getAuthStateForUpdate(
                    $conn,
                    $username
                );

                $remaining = getLockoutRemaining($state);

                if ($remaining > 0) {

                    $conn->rollback();

                    $message =
                        "Account temporarily locked. "
                        . "Try again in $remaining seconds.";

                } else {

                    $user = recoveryAccount(
                        $conn,
                        $username
                    );

                    $answerHash =
                        '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2uheWG/igi.';

                    $storedAnswer = null;

                    if ($user) {

                        $userId = (int) $user['user_id'];

                        $stmt = $conn->prepare(
                            "SELECT answer_hash
                             FROM security_answers
                             WHERE user_id = ?
                             AND question_id = ?
                             LIMIT 1"
                        );

                        $stmt->bind_param(
                            'ii',
                            $userId,
                            $question
                        );

                        $stmt->execute();

                        $storedAnswer = $stmt
                            ->get_result()
                            ->fetch_assoc();

                        $stmt->close();

                        if ($storedAnswer) {

                            $answerHash =
                                $storedAnswer['answer_hash'];
                        }
                    }

                    $correct = password_verify(
                        strtolower(trim($answer)),
                        $answerHash
                    );

                    if (
                        !$user ||
                        !$storedAnswer ||
                        !$correct ||
                        (int) $user['email_verified'] !== 1
                    ) {

                        $failure = recordAuthFailure(
                            $conn,
                            $username,
                            $state,
                            $user ? (int) $user['user_id'] : null,
                            'Invalid password recovery answer'
                        );

                        $ipDuration =
                            enforceIpFailureLimit($conn);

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
                                'Recovery lockout notification'
                            );
                        }

                        $message =
                            'Invalid username or security answer.';

                        if ($ipDuration > 0) {

                            $message =
                                'Authentication temporarily blocked.';

                        } elseif ($failure['locked']) {

                            $message .= ' Account temporarily locked.';
                        }

                    } else {

                        $userId = (int) $user['user_id'];

                        $permission = checkOtpResend(
                            $conn,
                            $userId,
                            'reset'
                        );

                        if (!$permission['allowed']) {

                            $conn->rollback();

                            $message = $permission['message'];

                        } else {

                            $otp = createOtp(
                                $conn,
                                $userId,
                                'reset'
                            );

                            $otpId = (int) $conn->insert_id;

                            $body =
                                "FindIt password reset code: $otp\n\n"
                                . "Expires in 3 minutes.\n\n"
                                . "If you did not request this code, "
                                . "ignore this email and consider "
                                . "changing your password.";

                            if (!sendLoginSecurityEmail(
                                $user['email'],
                                $user['full_name'],
                                'FindIt - Password Reset Code',
                                $body
                            )) {

                                throw new RuntimeException(
                                    'Email delivery failed.'
                                );
                            }

                            logAuthActivity(
                                $conn,
                                'OTP_SENT',
                                $username,
                                $userId,
                                'Password reset OTP'
                            );

                            $conn->commit();

                            session_regenerate_id(true);

                            $_SESSION['password_recovery'] = [
                                'username' => $username,
                                'user_id' => $userId,
                                'otp_id' => $otpId,
                                'created_at' => time(),
                                'stage' => 'otp',
                                'resends' => 0,
                                'password_version' =>
                                    hash('sha256', $user['password'])
                            ];

                            header('Location: forgot_password.php');
                            exit;
                        }
                    }
                }
            }

        } elseif (
            in_array($action, ['verify', 'resend'], true) &&
            is_array($recovery) &&
            $recovery['stage'] === 'otp'
        ) {

            $userId = (int) $recovery['user_id'];
            $username = $recovery['username'];

            $conn->begin_transaction();

            $state = getAuthStateForUpdate(
                $conn,
                $username
            );

            if (
                getLockoutRemaining($state) > 0 ||
                getIpBlockRemaining($conn) > 0
            ) {
                throw new RuntimeException('Authentication locked.');
            }

            $stmt = $conn->prepare(
                "SELECT user_id, username, full_name,
                        email, password, email_verified
                 FROM users
                 WHERE user_id = ?
                 FOR UPDATE"
            );

            $stmt->bind_param('i', $userId);
            $stmt->execute();

            $user = $stmt->get_result()->fetch_assoc();

            $stmt->close();

            if (
                !$user ||
                (int) $user['email_verified'] !== 1 ||
                !hash_equals(
                    $recovery['password_version'],
                    hash('sha256', $user['password'])
                )
            ) {
                throw new RuntimeException('Recovery invalid.');
            }

            $stmt = $conn->prepare(
                "SELECT *
                 FROM otps
                 WHERE user_id = ?
                 AND purpose = 'reset'
                 ORDER BY otp_id DESC
                 LIMIT 1
                 FOR UPDATE"
            );

            $stmt->bind_param('i', $userId);
            $stmt->execute();

            $record = $stmt->get_result()->fetch_assoc();

            $stmt->close();

            if (
                !$record ||
                (int) $record['otp_id'] !==
                    (int) $recovery['otp_id'] ||
                $record['used_at'] !== null
            ) {
                throw new RuntimeException('Recovery superseded.');
            }

            if ($action === 'resend') {

                $permission = checkOtpResend(
                    $conn,
                    $userId,
                    'reset'
                );

                if (
                    !$permission['allowed'] ||
                    $recovery['resends'] >= OTP_RESEND_LIMIT
                ) {

                    $conn->rollback();

                    $message = !$permission['allowed']
                        ? $permission['message']
                        : 'Maximum resend limit reached.';

                } else {

                    $otp = createOtp(
                        $conn,
                        $userId,
                        'reset'
                    );

                    $newId = (int) $conn->insert_id;

                    if (!sendLoginSecurityEmail(
                        $user['email'],
                        $user['full_name'],
                        'FindIt - Password Reset Code',
                        "FindIt password reset code: $otp\n\n"
                        . "Expires in 3 minutes.\n\n"
                        . "If you did not request this code, "
                        . "ignore this email and consider "
                        . "changing your password."
                    )) {

                        throw new RuntimeException('Email failed.');
                    }

                    logAuthActivity(
                        $conn,
                        'OTP_SENT',
                        $username,
                        $userId,
                        'Password reset OTP resend'
                    );

                    $conn->commit();

                    $_SESSION['password_recovery']['otp_id'] =
                        $newId;

                    $_SESSION['password_recovery']['resends']++;

                    header('Location: forgot_password.php');
                    exit;
                }

            } else {

                $otp = $_POST['otp'] ?? '';

                $otpId = (int) $record['otp_id'];

                if (
                    !is_string($otp) ||
                    !preg_match('/^[0-9]{6}$/D', $otp)
                ) {

                    $conn->rollback();

                    $message = 'Enter a valid six-digit OTP.';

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

                    logAuthActivity(
                        $conn,
                        'OTP_FAILED',
                        $username,
                        $userId,
                        'Expired or invalid reset OTP'
                    );

                    $conn->commit();

                    $message = 'OTP expired or unavailable.';

                } elseif (
                    !password_verify($otp, $record['otp_hash'])
                ) {

                    $attempts = (int) $record['attempts'] + 1;

                    $stmt = $conn->prepare(
                        "UPDATE otps
                         SET attempts = ?,
                             invalidated_at =
                                CASE WHEN ? >= 3
                                THEN NOW()
                                ELSE invalidated_at END
                         WHERE otp_id = ?"
                    );

                    $stmt->bind_param(
                        'iii',
                        $attempts,
                        $attempts,
                        $otpId
                    );

                    $stmt->execute();
                    $stmt->close();

                    logAuthActivity(
                        $conn,
                        'OTP_FAILED',
                        $username,
                        $userId,
                        'Incorrect reset OTP'
                    );

                    $conn->commit();

                    $message = $attempts >= OTP_MAX_ATTEMPTS
                        ? 'Maximum OTP attempts reached.'
                        : 'Incorrect OTP. '
                            . (OTP_MAX_ATTEMPTS - $attempts)
                            . ' attempt(s) remaining.';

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
                        throw new RuntimeException('OTP already used.');
                    }

                    $stmt->close();

                    $conn->commit();

                    unset($_SESSION['password_recovery']);

                    session_regenerate_id(true);

                    $_SESSION['password_reset_grant'] = [
                        'user_id' => $userId,
                        'username' => $username,
                        'verified_at' => time(),
                        'password_version' =>
                            hash('sha256', $user['password'])
                    ];

                    header('Location: change_password.php');
                    exit;
                }
            }

        } else {

            $message = 'Invalid recovery request.';
        }

    } catch (Throwable $e) {

        $conn->rollback();

        error_log(
            'FindIt recovery error: ' . $e->getCode()
        );

        $message =
            'Unable to complete the request. Please try again.';
    }
}

$recovery = $_SESSION['password_recovery'] ?? null;

$stage = $recovery['stage'] ?? 'identify';

$remaining = 0;
$resendRemaining = 0;
$resendLimitReached = false;

if ($stage === 'otp') {

    $otpId = (int) $recovery['otp_id'];
    $userId = (int) $recovery['user_id'];

    $stmt = $conn->prepare(
        "SELECT expires_at, invalidated_at
         FROM otps
         WHERE otp_id = ?
         AND user_id = ?
         AND purpose = 'reset'"
    );

    $stmt->bind_param('ii', $otpId, $userId);
    $stmt->execute();

    $record = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    if ($record && $record['invalidated_at'] === null) {

        $remaining = max(
            0,
            strtotime($record['expires_at']) - time()
        );
    }

    $permission = checkOtpResend(
        $conn,
        $userId,
        'reset'
    );

    $resendRemaining =
        (int) $permission['remaining_seconds'];

    $resendLimitReached =
        $recovery['resends'] >= OTP_RESEND_LIMIT;
}

$csrf = generateCsrfToken();

?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>FindIt - Forgot Password</title>
<link rel="stylesheet" href="style.css">
<link rel="stylesheet" href="recovery.css">
</head>
<body>

<main class="recovery-layout">

<div class="recovery-card">

    <div class="top-brand">
        <div class="brand-logo">FI</div>
        <div>
            <h1>FindIt</h1>
            <p>Campus Lost &amp; Found</p>
        </div>
    </div>

    <h2>Forgot Password</h2>

    <?php if ($message !== ''): ?>

    <div class="recovery-message" role="alert">
        <?= escapeHtml($message) ?>
    </div>

    <?php endif; ?>

    <?php if ($stage === 'identify'): ?>

    <p>Step 1 of 3 — Identify your account.</p>

    <form method="POST">

        <input type="hidden" name="csrf_token"
               value="<?= escapeHtml($csrf) ?>">

        <input type="hidden" name="action"
               value="identify">

        <label for="username">Username *</label>

        <input type="text" id="username"
               name="username"
               minlength="6" maxlength="16"
               autocomplete="username" required placeholder="Enter your username">

        <label for="captcha_answer">CAPTCHA *</label>

        <img id="recoveryCaptcha"
             src="captcha_image.php?purpose=forgot"
             width="240" height="75"
             alt="CAPTCHA code">

        <button type="button" class="secondary"
                id="refreshRecoveryCaptcha">
            Refresh CAPTCHA
        </button>

        <input type="text" id="captcha_answer"
               name="captcha_answer" maxlength="6"
               minlength="6" required placeholder="Enter the six characters">

        <button type="submit">Continue</button>

    </form>

    <?php elseif ($stage === 'question'): ?>

    <p>Step 2 of 3 — Answer your security question.</p>

    <form method="POST">

        <input type="hidden" name="csrf_token"
               value="<?= escapeHtml($csrf) ?>">

        <input type="hidden" name="action"
               value="answer">

        <label for="question_id">
            Choose the following question *
        </label>

        <select name="question_id"
                id="question_id" required>

            <option value="">Choose a question</option>

            <?php foreach (SECURITY_QUESTIONS as $id => $question): ?>

            <option value="<?= (int) $id ?>">
                <?= escapeHtml($question) ?>
            </option>

            <?php endforeach; ?>

        </select>

        <label for="answer">Your Answer *</label>

        <input type="password"
               id="answer" name="answer"
               minlength="2" maxlength="50" required placeholder="Enter your security answer">

        <label for="confirm_answer">
            Re-enter Answer *
        </label>

        <input type="password"
               id="confirm_answer"
               name="confirm_answer"
               minlength="2" maxlength="50" required placeholder="Re-enter your security answer">

        <button type="submit">Verify Answer</button>

    </form>

    <?php elseif ($stage === 'otp'): ?>

    <p>Step 3 of 3 — Enter your email verification code.</p>

    <form method="POST">

        <input type="hidden" name="csrf_token"
               value="<?= escapeHtml($csrf) ?>">

        <input type="hidden" name="action"
               value="verify">

        <label for="otp">Six-digit OTP *</label>

        <input type="text" id="otp" name="otp"
               inputmode="numeric"
               autocomplete="one-time-code"
               pattern="[0-9]{6}"
               maxlength="6" required placeholder="000000">

        <p id="recoveryCountdown"></p>

        <button type="submit"
                id="recoveryVerify"
                <?= $remaining <= 0 ? 'disabled' : '' ?>>
            Verify OTP
        </button>

    </form>

    <form method="POST">

        <input type="hidden" name="csrf_token"
               value="<?= escapeHtml($csrf) ?>">

        <input type="hidden" name="action"
               value="resend">

        <button type="submit"
                class="secondary"
                id="recoveryResend"
                <?= ($resendRemaining > 0 || $resendLimitReached)
                    ? 'disabled' : '' ?>>
            Resend OTP
        </button>

    </form>

    <?php endif; ?>

    <div class="recovery-links">

        <a href="forgot_password.php?restart=1">
            Start Over
        </a>

        <a href="login_form.php">
            Back to Log-in
        </a>

    </div>

</div>

<footer class="recovery-footer">
    &copy; 2026 FindIt - Campus Lost &amp; Found.
</footer>

</main>

<script>

const refresh = document.getElementById(
    "refreshRecoveryCaptcha"
);

if (refresh) {
    refresh.addEventListener("click", () => {

        document.getElementById("recoveryCaptcha").src =
            "captcha_image.php?purpose=forgot&t=" + Date.now();

        document.getElementById("captcha_answer").value = "";
    });
}

const countdown = document.getElementById(
    "recoveryCountdown"
);

if (countdown) {

    const expires = Date.now() + <?= (int) $remaining ?> * 1000;

    const resendAt = Date.now()
        + <?= (int) $resendRemaining ?> * 1000;

    const limitReached =
        <?= $resendLimitReached ? 'true' : 'false' ?>;

    function update() {

        const remaining = Math.max(
            0,
            Math.ceil((expires - Date.now()) / 1000)
        );

        countdown.textContent = remaining > 0
            ? "OTP expires in " + remaining + " seconds"
            : "OTP expired or unavailable.";

        document.getElementById("recoveryVerify").disabled =
            remaining <= 0;

        const wait = Math.max(
            0,
            Math.ceil((resendAt - Date.now()) / 1000)
        );

        const button = document.getElementById(
            "recoveryResend"
        );

        button.disabled = wait > 0 || limitReached;

        button.textContent = limitReached
            ? "Resend limit reached"
            : wait > 0
                ? "Resend OTP (" + wait + "s)"
                : "Resend OTP";
    }

    update();
    setInterval(update, 1000);
}

</script>

</body>
</html>
