
<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/otp.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Cache-Control: no-store');

// Prevent direct access without pending registration.
$pending = $_SESSION['pending_registration'] ?? null;

if (
    !is_array($pending) ||
    empty($pending['user_id']) ||
    empty($pending['email']) ||
    empty($pending['created_at'])
) {
    header('Location: register_form.php');
    exit;
}

// Pending registration session expires after 15 minutes.
if (time() - (int) $pending['created_at'] >= 900) {

    unset($_SESSION['pending_registration']);

    header('Location: register_form.php');
    exit;
}

$userId = (int) $pending['user_id'];

$error = '';
$success = '';

$csrfToken = generateCsrfToken();

// Retrieve pending account.
$stmt = $conn->prepare(
    "SELECT user_id,
            full_name,
            username,
            email,
            email_verified
     FROM users
     WHERE user_id = ?
     LIMIT 1"
);

$stmt->bind_param('i', $userId);
$stmt->execute();

$user = $stmt->get_result()->fetch_assoc();

$stmt->close();

if (
    !$user ||
    $user['email'] !== $pending['email']
) {

    unset($_SESSION['pending_registration']);

    header('Location: register_form.php');
    exit;
}

// Prevent verification of already verified accounts.
if ((int) $user['email_verified'] === 1) {

    unset($_SESSION['pending_registration']);

    header('Location: login.html');
    exit;
}

// Process submitted OTP.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrfToken($_POST['csrf_token'] ?? null)) {

        $error = 'Invalid security token. Please refresh the page.';

    } else {

        $otp = $_POST['otp'] ?? '';

        if (
            !is_string($otp) ||
            !preg_match('/^[0-9]{6}$/D', $otp)
        ) {

            $error = 'Please enter a valid six-digit verification code.';

        } else {

            try {

                $result = verifyOtp(
    $conn,
    $userId,
    'register',
    $otp,
    function ($conn, $userId) use ($user) {

        // Activate the account within the OTP transaction.
        $stmt = $conn->prepare(
            "UPDATE users
             SET email_verified = 1
             WHERE user_id = ?
             AND email_verified = 0"
        );

        $stmt->bind_param('i', $userId);
        $stmt->execute();

        if ($stmt->affected_rows !== 1) {
            $stmt->close();

            throw new RuntimeException(
                'Account activation failed.'
            );
        }

        $stmt->close();

        // Record successful registration.
        $eventType = 'registration_success';
        $username = $user['username'];
        $ipAddress = getClientIp();
        $userAgent = getUserAgent();

        $details =
            'Registration email successfully verified.';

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
    }
);

if (!$result['success']) {

    $error = $result['message'];

} else {

    // Remove temporary registration session.
                    unset($_SESSION['pending_registration']);

                    session_regenerate_id(true);

                    $success =
                        'Registration successful! Your email has been verified.';

                }

            } catch (Throwable $e) {

                error_log(
                    'FindIt registration verification error: '
                    . $e->getCode()
                );

                $error =
                    'Unable to complete verification. Please try again.';

            }
        }
    }
}

// Retrieve latest OTP expiration and resend cooldown.
$stmt = $conn->prepare(
    "SELECT created_at,
            expires_at,
            used_at,
            invalidated_at
     FROM otps
     WHERE user_id = ?
     AND purpose = 'register'
     ORDER BY otp_id DESC
     LIMIT 1"
);

$stmt->bind_param('i', $userId);
$stmt->execute();

$otpRecord = $stmt->get_result()->fetch_assoc();

$stmt->close();

$remainingSeconds = 0;
$resendSeconds = 0;

if ($otpRecord) {

    if (
        $otpRecord['used_at'] === null &&
        $otpRecord['invalidated_at'] === null
    ) {

        $remainingSeconds = max(
            0,
            strtotime($otpRecord['expires_at']) - time()
        );
    }

    $resendSeconds = max(
        0,
        OTP_RESEND_COOLDOWN -
        (time() - strtotime($otpRecord['created_at']))
    );
}

?>
<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>FindIt - Email Verification</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .verification-container {
            width: min(480px, 92%);
            margin: 50px auto;
        }

        .verification-card {
            background: #10362a;
            border: 1px solid #476c56;
            border-radius: 24px;
            padding: 35px;
            text-align: center;
            box-shadow: 0 20px 50px rgba(0,0,0,.20);
        }

        .verification-icon {
            width: 75px;
            height: 75px;
            margin: 0 auto 20px;
            background: #294e3d;
            border: 1px solid #d5b65d;
            color: #e4c56c;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 34px;
        }

        .verification-card h1 {
            color: #e4c56c;
            font-size: 26px;
            margin-bottom: 12px;
        }

        .verification-description {
            color: #c1d1c6;
            font-size: 14px;
            line-height: 1.7;
        }

        .email-address {
            color: #e4c56c;
            font-weight: 600;
            overflow-wrap: anywhere;
        }

        .otp-label {
            display: block;
            text-align: left;
            font-weight: 600;
            font-size: 14px;
            margin: 25px 0 10px;
        }

        .required-mark {
            color: #ff8585;
        }

        .otp-input {
            width: 100%;
            box-sizing: border-box;
            background: #09271e;
            border: 1px solid #476c56;
            border-radius: 12px;
            padding: 18px 10px;
            color: white;
            text-align: center;
            font-size: 30px;
            font-weight: 700;
            letter-spacing: 12px;
        }

        .otp-input:focus {
            outline: 1px solid #d5b65d;
        }

        .otp-timer {
            margin: 18px 0;
            color: #e4c56c;
            font-size: 14px;
        }

        .verify-button {
            display: block;
            width: 100%;
            padding: 14px;
            margin-top: 15px;
            border: none;
            border-radius: 10px;
            background: #d5b65d;
            color: #09271e;
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
        }

        .verify-button:hover {
            background: #e4c56c;
        }

        .verify-button:disabled {
            opacity: .5;
            cursor: not-allowed;
        }

        .verification-error {
            background: rgba(220, 70, 70, .12);
            border: 1px solid #b85b5b;
            color: #ffaaaa;
            border-radius: 10px;
            padding: 12px;
            margin: 18px 0;
            font-size: 13px;
        }

        .verification-success {
            background: rgba(70, 180, 100, .12);
            border: 1px solid #69ad79;
            color: #a6efb5;
            border-radius: 10px;
            padding: 15px;
            margin: 18px 0;
            font-size: 14px;
        }

        .resend-section {
            margin-top: 25px;
            color: #c1d1c6;
            font-size: 13px;
            line-height: 1.7;
        }

        .resend-button {
            border: none;
            background: none;
            color: #e4c56c;
            font-weight: 700;
            padding: 8px;
            cursor: pointer;
        }

        .resend-button:disabled {
            color: #899b91;
            cursor: not-allowed;
        }

        .login-link {
            display: block;
            text-decoration: none;
            background: #d5b65d;
            color: #09271e;
            padding: 14px;
            border-radius: 10px;
            margin-top: 20px;
            font-weight: 700;
        }

        .verification-footer {
            text-align: center;
            margin-top: 25px;
            color: #a5b5aa;
            font-size: 12px;
        }

        .security-notice {
            color: #a5b5aa;
            font-size: 12px;
            margin-top: 20px;
            line-height: 1.6;
        }

        @media (max-width: 600px) {

            .verification-card {
                padding: 24px;
            }

            .otp-input {
                letter-spacing: 8px;
                font-size: 25px;
            }
        }

    </style>

</head>

<body>

<div class="background-shape shape-one"></div>
<div class="background-shape shape-two"></div>
<div class="background-shape shape-three"></div>

<div class="verification-container">

    <div class="verification-card">

        <?php if ($success !== ''): ?>

            <div class="verification-icon">
                &#10003;
            </div>

            <h1>Email Verified</h1>

            <div class="verification-success" role="status">

                <?= escapeHtml($success) ?>

            </div>

            <p class="verification-description">

                Welcome to FindIt! You can now log in
                using your registered account.

            </p>

            <a href="login.html" class="login-link">

                Proceed to Log-in

            </a>

        <?php else: ?>

            <div class="verification-icon">

                &#9993;

            </div>

            <h1>Verify Your Email</h1>

            <p class="verification-description">

                Enter the six-digit verification code
                sent to your email address.

            </p>

            <p class="email-address">

                <?= escapeHtml($user['email']) ?>

            </p>

            <?php if ($error !== ''): ?>

                <div class="verification-error" role="alert">

                    <?= escapeHtml($error) ?>

                </div>

            <?php endif; ?>

            <form method="POST"
                  action="verify_registration.php">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= escapeHtml($csrfToken) ?>"
                >

                <label for="otp" class="otp-label">

                    Verification Code
                    <span class="required-mark">*</span>

                </label>

                <input
                    type="text"
                    id="otp"
                    name="otp"
                    class="otp-input"
                    placeholder="000000"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    pattern="[0-9]{6}"
                    minlength="6"
                    maxlength="6"
                    required
                >

                <div class="otp-timer">

                    <span id="expiryLabel">

                        Code expires in

                    </span>

                    <strong id="otpCountdown">
                        03:00
                    </strong>

                </div>

                <button
                    type="submit"
                    class="verify-button"
                    id="verifyButton"
                    <?= $remainingSeconds <= 0 ? 'disabled' : '' ?>
                >

                    Verify Email

                </button>

            </form>

            <div class="resend-section">

                Didn't receive the verification code?

                <br>

                <button
                    type="button"
                    class="resend-button"
                    id="resendButton"
                    disabled
                >

                    Resend Code

                </button>

                <div id="resendCountdown"></div>

            </div>

            <p class="security-notice">

                Never share your verification code
                with anyone.

                <br>

                Check your spam folder if you
                cannot find the email.

            </p>

        <?php endif; ?>

    </div>

    <footer class="verification-footer">

        &copy; 2026 FindIt — Campus Lost &amp; Found.
        All rights reserved.

    </footer>

</div>

<?php if ($success === ''): ?>

<script>

    let remainingSeconds =
        <?= (int) $remainingSeconds ?>;

    let resendSeconds =
        <?= (int) $resendSeconds ?>;

    const otpCountdown =
        document.getElementById("otpCountdown");

    const expiryLabel =
        document.getElementById("expiryLabel");

    const verifyButton =
        document.getElementById("verifyButton");

    const resendCountdown =
        document.getElementById("resendCountdown");

    const otpInput =
        document.getElementById("otp");

    otpInput.addEventListener("input", function() {

        this.value = this.value
            .replace(/[^0-9]/g, "")
            .slice(0, 6);

    });

    const expiryTime =
        Date.now() + remainingSeconds * 1000;

    const resendTime =
        Date.now() + resendSeconds * 1000;

    function updateCountdown() {

        remainingSeconds = Math.max(
            0,
            Math.ceil((expiryTime - Date.now()) / 1000)
        );

        resendSeconds = Math.max(
            0,
            Math.ceil((resendTime - Date.now()) / 1000)
        );

        const minutes =
            Math.floor(remainingSeconds / 60);

        const seconds =
            remainingSeconds % 60;

        otpCountdown.textContent =
            String(minutes).padStart(2, "0")
            + ":"
            + String(seconds).padStart(2, "0");

        if (remainingSeconds <= 0) {

            expiryLabel.textContent =
                "Verification code unavailable or expired";

            otpCountdown.textContent = "";

            verifyButton.disabled = true;

        }

        if (resendSeconds > 0) {

            resendCountdown.textContent =
                "Please wait "
                + resendSeconds
                + " seconds.";

        } else {

            resendCountdown.textContent =
                "You can now request a new verification code.";

        }

    }

    updateCountdown();

    setInterval(updateCountdown, 1000);

    const resendButton =
        document.getElementById("resendButton");

    const csrfToken =
        document.querySelector(
            'input[name="csrf_token"]'
        ).value;

    let resendBusy = false;

    function updateResendButton() {

        resendButton.disabled =
            resendBusy || resendSeconds > 0;

    }

    resendButton.addEventListener("click", async function() {

        if (resendBusy || resendSeconds > 0) {
            return;
        }

        resendBusy = true;

        updateResendButton();

        verifyButton.disabled = true;

        resendButton.textContent = "Sending...";

        try {

            const formData = new FormData();

            formData.append(
                "csrf_token",
                csrfToken
            );

            const response = await fetch(
                "resend_registration_otp.php",
                {
                    method: "POST",
                    body: formData,
                    credentials: "same-origin",
                    cache: "no-store"
                }
            );

            const data = await response.json();

            if (data.success) {

                alert(data.message);

                window.location.replace(
                    "verify_registration.php"
                );

                return;

            }

            alert(data.message);

            if (data.remaining_seconds > 0) {

                window.location.replace(
                    "verify_registration.php"
                );

                return;

            }

        } catch (error) {

            alert(
                "Unable to resend code. Please try again."
            );

        } finally {

            resendBusy = false;

            resendButton.textContent = "Resend Code";

            verifyButton.disabled =
                remainingSeconds <= 0;

            updateResendButton();

        }

    });

    updateResendButton();

    setInterval(updateResendButton, 1000);


</script>

<?php endif; ?>

<?php if ($success !== ''): ?>

<script>

    setTimeout(function() {

        window.location.replace("login.html");

    }, 4000);

</script>

<?php endif; ?>

</body>
</html>
