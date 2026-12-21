<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/validation.php';
require_once __DIR__ . '/includes/auth_guard.php';
require_once __DIR__ . '/includes/login_mailer.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Cache-Control: no-store');

$grant = $_SESSION['password_reset_grant'] ?? null;

if (
    !is_array($grant) ||
    empty($grant['user_id']) ||
    time() - $grant['verified_at'] >= 300
) {

    unset($_SESSION['password_reset_grant']);

    header('Location: forgot_password.php');
    exit;
}

// Apply the additional requirements only to password recovery.
function validateResetPassword($password)
{
    $error = validatePassword($password);

    if ($error !== '') {
        return $error;
    }

    if (strpos($password, "\0") !== false) {
        return 'Password contains an invalid character.';
    }

    if (!preg_match('/[A-Z]/', $password)) {
        return 'Password must contain at least one uppercase letter.';
    }

    if (!preg_match('/[a-z]/', $password)) {
        return 'Password must contain at least one lowercase letter.';
    }

    if (!preg_match('/[0-9]/', $password)) {
        return 'Password must contain at least one number.';
    }

    if (!preg_match('/[^a-zA-Z0-9\s]/', $password)) {
        return 'Password must contain at least one special character.';
    }

    return '';
}

$message = '';
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

        logAuthActivity(
            $conn,
            'CSRF_REJECTED',
            $grant['username'],
            (int) $grant['user_id']
        );

        http_response_code(403);
        exit('Invalid security request.');
    }

    $password = $_POST['password'] ?? '';
    $confirm = $_POST['confirm_password'] ?? '';

    if (
        !is_string($password) ||
        !is_string($confirm)
    ) {

        $message = 'Invalid password input.';

    } elseif ($password !== $confirm) {

        $message = 'Mismatch Password';

    } elseif (($passwordError = validateResetPassword($password)) !== '') {

        $message = $passwordError;

    } else {

        $conn->begin_transaction();

        try {

            $userId = (int) $grant['user_id'];

            $username = $grant['username'];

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
                    $grant['password_version'],
                    hash('sha256', $user['password'])
                )
            ) {

                $conn->rollback();

                unset($_SESSION['password_reset_grant']);

                header('Location: forgot_password.php');
                exit;
            }

            $reused = password_verify(
                $password,
                $user['password']
            );

            $stmt = $conn->prepare(
                "SELECT password_hash
                 FROM password_history
                 WHERE user_id = ?
                 ORDER BY history_id DESC
                 LIMIT 3"
            );

            $stmt->bind_param('i', $userId);
            $stmt->execute();

            $history = $stmt->get_result();

            while ($row = $history->fetch_assoc()) {

                if (password_verify(
                    $password,
                    $row['password_hash']
                )) {

                    $reused = true;
                }
            }

            $stmt->close();

            if ($reused) {

                $conn->rollback();

                $message =
                    'You cannot reuse a recent password.';

            } else {

                $newHash = password_hash(
                    $password,
                    PASSWORD_DEFAULT
                );

                $stmt = $conn->prepare(
                    "UPDATE users
                     SET password = ?
                     WHERE user_id = ?"
                );

                $stmt->bind_param(
                    'si',
                    $newHash,
                    $userId
                );

                $stmt->execute();
                $stmt->close();

                $stmt = $conn->prepare(
                    "INSERT INTO password_history (
                        user_id,
                        password_hash,
                        created_at
                     ) VALUES (?, ?, NOW())"
                );

                $stmt->bind_param(
                    'is',
                    $userId,
                    $newHash
                );

                $stmt->execute();
                $stmt->close();

                $stmt = $conn->prepare(
                    "SELECT history_id
                     FROM password_history
                     WHERE user_id = ?
                     ORDER BY history_id DESC"
                );

                $stmt->bind_param('i', $userId);
                $stmt->execute();

                $records = $stmt->get_result();

                $oldIds = [];
                $position = 0;

                while ($row = $records->fetch_assoc()) {

                    $position++;

                    if ($position > 3) {

                        $oldIds[] = (int) $row['history_id'];
                    }
                }

                $stmt->close();

                foreach ($oldIds as $historyId) {

                    $stmt = $conn->prepare(
                        "DELETE FROM password_history
                         WHERE history_id = ?
                         AND user_id = ?"
                    );

                    $stmt->bind_param(
                        'ii',
                        $historyId,
                        $userId
                    );

                    $stmt->execute();
                    $stmt->close();
                }

                $stmt = $conn->prepare(
                    "UPDATE otps
                     SET invalidated_at = NOW()
                     WHERE user_id = ?
                     AND used_at IS NULL
                     AND invalidated_at IS NULL"
                );

                $stmt->bind_param('i', $userId);
                $stmt->execute();
                $stmt->close();

                clearAuthFailures(
                    $conn,
                    $username
                );

                logAuthActivity(
                    $conn,
                    'PASSWORD_CHANGED',
                    $username,
                    $userId,
                    'Password reset completed successfully'
                );

                $conn->commit();

                unset($_SESSION['password_reset_grant']);

                unset($_SESSION['password_recovery']);

                unset($_SESSION['pending_login']);

                unset($_SESSION['user_id']);

                unset($_SESSION['role']);

                session_regenerate_id(true);

                $sent = sendLoginSecurityEmail(
                    $user['email'],
                    $user['full_name'],
                    'FindIt - Your password was changed',
                    "Your FindIt password was changed.\n\n"
                    . "Date and time: "
                    . date('Y-m-d H:i:s')
                    . "\nIP address: "
                    . getClientIp()
                    . "\nBrowser: "
                    . substr(getUserAgent(), 0, 500)
                    . "\n\nIf this was not you, reset your password now "
                    . "and contact the administrator.\n"
                    . "http://localhost/FindIt/forgot_password.php"
                );

                logAuthActivity(
                    $conn,
                    $sent
                        ? 'ALERT_EMAIL_SENT'
                        : 'security_alert_failed',
                    $username,
                    $userId,
                    'Password changed notification'
                );

                $success = true;

                $message = 'Successfully Change Password';
            }

        } catch (Throwable $e) {

            $conn->rollback();

            error_log(
                'FindIt change password error: '
                . $e->getCode()
            );

            $message =
                'Unable to change password. Please try again.';
        }
    }
}

$csrf = generateCsrfToken();

?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>FindIt - Change Password</title>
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

    <h2>Change Password</h2>

    <?php if ($message !== ''): ?>

        <div class="recovery-message <?= $success ? 'success' : '' ?>">

            <?= escapeHtml($message) ?>

        </div>

    <?php endif; ?>

    <?php if (!$success): ?>

        <p>Create a new secure password for your account.</p>

        <form method="POST">

            <input type="hidden" name="csrf_token"
                   value="<?= escapeHtml($csrf) ?>">

            <label for="password">
                Enter Password *
            </label>

            <input type="password" name="password"
                   id="password" minlength="8"
                   maxlength="64"
                   autocomplete="new-password" required placeholder="Enter your new password">

            <div class="strength-track">
                <div id="strengthBar"></div>
            </div>

            <p id="strengthLabel">Password strength</p>
            <p id="passwordRequirement" aria-live="polite"
               style="font-size: 13px; color: #e4c56c;">
                Use uppercase, lowercase, a number and a special character.
            </p>

            <label for="confirm_password">
                Re-enter Password *
            </label>

            <input type="password"
                   name="confirm_password"
                   id="confirm_password"
                   minlength="8" maxlength="64"
                   autocomplete="new-password" required placeholder="Re-enter your new password">

            <button type="button" class="secondary"
                    id="togglePasswords">
                Show Password
            </button>

            <button type="submit">
                Change Password
            </button>

        </form>

    <?php endif; ?>

    <div class="recovery-links">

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

const password = document.getElementById("password");
const confirm = document.getElementById("confirm_password");

if (password) {

    function checkResetPassword() {

        const value = password.value;

        let score = 0;

        if (/[A-Z]/.test(value)) score++;
        if (/[a-z]/.test(value)) score++;
        if (/[0-9]/.test(value)) score++;
        if (/[^A-Za-z0-9 \t\r\n\f\v]/.test(value)) score++;

        const length = new TextEncoder().encode(value).length;

        let strength = "Weak";
        let width = "33%";
        let color = "#e57373";

        if (length >= 12 && length <= 64 && score === 4) {

            strength = "Strong";
            width = "100%";
            color = "#65c78a";

        } else if (length >= 8 && length <= 64 && score >= 3) {

            strength = "Medium";
            width = "66%";
            color = "#e4c56c";
        }

        const bar = document.getElementById("strengthBar");

        bar.style.width = width;
        bar.style.background = color;

        document.getElementById("strengthLabel")
            .textContent = value === "" ? "Password strength" : strength;

        if (value === "") bar.style.width = "0%";

        const missing = [];
        if (length < 8 || length > 64) missing.push("8–64 characters");
        if (!/[A-Z]/.test(value)) missing.push("an uppercase letter");
        if (!/[a-z]/.test(value)) missing.push("a lowercase letter");
        if (!/[0-9]/.test(value)) missing.push("a number");
        if (!/[^A-Za-z0-9 \t\r\n\f\v]/.test(value)) missing.push("a special character");
        if (value.includes("\0")) missing.push("no invalid characters");

        const error = missing.length ? "Password requires " + missing.join(", ") + "." : "";
        password.setCustomValidity(value === "" ? "" : error);

        const requirement = document.getElementById("passwordRequirement");
        requirement.textContent = value === ""
            ? "Use uppercase, lowercase, a number and a special character."
            : error || "Password meets all requirements.";
        requirement.style.color = value === "" ? "#e4c56c" : error ? "#e57373" : "#65c78a";

        confirm.setCustomValidity(confirm.value && confirm.value !== value
            ? "Passwords do not match." : "");
    }

    password.addEventListener("input", checkResetPassword);
    password.addEventListener("change", checkResetPassword);
    confirm.addEventListener("input", checkResetPassword);
    confirm.addEventListener("change", checkResetPassword);
    password.form.addEventListener("submit", function (event) {
        checkResetPassword();
        if (!this.checkValidity()) {
            event.preventDefault();
            this.reportValidity();
        }
    });
    checkResetPassword();

    document.getElementById("togglePasswords")
        .addEventListener("click", function () {

            const show = password.type === "password";

            password.type = show ? "text" : "password";

            confirm.type = password.type;

            this.textContent =
                show ? "Hide Password" : "Show Password";

        });
}

</script>

</body>
</html>
