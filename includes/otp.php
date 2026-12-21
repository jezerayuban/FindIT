
<?php

require_once __DIR__ . '/../config/settings.php';

/**
 * Generate a cryptographically secure six-digit OTP.
 */
function generateOtp()
{
    return (string) random_int(100000, 999999);
}

/**
 * Check whether the OTP purpose is supported.
 */
function validateOtpPurpose($purpose)
{
    return in_array(
        $purpose,
        ['register', 'login', 'reset'],
        true
    );
}

/**
 * Invalidate all previous unused OTPs.
 */
function invalidatePreviousOtps($conn, $userId, $purpose)
{
    if (!validateOtpPurpose($purpose)) {
        throw new InvalidArgumentException(
            'Invalid OTP purpose.'
        );
    }

    $stmt = $conn->prepare(
        "UPDATE otps
         SET invalidated_at = NOW()
         WHERE user_id = ?
         AND purpose = ?
         AND used_at IS NULL
         AND invalidated_at IS NULL"
    );

    $stmt->bind_param('is', $userId, $purpose);
    $stmt->execute();
    $stmt->close();
}

/**
 * Generate and store a new hashed OTP.
 *
 * The calling process must use a transaction
 * and enforce resend restrictions.
 */
function createOtp($conn, $userId, $purpose)
{
    if (!validateOtpPurpose($purpose)) {
        throw new InvalidArgumentException(
            'Invalid OTP purpose.'
        );
    }

    $otp = generateOtp();

    $otpHash = password_hash(
        $otp,
        PASSWORD_DEFAULT
    );

    $expiresAt = date(
        'Y-m-d H:i:s',
        time() + OTP_EXPIRY
    );

    invalidatePreviousOtps(
        $conn,
        $userId,
        $purpose
    );

    $stmt = $conn->prepare(
        "INSERT INTO otps (
            user_id,
            otp_hash,
            purpose,
            attempts,
            created_at,
            expires_at
        ) VALUES (?, ?, ?, 0, NOW(), ?)"
    );

    $stmt->bind_param(
        'isss',
        $userId,
        $otpHash,
        $purpose,
        $expiresAt
    );

    $stmt->execute();
    $stmt->close();

    return $otp;
}

/**
 * Verify an OTP securely.
 */
function verifyOtp($conn, $userId, $purpose, $otp, $onVerified = null)
{
    if (!validateOtpPurpose($purpose)) {
        return [
            'success' => false,
            'message' => 'Invalid verification request.'
        ];
    }

    if (
        !is_string($otp) ||
        !preg_match('/^[0-9]{6}$/D', $otp)
    ) {
        return [
            'success' => false,
            'message' => 'Enter a valid six-digit OTP.'
        ];
    }

    $conn->begin_transaction();

    try {

        $stmt = $conn->prepare(
            "SELECT
                otp_id,
                otp_hash,
                attempts,
                expires_at
             FROM otps
             WHERE user_id = ?
             AND purpose = ?
             AND used_at IS NULL
             AND invalidated_at IS NULL
             ORDER BY otp_id DESC
             LIMIT 1
             FOR UPDATE"
        );

        $stmt->bind_param(
            'is',
            $userId,
            $purpose
        );

        $stmt->execute();

        $record = $stmt
            ->get_result()
            ->fetch_assoc();

        $stmt->close();

        if (!$record) {

            $conn->rollback();

            return [
                'success' => false,
                'message' => 'No active OTP. Request a new code.'
            ];
        }

        $otpId = (int) $record['otp_id'];

        // Reject expired OTPs.
        if (
            strtotime($record['expires_at'])
            <= time()
        ) {

            $stmt = $conn->prepare(
                "UPDATE otps
                 SET invalidated_at = NOW()
                 WHERE otp_id = ?"
            );

            $stmt->bind_param('i', $otpId);
            $stmt->execute();
            $stmt->close();

            $conn->commit();

            return [
                'success' => false,
                'message' => 'OTP expired. Request a new code.'
            ];
        }

        // Reject OTPs with exhausted attempts.
        if (
            (int) $record['attempts']
            >= OTP_MAX_ATTEMPTS
        ) {

            $stmt = $conn->prepare(
                "UPDATE otps
                 SET invalidated_at = NOW()
                 WHERE otp_id = ?"
            );

            $stmt->bind_param('i', $otpId);
            $stmt->execute();
            $stmt->close();

            $conn->commit();

            return [
                'success' => false,
                'message' => 'Maximum OTP attempts reached.'
            ];
        }

        // Check the submitted OTP against its hash.
        if (!password_verify($otp, $record['otp_hash'])) {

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

            $conn->commit();

            return [
                'success' => false,
                'message' => $remaining > 0
                    ? "Incorrect OTP. $remaining attempt(s) remaining."
                    : 'Maximum OTP attempts reached. Request a new code.'
            ];
        }

        // Mark the correct OTP as used.
        $stmt = $conn->prepare(
            "UPDATE otps
             SET used_at = NOW()
             WHERE otp_id = ?"
        );

        $stmt->bind_param('i', $otpId);
        $stmt->execute();
        $stmt->close();

        if ($onVerified !== null) {
            $onVerified($conn, $userId);
        }

$conn->commit();

        return [
            'success' => true,
            'message' => 'OTP verified successfully.'
        ];

    } catch (Throwable $e) {

        $conn->rollback();

        error_log(
            'FindIt OTP verification failed: '
            . $e->getCode()
        );

        return [
            'success' => false,
            'message' => 'Unable to verify OTP. Please try again.'
        ];
    }
}

/**
 * Check OTP resend cooldown and request limit.
 */
function checkOtpResend($conn, $userId, $purpose)
{
    if (!validateOtpPurpose($purpose)) {
        return [
            'allowed' => false,
            'message' => 'Invalid OTP request.',
            'remaining_seconds' => 0
        ];
    }

    $stmt = $conn->prepare(
        "SELECT created_at
         FROM otps
         WHERE user_id = ?
         AND purpose = ?
         ORDER BY otp_id DESC
         LIMIT 1"
    );

    $stmt->bind_param(
        'is',
        $userId,
        $purpose
    );

    $stmt->execute();

    $latest = $stmt
        ->get_result()
        ->fetch_assoc();

    $stmt->close();

    if ($latest) {

        $elapsed = time() -
            strtotime($latest['created_at']);

        if ($elapsed < OTP_RESEND_COOLDOWN) {

            $remaining =
                OTP_RESEND_COOLDOWN - $elapsed;

            return [
                'allowed' => false,
                'message' => "Please wait $remaining seconds.",
                'remaining_seconds' => $remaining
            ];
        }
    }

    $windowStart = date(
        'Y-m-d H:i:s',
        time() - OTP_RESEND_WINDOW
    );

    $stmt = $conn->prepare(
        "SELECT
            COUNT(*) AS total,
            MIN(created_at) AS oldest
         FROM otps
         WHERE user_id = ?
         AND purpose = ?
         AND created_at >= ?"
    );

    $stmt->bind_param(
        'iss',
        $userId,
        $purpose,
        $windowStart
    );

    $stmt->execute();

    $result = $stmt
        ->get_result()
        ->fetch_assoc();

    $stmt->close();

    // One initial OTP plus three resends.
    if (
        (int) $result['total']
        >= OTP_RESEND_LIMIT + 1
    ) {

        $remaining = max(
            1,
            OTP_RESEND_WINDOW -
            (time() - strtotime($result['oldest']))
        );

        return [
            'allowed' => false,
            'message' => 'OTP resend limit reached. Please try again later.',
            'remaining_seconds' => $remaining
        ];
    }

    return [
        'allowed' => true,
        'message' => 'OTP resend allowed.',
        'remaining_seconds' => 0
    ];
}
