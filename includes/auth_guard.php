<?php

require_once __DIR__ . '/security.php';

function logAuthActivity(
    $conn,
    $eventType,
    $username,
    $userId = null,
    $details = ''
) {
    $ip = getClientIp();
    $agent = substr(getUserAgent(), 0, 1000);

    $stmt = $conn->prepare(
        "INSERT INTO activity_log (
            user_id,
            username,
            event_type,
            ip_address,
            user_agent,
            details,
            created_at
        ) VALUES (?, ?, ?, ?, ?, ?, NOW())"
    );

    $stmt->bind_param(
        'isssss',
        $userId,
        $username,
        $eventType,
        $ip,
        $agent,
        $details
    );

    $stmt->execute();
    $stmt->close();
}

// Call inside a database transaction.
function getAuthStateForUpdate($conn, $username)
{
    $stmt = $conn->prepare(
        "INSERT INTO login_attempts (
            username,
            attempts,
            lockout_tier,
            last_attempt
        ) VALUES (?, 0, 0, NOW())
        ON DUPLICATE KEY UPDATE username = VALUES(username)"
    );

    $stmt->bind_param('s', $username);
    $stmt->execute();
    $stmt->close();

    $stmt = $conn->prepare(
        "SELECT attempts, lockout_tier, locked_until
         FROM login_attempts
         WHERE username = ?
         FOR UPDATE"
    );

    $stmt->bind_param('s', $username);
    $stmt->execute();

    $state = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    return $state;
}

function getLockoutRemaining($state)
{
    if (empty($state['locked_until'])) {
        return 0;
    }

    return max(
        0,
        strtotime($state['locked_until']) - time()
    );
}

// Call inside a transaction after locking the attempt row.
function recordAuthFailure(
    $conn,
    $username,
    $state,
    $userId = null,
    $reason = 'Invalid credentials'
) {
    $attempts = (int) $state['attempts'] + 1;
    $tier = (int) $state['lockout_tier'];

    $duration = 0;
    $lockedUntil = null;

    if ($attempts % 3 === 0) {

        $tier = min(3, $tier + 1);

        $duration = match ($tier) {
            1 => LOCKOUT_TIER_1,
            2 => LOCKOUT_TIER_2,
            default => LOCKOUT_TIER_3
        };

        $lockedUntil = date(
            'Y-m-d H:i:s',
            time() + $duration
        );
    }

    $ip = getClientIp();
    $agent = substr(getUserAgent(), 0, 1000);

    $stmt = $conn->prepare(
        "UPDATE login_attempts
         SET attempts = ?,
             lockout_tier = ?,
             locked_until = ?,
             last_attempt = NOW(),
             last_ip = ?,
             last_user_agent = ?
         WHERE username = ?"
    );

    $stmt->bind_param(
        'iissss',
        $attempts,
        $tier,
        $lockedUntil,
        $ip,
        $agent,
        $username
    );

    $stmt->execute();
    $stmt->close();

    logAuthActivity(
        $conn,
        'login_failed',
        $username,
        $userId,
        $reason
    );

    if ($duration > 0) {

        logAuthActivity(
            $conn,
            'LOCKOUT_TIER_' . $tier,
            $username,
            $userId,
            "Account locked for $duration seconds."
        );
    }

    return [
        'attempts' => $attempts,
        'locked' => $duration > 0,
        'remaining_seconds' => $duration,
        'forgot_password' =>
            $attempts >= FORGOT_PASSWORD_ATTEMPTS
    ];
}

function clearAuthFailures($conn, $username)
{
    $stmt = $conn->prepare(
        "DELETE FROM login_attempts
         WHERE username = ?"
    );

    $stmt->bind_param('s', $username);
    $stmt->execute();
    $stmt->close();
}

function getIpBlockRemaining($conn)
{
    $ip = getClientIp();

    $stmt = $conn->prepare(
        "SELECT blocked_until
         FROM ip_blocks
         WHERE ip_address = ?
         AND blocked_until > NOW()
         LIMIT 1"
    );

    $stmt->bind_param('s', $ip);
    $stmt->execute();

    $row = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    if (!$row) {
        return 0;
    }

    return max(
        0,
        strtotime($row['blocked_until']) - time()
    );
}

function enforceIpFailureLimit($conn)
{
    $ip = getClientIp();

    $windowStart = date(
        'Y-m-d H:i:s',
        time() - IP_FAILURE_WINDOW
    );

    $stmt = $conn->prepare(
        "SELECT COUNT(*) AS total
         FROM activity_log
         WHERE ip_address = ?
         AND event_type = 'login_failed'
         AND created_at >= ?"
    );

    $stmt->bind_param('ss', $ip, $windowStart);
    $stmt->execute();

    $row = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    if ((int) $row['total'] < IP_BLOCK_THRESHOLD) {
        return 0;
    }

    $duration = 600;

    $blockedUntil = date(
        'Y-m-d H:i:s',
        time() + $duration
    );

    $reason = 'Excessive failed authentication attempts';

    $stmt = $conn->prepare(
        "INSERT INTO ip_blocks (
            ip_address,
            reason,
            blocked_at,
            blocked_until
        ) VALUES (?, ?, NOW(), ?)
        ON DUPLICATE KEY UPDATE
            reason = VALUES(reason),
            blocked_at = NOW(),
            blocked_until = VALUES(blocked_until)"
    );

    $stmt->bind_param(
        'sss',
        $ip,
        $reason,
        $blockedUntil
    );

    $stmt->execute();
    $stmt->close();

    logAuthActivity(
        $conn,
        'ip_blocked',
        null,
        null,
        $reason
    );

    return $duration;
}