<?php

require_once __DIR__ . '/session_guard.php';
require_once __DIR__ . '/auth_guard.php';
require_once __DIR__ . '/../db.php';

function requireMonitoringAdmin($conn, $json = false)
{
    startSecureSession();

    header('Cache-Control: no-store');

    if (
        empty($_SESSION['user_id']) ||
        getSessionRemainingSeconds() <= 0
    ) {

        if ($json) {
            http_response_code(401);
            exit;
        }

        header('Location: /FindIt/login_form.php');
        exit;
    }

    $userId = (int) $_SESSION['user_id'];

    $stmt = $conn->prepare(
        "SELECT username, role, email_verified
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
        $user['role'] !== 'admin' ||
        (int) $user['email_verified'] !== 1
    ) {

        logAuthActivity(
            $conn,
            'ADMIN_ACCESS_DENIED',
            $_SESSION['username'] ?? '',
            $user ? $userId : null,
            'Unauthorized monitoring access'
        );

        http_response_code(403);

        if (!$json) {
            echo 'Access denied.';
        }

        exit;
    }

    if (!$json) {

        $_SESSION['last_activity'] = time();

        logAuthActivity(
            $conn,
            'ADMIN_VIEWED_DASHBOARD',
            $user['username'],
            $userId,
            'Security monitoring dashboard opened'
        );
    }
}
