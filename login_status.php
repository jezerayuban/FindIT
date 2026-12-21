<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/auth_guard.php';
require_once __DIR__ . '/includes/validation.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    http_response_code(405);
    exit;
}

if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

    http_response_code(403);
    exit;
}

$username = $_POST['username'] ?? '';

$username = is_string($username)
    ? strtolower(trim($username))
    : '';

$attempts = 0;
$remaining = 0;

if (validateUsername($username) === '') {

    $stmt = $conn->prepare(
        "SELECT attempts, locked_until
         FROM login_attempts
         WHERE username = ?
         LIMIT 1"
    );

    $stmt->bind_param('s', $username);
    $stmt->execute();

    $state = $stmt->get_result()->fetch_assoc();

    $stmt->close();

    if ($state) {

        $attempts = (int) $state['attempts'];

        $remaining = getLockoutRemaining($state);
    }
}

$ipRemaining = getIpBlockRemaining($conn);

echo json_encode([
    'success' => true,
    'attempts' => $attempts,
    'remaining_seconds' => max($remaining, $ipRemaining),
    'ip_blocked' => $ipRemaining > 0,
    'forgot_password' =>
        $attempts >= FORGOT_PASSWORD_ATTEMPTS
]);
