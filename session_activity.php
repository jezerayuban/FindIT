<?php

require_once __DIR__ . '/includes/session_guard.php';

startSecureSession();

header('Content-Type: application/json');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');

function sessionResponse($data, $status = 200)
{
    http_response_code($status);
    echo json_encode($data);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    sessionResponse(['success' => false], 405);
}

if (empty($_SESSION['user_id'])) {
    sessionResponse(['success' => false, 'expired' => true], 401);
}

if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {
    sessionResponse(['success' => false], 403);
}

$action = $_POST['action'] ?? 'check';

if (!in_array($action, ['check', 'renew', 'logout'], true)) {
    sessionResponse(['success' => false], 400);
}

if ($action === 'logout') {
    destroySecureSession();
    sessionResponse(['success' => true]);
}

$now = microtime(true);

// An expired session cannot be renewed.
if ($now >= ($_SESSION['session_expires_at'] ?? 0)) {
    destroySecureSession();
    sessionResponse([
        'success' => false,
        'expired' => true,
        'remaining_seconds' => 0,
        'remaining_ms' => 0
    ], 401);
}

// Only an explicit Stay Logged In request resets the timer.
if ($action === 'renew') {
    $_SESSION['session_expires_at'] = $now + SESSION_TIMEOUT;
    $_SESSION['last_activity'] = time();
}

$remainingMs = getSessionRemainingMilliseconds();

sessionResponse([
    'success' => true,
    'expired' => false,
    'remaining_seconds' => (int) ceil($remainingMs / 1000),
    'remaining_ms' => $remainingMs,
    'timeout_seconds' => SESSION_TIMEOUT
]);
