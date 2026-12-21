<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/validation.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store');

// Only allow POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    http_response_code(405);

    echo json_encode([
        'available' => false,
        'message' => 'Invalid request method.'
    ]);

    exit;
}

// Validate CSRF token
if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

    http_response_code(403);

    echo json_encode([
        'available' => false,
        'message' => 'Invalid security token.'
    ]);

    exit;
}

// Basic request rate limiting
$now = time();

$requests = $_SESSION['username_checks'] ?? [];

$requests = array_values(
    array_filter(
        $requests,
        function ($timestamp) use ($now) {
            return $timestamp > $now - 60;
        }
    )
);

if (count($requests) >= 30) {

    http_response_code(429);

    echo json_encode([
        'available' => false,
        'message' => 'Too many requests. Please try again shortly.'
    ]);

    exit;
}

$requests[] = $now;

$_SESSION['username_checks'] = $requests;

// Get username
$username = $_POST['username'] ?? '';

if (!is_string($username)) {

    http_response_code(400);

    echo json_encode([
        'available' => false,
        'message' => 'Invalid username.'
    ]);

    exit;
}

// Validate username format
$error = validateUsername($username);

if ($error !== '') {

    echo json_encode([
        'available' => false,
        'message' => $error
    ]);

    exit;
}

try {

    // Check username using prepared statement
    $stmt = mysqli_prepare(
        $conn,
        "SELECT user_id
         FROM users
         WHERE username = ?
         LIMIT 1"
    );

    mysqli_stmt_bind_param(
        $stmt,
        's',
        $username
    );

    mysqli_stmt_execute($stmt);

    mysqli_stmt_store_result($stmt);

    $exists = mysqli_stmt_num_rows($stmt) > 0;

    mysqli_stmt_close($stmt);

    echo json_encode([
        'available' => !$exists,
        'message' => $exists
            ? 'Username is already taken.'
            : 'Username is available.'
    ]);

} catch (mysqli_sql_exception $e) {

    error_log($e->getMessage());

    http_response_code(500);

    echo json_encode([
        'available' => false,
        'message' => 'Unable to check username. Please try again.'
    ]);
}