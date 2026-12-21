<?php

require_once __DIR__ . '/includes/session_guard.php';

startSecureSession();

header('Cache-Control: no-store');
header('Content-Type: application/json; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    http_response_code(405);
    header('Allow: POST');

    echo json_encode([
        'success' => false,
        'message' => 'Invalid request method.'
    ]);

    exit;
}

if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

    http_response_code(403);

    echo json_encode([
        'success' => false,
        'message' => 'Invalid security request.'
    ]);

    exit;
}

destroySecureSession();

echo json_encode([
    'success' => true,
    'message' => 'Successfully logged out.'
]);