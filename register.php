
<?php

require_once __DIR__ . '/includes/security.php';

startSecureSession();

header('Cache-Control: no-store');

// Disable the old registration submission endpoint.
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {

    http_response_code(405);
    header('Allow: GET');
    header('Content-Type: text/plain; charset=utf-8');

    exit('Please use the secure registration form.');
}

// Redirect visitors to the secure registration form.
header('Location: register_form.php', true, 302);
exit;
