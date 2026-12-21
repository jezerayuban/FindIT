<?php

require_once __DIR__ . '/includes/session_guard.php';
require_once __DIR__ . '/includes/auth_guard.php';
require_once __DIR__ . '/db.php';

requireAuthenticatedSession();

function reportError($message, $status = 400)
{
    http_response_code($status);

    header('Content-Type: text/plain; charset=utf-8');

    exit($message);
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    header('Allow: POST');

    reportError('Invalid request method.', 405);
}

if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {

    logAuthActivity(
        $conn,
        'CSRF_REJECTED',
        $_SESSION['username'] ?? '',
        (int) $_SESSION['user_id'],
        'Report submission rejected'
    );

    reportError('Invalid security request.', 403);
}

function reportInput($name)
{
    $value = $_POST[$name] ?? '';

    return is_string($value) ? trim($value) : '';
}

$userId = (int) $_SESSION['user_id'];

$itemName = reportInput('item_name');
$description = reportInput('description');
$location = reportInput('location');
$reportType = reportInput('report_type');

if ($itemName === '' || strlen($itemName) > 100) {
    reportError('Enter a valid item name.');
}

if ($description === '' || strlen($description) > 5000) {
    reportError('Enter a valid item description.');
}

if ($location === '' || strlen($location) > 150) {
    reportError('Enter a valid location.');
}

if (!in_array($reportType, ['Lost', 'Found'], true)) {
    reportError('Invalid report type.');
}

$imagePath = null;
$savedFile = null;

try {

    $image = $_FILES['item_image'] ?? null;

    if ($image !== null) {

        if (
            !isset($image['error']) ||
            !is_int($image['error'])
        ) {
            reportError('Invalid image upload.');
        }

        if ($image['error'] !== UPLOAD_ERR_NO_FILE) {

            if ($image['error'] !== UPLOAD_ERR_OK) {
                reportError('Image upload failed.');
            }

            if (
                !is_string($image['tmp_name']) ||
                !is_uploaded_file($image['tmp_name'])
            ) {
                reportError('Invalid uploaded file.');
            }

            if (
                $image['size'] <= 0 ||
                $image['size'] > 5 * 1024 * 1024
            ) {
                reportError('Maximum image size is 5MB.');
            }

            $allowed = [
                'image/jpeg' => 'jpg',
                'image/png' => 'png',
                'image/webp' => 'webp'
            ];

            $finfo = new finfo(FILEINFO_MIME_TYPE);

            $mime = $finfo->file($image['tmp_name']);

            if (
                !isset($allowed[$mime]) ||
                @getimagesize($image['tmp_name']) === false
            ) {
                reportError(
                    'Only valid JPG, PNG and WEBP images are allowed.'
                );
            }

            $filename = bin2hex(random_bytes(16))
                . '.' . $allowed[$mime];

            $destination =
                __DIR__ . '/uploads/' . $filename;

            if (!move_uploaded_file(
                $image['tmp_name'],
                $destination
            )) {
                throw new RuntimeException('Upload failed.');
            }

            $savedFile = $destination;
            $imagePath = 'uploads/' . $filename;
        }
    }

    $stmt = $conn->prepare(
        "INSERT INTO reports (
            user_id,
            item_name,
            description,
            location,
            report_type,
            image_path
        ) VALUES (?, ?, ?, ?, ?, ?)"
    );

    $stmt->bind_param(
        'isssss',
        $userId,
        $itemName,
        $description,
        $location,
        $reportType,
        $imagePath
    );

    $stmt->execute();
    $stmt->close();

    header('Location: my_reports.php', true, 303);
    exit;

} catch (Throwable $e) {

    if ($savedFile !== null && is_file($savedFile)) {
        unlink($savedFile);
    }

    error_log(
        'FindIt report submission failed: ' . $e->getCode()
    );

    reportError(
        'Unable to submit your report. Please try again.',
        500
    );
}