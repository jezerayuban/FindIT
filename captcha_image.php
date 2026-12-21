<?php

// Start output buffering before loading other PHP files
ob_start();

require_once __DIR__ . '/includes/captcha.php';

startSecureSession();

$purpose = $_GET['purpose'] ?? '';

$allowedPurposes = ['register', 'login', 'forgot'];

if (!in_array($purpose, $allowedPurposes, true)) {
    ob_end_clean();
    http_response_code(400);
    exit('Invalid CAPTCHA request.');
}

// Check GD extension
if (!extension_loaded('gd')) {
    ob_end_clean();
    http_response_code(503);
    exit('CAPTCHA service unavailable.');
}

// Generate CAPTCHA
$captcha = generateCaptcha($purpose);

// Image dimensions
$width = 240;
$height = 75;

$image = imagecreatetruecolor($width, $height);

if (!$image) {
    ob_end_clean();
    http_response_code(500);
    exit('Unable to create CAPTCHA image.');
}

// Background
$background = imagecolorallocate($image, 235, 242, 237);

imagefilledrectangle(
    $image,
    0,
    0,
    $width,
    $height,
    $background
);

// Add noise lines
for ($i = 0; $i < 15; $i++) {

    $color = imagecolorallocate(
        $image,
        random_int(100, 190),
        random_int(100, 190),
        random_int(100, 190)
    );

    imageline(
        $image,
        random_int(0, $width - 1),
        random_int(0, $height - 1),
        random_int(0, $width - 1),
        random_int(0, $height - 1),
        $color
    );
}

// Add noise dots
for ($i = 0; $i < 350; $i++) {

    $color = imagecolorallocate(
        $image,
        random_int(120, 210),
        random_int(120, 210),
        random_int(120, 210)
    );

    imagesetpixel(
        $image,
        random_int(0, $width - 1),
        random_int(0, $height - 1),
        $color
    );
}

// Draw CAPTCHA characters
for ($i = 0; $i < strlen($captcha); $i++) {

    $color = imagecolorallocate(
        $image,
        random_int(0, 60),
        random_int(35, 90),
        random_int(0, 60)
    );

    imagestring(
        $image,
        5,
        22 + ($i * 34),
        random_int(20, 42),
        $captcha[$i],
        $color
    );
}


// Discard all buffered output before sending the PNG
while (ob_get_level() > 0) {
    ob_end_clean();
}

// Send PNG headers
header('Content-Type: image/png');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('Expires: 0');

// Output PNG image
imagepng($image);

imagedestroy($image);

exit;