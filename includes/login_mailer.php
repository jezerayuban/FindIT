<?php

use PHPMailer\PHPMailer\PHPMailer;

require_once __DIR__ . '/../vendor/autoload.php';

function sendLoginSecurityEmail(
    $recipientEmail,
    $recipientName,
    $subject,
    $message
) {
    try {

        $config = require
            'C:/xampp/FindIt_private/email.php';

        $mail = new PHPMailer(true);

        $mail->isSMTP();
        $mail->Host = $config['host'];
        $mail->SMTPAuth = true;
        $mail->Username = $config['username'];
        $mail->Password = $config['password'];
        $mail->Port = (int) $config['port'];

        $mail->SMTPSecure =
            $config['encryption'] === 'tls'
                ? PHPMailer::ENCRYPTION_STARTTLS
                : PHPMailer::ENCRYPTION_SMTPS;

        $mail->Timeout = 15;
        $mail->CharSet = 'UTF-8';

        $mail->setFrom(
            $config['from_email'],
            $config['from_name']
        );

        $mail->addAddress(
            $recipientEmail,
            $recipientName
        );

        $mail->isHTML(false);
        $mail->Subject = $subject;
        $mail->Body = $message;

        $mail->send();

        return true;

    } catch (Throwable $e) {

        error_log('FindIt security email delivery failed.');

        return false;
    }
}

function sendLoginOtpEmail($email, $name, $otp)
{
    $message = "Hello $name,\n\n"
        . "Your FindIt login verification code is: $otp\n\n"
        . "This code expires in 3 minutes.\n"
        . "Do not share this code with anyone.\n\n"
        . "If you did not request this login, "
        . "change your password and contact the administrator.\n\n"
        . "FindIt - Campus Lost & Found";

    return sendLoginSecurityEmail(
        $email,
        $name,
        'FindIt - Login Verification Code',
        $message
    );
}

function sendAccountLockoutEmail(
    $email,
    $name,
    $duration,
    $attempts = null
) {
    $date = date('Y-m-d H:i:s');
    $ip = getClientIp();
    $agent = getUserAgent();

    if ($attempts === null) {
        $attempts = match ((int) $duration) {
            LOCKOUT_TIER_1 => 3,
            LOCKOUT_TIER_2 => 6,
            default => 9
        };
    }

    $message = "Hello $name,\n\n"
        . "Failed sign-in attempts on your account.\n\n"
        . "Failed attempts: $attempts\n"
        . "Lockout duration: $duration seconds\n"
        . "Date and time: $date PHT\n"
        . "IP address: $ip\n"
        . "Browser/device: $agent\n\n"
        . "If this was not you, reset your password now:\n"
        . "http://localhost/FindIt/forgot_password.php\n\n"
        . "FindIt Security Team";

    return sendLoginSecurityEmail(
        $email,
        $name,
        'FindIt - Failed sign-in attempts on your account',
        $message
    );
}