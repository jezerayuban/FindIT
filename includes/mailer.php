
<?php

require_once __DIR__ . '/../vendor/autoload.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

function sendOtpEmail($recipientEmail, $recipientName, $otp)
{
    try {

        $mailConfig = require 'C:/xampp/FindIt_private/email.php';

        $mail = new PHPMailer(true);

        // SMTP configuration
        $mail->isSMTP();
        $mail->Host = $mailConfig['host'];
        $mail->SMTPAuth = true;
        $mail->Username = $mailConfig['username'];
        $mail->Password = $mailConfig['password'];
        $mail->Port = $mailConfig['port'];

        if ($mailConfig['encryption'] === 'tls') {
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        } else {
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
        }

        // Sender information
        $mail->setFrom(
            $mailConfig['from_email'],
            $mailConfig['from_name']
        );

        // Recipient
        $mail->addAddress($recipientEmail, $recipientName);

        // Email content
        $mail->isHTML(true);
        $mail->Subject = 'FindIt - Email Verification Code';

        $mail->Body = '
            <div style="font-family:Arial,sans-serif;padding:25px;">
                <h2>Welcome to FindIt!</h2>

                <p>Hello ' . htmlspecialchars($recipientName, ENT_QUOTES, 'UTF-8') . ',</p>

                <p>Your email verification code is:</p>

                <h1 style="letter-spacing:8px;color:#c9a84c;">
                    ' . htmlspecialchars($otp, ENT_QUOTES, 'UTF-8') . '
                </h1>

                <p>This code expires in 3 minutes.</p>

                <p>If you did not request this code, please ignore this email.</p>

                <p>FindIt - Campus Lost & Found</p>
            </div>
        ';

        $mail->AltBody =
            "Your FindIt verification code is: $otp. This code expires in 3 minutes.";

        $mail->send();

        return true;

    } catch (Exception $e) {

        error_log('FindIt OTP Email Error: ' . $e->getMessage());

        return false;
    }
}
