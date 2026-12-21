
<?php

date_default_timezone_set('Asia/Manila');

// System information
define('SYSTEM_NAME', 'FindIt - Campus Lost & Found');

// Student seed
define('D1', 9);
define('D2', 0);

// Username requirements
define('USERNAME_MIN', 6);
define('USERNAME_MAX', 16);

// Password requirements
define('PASSWORD_MIN', 8);
define('PASSWORD_MAX', 64);

// Name requirements
define('NAME_MIN', 2);
define('NAME_MAX', 20);

// Forgot Password
define('FORGOT_PASSWORD_ATTEMPTS', 2);

// Progressive lockout
define('LOCKOUT_TIER_1', 15);
define('LOCKOUT_TIER_2', 30);
define('LOCKOUT_TIER_3', 60);

// OTP configuration
define('OTP_EXPIRY', 180);
define('OTP_MAX_ATTEMPTS', 3);
define('OTP_RESEND_COOLDOWN', 60);
define('OTP_RESEND_LIMIT', 3);
define('OTP_RESEND_WINDOW', 900);

// Session configuration
// TEMPORARY DEMO SETTING: 10 seconds
define('SESSION_TIMEOUT', 10);

// IP blocking
define('IP_BLOCK_THRESHOLD', 8);
define('IP_FAILURE_WINDOW', 600);

// Security questions
define('SECURITY_QUESTIONS', [
    1 => 'What was the name of your first pet?',
    4 => "What is your mother's maiden first name?",
    6 => 'What was the first song you learned by heart?'
]);
