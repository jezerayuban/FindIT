
<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/validation.php';
require_once __DIR__ . '/includes/captcha.php';
require_once __DIR__ . '/includes/encryption.php';
require_once __DIR__ . '/includes/otp.php';
require_once __DIR__ . '/includes/mailer.php';
require_once __DIR__ . '/db.php';

startSecureSession();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function registrationResponse(
    $success,
    $message,
    $field = '',
    $status = 200,
    $redirect = ''
) {
    http_response_code($status);

    echo json_encode([
        'success' => $success,
        'message' => $message,
        'field' => $field,
        'redirect' => $redirect
    ]);

    exit;
}

function registrationInput($field)
{
    $value = $_POST[$field] ?? '';

    return is_string($value) ? $value : '';
}

// POST requests only
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    registrationResponse(
        false,
        'Invalid request method.',
        '',
        405
    );
}

// CSRF protection
if (!validateCsrfToken($_POST['csrf_token'] ?? null)) {
    registrationResponse(
        false,
        'Invalid security token. Please refresh the page.',
        '',
        403
    );
}

// Honeypot protection
if (
    isset($_POST['website']) &&
    $_POST['website'] !== ''
) {
    registrationResponse(
        false,
        'Unable to process registration.',
        '',
        403
    );
}

// Personal information
$studentId = registrationInput('student_id');
$firstName = registrationInput('first_name');
$middleName = registrationInput('middle_name');
$familyName = registrationInput('family_name');
$nameExtension = registrationInput('name_extension');
$otherExtension = registrationInput('other_extension');
$birthdate = registrationInput('birthdate');

// Address information
$street = registrationInput('purok_street');
$barangay = registrationInput('barangay');
$municipality = registrationInput('municipality');
$province = registrationInput('province');
$country = registrationInput('country');
$zipCode = registrationInput('zip_code');

// Campus information
$degreeProgram = registrationInput('degree_program');
$yearLevel = registrationInput('year_level');
$contactNumber = registrationInput('contact_number');
$section = registrationInput('section');

// Account information
$email = strtolower(registrationInput('email'));
$username = registrationInput('username');
$password = registrationInput('password');
$confirmPassword = registrationInput('confirm_password');

// Security information
$captchaAnswer = registrationInput('captcha_answer');
$privacyConsent = registrationInput('privacy_consent');

// CAPTCHA verification
if (!validateCaptcha('register', $captchaAnswer)) {
    registrationResponse(
        false,
        'Incorrect or expired CAPTCHA. Please refresh and try again.',
        'captcha_answer',
        422
    );
}

// Server-side validation
$errors = [

    'student_id' => validateStudentId($studentId),

    'first_name' => validateName(
        $firstName,
        'First Name'
    ),

    'middle_name' => validateName(
        $middleName,
        'Middle Name',
        false
    ),

    'family_name' => validateName(
        $familyName,
        'Family Name'
    ),

    'name_extension' => validateNameExtension(
        $nameExtension,
        $otherExtension
    ),

    'birthdate' => validateBirthdate($birthdate),

    'purok_street' => validateStreet($street),

    'barangay' => validateAddressName(
        $barangay,
        'Barangay'
    ),

    'municipality' => validateAddressName(
        $municipality,
        'Municipality'
    ),

    'province' => validateAddressName(
        $province,
        'Province'
    ),

    'country' => validateAddressName(
        $country,
        'Country',
        100
    ),

    'zip_code' => validateZipCode($zipCode),

    'degree_program' => validateDegreeProgram(
        $degreeProgram
    ),

    'year_level' => validateYearLevel($yearLevel),

    'contact_number' => validateContactNumber(
        $contactNumber
    ),

    'section' => validateSection($section),

    'email' => validateEmail($email),

    'username' => validateUsername($username),

    'password' => validatePassword($password),

    'confirm_password' => validateConfirmPassword(
        $password,
        $confirmPassword
    ),

    'privacy_consent' => validatePrivacyConsent(
        $privacyConsent
    )
];

// Validate security answers
foreach (SECURITY_QUESTIONS as $questionId => $question) {

    $field = 'answer_' . $questionId;

    $errors[$field] = validateSecurityAnswer(
        registrationInput($field)
    );
}

// Return first validation error
foreach ($errors as $field => $message) {

    if ($message !== '') {
        registrationResponse(
            false,
            $message,
            $field,
            422
        );
    }
}

// Calculate actual age on the server
$age = calculateAge($birthdate);

if ($age === null || $age < 18 || $age > 255) {
    registrationResponse(
        false,
        'Please enter a valid birthdate.',
        'birthdate',
        422
    );
}

$transactionStarted = false;

try {

    // Remove expired pending registrations only.
    $cleanup = $conn->prepare(
        "DELETE FROM users
         WHERE email_verified = 0
         AND role = 'user'
         AND consent_at IS NOT NULL
         AND created_at < DATE_SUB(NOW(), INTERVAL 15 MINUTE)
         AND EXISTS (
             SELECT 1 FROM otps
             WHERE otps.user_id = users.user_id
             AND otps.purpose = 'register'
         )
         AND NOT EXISTS (
             SELECT 1 FROM otps
             WHERE otps.user_id = users.user_id
             AND otps.purpose = 'register'
             AND otps.used_at IS NOT NULL
         )"
    );

    $cleanup->execute();
    $cleanup->close();

// Check duplicate student ID
    $stmt = $conn->prepare(
        "SELECT user_id
         FROM users
         WHERE student_id = ?
         LIMIT 1"
    );

    $stmt->bind_param('s', $studentId);
    $stmt->execute();
    $stmt->store_result();

    $duplicateId = $stmt->num_rows > 0;

    $stmt->close();

    if ($duplicateId) {
        registrationResponse(
            false,
            'ID Number is already registered.',
            'student_id',
            409
        );
    }

    // Check duplicate email
    $stmt = $conn->prepare(
        "SELECT user_id
         FROM users
         WHERE email = ?
         LIMIT 1"
    );

    $stmt->bind_param('s', $email);
    $stmt->execute();
    $stmt->store_result();

    $duplicateEmail = $stmt->num_rows > 0;

    $stmt->close();

    if ($duplicateEmail) {
        registrationResponse(
            false,
            'Unable to register with this email address.',
            'email',
            409
        );
    }

    // Check duplicate username
    $stmt = $conn->prepare(
        "SELECT user_id
         FROM users
         WHERE username = ?
         LIMIT 1"
    );

    $stmt->bind_param('s', $username);
    $stmt->execute();
    $stmt->store_result();

    $duplicateUsername = $stmt->num_rows > 0;

    $stmt->close();

    if ($duplicateUsername) {
        registrationResponse(
            false,
            'Username is already taken.',
            'username',
            409
        );
    }

    // Process name extension
    $finalExtension = $nameExtension === 'Other'
        ? $otherExtension
        : $nameExtension;

    // Construct full name
    $nameParts = array_filter([
        $firstName,
        $middleName,
        $familyName,
        $finalExtension
    ]);

    $fullName = implode(' ', $nameParts);

    // Hash password
    $passwordHash = password_hash(
        $password,
        PASSWORD_DEFAULT
    );

    // Encrypt sensitive contact number
    $encryptedContact = encryptSensitiveData(
        $contactNumber
    );

    if (
        !is_string($encryptedContact) ||
        $encryptedContact === ''
    ) {
        throw new RuntimeException(
            'Contact number encryption failed.'
        );
    }

    $yearLevel = (int) $yearLevel;
    $age = (int) $age;

    $role = 'user';
    $emailVerified = 0;

    // Begin database transaction
    $conn->begin_transaction();
    $transactionStarted = true;

    // Create pending account
    $sql = "INSERT INTO users (
        student_id,
        full_name,
        first_name,
        middle_name,
        family_name,
        name_extension,
        birthdate,
        age,
        purok_street,
        barangay,
        municipality,
        province,
        country,
        zip_code,
        degree_program,
        year_level,
        contact_number,
        section,
        email,
        username,
        password,
        role,
        email_verified,
        consent_at
    ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?, NOW()
    )";

    $stmt = $conn->prepare($sql);

    $types =
        'sssssssi' .
        'sssssssi' .
        'ssssssi';

    $stmt->bind_param(
        $types,
        $studentId,
        $fullName,
        $firstName,
        $middleName,
        $familyName,
        $finalExtension,
        $birthdate,
        $age,
        $street,
        $barangay,
        $municipality,
        $province,
        $country,
        $zipCode,
        $degreeProgram,
        $yearLevel,
        $encryptedContact,
        $section,
        $email,
        $username,
        $passwordHash,
        $role,
        $emailVerified
    );

    $stmt->execute();

    $userId = (int) $conn->insert_id;

    $stmt->close();

    // Store hashed security answers
    $stmt = $conn->prepare(
        "INSERT INTO security_answers (
            user_id,
            question_id,
            answer_hash
        ) VALUES (?, ?, ?)"
    );

    foreach (SECURITY_QUESTIONS as $questionId => $question) {

        $questionId = (int) $questionId;

        $answer = strtolower(
            trim(
                registrationInput(
                    'answer_' . $questionId
                )
            )
        );

        $answerHash = password_hash(
            $answer,
            PASSWORD_DEFAULT
        );

        $stmt->bind_param(
            'iis',
            $userId,
            $questionId,
            $answerHash
        );

        $stmt->execute();
    }

    $stmt->close();

    // Save initial password history
    $stmt = $conn->prepare(
        "INSERT INTO password_history (
            user_id,
            password_hash
        ) VALUES (?, ?)"
    );

    $stmt->bind_param(
        'is',
        $userId,
        $passwordHash
    );

    $stmt->execute();
    $stmt->close();

    // Generate and store registration OTP
    $otp = createOtp(
        $conn,
        $userId,
        'register'
    );

    // Send registration OTP through Gmail
    $emailSent = sendOtpEmail(
        $email,
        $fullName,
        $otp
    );

    if (!$emailSent) {
        throw new RuntimeException(
            'Registration OTP email delivery failed.'
        );
    }

    // Record registration activity
    $eventType = 'registration_pending';
    $ipAddress = getClientIp();
    $userAgent = getUserAgent();

    $details =
        'Registration submitted. Email verification pending.';

    $stmt = $conn->prepare(
        "INSERT INTO activity_log (
            user_id,
            username,
            event_type,
            ip_address,
            user_agent,
            details
        ) VALUES (?, ?, ?, ?, ?, ?)"
    );

    $stmt->bind_param(
        'isssss',
        $userId,
        $username,
        $eventType,
        $ipAddress,
        $userAgent,
        $details
    );

    $stmt->execute();
    $stmt->close();

    // Save all registration records
    $conn->commit();

    $transactionStarted = false;

    // Temporary registration session only
    session_regenerate_id(true);

    $_SESSION['pending_registration'] = [
        'user_id' => $userId,
        'email' => $email,
        'created_at' => time()
    ];

    // Do not authenticate the user here.
    // Email verification is still required.

    registrationResponse(
        true,
        'Verification code sent to your email. Please verify your account.',
        '',
        200,
        'verify_registration.php'
    );

} catch (Throwable $e) {

    if ($transactionStarted) {
        $conn->rollback();
    }

    error_log(
        'FindIt registration error: ' .
        $e->getCode() . ' ' .
        get_class($e)
    );

    if (
        $e instanceof mysqli_sql_exception &&
        (int) $e->getCode() === 1062
    ) {
        registrationResponse(
            false,
            'Unable to register using the submitted account information.',
            '',
            409
        );
    }

    registrationResponse(
        false,
        'Unable to complete registration. Please try again later.',
        '',
        500
    );
}
