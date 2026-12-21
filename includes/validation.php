
<?php

require_once __DIR__ . '/../config/settings.php';

// Validate ID Number
function validateStudentId($id)
{
    if ($id === '') {
        return 'ID Number is required.';
    }

    if (!preg_match('/^[0-9]{4}-[0-9]{4}$/D', $id)) {
        return 'ID Number must follow the format xxxx-xxxx.';
    }

    return '';
}

// Validate name fields
function validateName($name, $field, $required = true)
{
    if ($name === '') {
        return $required ? "$field is required." : '';
    }

    if (preg_match('/[0-9]/', $name)) {
        return "Numbers are not allowed in $field.";
    }

    if (!preg_match('/^[a-zA-Z ]+$/D', $name)) {
        return "Special characters are not allowed in $field.";
    }

    if (strpos($name, '  ') !== false) {
        return 'Double space is not allowed.';
    }

    if ($name !== trim($name)) {
        return "$field must not start or end with a space.";
    }

    if ($name === strtoupper($name)) {
        return 'Do not use all capital letters.';
    }

    if (preg_match('/([a-z])\1\1/i', $name)) {
        return 'Three consecutive identical letters are not allowed.';
    }

    if ($name !== ucwords(strtolower($name))) {
        return 'First letter of your name must be capital.';
    }

    if (strlen($name) < NAME_MIN ||
        strlen($name) > NAME_MAX) {

        return "$field must be between "
            . NAME_MIN . " and "
            . NAME_MAX . " characters.";
    }

    return '';
}

// Validate name extension
function validateNameExtension($extension, $other = '')
{
    if ($extension === '') {
        return '';
    }

    if ($extension === 'Jr.' || $extension === 'Sr.') {
        return '';
    }

    if ($extension === 'Other') {

        if ($other === '') {
            return 'Please enter your name extension.';
        }

        if (in_array(
            $other,
            ['I', 'II', 'III', 'IV', 'IX', 'X'],
            true
        )) {
            return '';
        }

        return validateName(
            $other,
            'Name Extension',
            true
        );
    }

    return 'Please select a valid name extension.';
}

// Calculate age from birthdate
function calculateAge($birthdate)
{
    $birth = DateTime::createFromFormat(
        '!Y-m-d',
        $birthdate
    );

    if (!$birth ||
        $birth->format('Y-m-d') !== $birthdate) {

        return null;
    }

    $today = new DateTime('today');

    if ($birth > $today) {
        return null;
    }

    return $birth->diff($today)->y;
}

// Validate birthdate
function validateBirthdate($birthdate)
{
    if ($birthdate === '') {
        return 'Birthdate is required.';
    }

    $birth = DateTime::createFromFormat(
        '!Y-m-d',
        $birthdate
    );

    if (!$birth ||
        $birth->format('Y-m-d') !== $birthdate) {

        return 'Please enter a valid birthdate.';
    }

    $today = new DateTime('today');

    if ($birth > $today) {
        return 'Birthdate cannot be in the future.';
    }

    $age = calculateAge($birthdate);

    if ($age < 18) {
        return 'You must be at least 18 years old to register.';
    }

    return '';
}

// Validate Purok or Street
function validateStreet($street)
{
    if ($street === '') {
        return 'Purok / Street is required.';
    }

    if (strlen($street) < 3 ||
        strlen($street) > 50) {

        return 'Purok / Street must be between 3 and 50 characters.';
    }

    if (!preg_match('/^[a-zA-Z0-9 ]+$/D', $street)) {
        return 'Purok / Street may contain letters, numbers and spaces only.';
    }

    if (strpos($street, '  ') !== false) {
        return 'Double space is not allowed.';
    }

    if ($street !== trim($street)) {
        return 'Purok / Street must not start or end with a space.';
    }

    return '';
}

// Validate Barangay, Municipality, Province and Country
function validateAddressName($value, $field, $max = 50)
{
    if ($value === '') {
        return "$field is required.";
    }

    if (strlen($value) < 2 ||
        strlen($value) > $max) {

        return "$field must be between 2 and $max characters.";
    }

    if (!preg_match('/^[a-zA-Z ]+$/D', $value)) {
        return "$field may contain letters and spaces only.";
    }

    if (strpos($value, '  ') !== false) {
        return 'Double space is not allowed.';
    }

    if ($value !== trim($value)) {
        return "$field must not start or end with a space.";
    }

    if ($value !== ucwords(strtolower($value))) {
        return "$field must be written in Title Case.";
    }

    return '';
}

// Validate ZIP Code
function validateZipCode($zip)
{
    if ($zip === '') {
        return 'ZIP Code is required.';
    }

    if (!preg_match('/^[0-9]{4}$/D', $zip)) {
        return 'ZIP Code must contain exactly 4 digits.';
    }

    return '';
}

// Validate username
function validateUsername($username)
{
    if ($username === '') {
        return 'Username is required.';
    }

    if (strlen($username) < USERNAME_MIN ||
        strlen($username) > USERNAME_MAX) {

        return 'Username must be between '
            . USERNAME_MIN . ' and '
            . USERNAME_MAX . ' characters.';
    }

    // Must start with a letter.
    // Remaining characters must contain letters or numbers only.
    if (!preg_match('/^[a-zA-Z][a-zA-Z0-9]*$/D', $username)) {
        return 'Username must start with a letter and contain letters and numbers only.';
    }

    return '';
}

// Validate email
function validateEmail($email)
{
    if ($email === '') {
        return 'Email is required.';
    }

    if (strlen($email) > 100) {
        return 'Email must not exceed 100 characters.';
    }

    if (preg_match('/\s/', $email) ||
        !filter_var($email, FILTER_VALIDATE_EMAIL)) {

        return 'Please enter a valid email address.';
    }

    return '';
}

// Determine password strength
function passwordStrength($password)
{
    if (strlen($password) < PASSWORD_MIN ||
        strlen($password) > PASSWORD_MAX) {

        return 'Weak';
    }

    $score = 0;

    if (preg_match('/[a-z]/', $password)) {
        $score++;
    }

    if (preg_match('/[A-Z]/', $password)) {
        $score++;
    }

    if (preg_match('/[0-9]/', $password)) {
        $score++;
    }

    if (preg_match('/[^a-zA-Z0-9\s]/', $password)) {
        $score++;
    }

    if ($score === 4 && strlen($password) >= 12) {
        return 'Strong';
    }

    if ($score >= 3) {
        return 'Medium';
    }

    return 'Weak';
}

// Validate password
function validatePassword($password)
{
    if ($password === '') {
        return 'Password is required.';
    }

    if (strlen($password) < PASSWORD_MIN ||
        strlen($password) > PASSWORD_MAX) {

        return 'Password must be between '
            . PASSWORD_MIN . ' and '
            . PASSWORD_MAX . ' characters.';
    }

    if (passwordStrength($password) === 'Weak') {
        return 'Password is too weak.';
    }

    return '';
}

// Validate password confirmation
function validateConfirmPassword($password, $confirm)
{
    if ($confirm === '') {
        return 'Please re-enter your password.';
    }

    if ($password !== $confirm) {
        return 'Passwords do not match.';
    }

    return '';
}

// Validate security question answers
function validateSecurityAnswer($answer)
{
    if ($answer === '') {
        return 'Security answer is required.';
    }

    if (strlen($answer) < 2 || strlen($answer) > 50) {
        return 'Answer must be between 2 and 50 characters.';
    }

    if (!preg_match('/^[a-zA-Z ]+$/D', $answer)) {
        return 'Answer may contain letters and spaces only.';
    }

    if (strpos($answer, '  ') !== false) {
        return 'Double space is not allowed.';
    }

    if ($answer !== trim($answer)) {
        return 'Answer must not start or end with a space.';
    }

    return '';
}

// Allowed degree programs
function getDegreePrograms()
{
    return [
        'BS Information Technology',
        'BS Computer Science',
        'BS Information Systems',
        'BS Education',
        'BS Business Administration',
        'BS Industrial Technology',
        'Other'
    ];
}

// Validate Degree Program
function validateDegreeProgram($program)
{
    if (!in_array($program, getDegreePrograms(), true)) {
        return 'Please select a valid degree program.';
    }

    return '';
}

// Validate Year Level
function validateYearLevel($year)
{
    $allowedYears = ['1', '2', '3', '4', '5'];

    if (!in_array((string) $year, $allowedYears, true)) {
        return 'Please select a valid year level.';
    }

    return '';
}

// Validate Contact Number
function validateContactNumber($contact)
{
    if (!preg_match('/^09[0-9]{9}$/D', $contact)) {
        return 'Contact number must be 11 digits and start with 09.';
    }

    return '';
}

// Validate Section
function validateSection($section)
{
    if ($section === '') {
        return 'Section is required.';
    }

    if (!preg_match('/^[a-zA-Z0-9-]{1,20}$/D', $section)) {
        return 'Section may contain letters, numbers and hyphens only, up to 20 characters.';
    }

    return '';
}

// Validate Privacy Notice consent
function validatePrivacyConsent($consent)
{
    if ($consent !== '1') {
        return 'You must agree to the Privacy Notice to register.';
    }

    return '';
}
