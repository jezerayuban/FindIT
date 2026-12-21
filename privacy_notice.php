<?php

require_once __DIR__ . '/config/settings.php';

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Privacy Notice | FindIt</title>

    <link rel="stylesheet" href="style.css">

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            background: #09271e;
            color: #f1f5f2;
            font-family: Arial, sans-serif;
            margin: 0;
            display: block;
        }

        .privacy-container {
            width: min(850px, 92%);
            margin: 40px auto;
        }

        .privacy-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 30px;
        }

        .privacy-brand h1 {
            color: #e4c56c;
            margin: 0;
            font-size: 32px;
        }

        .privacy-brand p {
            color: #b3c8bb;
            margin-top: 5px;
            font-size: 13px;
        }

        .privacy-header a {
            color: #e4c56c;
            text-decoration: none;
        }

        .privacy-card {
            background: #10362a;
            border: 1px solid #476c56;
            border-radius: 24px;
            padding: 35px;
            line-height: 1.8;
        }

        .privacy-card h1 {
            color: #e4c56c;
            font-size: 30px;
            margin-top: 0;
        }

        .privacy-card h2 {
            color: #e4c56c;
            font-size: 19px;
            margin-top: 30px;
            margin-bottom: 10px;
        }

        .privacy-card p,
        .privacy-card li {
            color: #d7e5dc;
            font-size: 14px;
        }

        .privacy-card ul {
            padding-left: 22px;
        }

        .privacy-card li {
            margin-bottom: 8px;
        }

        .privacy-highlight {
            background: #183f30;
            border-left: 4px solid #d5b65d;
            padding: 15px 20px;
            border-radius: 8px;
            margin: 20px 0;
        }

        .privacy-button {
            display: inline-block;
            padding: 12px 24px;
            background: #d5b65d;
            color: #09271e;
            border-radius: 9px;
            text-decoration: none;
            font-weight: bold;
            margin-top: 20px;
        }

        .privacy-button:hover {
            background: #e4c56c;
        }

        .privacy-footer {
            text-align: center;
            color: #a5b5aa;
            font-size: 12px;
            padding: 25px 0;
        }

        @media (max-width: 600px) {

            .privacy-card {
                padding: 20px;
            }

            .privacy-card h1 {
                font-size: 24px;
            }

        }

    </style>

</head>

<body>

<main class="privacy-container">

    <header class="privacy-header">

        <div class="privacy-brand">

            <h1>FindIt</h1>

            <p>Campus Lost &amp; Found</p>

        </div>

        <nav>
            <a href="login.html">Log-in</a>
        </nav>

    </header>

    <article class="privacy-card">

        <h1>Privacy Notice</h1>

        <div class="privacy-highlight">

            <strong>Data Privacy Act of 2012</strong>

            <p>
                FindIt recognizes the importance of protecting
                personal information in accordance with
                Republic Act No. 10173, also known as the
                Data Privacy Act of 2012.
            </p>

        </div>

        <h2>1. Information We Collect</h2>

        <p>
            FindIt collects the following information during
            account registration and system usage:
        </p>

        <ul>

            <li>
                ID Number and complete name.
            </li>

            <li>
                Birthdate and calculated age.
            </li>

            <li>
                Residential address, including ZIP Code.
            </li>

            <li>
                Email address and username.
            </li>

            <li>
                Degree program, year level and section.
            </li>

            <li>
                Contact number.
            </li>

            <li>
                Password and security question answers,
                which will be stored as secure hashes.
            </li>

            <li>
                Lost and found item reports,
                descriptions, locations and uploaded images.
            </li>

            <li>
                Security activity information, including
                IP address, browser information and
                authentication timestamps.
            </li>

            <li>
                Date and time of privacy consent.
            </li>

        </ul>

        <h2>2. Purpose of Data Collection</h2>

        <p>
            The collected information is used for the
            following purposes:
        </p>

        <ul>

            <li>
                Creating and managing user accounts.
            </li>

            <li>
                Identifying registered campus users.
            </li>

            <li>
                Confirming eligibility based on age.
            </li>

            <li>
                Managing lost and found item reports.
            </li>

            <li>
                Facilitating appropriate communication
                regarding lost and found items.
            </li>

            <li>
                Sending email verification codes
                and security alerts.
            </li>

            <li>
                Supporting secure password recovery.
            </li>

            <li>
                Detecting unauthorized access and
                suspicious security activities.
            </li>

            <li>
                Meeting the academic requirements
                of the secure registration project.
            </li>

        </ul>

        <h2>3. Data Protection</h2>

        <p>
            FindIt is designed to protect personal
            information through security measures including:
        </p>

        <ul>

            <li>Password and security answer hashing.</li>

            <li>AES-256 encryption of contact numbers.</li>

            <li>Email-based one-time password verification.</li>

            <li>Secure session management.</li>

            <li>Prepared database statements.</li>

            <li>Protection against unauthorized requests.</li>

            <li>Login attempt restrictions and IP blocking.</li>

            <li>Restricted administrative access.</li>

            <li>Security activity monitoring.</li>

        </ul>

        <h2>4. Data Sharing and Access</h2>

        <p>
            Account information is intended to be accessible
            only to the user and authorized system personnel
            when necessary for system operations.
        </p>

        <p>
            Lost and found item information may be displayed
            to registered users to help identify and recover
            missing belongings.
        </p>

        <p>
            Users should avoid including passwords, private
            contact details or other unnecessary personal
            information in publicly visible item reports.
        </p>

        <h2>5. Data Retention</h2>

        <p>
            For this academic prototype, test account
            information and associated records are intended
            to be retained until 30 days after the final
            project evaluation, unless a longer period is
            required by an applicable academic or legal
            obligation.
        </p>

        <p>
            After the retention period, the system
            administrator is responsible for securely
            deleting unnecessary records and associated
            backups.
        </p>

        <h2>6. Your Privacy Rights</h2>

        <p>
            Subject to applicable laws, users may request
            access to their personal information, correction
            of inaccurate information, or deletion of
            information when appropriate.
        </p>

        <p>
            Users may also raise concerns regarding the
            collection, use and protection of their
            personal information.
        </p>

        <h2>7. Contact Information</h2>

        <p>
            For privacy-related questions or requests,
            contact the FindIt system administrator
            through the designated project contact.
        </p>

        <p>
            <strong>Contact email:</strong>
            [Insert your designated FindIt project email]
        </p>

        <h2>8. User Consent</h2>

        <p>
            Users are required to read this Privacy Notice
            and provide consent before completing
            account registration.
        </p>

        <p>
            The system will record the date and time
            when consent is provided.
        </p>

        <a href="register_form.php"
           class="privacy-button">

            Back to Registration

        </a>

    </article>

    <footer class="privacy-footer">

        &copy; <?= date('Y') ?>
        FindIt — Campus Lost &amp; Found.
        All rights reserved.

    </footer>

</main>

</body>

</html>