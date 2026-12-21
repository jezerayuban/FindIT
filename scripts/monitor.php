<?php

if (PHP_SAPI !== 'cli') {

    http_response_code(404);
    exit('Page Not Found.');
}

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../config/settings.php';

date_default_timezone_set('Asia/Manila');

function monitorRows(
    $conn,
    $sql,
    $types = '',
    $params = []
) {

    $stmt = $conn->prepare($sql);

    if ($types !== '') {
        $stmt->bind_param($types, ...$params);
    }

    $stmt->execute();

    $result =
        $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

    $stmt->close();

    return $result;
}

function addSecurityFlag(
    $conn,
    $type,
    $severity,
    $username,
    $ip,
    $description
) {

    $today = date('Y-m-d 00:00:00');

    $stmt = $conn->prepare(
        "SELECT flag_id
         FROM security_flags
         WHERE flag_type = ?
         AND username <=> ?
         AND ip_address <=> ?
         AND created_at >= ?
         LIMIT 1"
    );

    $stmt->bind_param(
        'ssss',
        $type,
        $username,
        $ip,
        $today
    );

    $stmt->execute();

    $existing =
        $stmt->get_result()->fetch_assoc();

    $stmt->close();

    if ($existing) {
        return false;
    }

    $stmt = $conn->prepare(
        "INSERT INTO security_flags (
            flag_type,
            severity,
            username,
            ip_address,
            description,
            created_at
        ) VALUES (?, ?, ?, ?, ?, NOW())"
    );

    $stmt->bind_param(
        'sssss',
        $type,
        $severity,
        $username,
        $ip,
        $description
    );

    $stmt->execute();
    $stmt->close();

    return true;
}

$hasLock = false;
$exitCode = 0;

try {

    $lockName = 'findit_security_monitor';

    $lock = monitorRows(
        $conn,
        "SELECT GET_LOCK(?, 5) AS acquired",
        's',
        [$lockName]
    );

    $hasLock = (int) $lock[0]['acquired'] === 1;

    if (!$hasLock) {

        throw new RuntimeException(
            'Monitoring already running.'
        );
    }

    $since = date(
        'Y-m-d H:i:s',
        time() - 86400
    );

    $total = monitorRows(
        $conn,
        "SELECT COUNT(*) AS total
         FROM activity_log
         WHERE created_at >= ?",
        's',
        [$since]
    );

    echo "\n";
    echo "=============================================\n";
    echo "       FINDIT SECURITY MONITORING REPORT\n";
    echo "=============================================\n";
    echo "Generated: " . date('Y-m-d H:i:s') . " PHT\n";
    echo "Scanned: " . $total[0]['total']
        . " events (last 24 hours)\n\n";

    $findings = [];

    // Pattern 1: IP exceeds the seeded threshold.

    $ips = monitorRows(
        $conn,
        "SELECT ip_address,
                COUNT(*) AS failures,
                COUNT(DISTINCT username) AS accounts
         FROM activity_log
         WHERE LOWER(event_type) = 'login_failed'
         AND created_at >= ?
         GROUP BY ip_address
         HAVING COUNT(*) >= ?",
        'si',
        [$since, IP_BLOCK_THRESHOLD]
    );

    foreach ($ips as $row) {

        $findings[] = [
            'IP over threshold',
            'high',
            null,
            $row['ip_address'],
            $row['failures']
                . " failed attempts from "
                . $row['ip_address']
                . ", targeting "
                . $row['accounts']
                . " username(s)."
        ];
    }

    // Pattern 2: One account targeted from 3 or more IPs.

    $accounts = monitorRows(
        $conn,
        "SELECT username,
                COUNT(DISTINCT ip_address) AS sources,
                COUNT(*) AS failures
         FROM activity_log
         WHERE LOWER(event_type) = 'login_failed'
         AND created_at >= ?
         AND username IS NOT NULL
         AND username <> ''
         GROUP BY username
         HAVING COUNT(DISTINCT ip_address) >= 3",
        's',
        [$since]
    );

    foreach ($accounts as $row) {

        $findings[] = [
            'Account targeted',
            'medium',
            $row['username'],
            null,
            $row['username']
                . " targeted from "
                . $row['sources']
                . " different IP addresses."
        ];
    }

    // Pattern 3: Five OTP failures in any 10-minute window.

    $otpRows = monitorRows(
        $conn,
        "SELECT username, created_at
         FROM activity_log
         WHERE LOWER(event_type) IN (
             'otp_failed',
             'login_otp_failed',
             'registration_otp_failed'
         )
         AND created_at >= ?
         AND username IS NOT NULL
         AND username <> ''
         ORDER BY username, created_at",
        's',
        [$since]
    );

    $otpGroups = [];

    foreach ($otpRows as $row) {

        $otpGroups[$row['username']][] =
            strtotime($row['created_at']);
    }

    foreach ($otpGroups as $username => $times) {

        $left = 0;
        $maximum = 0;

        foreach ($times as $right => $timestamp) {

            while (
                $timestamp - $times[$left] > 600
            ) {
                $left++;
            }

            $maximum = max(
                $maximum,
                $right - $left + 1
            );
        }

        if ($maximum >= 5) {

            $findings[] = [
                'OTP guessing',
                'medium',
                $username,
                null,
                $username
                    . " recorded "
                    . $maximum
                    . " OTP failures within 10 minutes."
            ];
        }
    }

    // Pattern 4: Successful login from midnight to 5 AM.

    $offHours = monitorRows(
        $conn,
        "SELECT username,
                COUNT(*) AS total
         FROM activity_log
         WHERE LOWER(event_type) = 'login_success'
         AND created_at >= ?
         AND HOUR(created_at) < 5
         AND username IS NOT NULL
         GROUP BY username",
        's',
        [$since]
    );

    foreach ($offHours as $row) {

        $findings[] = [
            'Off-hours log-in',
            'low',
            $row['username'],
            null,
            $row['username']
                . " recorded "
                . $row['total']
                . " successful off-hours login(s)."
        ];
    }

    $newFlags = 0;
    $existingFlags = 0;

    foreach ($findings as $finding) {

        [
            $type,
            $severity,
            $username,
            $ip,
            $description
        ] = $finding;

        $safeDescription = preg_replace(
            '/[\x00-\x1F\x7F]/',
            '',
            $description
        );

        echo "["
            . strtoupper($severity)
            . "] "
            . $type
            . " - "
            . $safeDescription
            . "\n";

        if (addSecurityFlag(
            $conn,
            $type,
            $severity,
            $username,
            $ip,
            $description
        )) {

            $newFlags++;

        } else {

            $existingFlags++;
        }
    }

    if (!$findings) {
        echo "No suspicious patterns detected.\n";
    }

    echo "\n---------------------------------------------\n";

    echo "New flags written: $newFlags\n";
    echo "Already flagged today: $existingFlags\n";

    echo "Monitoring completed successfully.\n";
    echo "=============================================\n";

} catch (Throwable $e) {

    error_log(
        'FindIt monitoring error: ' . $e->getCode()
    );

    echo "Monitoring failed. Check the private error log.\n";

    $exitCode = 1;

} finally {

    if ($hasLock) {

        monitorRows(
            $conn,
            "SELECT RELEASE_LOCK(?)",
            's',
            [$lockName]
        );
    }
}

exit($exitCode);
