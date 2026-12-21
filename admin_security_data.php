<?php

require_once __DIR__ . '/includes/admin_guard.php';

requireMonitoringAdmin($conn, true);

header('Content-Type: application/json; charset=utf-8');

function queryRows($conn, $sql, $types = '', $params = [])
{
    $stmt = $conn->prepare($sql);

    if ($types !== '') {
        $stmt->bind_param($types, ...$params);
    }

    $stmt->execute();

    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

    $stmt->close();

    return $rows;
}

function queryCount($conn, $sql, $types = '', $params = [])
{
    $rows = queryRows(
        $conn,
        $sql,
        $types,
        $params
    );

    return (int) ($rows[0]['total'] ?? 0);
}

function filterValue($name)
{
    $value = $_GET[$name] ?? '';

    return is_string($value)
        ? trim(substr($value, 0, 100))
        : '';
}

function validFilterDate($value)
{
    $date = DateTime::createFromFormat('!Y-m-d', $value);

    return $date &&
        $date->format('Y-m-d') === $value;
}

try {

    $today = date('Y-m-d 00:00:00');
    $since = date('Y-m-d H:i:s', time() - 86400);

    $eventGroups = [
        'successful_logins' => [
            'login_success'
        ],
        'failed_logins' => [
            'login_failed'
        ],
        'otps_sent' => [
            'otp_sent',
            'login_otp_sent',
            'login_otp_resend',
            'registration_pending',
            'registration_otp_resend'
        ],
        'otps_failed' => [
            'otp_failed',
            'login_otp_failed',
            'registration_otp_failed'
        ],
        'alerts_sent' => [
            'alert_email_sent',
            'security_alert_sent'
        ]
    ];

    $summary = [];

    foreach ($eventGroups as $key => $events) {

        $placeholders = implode(
            ',',
            array_fill(0, count($events), '?')
        );

        $params = array_merge([$today], $events);

        $summary[$key] = queryCount(
            $conn,
            "SELECT COUNT(*) AS total
             FROM activity_log
             WHERE created_at >= ?
             AND LOWER(event_type) IN ($placeholders)",
            str_repeat('s', count($params)),
            $params
        );
    }

    $summary['locked_accounts'] = queryCount(
        $conn,
        "SELECT COUNT(*) AS total
         FROM login_attempts
         WHERE username IS NOT NULL
         AND locked_until > NOW()"
    );

    $summary['blocked_ips'] = queryCount(
        $conn,
        "SELECT COUNT(*) AS total
         FROM ip_blocks
         WHERE blocked_until > NOW()"
    );

    $hourly = queryRows(
        $conn,
        "SELECT
            DATE_FORMAT(created_at, '%Y-%m-%d %H:00:00') AS hour,
            COUNT(*) AS total
         FROM activity_log
         WHERE LOWER(event_type) = 'login_failed'
         AND created_at >= ?
         GROUP BY hour
         ORDER BY hour",
        's',
        [$since]
    );

    $hourMap = [];

    foreach ($hourly as $row) {
        $hourMap[$row['hour']] = (int) $row['total'];
    }

    $chart = [];

    for ($i = 23; $i >= 0; $i--) {

        $hour = date(
            'Y-m-d H:00:00',
            time() - ($i * 3600)
        );

        $chart[] = [
            'label' => date('H:i', strtotime($hour)),
            'total' => $hourMap[$hour] ?? 0
        ];
    }

    $topIps = queryRows(
        $conn,
        "SELECT
            a.ip_address,
            COUNT(*) AS failures,
            CASE
                WHEN MAX(b.blocked_until) > NOW()
                THEN 1 ELSE 0
            END AS blocked
         FROM activity_log a
         LEFT JOIN ip_blocks b
            ON a.ip_address = b.ip_address
         WHERE LOWER(a.event_type) = 'login_failed'
         AND a.created_at >= ?
         GROUP BY a.ip_address
         ORDER BY failures DESC
         LIMIT 5",
        's',
        [$since]
    );

    $flags = queryRows(
        $conn,
        "SELECT
            flag_type,
            severity,
            username,
            ip_address,
            description,
            created_at
         FROM security_flags
         ORDER BY flag_id DESC
         LIMIT 50"
    );

    $from = filterValue('from');
    $to = filterValue('to');
    $event = filterValue('event');
    $username = filterValue('username');
    $ip = filterValue('ip');

    $where = [];
    $types = '';
    $params = [];

    if (validFilterDate($from)) {

        $where[] = 'created_at >= ?';
        $types .= 's';
        $params[] = $from . ' 00:00:00';
    }

    if (validFilterDate($to)) {

        $where[] = 'created_at <= ?';
        $types .= 's';
        $params[] = $to . ' 23:59:59';
    }

    if ($event !== '') {

        $where[] = 'event_type = ?';
        $types .= 's';
        $params[] = $event;
    }

    if ($username !== '') {

        $where[] = 'username LIKE ?';
        $types .= 's';
        $params[] = '%' . $username . '%';
    }

    if ($ip !== '') {

        $where[] = 'ip_address = ?';
        $types .= 's';
        $params[] = $ip;
    }

    $sql =
        "SELECT log_id, user_id, username,
                event_type, ip_address, user_agent,
                details, created_at
         FROM activity_log";

    if ($where) {

        $sql .= ' WHERE ' . implode(' AND ', $where);
    }

    $sql .= ' ORDER BY log_id DESC LIMIT 50';

    $events = queryRows(
        $conn,
        $sql,
        $types,
        $params
    );

    $eventTypes = queryRows(
        $conn,
        "SELECT DISTINCT event_type
         FROM activity_log
         ORDER BY event_type"
    );

    echo json_encode([
        'success' => true,
        'summary' => $summary,
        'chart' => $chart,
        'top_ips' => $topIps,
        'flags' => $flags,
        'events' => $events,
        'event_types' => $eventTypes,
        'updated_at' => date('Y-m-d H:i:s')
    ], JSON_INVALID_UTF8_SUBSTITUTE);

} catch (Throwable $e) {

    error_log(
        'FindIt monitoring data error: '
        . $e->getCode()
    );

    http_response_code(500);

    echo json_encode([
        'success' => false,
        'message' => 'Unable to load monitoring data.'
    ]);
}
