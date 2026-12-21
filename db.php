<?php

require_once __DIR__ . '/config/settings.php';
require_once 'C:/xampp/FindIt_private/database.php';

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    $conn = mysqli_connect(
        DB_HOST,
        DB_USER,
        DB_PASS,
        DB_NAME
    );

    mysqli_set_charset($conn, 'utf8mb4');

    mysqli_query($conn, "SET time_zone = '+08:00'");

} catch (mysqli_sql_exception $e) {

    error_log($e->getMessage());

    http_response_code(500);

    exit("Database connection failed. Please try again later.");

}