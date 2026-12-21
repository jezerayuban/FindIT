<?php

require_once __DIR__ . '/security.php';

function destroySecureSession()
{
    startSecureSession();

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();

        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    session_destroy();
}

function requireAuthenticatedSession($updateActivity = true)
{
    startSecureSession();

    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');

    if (empty($_SESSION['user_id'])) {
        header('Location: /FindIt/login_form.php');
        exit;
    }

    // Initialize only once per authenticated session.
    if (!isset($_SESSION['session_expires_at'])) {
        $_SESSION['session_expires_at'] = microtime(true) + SESSION_TIMEOUT;
    }

    // Never extend the deadline during navigation.
    if (microtime(true) >= $_SESSION['session_expires_at']) {

        destroySecureSession();

        header('Location: /FindIt/login_form.php?timeout=1');
        exit;
    }
}

function getSessionRemainingMilliseconds()
{
    startSecureSession();

    if (
        empty($_SESSION['user_id']) ||
        !isset($_SESSION['session_expires_at'])
    ) {
        return 0;
    }

    return max(
        0,
        (int) ceil(($_SESSION['session_expires_at'] - microtime(true)) * 1000)
    );
}

function getSessionRemainingSeconds()
{
    return (int) ceil(getSessionRemainingMilliseconds() / 1000);
}

function requireAdminSession()
{
    requireAuthenticatedSession(false);

    if (($_SESSION['role'] ?? '') !== 'admin') {
        http_response_code(403);
        exit('Access denied.');
    }
}