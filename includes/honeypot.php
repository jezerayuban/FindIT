<?php

function validateHoneypot($postData)
{
    if (!is_array($postData)) {
        return false;
    }

    if (!array_key_exists('website', $postData)) {
        return false;
    }

    if (!is_string($postData['website'])) {
        return false;
    }

    return $postData['website'] === '';
}