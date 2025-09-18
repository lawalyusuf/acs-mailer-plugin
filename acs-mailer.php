<?php

/**
 * Plugin Name: ACS Mailer
 * Plugin URI: https://github.com/your-username/acs-mailer-plugin
 * Description: Overrides wp_mail() to send mail via Azure Communication Services Email API.
 * Author: Lawal Yusuf
 * Version: 1.0.0
 * License: MIT
 */

// Safety check
if (!defined('ABSPATH')) exit;

// Ensure constants are defined in wp-config.php
if (!defined('ACS_ENDPOINT') || !defined('ACS_ACCESS_KEY') || !defined('ACS_SENDER')) {
    error_log('ACS Mailer: missing constants in wp-config.php');
    return;
}

// --- Helper functions ---

function acs_compute_content_hash(string $body): string
{
    return base64_encode(hash('sha256', $body, true));
}

function acs_compute_signature(string $stringToSign, string $accessKeyBase64): string
{
    $decodedKey = base64_decode($accessKeyBase64);
    return base64_encode(hash_hmac('sha256', $stringToSign, $decodedKey, true));
}

function acs_send_email(array $toAddresses, string $subject, string $htmlBody, string $plainBody = ''): array
{
    $endpoint = rtrim(ACS_ENDPOINT, '/');
    $urlPathAndQuery = '/emails:send?api-version=' . ACS_API_VERSION;
    $url = $endpoint . $urlPathAndQuery;

    $payload = [
        'senderAddress' => ACS_SENDER,
        'content' => [
            'subject' => $subject,
            'html' => $htmlBody,
            'plainText' => $plainBody
        ],
        'recipients' => [
            'to' => array_map(fn($addr) => ['address' => $addr], $toAddresses)
        ]
    ];
    $body = json_encode($payload, JSON_UNESCAPED_SLASHES);

    $xMsDate = gmdate('D, d M Y H:i:s') . ' GMT';
    $host = parse_url($endpoint, PHP_URL_HOST);
    $contentHash = acs_compute_content_hash($body);
    $stringToSign = "POST\n{$urlPathAndQuery}\n{$xMsDate};{$host};{$contentHash}";
    $signature = acs_compute_signature($stringToSign, ACS_ACCESS_KEY);
    $authorization = "HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature={$signature}";

    $headers = [
        "Content-Type: application/json",
        "x-ms-date: {$xMsDate}",
        "x-ms-content-sha256: {$contentHash}",
        "Authorization: {$authorization}",
        "Host: {$host}"
    ];

    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);

    $resp = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlErr = curl_error($ch);
    curl_close($ch);

    return ['http_code' => $httpCode, 'response' => $resp, 'curl_error' => $curlErr];
}

// --- Hook into wp_mail() ---
add_filter('pre_wp_mail', function ($return, $atts) {
    // $atts has: to, subject, message, headers, attachments
    $to = is_array($atts['to']) ? $atts['to'] : explode(',', $atts['to']);
    $subject = $atts['subject'] ?? '(no subject)';
    $htmlBody = $atts['message'];
    $plainBody = wp_strip_all_tags($atts['message']);

    $result = acs_send_email($to, $subject, $htmlBody, $plainBody);

    if ($result['http_code'] === 202) {
        return true; // tell WP mail sent successfully
    } else {
        error_log('ACS mail send failed: ' . print_r($result, true));
        return false; // WP will log/send error
    }
}, 10, 2);
