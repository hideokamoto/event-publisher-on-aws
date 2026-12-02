<?php
/**
 * IMDSv2 and instance-role helpers.
 *
 * Identity failures and credential failures use different transients so one
 * lookup cannot block the other.
 */

/**
 * Attach from a must-use plugin. Credentials and region are resolved as the plugin loads.
 *
 * @return bool
 */
function eventbridge_should_try_imds()
{
    return (bool) apply_filters('eventbridge_should_try_imds', true);
}

/**
 * @param bool $use_cache Cache a successful token for 5h50m.
 * @return string|null
 */
function eventbridge_get_imds_token($use_cache = true)
{
    $cache_key = 'eventbridge_imds_token';

    if ($use_cache) {
        $cached = get_transient($cache_key);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }
    }

    $token_response = wp_remote_request('http://169.254.169.254/latest/api/token', array(
        'method' => 'PUT',
        'headers' => array('X-aws-ec2-metadata-token-ttl-seconds' => '21600'),
        'timeout' => 2,
    ));

    if (is_wp_error($token_response) || wp_remote_retrieve_response_code($token_response) !== 200) {
        return null;
    }

    $token = wp_remote_retrieve_body($token_response);
    if (!is_string($token) || $token === '') {
        return null;
    }

    if ($use_cache) {
        set_transient($cache_key, $token, 21000);
    }

    return $token;
}

/**
 * One GET with the IMDSv2 token. A 401 drops the cached token and retries once.
 *
 * @param string $url
 * @param string $token
 * @return array|\WP_Error
 */
function eventbridge_imds_get($url, &$token)
{
    $args = array(
        'timeout' => 2,
        'headers' => array('X-aws-ec2-metadata-token' => $token),
    );
    $response = wp_remote_get($url, $args);
    $code = is_wp_error($response) ? 0 : (int) wp_remote_retrieve_response_code($response);
    if ($code !== 401) {
        return $response;
    }

    delete_transient('eventbridge_imds_token');
    $fresh = eventbridge_get_imds_token(false);
    if (!is_string($fresh) || $fresh === '' || $fresh === $token) {
        return $response;
    }

    $token = $fresh;
    $args['headers']['X-aws-ec2-metadata-token'] = $token;
    return wp_remote_get($url, $args);
}

/**
 * @param bool $use_cache Whether to use transient caching.
 * @return array Instance identity document, or an empty array on failure.
 */
function eventbridge_get_instance_identity_imdsv2($use_cache = true)
{
    $cache_key = 'eventbridge_imds_identity';
    $failed_cache_key = 'eventbridge_imds_identity_failed';

    if ($use_cache) {
        $cached = get_transient($cache_key);
        if ($cached !== false) {
            return $cached;
        }

        if (get_transient($failed_cache_key) !== false) {
            return array();
        }
    }

    $token = eventbridge_get_imds_token($use_cache);
    if ($token === null) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return array();
    }

    $response = eventbridge_imds_get('http://169.254.169.254/latest/dynamic/instance-identity/document', $token);

    if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return array();
    }

    $body = wp_remote_retrieve_body($response);
    $data = json_decode($body, true);

    if (!is_array($data) || json_last_error() !== JSON_ERROR_NONE) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return array();
    }

    if ($use_cache) {
        set_transient($cache_key, $data, 3600);
    }

    return $data;
}

/**
 * IAM role name as accepted by the security-credentials path.
 *
 * @param mixed $role_name
 * @return bool
 */
function eventbridge_is_valid_iam_role_name($role_name)
{
    if (!is_string($role_name) || $role_name === '') {
        return false;
    }

    return preg_match('/^[A-Za-z0-9+=,.@_-]{1,64}$/', $role_name) === 1;
}

/**
 * EC2 instance-role credentials.
 *
 * The returned array uses the IMDS document keys AccessKeyId, SecretAccessKey,
 * Token, and Expiration. A null return means this lookup did not produce keys.
 * The eventbridge_should_try_imds filter skips the lookup, including a warm cache.
 *
 * @param bool $use_cache
 * @return array|null
 */
function eventbridge_get_instance_role_credentials($use_cache = true)
{
    if (!eventbridge_should_try_imds()) {
        return null;
    }

    $cache_key = 'eventbridge_imds_credentials';
    $failed_cache_key = 'eventbridge_imds_credentials_failed';

    if ($use_cache) {
        $cached = get_transient($cache_key);
        if (is_array($cached)) {
            if (isset($cached['Expiration'])) {
                $expiration = strtotime((string) $cached['Expiration']);
                if ($expiration !== false && ($expiration - time()) > 300) {
                    return $cached;
                }
                delete_transient($cache_key);
            } else {
                return $cached;
            }
        }

        if (get_transient($failed_cache_key) !== false) {
            return null;
        }
    }

    $token = eventbridge_get_imds_token($use_cache);
    if ($token === null) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $role_response = eventbridge_imds_get('http://169.254.169.254/latest/meta-data/iam/security-credentials/', $token);

    if (is_wp_error($role_response) || wp_remote_retrieve_response_code($role_response) !== 200) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $role_body = wp_remote_retrieve_body($role_response);
    if (!is_string($role_body)) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $role_name = rtrim($role_body, "\r\n");
    if (preg_match('/[\r\n]/', $role_name) || !eventbridge_is_valid_iam_role_name($role_name)) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $creds_response = eventbridge_imds_get('http://169.254.169.254/latest/meta-data/iam/security-credentials/' . $role_name, $token);

    if (is_wp_error($creds_response) || wp_remote_retrieve_response_code($creds_response) !== 200) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $creds = json_decode(wp_remote_retrieve_body($creds_response), true);
    if (json_last_error() !== JSON_ERROR_NONE || !is_array($creds)
        || empty($creds['AccessKeyId']) || empty($creds['SecretAccessKey']) || !isset($creds['Token'])) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $expiration = isset($creds['Expiration']) ? strtotime((string) $creds['Expiration']) : false;
    $remaining = ($expiration === false) ? -1 : $expiration - time();
    if ($remaining <= 0) {
        if ($use_cache) {
            set_transient($failed_cache_key, true, 300);
        }
        return null;
    }

    $credentials = array(
        'AccessKeyId' => $creds['AccessKeyId'],
        'SecretAccessKey' => $creds['SecretAccessKey'],
        'Token' => $creds['Token'],
        'Expiration' => $creds['Expiration'],
    );

    if ($use_cache && $remaining > 300) {
        set_transient($cache_key, $credentials, (int) min(3600, $remaining - 300));
    }

    return $credentials;
}

/**
 * @return bool
 */
function eventbridge_check_instance_role_credentials()
{
    return eventbridge_get_instance_role_credentials(false) !== null;
}
