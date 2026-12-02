<?php
/**
 * IMDSv2 helpers shared by activation and the plugin runtime.
 */

const EVENTBRIDGE_IMDS_BASE_URL = 'http://169.254.169.254';
const EVENTBRIDGE_IMDS_TIMEOUT = 2;
const EVENTBRIDGE_IMDS_TOKEN_TTL = '21600';
const EVENTBRIDGE_IMDS_TOKEN_CACHE = 21000;
const EVENTBRIDGE_IMDS_IDENTITY_CACHE = 3600;
const EVENTBRIDGE_IMDS_FAILURE_CACHE = 300;

const EVENTBRIDGE_TRANSIENT_IMDS_TOKEN = 'eventbridge_imds_token';
const EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY = 'eventbridge_imds_identity';
const EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS = 'eventbridge_imds_credentials';
const EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED = 'eventbridge_imds_failed';
const EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED = 'eventbridge_imds_credentials_failed';
const EVENTBRIDGE_TRANSIENT_CACHED_REGION = 'eventbridge_cached_region';
const EVENTBRIDGE_TRANSIENT_NOTICE_DISMISSED = 'eventbridge_notice_dismissed';

/**
 * Transient keys uninstall must delete, including cached instance-role secrets.
 *
 * @return string[]
 */
function eventbridge_uninstall_transient_keys()
{
    return array(
        EVENTBRIDGE_TRANSIENT_NOTICE_DISMISSED,
        EVENTBRIDGE_TRANSIENT_IMDS_TOKEN,
        EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY,
        EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS,
        EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED,
        EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED,
        EVENTBRIDGE_TRANSIENT_CACHED_REGION,
    );
}

/**
 * Read an environment variable from getenv(), $_ENV, or $_SERVER.
 *
 * @param string $name Variable name.
 * @return string|false
 */
function eventbridge_env_var($name)
{
    $value = getenv($name);
    if ($value !== false && $value !== '') {
        return $value;
    }

    if (isset($_ENV[$name]) && $_ENV[$name] !== '') {
        return sanitize_text_field(wp_unslash((string) $_ENV[$name]));
    }

    if (isset($_SERVER[$name]) && $_SERVER[$name] !== '') {
        return sanitize_text_field(wp_unslash((string) $_SERVER[$name]));
    }

    return false;
}

/**
 * Whether this request may call IMDS.
 *
 * The filter runs when credentials or the region are resolved. Add it from a
 * must-use plugin. A theme functions.php file loads too late for the constructor.
 *
 * @return bool
 */
function eventbridge_should_try_imds()
{
    return (bool) apply_filters('eventbridge_should_try_imds', true);
}

/**
 * IMDSv2 session token.
 *
 * @param bool $use_cache Read and write the token transient.
 * @return string|null
 */
function eventbridge_get_imds_token($use_cache = true)
{
    if ($use_cache) {
        $cached = get_transient(EVENTBRIDGE_TRANSIENT_IMDS_TOKEN);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }
    }

    $response = wp_remote_request(EVENTBRIDGE_IMDS_BASE_URL . '/latest/api/token', array(
        'method' => 'PUT',
        'headers' => array('X-aws-ec2-metadata-token-ttl-seconds' => EVENTBRIDGE_IMDS_TOKEN_TTL),
        'timeout' => EVENTBRIDGE_IMDS_TIMEOUT,
    ));

    if (is_wp_error($response)) {
        error_log(sprintf('[EventBridge] IMDSv2 token retrieval failed: %s', $response->get_error_message()));
        return null;
    }

    $status = (int) wp_remote_retrieve_response_code($response);
    if ($status !== 200) {
        error_log(sprintf('[EventBridge] IMDSv2 token retrieval returned HTTP %d', $status));
        return null;
    }

    $token = wp_remote_retrieve_body($response);
    if (!is_string($token) || $token === '') {
        error_log('[EventBridge] IMDSv2 token is empty');
        return null;
    }

    if ($use_cache) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_TOKEN, $token, EVENTBRIDGE_IMDS_TOKEN_CACHE);
    }

    return $token;
}

/**
 * Instance identity document.
 *
 * Identity failures use their own transient so a credential failure cannot
 * suppress region detection, and the reverse.
 *
 * @param bool $use_cache Read and write identity transients.
 * @return array
 */
function eventbridge_get_instance_identity_imdsv2($use_cache = true)
{
    if ($use_cache) {
        $cached = get_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY);
        if ($cached !== false) {
            return is_array($cached) ? $cached : array();
        }

        if (get_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED) !== false) {
            return array();
        }
    }

    $token = eventbridge_get_imds_token($use_cache);
    if ($token === null) {
        if ($use_cache) {
            set_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        }
        return array();
    }

    $response = wp_remote_get(EVENTBRIDGE_IMDS_BASE_URL . '/latest/dynamic/instance-identity/document', array(
        'headers' => array('X-aws-ec2-metadata-token' => $token),
        'timeout' => EVENTBRIDGE_IMDS_TIMEOUT,
    ));

    if (is_wp_error($response)) {
        error_log(sprintf('[EventBridge] Instance identity retrieval failed: %s', $response->get_error_message()));
        if ($use_cache) {
            set_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        }
        return array();
    }

    $status = (int) wp_remote_retrieve_response_code($response);
    if ($status !== 200) {
        error_log(sprintf('[EventBridge] Instance identity returned HTTP %d', $status));
        if ($use_cache) {
            set_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        }
        return array();
    }

    $data = json_decode(wp_remote_retrieve_body($response), true);
    if (!is_array($data) || json_last_error() !== JSON_ERROR_NONE) {
        error_log('[EventBridge] Instance identity document has invalid JSON');
        if ($use_cache) {
            set_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        }
        return array();
    }

    if ($use_cache) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY, $data, EVENTBRIDGE_IMDS_IDENTITY_CACHE);
    }

    return $data;
}

/**
 * AWS credentials in runtime order: environment, wp-config constants, instance role.
 *
 * @return array|null Keys access_key_id, secret_access_key, optional session_token, source.
 */
function eventbridge_resolve_credentials()
{
    $env_access_key = eventbridge_env_var('AWS_ACCESS_KEY_ID');
    $env_secret_key = eventbridge_env_var('AWS_SECRET_ACCESS_KEY');
    if ($env_access_key !== false && $env_secret_key !== false) {
        $credentials = array(
            'access_key_id' => $env_access_key,
            'secret_access_key' => $env_secret_key,
            'source' => 'environment',
        );
        $session = eventbridge_env_var('AWS_SESSION_TOKEN');
        if ($session !== false) {
            $credentials['session_token'] = $session;
        }
        return $credentials;
    }

    if (defined('AWS_EVENTBRIDGE_ACCESS_KEY_ID') && defined('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY')) {
        $access_key = constant('AWS_EVENTBRIDGE_ACCESS_KEY_ID');
        $secret_key = constant('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY');
        if (is_string($access_key) && $access_key !== '' && is_string($secret_key) && $secret_key !== '') {
            $credentials = array(
                'access_key_id' => $access_key,
                'secret_access_key' => $secret_key,
                'source' => 'constants',
            );
            if (defined('AWS_EVENTBRIDGE_SESSION_TOKEN')) {
                $session = constant('AWS_EVENTBRIDGE_SESSION_TOKEN');
                if (is_string($session) && $session !== '') {
                    $credentials['session_token'] = $session;
                }
            }
            return $credentials;
        }
    }

    if (!eventbridge_should_try_imds()) {
        return null;
    }

    $instance = eventbridge_get_instance_credentials();
    if ($instance === null) {
        return null;
    }

    return array(
        'access_key_id' => $instance['AccessKeyId'],
        'secret_access_key' => $instance['SecretAccessKey'],
        'session_token' => $instance['Token'],
        'source' => 'instance_role',
    );
}

/**
 * Temporary credentials from the instance role.
 *
 * Credential failures use EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, not the
 * identity failure transient.
 *
 * @return array|null AccessKeyId, SecretAccessKey, Token, Expiration.
 */
function eventbridge_get_instance_credentials()
{
    if (!eventbridge_should_try_imds()) {
        return null;
    }

    $cached = get_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS);
    if ($cached !== false && is_array($cached)) {
        if (isset($cached['Expiration'])) {
            $expiration = strtotime((string) $cached['Expiration']);
            if ($expiration !== false && ($expiration - time()) > 300) {
                return $cached;
            }
            delete_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS);
        } else {
            return $cached;
        }
    }

    if (get_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED) !== false) {
        return null;
    }

    $token = eventbridge_get_imds_token(true);
    if ($token === null) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        return null;
    }

    $role_url = EVENTBRIDGE_IMDS_BASE_URL . '/latest/meta-data/iam/security-credentials/';
    $role_response = wp_remote_get($role_url, array(
        'headers' => array('X-aws-ec2-metadata-token' => $token),
        'timeout' => EVENTBRIDGE_IMDS_TIMEOUT,
    ));

    if (is_wp_error($role_response) || (int) wp_remote_retrieve_response_code($role_response) !== 200) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        return null;
    }

    $role_body = wp_remote_retrieve_body($role_response);
    if (!is_string($role_body)) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        return null;
    }

    $role_name = rtrim($role_body, "\r\n");
    if (!eventbridge_is_valid_imds_iam_role_name($role_name)) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        return null;
    }

    $creds_response = wp_remote_get($role_url . $role_name, array(
        'headers' => array('X-aws-ec2-metadata-token' => $token),
        'timeout' => EVENTBRIDGE_IMDS_TIMEOUT,
    ));

    if (is_wp_error($creds_response) || (int) wp_remote_retrieve_response_code($creds_response) !== 200) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        return null;
    }

    $creds = json_decode(wp_remote_retrieve_body($creds_response), true);
    if (!is_array($creds) || empty($creds['AccessKeyId']) || empty($creds['SecretAccessKey']) || !isset($creds['Token'])) {
        set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED, true, EVENTBRIDGE_IMDS_FAILURE_CACHE);
        return null;
    }

    $credentials = array(
        'AccessKeyId' => $creds['AccessKeyId'],
        'SecretAccessKey' => $creds['SecretAccessKey'],
        'Token' => $creds['Token'],
        'Expiration' => isset($creds['Expiration']) ? $creds['Expiration'] : null,
    );

    $cache_duration = EVENTBRIDGE_IMDS_IDENTITY_CACHE;
    if (!empty($creds['Expiration'])) {
        $expiration = strtotime((string) $creds['Expiration']);
        if ($expiration !== false) {
            $time_until_expiry = $expiration - time() - 300;
            if ($time_until_expiry > 0) {
                $cache_duration = min($cache_duration, $time_until_expiry);
            }
        }
    }

    set_transient(EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS, $credentials, $cache_duration);
    return $credentials;
}

/**
 * IAM role name safe to append to the IMDS credential URL.
 *
 * @param string $role_name Role name after trimming one trailing newline.
 * @return bool
 */
function eventbridge_is_valid_imds_iam_role_name($role_name)
{
    return preg_match('/^[A-Za-z0-9+=,.@_-]{1,64}$/', $role_name) === 1;
}
