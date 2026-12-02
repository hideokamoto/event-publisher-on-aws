<?php
/**
 * Credential and region resolution shared by activation and requests.
 *
 * eventbridge_resolve_credentials() returns null or:
 *   access_key_id, secret_access_key, session_token (string or null), source.
 *
 * eventbridge_resolve_region() returns:
 *   region, source (constant, override, metadata, or fallback), send.
 * send is false only when the source is fallback. A configured us-east-1 still sends.
 */

/**
 * @return array
 */
function eventbridge_default_settings()
{
    return array(
        'send_mode' => 'async',
        'event_bus_name' => 'default',
        'event_source_name' => 'wordpress',
        'aws_region_override' => '',
        'enabled_post_types' => array('post'),
        'enable_debug_logging' => false,
        'debug_log_level' => 'error',
    );
}

/**
 * @param string $name
 * @return string|false
 */
function eventbridge_get_env_var($name)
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
 * @param mixed $region
 * @return bool
 */
function eventbridge_is_valid_region($region)
{
    return is_string($region) && preg_match(EventBridgePutEvents::REGION_FORMAT_REGEX, $region) === 1;
}

/**
 * @param mixed  $value
 * @param string $default_source
 * @return array|null
 */
function eventbridge_normalize_credentials($value, $default_source)
{
    if (!is_array($value)) {
        return null;
    }

    $access_key = isset($value['access_key_id']) ? $value['access_key_id'] : '';
    $secret_key = isset($value['secret_access_key']) ? $value['secret_access_key'] : '';
    if (!is_string($access_key) || $access_key === '' || !is_string($secret_key) || $secret_key === '') {
        return null;
    }

    $session_token = null;
    if (isset($value['session_token']) && is_string($value['session_token']) && $value['session_token'] !== '') {
        $session_token = $value['session_token'];
    }

    $source = $default_source;
    if (isset($value['source']) && is_string($value['source']) && $value['source'] !== '') {
        $source = $value['source'];
    }

    return array(
        'access_key_id' => $access_key,
        'secret_access_key' => $secret_key,
        'session_token' => $session_token,
        'source' => $source,
    );
}

/**
 * Keys from AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, on 169.254.170.2 only.
 *
 * @return array|null
 */
function eventbridge_get_container_credentials()
{
    $relative = eventbridge_get_env_var('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI');
    if (!is_string($relative) || $relative === '') {
        return null;
    }

    if ($relative[0] !== '/' || strpos($relative, '..') !== false || preg_match('/[\r\n\s]/', $relative)) {
        return null;
    }

    $cache_key = 'eventbridge_container_credentials';
    $failed_key = 'eventbridge_container_credentials_failed';

    $cached = get_transient($cache_key);
    if (is_array($cached) && isset($cached['relative_uri']) && hash_equals($relative, (string) $cached['relative_uri'])) {
        $normalized = eventbridge_normalize_credentials($cached, 'container');
        if ($normalized !== null) {
            return $normalized;
        }
    }

    $failed = get_transient($failed_key);
    if (is_string($failed) && hash_equals($relative, $failed)) {
        return null;
    }

    $response = wp_remote_get('http://169.254.170.2' . $relative, array(
        'timeout' => 2,
        'redirection' => 0,
    ));

    if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
        set_transient($failed_key, $relative, 300);
        return null;
    }

    $creds = json_decode(wp_remote_retrieve_body($response), true);
    if (!is_array($creds)) {
        set_transient($failed_key, $relative, 300);
        return null;
    }

    $normalized = eventbridge_normalize_credentials(array(
        'access_key_id' => isset($creds['AccessKeyId']) ? $creds['AccessKeyId'] : '',
        'secret_access_key' => isset($creds['SecretAccessKey']) ? $creds['SecretAccessKey'] : '',
        'session_token' => isset($creds['Token']) ? $creds['Token'] : null,
        'source' => 'container',
    ), 'container');

    if ($normalized === null) {
        set_transient($failed_key, $relative, 300);
        return null;
    }

    if (empty($creds['Expiration'])) {
        return $normalized;
    }

    $expiration = strtotime((string) $creds['Expiration']);
    $remaining = ($expiration === false) ? -1 : $expiration - time();
    if ($remaining <= 0) {
        return null;
    }
    if ($remaining > 300) {
        $stored = $normalized;
        $stored['relative_uri'] = $relative;
        set_transient($cache_key, $stored, (int) min(3600, $remaining - 300));
    }

    return $normalized;
}

/**
 * spawn_cron() does not look at DISABLE_WP_CRON. ALTERNATE_WP_CRON leaves the current GET request.
 *
 * @return bool
 */
function eventbridge_should_spawn_cron()
{
    if (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) {
        return false;
    }
    if (defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON) {
        return false;
    }
    return true;
}

/**
 * Resolution order: eventbridge_credentials filter, environment, wp-config constants,
 * container credentials, EC2 instance role.
 *
 * @return array|null
 */
function eventbridge_resolve_credentials()
{
    $filtered = eventbridge_normalize_credentials(apply_filters('eventbridge_credentials', null), 'filter');
    if ($filtered !== null) {
        return $filtered;
    }

    $env_access_key = eventbridge_get_env_var('AWS_ACCESS_KEY_ID');
    $env_secret_key = eventbridge_get_env_var('AWS_SECRET_ACCESS_KEY');
    if (is_string($env_access_key) && $env_access_key !== '' && is_string($env_secret_key) && $env_secret_key !== '') {
        $env_token = eventbridge_get_env_var('AWS_SESSION_TOKEN');
        return array(
            'access_key_id' => $env_access_key,
            'secret_access_key' => $env_secret_key,
            'session_token' => is_string($env_token) && $env_token !== '' ? $env_token : null,
            'source' => 'environment',
        );
    }

    if (defined('AWS_EVENTBRIDGE_ACCESS_KEY_ID') && defined('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY')) {
        $const_access_key = constant('AWS_EVENTBRIDGE_ACCESS_KEY_ID');
        $const_secret_key = constant('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY');
        if (is_string($const_access_key) && $const_access_key !== '' && is_string($const_secret_key) && $const_secret_key !== '') {
            $session_token = null;
            if (defined('AWS_EVENTBRIDGE_SESSION_TOKEN')) {
                $const_token = constant('AWS_EVENTBRIDGE_SESSION_TOKEN');
                if (is_string($const_token) && trim($const_token) !== '') {
                    $session_token = $const_token;
                }
            }
            return array(
                'access_key_id' => $const_access_key,
                'secret_access_key' => $const_secret_key,
                'session_token' => $session_token,
                'source' => 'constants',
            );
        }
    }

    $container = eventbridge_get_container_credentials();
    if ($container !== null) {
        return $container;
    }

    $instance = eventbridge_get_instance_role_credentials(true);
    if ($instance === null) {
        return null;
    }

    return array(
        'access_key_id' => $instance['AccessKeyId'],
        'secret_access_key' => $instance['SecretAccessKey'],
        'session_token' => isset($instance['Token']) ? $instance['Token'] : null,
        'source' => 'instance_role',
    );
}

/**
 * A non-empty valid constant or override wins before IMDS.
 * The override argument is the saved option, not the constant.
 *
 * @param string $region_override
 * @return array{region: string, source: string, send: bool}
 */
function eventbridge_resolve_region($region_override)
{
    if (defined('EVENT_BRIDGE_REGION')) {
        $constant_region = constant('EVENT_BRIDGE_REGION');
        if (eventbridge_is_valid_region($constant_region)) {
            return array(
                'region' => $constant_region,
                'source' => 'constant',
                'send' => true,
            );
        }
        if (is_string($constant_region) && trim($constant_region) !== '') {
            error_log(sprintf(
                '[EventBridge] EVENT_BRIDGE_REGION constant has invalid format: %s',
                $constant_region
            ));
        }
    }

    if (trim($region_override) !== '') {
        if (eventbridge_is_valid_region($region_override)) {
            return array(
                'region' => $region_override,
                'source' => 'override',
                'send' => true,
            );
        }
        error_log(sprintf(
            '[EventBridge] aws_region_override has invalid format: %s',
            $region_override
        ));
    }

    $cached = get_transient('eventbridge_cached_region');
    if (is_array($cached) && isset($cached['region']) && eventbridge_is_valid_region($cached['region'])) {
        $source = (isset($cached['source']) && is_string($cached['source']) && $cached['source'] !== '')
            ? $cached['source']
            : 'metadata';
        if (substr($source, -7) === '_cached') {
            $source = substr($source, 0, -7);
        }
        return array(
            'region' => $cached['region'],
            'source' => $source,
            'send' => true,
        );
    }

    if (eventbridge_should_try_imds()) {
        $identity = eventbridge_get_instance_identity_imdsv2(true);
        if (isset($identity['region']) && eventbridge_is_valid_region($identity['region'])) {
            $region_data = array(
                'region' => $identity['region'],
                'source' => 'metadata',
            );
            set_transient('eventbridge_cached_region', $region_data, 86400);
            return array(
                'region' => $region_data['region'],
                'source' => 'metadata',
                'send' => true,
            );
        }
    }

    if (!eventbridge_should_try_imds()) {
        error_log('[EventBridge] IMDS disabled by eventbridge_should_try_imds filter: not sending (no region configured)');
    } else {
        error_log('[EventBridge] IMDS detection failed: not sending (no region configured)');
    }

    return array(
        'region' => 'us-east-1',
        'source' => 'fallback',
        'send' => false,
    );
}
