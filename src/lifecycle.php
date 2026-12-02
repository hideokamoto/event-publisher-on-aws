<?php
/**
 * Activation and deactivation callbacks.
 */

/**
 * Region accepted at activation: a valid EVENT_BRIDGE_REGION constant, else IMDS.
 *
 * @return string|null
 */
function eventbridge_activation_region()
{
    if (defined('EVENT_BRIDGE_REGION')) {
        $region = constant('EVENT_BRIDGE_REGION');
        if (is_string($region) && preg_match(EventBridgePutEvents::REGION_FORMAT_REGEX, $region) === 1) {
            return $region;
        }
    }

    $identity = eventbridge_get_instance_identity_imdsv2(false);
    if (!empty($identity['region']) && preg_match(EventBridgePutEvents::REGION_FORMAT_REGEX, $identity['region']) === 1) {
        return $identity['region'];
    }

    return null;
}

function eventbridge_post_events_activate()
{
    // Initialize metrics with default values (matching EventBridgePostEvents class structure)
    $default_metrics = array(
        'successful_events' => 0,
        'failed_events' => 0,
        'transient_failures' => 0,
        'permanent_failures' => 0
    );
    add_option('eventbridge_metrics', $default_metrics, '', false);

    // Initialize settings with default values (matching EventBridgePostEvents class structure)
    $default_settings = array(
        'event_format' => 'envelope',
        'send_mode' => 'async',
        'enabled_post_types' => array('post')
    );
    add_option('eventbridge_settings', $default_settings, '', true);

    $activation_errors = array();
    $activation_warnings = array();

    // Same order as a request: environment variables, wp-config constants, instance role.
    if (eventbridge_resolve_credentials() === null) {
        $activation_errors[] = 'No AWS credentials available. Please either:';
        $activation_errors[] = '1. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment, OR';
        $activation_errors[] = '2. Define AWS_EVENTBRIDGE_ACCESS_KEY_ID and AWS_EVENTBRIDGE_SECRET_ACCESS_KEY in wp-config.php, OR';
        $activation_errors[] = '3. Run on an EC2 instance whose IAM role can call events:PutEvents';
    }

    $region = eventbridge_activation_region();
    if ($region === null) {
        $activation_warnings[] = 'AWS region could not be detected from EC2 instance metadata and EVENT_BRIDGE_REGION is not defined. Please ensure the plugin is running on an EC2 instance or define EVENT_BRIDGE_REGION in wp-config.php.';
    } else {
        error_log(sprintf('[EventBridge] Plugin activated. Region: %s', $region));
    }

    // Store activation errors/warnings for display
    if (!empty($activation_errors)) {
        update_option('eventbridge_activation_errors', $activation_errors, false);
        // Deactivate the plugin if there are critical errors
        deactivate_plugins(plugin_basename(EVENTBRIDGE_POST_EVENTS_FILE));
        wp_die(
            '<h1>EventBridge Post Events - Activation Failed</h1>' .
            '<p><strong>The following errors prevented plugin activation:</strong></p>' .
            '<ul><li>' . implode('</li><li>', array_map('esc_html', $activation_errors)) . '</li></ul>' .
            '<h3>Configuration Options:</h3>' .
            '<p><strong>Option 1: Environment variables</strong><br>' .
            'Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for the PHP process. ' .
            'For temporary credentials also set AWS_SESSION_TOKEN.</p>' .
            '<p><strong>Option 2: Static credentials in wp-config.php</strong><br>' .
            'Add:</p>' .
            '<pre>define(\'AWS_EVENTBRIDGE_ACCESS_KEY_ID\', \'your-access-key-id\');<br>' .
            'define(\'AWS_EVENTBRIDGE_SECRET_ACCESS_KEY\', \'your-secret-access-key\');<br>' .
            'define(\'AWS_EVENTBRIDGE_SESSION_TOKEN\', \'your-session-token\'); // Only for temporary keys<br>' .
            'define(\'EVENT_BRIDGE_REGION\', \'us-east-1\'); // Optional if not on EC2</pre>' .
            '<p><strong>Option 3: EC2 Instance Role (Recommended)</strong><br>' .
            'Attach an IAM role to your EC2 instance with the following policy:</p>' .
            '<pre>{\n' .
            '  "Version": "2012-10-17",\n' .
            '  "Statement": [{\n' .
            '    "Effect": "Allow",\n' .
            '    "Action": "events:PutEvents",\n' .
            '    "Resource": "*"\n' .
            '  }]\n' .
            '}</pre>' .
            '<p><a href="' . esc_url(admin_url('plugins.php')) . '">Return to Plugins</a></p>'
        );
    }

    if (!empty($activation_warnings)) {
        update_option('eventbridge_activation_warnings', $activation_warnings, false);
    }

    // Log successful activation
    error_log('[EventBridge] Plugin activated successfully');
}

/**
 * Plugin deactivation callback
 * Clears scheduled events and transient notices, preserves metrics
 */
function eventbridge_post_events_deactivate()
{
    wp_unschedule_hook('eventbridge_async_send_event');

    // Clear transient notices
    delete_transient('eventbridge_notice_dismissed');

    // Clear activation warnings if any
    delete_option('eventbridge_activation_warnings');
    delete_option('eventbridge_activation_errors');

    // Preserve metrics and failure details for potential reactivation
    // Do NOT delete: eventbridge_metrics, eventbridge_failure_details, eventbridge_settings

    // Log deactivation
    error_log('[EventBridge] Plugin deactivated - scheduled events and transients cleared');
}
