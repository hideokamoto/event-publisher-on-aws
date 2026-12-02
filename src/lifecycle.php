<?php
/**
 * Plugin activation callback
 * Initializes default options and validates AWS configuration
 */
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

    add_option('eventbridge_settings', eventbridge_default_settings(), '', true);

    $activation_errors = array();
    $activation_warnings = array();

    $credentials = eventbridge_resolve_credentials();
    if ($credentials === null) {
        $activation_errors[] = 'No AWS credentials available. Use one of:';
        $activation_errors[] = '1. Environment variables AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY';
        $activation_errors[] = '2. Constants AWS_EVENTBRIDGE_ACCESS_KEY_ID and AWS_EVENTBRIDGE_SECRET_ACCESS_KEY in wp-config.php';
        $activation_errors[] = '3. AWS_CONTAINER_CREDENTIALS_RELATIVE_URI';
        $activation_errors[] = '4. An EC2 instance role with events:PutEvents, or the eventbridge_credentials filter';
    }

    $settings = get_option('eventbridge_settings', eventbridge_default_settings());
    $region_override = (is_array($settings) && isset($settings['aws_region_override'])) ? $settings['aws_region_override'] : '';
    $region = eventbridge_resolve_region(is_string($region_override) ? $region_override : '');
    if ($region['source'] === 'fallback') {
        $activation_warnings[] = 'AWS region could not be detected. Events are not sent until EVENT_BRIDGE_REGION, the region override, or instance metadata provides a region.';
    } else {
        error_log(sprintf('[EventBridge] Plugin activated. Region source: %s, region: %s', $region['source'], $region['region']));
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
            '<p><strong>Option 1: Static Credentials</strong><br>' .
            'Add to wp-config.php:</p>' .
            '<pre>define(\'AWS_EVENTBRIDGE_ACCESS_KEY_ID\', \'your-access-key-id\');<br>' .
            'define(\'AWS_EVENTBRIDGE_SECRET_ACCESS_KEY\', \'your-secret-access-key\');<br>' .
            'define(\'AWS_EVENTBRIDGE_SESSION_TOKEN\', \'optional-session-token\');<br>' .
            'define(\'EVENT_BRIDGE_REGION\', \'us-east-1\');</pre>' .
            '<p>Environment variables AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, are also accepted.</p>' .
            '<p><strong>Option 2: EC2 Instance Role (Recommended)</strong><br>' .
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
