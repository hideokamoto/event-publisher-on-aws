<?php
/**
 * Plugin uninstall handler
 * Removes all plugin data from WordPress database
 *
 * @package EventBridge_Post_Events
 */

// Exit if uninstall not called from WordPress
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

/**
 * Remove all plugin options
 */
function eventbridge_post_events_uninstall_remove_options()
{
    delete_option('eventbridge_metrics');
    delete_option('eventbridge_failure_details');
    delete_option('eventbridge_settings');
    delete_option('eventbridge_activation_warnings');
    delete_option('eventbridge_activation_errors');
}

/**
 * Remove all transients
 */
function eventbridge_post_events_uninstall_remove_transients()
{
    $keys = array(
        'eventbridge_notice_dismissed',
        'eventbridge_imds_token',
        'eventbridge_imds_identity',
        'eventbridge_imds_credentials',
        'eventbridge_imds_failed',
        'eventbridge_imds_identity_failed',
        'eventbridge_imds_credentials_failed',
        'eventbridge_cached_region',
        'eventbridge_container_credentials',
        'eventbridge_container_credentials_failed',
        'eventbridge_test_result',
        'eventbridge_metrics_result',
    );
    foreach ($keys as $key) {
        delete_transient($key);
    }
}

/**
 * Remove the debug log directory for the current site.
 */
function eventbridge_post_events_uninstall_remove_logs()
{
    if (!function_exists('wp_upload_dir')) {
        return;
    }
    $upload_dir = wp_upload_dir();
    if (empty($upload_dir['basedir'])) {
        return;
    }
    $log_dir = dirname($upload_dir['basedir']) . '/eventbridge-logs';
    if (!is_dir($log_dir)) {
        return;
    }
    $names = array(
        'eventbridge.log',
        '.htaccess',
        'web.config',
        'index.php',
        '.htaccess.tmp',
        'web.config.tmp',
        'index.php.tmp',
    );
    foreach ($names as $name) {
        $path = $log_dir . '/' . $name;
        if (is_file($path) && function_exists('wp_delete_file')) {
            wp_delete_file($path);
        }
    }
    rmdir($log_dir);
}

/**
 * Remove all post metadata with key _event_correlation_id
 */
function eventbridge_post_events_uninstall_remove_post_meta()
{
    global $wpdb;

    // Delete all postmeta entries with meta_key = '_event_correlation_id'
    // Using direct SQL for efficiency when dealing with potentially large datasets
    $wpdb->query(
        $wpdb->prepare(
            "DELETE FROM {$wpdb->postmeta} WHERE meta_key = %s",
            '_event_correlation_id'
        )
    );
}

/**
 * Clear all remaining scheduled events
 */
function eventbridge_post_events_uninstall_clear_scheduled_events()
{
    // Get all scheduled cron events
    $cron_array = get_option('cron');

    if (is_array($cron_array)) {
        foreach ($cron_array as $timestamp => $cron) {
            // Clear eventbridge_async_send_event hooks
            if (isset($cron['eventbridge_async_send_event'])) {
                foreach ($cron['eventbridge_async_send_event'] as $key => $event) {
                    wp_unschedule_event($timestamp, 'eventbridge_async_send_event', $event['args']);
                }
            }
        }
    }
}

/**
 * Execute uninstall cleanup
 */
function eventbridge_post_events_uninstall_current_site()
{
    eventbridge_post_events_uninstall_remove_options();
    eventbridge_post_events_uninstall_remove_transients();
    eventbridge_post_events_uninstall_remove_post_meta();
    eventbridge_post_events_uninstall_clear_scheduled_events();
    eventbridge_post_events_uninstall_remove_logs();
}

function eventbridge_post_events_uninstall()
{
    if (is_multisite() && function_exists('get_sites') && function_exists('switch_to_blog')) {
        $site_ids = get_sites(array('fields' => 'ids', 'number' => 0));
        if (is_array($site_ids)) {
            foreach ($site_ids as $site_id) {
                switch_to_blog((int) $site_id);
                eventbridge_post_events_uninstall_current_site();
                restore_current_blog();
            }
        }
    } else {
        eventbridge_post_events_uninstall_current_site();
    }

    if (defined('WP_DEBUG') && WP_DEBUG && defined('WP_DEBUG_LOG') && WP_DEBUG_LOG) {
        error_log('[EventBridge] Plugin uninstalled - all data removed from database');
    }
}

// Execute uninstall
eventbridge_post_events_uninstall();
