<?php
/**
 * Integration tests for plugin activation and deactivation hooks
 *
 * Tests state management during plugin activation and deactivation.
 */

namespace EventPublisherOnAWS\Tests\Integration;

use WP_UnitTestCase;

class ActivationDeactivationTest extends WP_UnitTestCase
{
    protected $plugin_file;

    public function setUp(): void
    {
        parent::setUp();
        $this->plugin_file = dirname(dirname(dirname(__FILE__))) . '/event-publisher-on-aws.php';
    }

    public function tearDown(): void
    {
        // Clean up options
        delete_option('eventbridge_settings');
        delete_option('eventbridge_metrics');
        delete_option('eventbridge_failure_details');
        delete_transient('eventbridge_notice_dismissed');
        parent::tearDown();
    }

    /**
     * Helper method to count scheduled eventbridge_async_send_event cron jobs
     *
     * @return int Number of scheduled events
     */
    private function count_scheduled_eventbridge_events()
    {
        $cron_array = _get_cron_array();
        $count = 0;
        if ($cron_array) {
            foreach ($cron_array as $timestamp => $hooks) {
                if (isset($hooks['eventbridge_async_send_event'])) {
                    $count += count($hooks['eventbridge_async_send_event']);
                }
            }
        }
        return $count;
    }

    /**
     * Test plugin loads successfully
     */
    public function test_plugin_file_exists()
    {
        $this->assertFileExists($this->plugin_file, 'Plugin file should exist');
    }

    /**
     * Test the plugin does not define the setting override constants itself
     *
     * EVENT_BUS_NAME and EVENT_SOURCE_NAME are optional wp-config.php overrides. Defining them by
     * default would stop the admin settings from taking effect.
     */
    public function test_plugin_does_not_define_setting_override_constants()
    {
        $this->assertTrue(defined('EVENTBRIDGE_POST_EVENTS_FILE'), 'EVENTBRIDGE_POST_EVENTS_FILE constant should be defined');
        $this->assertFalse(defined('EVENT_BUS_NAME'), 'EVENT_BUS_NAME should only come from wp-config.php');
        $this->assertFalse(defined('EVENT_SOURCE_NAME'), 'EVENT_SOURCE_NAME should only come from wp-config.php');
    }

    /**
     * Test plugin classes exist
     */
    public function test_plugin_classes_exist()
    {
        $this->assertTrue(class_exists('EventBridgePutEvents'), 'EventBridgePutEvents class should exist');
        $this->assertTrue(class_exists('EventBridgePostEvents'), 'EventBridgePostEvents class should exist');
    }

    /**
     * Test options are created with correct structure
     */
    public function test_options_structure()
    {
        // Simulate initial settings
        $settings = [
            'event_format' => 'envelope',
            'send_mode' => 'async',
        ];
        update_option('eventbridge_settings', $settings);

        $metrics = [
            'successful_events' => 0,
            'failed_events' => 0,
        ];
        update_option('eventbridge_metrics', $metrics, false);

        // Verify structure
        $saved_settings = get_option('eventbridge_settings');
        $this->assertIsArray($saved_settings);
        $this->assertArrayHasKey('event_format', $saved_settings);
        $this->assertArrayHasKey('send_mode', $saved_settings);

        $saved_metrics = get_option('eventbridge_metrics');
        $this->assertIsArray($saved_metrics);
        $this->assertArrayHasKey('successful_events', $saved_metrics);
        $this->assertArrayHasKey('failed_events', $saved_metrics);
    }

    /**
     * Test deactivation cleans up scheduled events
     */
    public function test_deactivation_cleanup()
    {
        // Schedule some test events
        wp_schedule_single_event(time() + 3600, 'eventbridge_async_send_event', ['test', 'test', []]);
        wp_schedule_single_event(time() + 7200, 'eventbridge_async_send_event', ['test2', 'test2', []]);

        // Verify events are scheduled
        $count_before = $this->count_scheduled_eventbridge_events();
        $this->assertGreaterThan(0, $count_before, 'Events should be scheduled');

        // Run the plugin's deactivation callback
        eventbridge_post_events_deactivate();

        // Verify events are cleared
        $count_after = $this->count_scheduled_eventbridge_events();
        $this->assertEquals(0, $count_after, 'Scheduled events should be cleared');
    }

    /**
     * Test plugin state after fresh activation
     */
    public function test_fresh_activation_state()
    {
        // Delete all options to simulate fresh activation
        delete_option('eventbridge_settings');
        delete_option('eventbridge_metrics');
        delete_option('eventbridge_failure_details');

        // Verify options don't exist
        $this->assertFalse(get_option('eventbridge_settings'), 'Settings should not exist initially');
        $this->assertFalse(get_option('eventbridge_metrics'), 'Metrics should not exist initially');
    }

    /**
     * Test eventbridge_post_events_activate() seeds options when credentials are available
     */
    public function test_activation_callback_seeds_default_options()
    {
        delete_option('eventbridge_settings');
        delete_option('eventbridge_metrics');
        delete_option('eventbridge_activation_warnings');
        delete_option('eventbridge_activation_errors');

        add_filter('pre_http_request', [$this, 'mock_http_requests'], 10, 3);

        eventbridge_post_events_activate();

        remove_filter('pre_http_request', [$this, 'mock_http_requests']);

        $settings = get_option('eventbridge_settings');
        $this->assertIsArray($settings);
        $this->assertSame('async', $settings['send_mode']);
        $this->assertArrayNotHasKey('event_format', $settings);
        $this->assertSame('default', $settings['event_bus_name']);

        $metrics = get_option('eventbridge_metrics');
        $this->assertIsArray($metrics);
        $this->assertSame(0, $metrics['successful_events']);

        $errors = get_option('eventbridge_activation_errors', false);
        $this->assertFalse($errors, 'Activation should not record errors when test credentials exist');

        $warnings = get_option('eventbridge_activation_warnings', false);
        $this->assertFalse(
            $warnings,
            'Activation should not record warnings when credentials exist and IMDS returns a region'
        );
    }

    /**
     * When IMDS cannot return a region and EVENT_BRIDGE_REGION is unset, activation stores warnings
     */
    public function test_activation_callback_records_region_warnings_without_fallback()
    {
        if (defined('EVENT_BRIDGE_REGION') && trim((string) constant('EVENT_BRIDGE_REGION')) !== '') {
            $this->markTestSkipped('EVENT_BRIDGE_REGION is defined in this environment');
        }

        delete_option('eventbridge_activation_warnings');
        delete_option('eventbridge_activation_errors');

        add_filter('pre_http_request', [$this, 'mock_imds_failure'], 10, 3);

        eventbridge_post_events_activate();

        remove_filter('pre_http_request', [$this, 'mock_imds_failure']);

        $warnings = get_option('eventbridge_activation_warnings', false);
        $this->assertIsArray($warnings);
        $this->assertNotEmpty($warnings);
        $this->assertStringContainsString('EVENT_BRIDGE_REGION', $warnings[0]);
    }

    public function mock_imds_failure($preempt, $args, $url)
    {
        if (strpos($url, '169.254.169.254') !== false) {
            return new \WP_Error('http_request_failed', 'Mocked IMDS failure');
        }
        return $preempt;
    }

    public function mock_http_requests($preempt, $args, $url)
    {
        if (strpos($url, '169.254.169.254') !== false) {
            return [
                'response' => ['code' => 200],
                'body' => json_encode(['region' => 'us-east-1']),
            ];
        }
        return $preempt;
    }

    /**
     * Test credentials validation on activation
     */
    public function test_credentials_check()
    {
        // Credentials should be defined as constants
        $this->assertTrue(
            defined('AWS_EVENTBRIDGE_ACCESS_KEY_ID'),
            'AWS_EVENTBRIDGE_ACCESS_KEY_ID should be defined'
        );
        $this->assertTrue(
            defined('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY'),
            'AWS_EVENTBRIDGE_SECRET_ACCESS_KEY should be defined'
        );

        // Verify they're not empty
        $this->assertNotEmpty(AWS_EVENTBRIDGE_ACCESS_KEY_ID, 'Access key should not be empty');
        $this->assertNotEmpty(AWS_EVENTBRIDGE_SECRET_ACCESS_KEY, 'Secret key should not be empty');
    }

    /**
     * Test hooks are registered properly
     */
    public function test_hooks_registered()
    {
        // Check critical action hooks are registered
        $this->assertNotFalse(
            has_action('transition_post_status'),
            'transition_post_status action should be registered'
        );

        $this->assertNotFalse(
            has_action('before_delete_post'),
            'before_delete_post action should be registered'
        );
    }

    /**
     * Test admin menu hooks are registered
     */
    public function test_admin_hooks_registered()
    {
        // Verify admin hooks exist
        $this->assertNotFalse(
            has_action('admin_menu'),
            'admin_menu action should be registered'
        );

        $this->assertNotFalse(
            has_action('admin_init'),
            'admin_init action should be registered'
        );

        $this->assertNotFalse(
            has_action('admin_notices'),
            'admin_notices action should be registered'
        );
    }
}
