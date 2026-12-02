<?php
/**
 * Integration tests for post status transitions
 *
 * Tests that events are properly created when posts transition between statuses.
 */

namespace EventPublisherOnAWS\Tests\Integration;

use WP_UnitTestCase;

class PostStatusTransitionTest extends WP_UnitTestCase
{
    protected $fixtures;

    /**
     * Args of eventbridge_async_send_event events scheduled during the test
     *
     * @var array
     */
    protected $scheduled_events = [];

    public function setUp(): void
    {
        parent::setUp();

        // Load AWS response fixtures
        $this->fixtures = include dirname(__DIR__) . '/fixtures/aws-responses.php';

        // Mock HTTP requests to prevent real network calls
        add_filter('pre_http_request', [$this, 'mock_http_requests'], 10, 3);

        // In async mode (the default) the plugin schedules eventbridge_async_send_event via wp-cron
        // instead of running it, so record what gets scheduled
        $this->scheduled_events = [];
        add_filter('pre_schedule_event', [$this, 'record_scheduled_event'], 10, 2);
    }

    public function tearDown(): void
    {
        remove_filter('pre_http_request', [$this, 'mock_http_requests']);
        remove_filter('pre_schedule_event', [$this, 'record_scheduled_event']);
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
     * Record the args of each scheduled eventbridge_async_send_event without changing scheduling
     *
     * @param null|bool|\WP_Error $pre   Value to short-circuit scheduling with
     * @param object             $event Event being scheduled
     * @return null|bool|\WP_Error Unchanged $pre
     */
    public function record_scheduled_event($pre, $event)
    {
        if ($event->hook === 'eventbridge_async_send_event') {
            $this->scheduled_events[] = $event->args;
        }
        return $pre;
    }

    /**
     * Detail types of the eventbridge_async_send_event events scheduled during the test
     *
     * @return string[]
     */
    private function scheduled_detail_types()
    {
        return array_map(function($args) {
            return $args[1];
        }, $this->scheduled_events);
    }

    /**
     * Mock HTTP requests for EC2 metadata service and EventBridge API
     */
    public function mock_http_requests($preempt, $args, $url)
    {
        // Mock EC2 metadata service
        if (strpos($url, '169.254.169.254') !== false) {
            return $this->fixtures['ec2_metadata_success'];
        }

        // Mock EventBridge API
        if (strpos($url, 'events.') !== false && strpos($url, '.amazonaws.com') !== false) {
            return $this->fixtures['success_single_event'];
        }

        return $preempt;
    }

    /**
     * Test that publishing a new post creates an event
     */
    public function test_publishing_new_post_creates_event()
    {
        // Create and publish a post
        $post_id = $this->factory()->post->create([
            'post_title' => 'Test Post',
            'post_status' => 'publish',
        ]);

        $this->assertGreaterThan(0, $post_id);
        $this->assertSame(['post.published'], $this->scheduled_detail_types(), 'Event should be scheduled when post is published');

        $detail = $this->scheduled_events[0][2];
        $this->assertSame((string)$post_id, $detail['data']['id']);
        $this->assertSame('Test Post', $detail['data']['title']);
    }

    /**
     * Test that updating a published post creates an event
     */
    public function test_updating_published_post_creates_event()
    {
        // First create a published post
        $post_id = $this->factory()->post->create([
            'post_title' => 'Original Title',
            'post_status' => 'publish',
        ]);

        $this->scheduled_events = [];

        // Update the post
        wp_update_post([
            'ID' => $post_id,
            'post_title' => 'Updated Title',
        ]);

        $this->assertSame(['post.updated'], $this->scheduled_detail_types(), 'Event should be scheduled when post is updated');
    }

    /**
     * Test that transitioning from draft to publish creates correct event
     */
    public function test_draft_to_publish_transition()
    {
        // Create a draft post
        $post_id = $this->factory()->post->create([
            'post_title' => 'Draft Post',
            'post_status' => 'draft',
        ]);

        $this->assertSame([], $this->scheduled_detail_types(), 'Draft posts should not schedule events');

        // Publish the post
        wp_publish_post($post_id);

        $this->assertSame(['post.published'], $this->scheduled_detail_types(), 'Should schedule post.published event');
    }

    /**
     * Test that deleting a post creates delete event
     */
    public function test_deleting_post_creates_event()
    {
        // Create a post
        $post_id = $this->factory()->post->create([
            'post_title' => 'Post to Delete',
            'post_status' => 'publish',
        ]);

        $this->scheduled_events = [];

        // Delete the post
        wp_delete_post($post_id, true);

        $this->assertSame(['post.deleted'], $this->scheduled_detail_types(), 'Delete event should be scheduled');
        $this->assertSame((string)$post_id, $this->scheduled_events[0][2]['data']['id']);
    }

    /**
     * Statuses a published post can move to that take it off the public site
     *
     * @return array<string, array{string}>
     */
    public function unpublish_status_provider()
    {
        return [
            'private' => ['private'],
            'draft' => ['draft'],
            'pending' => ['pending'],
        ];
    }

    /**
     * Test that taking a published post off the public site creates post.unpublished
     *
     * @dataProvider unpublish_status_provider
     */
    public function test_unpublishing_published_post_creates_unpublished_event($new_status)
    {
        $post_id = $this->factory()->post->create([
            'post_title' => 'Post to Unpublish',
            'post_status' => 'publish',
        ]);

        $this->scheduled_events = [];

        wp_update_post([
            'ID' => $post_id,
            'post_status' => $new_status,
        ]);

        $this->assertSame(['post.unpublished'], $this->scheduled_detail_types());

        $data = $this->scheduled_events[0][2]['data'];
        $this->assertSame((string)$post_id, $data['id']);
        $this->assertSame($new_status, $data['status']);
        $this->assertSame('publish', $data['previous_status']);
        $this->assertSame('post', $data['post_type']);
        $this->assertStringEndsWith('/wp/v2/posts/' . $post_id, $data['api_url']);
    }

    /**
     * Test that moving a published post to the trash creates post.unpublished, not post.deleted
     *
     * The trash can be restored, so the post is not gone yet; post.deleted is sent
     * only when it is permanently deleted.
     */
    public function test_trashing_published_post_creates_unpublished_event()
    {
        $post_id = $this->factory()->post->create([
            'post_title' => 'Post to Trash',
            'post_status' => 'publish',
        ]);

        $this->scheduled_events = [];

        wp_trash_post($post_id);

        $this->assertSame(['post.unpublished'], $this->scheduled_detail_types());

        $data = $this->scheduled_events[0][2]['data'];
        $this->assertSame((string)$post_id, $data['id']);
        $this->assertSame('trash', $data['status']);
        $this->assertSame('publish', $data['previous_status']);
    }

    /**
     * Test that permanently deleting a trashed post still creates post.deleted
     */
    public function test_deleting_trashed_post_creates_deleted_event()
    {
        $post_id = $this->factory()->post->create([
            'post_title' => 'Post to Trash then Delete',
            'post_status' => 'publish',
        ]);
        wp_trash_post($post_id);

        $this->scheduled_events = [];

        wp_delete_post($post_id, true);

        $this->assertSame(['post.deleted'], $this->scheduled_detail_types());
    }

    /**
     * Test that status changes of a post that is not published send nothing
     *
     * Nothing about such a post has been sent as published, so there is nothing to take back.
     */
    public function test_status_change_of_unpublished_post_creates_no_event()
    {
        $post_id = $this->factory()->post->create([
            'post_title' => 'Never Published',
            'post_status' => 'draft',
        ]);

        wp_update_post([
            'ID' => $post_id,
            'post_status' => 'private',
        ]);
        wp_trash_post($post_id);

        $this->assertSame([], $this->scheduled_detail_types());
    }

    /**
     * Test that draft posts do not trigger events
     */
    public function test_draft_posts_do_not_trigger_events()
    {
        $event_triggered = false;

        add_action('eventbridge_async_send_event', function() use (&$event_triggered) {
            $event_triggered = true;
        }, 10, 3);

        // Create a draft post (should not trigger event)
        $post_id = $this->factory()->post->create([
            'post_title' => 'Draft Post',
            'post_status' => 'draft',
        ]);

        $this->assertGreaterThan(0, $post_id);
        $this->assertFalse($event_triggered, 'Draft posts should not trigger events');
    }

    /**
     * Test async event scheduling via wp_schedule_single_event
     */
    public function test_async_event_scheduling()
    {
        // Get current scheduled events count
        $initial_count = $this->count_scheduled_eventbridge_events();

        // Create a published post
        $post_id = $this->factory()->post->create([
            'post_title' => 'Test Post for Async',
            'post_status' => 'publish',
        ]);

        // Verify post was created
        $this->assertGreaterThan(0, $post_id, 'Post should be created');
        $post = get_post($post_id);
        $this->assertNotNull($post, 'Post should exist');
        $this->assertEquals('publish', $post->post_status, 'Post should be published');

        // Check that event was scheduled
        $new_count = $this->count_scheduled_eventbridge_events();

        $this->assertGreaterThan($initial_count, $new_count, 'Async event should be scheduled');
    }

    /**
     * Test correlation ID generation and persistence
     */
    public function test_correlation_id_persistence()
    {
        $post_id = $this->factory()->post->create([
            'post_title' => 'Test Correlation ID',
            'post_status' => 'publish',
        ]);

        // Get correlation ID
        $correlation_id = get_post_meta($post_id, '_event_correlation_id', true);

        $this->assertNotEmpty($correlation_id, 'Correlation ID should be generated');
        $this->assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i',
            $correlation_id,
            'Correlation ID should be a valid UUID'
        );

        // Update post and verify correlation ID remains the same
        wp_update_post([
            'ID' => $post_id,
            'post_title' => 'Updated Title',
        ]);

        $correlation_id_after = get_post_meta($post_id, '_event_correlation_id', true);
        $this->assertEquals($correlation_id, $correlation_id_after, 'Correlation ID should persist across updates');
    }

    public function test_future_post_sends_post_scheduled()
    {
        $this->factory()->post->create([
            'post_title' => 'Scheduled Post',
            'post_status' => 'future',
            'post_date' => gmdate('Y-m-d H:i:s', time() + DAY_IN_SECONDS),
        ]);

        $this->assertSame(['post.scheduled'], $this->scheduled_detail_types());
    }

    public function test_should_send_filter_skips_the_event()
    {
        add_filter('eventbridge_should_send', '__return_false');
        $this->factory()->post->create([
            'post_title' => 'Skipped Post',
            'post_status' => 'publish',
        ]);
        remove_filter('eventbridge_should_send', '__return_false');

        $this->assertSame([], $this->scheduled_detail_types());
    }

    public function test_api_url_uses_the_post_type_rest_namespace()
    {
        register_post_type('book', [
            'public' => true,
            'show_in_rest' => true,
            'rest_base' => 'books',
            'rest_namespace' => 'books/v1',
        ]);
        add_filter('eventbridge_enabled_post_types', static function ($types) {
            $types[] = 'book';
            return $types;
        });

        $post_id = $this->factory()->post->create([
            'post_type' => 'book',
            'post_title' => 'A Book',
            'post_status' => 'publish',
        ]);

        $this->assertNotEmpty($this->scheduled_events);
        $this->assertStringContainsString('/books/v1/books/' . $post_id, $this->scheduled_events[0][2]['data']['api_url']);
    }
}
