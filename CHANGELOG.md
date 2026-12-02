# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `eventbridge_should_send` filter. Return false to skip one event. Arguments are the default `true`, the detail type, and the post.
- `eventbridge_event_payload` filter. Receives the envelope, the detail type, and the post. Return an array to replace the envelope.
- `eventbridge_enabled_post_types` filter. Receives the saved post type list and the post type being checked. A non-public type can be allowed here. The settings screen still only saves public types.
- `eventbridge_send_failed` now passes the send result as a fourth argument (`error`, `is_transient`, `response`).
- `AWS_EVENTBRIDGE_SESSION_TOKEN` for temporary credentials defined in `wp-config.php`.
- Activation accepts `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, the same environment variables the plugin uses on each request.

### Changed

- A saved AWS region, or a valid `EVENT_BRIDGE_REGION` constant, skips IMDS. An invalid constant is ignored instead of crashing the first send. The failure notice shows that region.
- Dismissing the failure notice hides it for 24 hours and leaves the failure count in place.
- Async scheduling logs an error when `wp_schedule_single_event` does not accept the event. The setting text says delivery waits for wp-cron.
- `api_url` uses the post type's `rest_namespace` and `rest_base`. It is empty when the type is not in the REST API.
- HTTP 400 responses whose `__type` contains `ThrottlingException` are retried. Other HTTP 400 responses are still sent once.
- Uninstall deletes cached IMDS credentials and uses `wp_unschedule_hook` for events still waiting on cron.
- The envelope example below matches the fields the plugin sends. `data` does not include `content`.

### Fixed

- EC2 instance-role credentials and the region are now resolved from IMDS in every context (REST API, WP-CLI, XML-RPC, frontend), not only in admin and wp-cron requests. Before, events triggered outside admin/wp-cron on hosts relying on the instance role were silently not sent, and the region fell back to `us-east-1` once the 24h region cache had expired. ([#36](https://github.com/hideokamoto/event-publisher-on-aws/issues/36))
- A PutEvents partial failure whose error code the EventBridge API model lists as non-retryable (`AccessDeniedException`, `InvalidAccountIdException`, `InvalidArgument`, `MalformedDetail`, `RedactionFailure`, `NotAuthorizedForSourceException`, `NotAuthorizedForDetailTypeException`) is no longer sent 3 more times with 1, 2 and 4 second waits. The request is sent once, and the failure is counted as permanent instead of transient. Other error codes are retried as before.
- The `[EventBridge] FAILED after N attempts` log line now reports the number of requests actually sent. It used to say 4 even when the request was sent once (for example on HTTP 4xx).

### Added

- `post.unpublished` event. It is sent when a published post leaves the public site: it is made private, switched back to draft or pending review, or moved to the trash. The detail has the same fields as `post.published`/`post.updated`; `data.status` is the new status (`private`, `draft`, `pending`, `trash`, …) and `data.previous_status` is `publish`. Status changes of a post that was not published send nothing. Permanently deleting a post still sends `post.deleted` (a published post that is moved to the trash first sends `post.unpublished`, then `post.deleted` when it is deleted from the trash). A published post rescheduled to a future date still sends `post.scheduled`.
- `eventbridge_should_try_imds` filter. Return `false` to skip IMDS entirely. Credentials and region are resolved when the plugin loads, so add the filter from a must-use plugin. To restore the previous admin/wp-cron-only behaviour:

  ```php
  add_filter('eventbridge_should_try_imds', function () {
      return is_admin() || (defined('DOING_CRON') && DOING_CRON);
  });
  ```

### Changed

- On hosts that are not on EC2, the first request of each IMDS failure cache period (5 minutes) in any context now waits up to the IMDS timeout (2 seconds) when credentials or the region must be resolved from IMDS. This includes hosts with static credentials but without the `EVENT_BRIDGE_REGION` constant (the `aws_region_override` setting does not skip region detection), because region detection also queries IMDS. Define `EVENT_BRIDGE_REGION` or return `false` from the `eventbridge_should_try_imds` filter to avoid the wait. Previously this happened only in admin and wp-cron requests.

## [2.0.0] - 2026-01-23

### ⚠️ BREAKING CHANGES

#### Event Format Change: Legacy Format No Longer Supported

The plugin now **only supports the Envelope format** for event payloads. The legacy format has been completely removed.

**What Changed:**
- `VALID_EVENT_FORMATS` constant now only contains `'envelope'`
- The event_format settings field has been removed from the admin UI
- All events are now sent in envelope format exclusively
- The `render_event_format_field()` method has been removed
- Settings validation now always enforces envelope format

**Impact on Downstream Consumers:**

If your downstream systems are consuming events from this plugin, you **must** update them to expect the envelope format.

**Legacy Format (No Longer Supported):**
```json
{
  "id": "123",
  "title": "Post Title",
  "content": "Post content",
  "status": "publish"
}
```

**Envelope Format (Now Required):**
```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "event_timestamp": "2026-01-23T10:00:00+00:00",
  "event_version": "1.0",
  "source_system": "https://example.com",
  "correlation_id": "550e8400-e29b-41d4-a716-446655440001",
  "data": {
    "id": "123",
    "title": "Post Title",
    "excerpt": "",
    "status": "publish",
    "previous_status": "draft",
    "updated_at": 1769155200,
    "permalink": "https://example.com/?p=123",
    "api_url": "https://example.com/wp-json/wp/v2/posts/123",
    "post_type": "post"
  }
}
```

### Migration Guide for Downstream Systems

#### For EventBridge Rules and Targets

If you have EventBridge rules that parse event properties, update your event patterns:

**Before (Legacy Format):**
```json
{
  "detail": {
    "id": [{ "numeric": [123] }],
    "status": ["publish"]
  }
}
```

**After (Envelope Format):**
```json
{
  "detail": {
    "data": {
      "id": [{ "numeric": [123] }],
      "status": ["publish"]
    }
  }
}
```

#### For Lambda Functions and Event Consumers

Update your event parsing code:

**Before (Legacy Format):**
```php
$post_id = $event['detail']['id'];
$title = $event['detail']['title'];
$status = $event['detail']['status'];
```

**After (Envelope Format):**
```php
$post_id = $event['detail']['data']['id'];
$title = $event['detail']['data']['title'];
$status = $event['detail']['data']['status'];

// Access envelope metadata
$event_id = $event['detail']['event_id'];
$correlation_id = $event['detail']['correlation_id'];
$event_timestamp = $event['detail']['event_timestamp'];
$source_system = $event['detail']['source_system'];
```

### Benefits of Envelope Format

- **Traceability:** Event ID and correlation ID for tracking event flows
- **Metadata:** Timestamp and source information for audit trails
- **Structured Data:** Clear separation between event metadata and payload
- **Standards Compliance:** Follows event envelope patterns used in enterprise systems

### Migration Timeline

- **Version 2.0.0 (Current):** Legacy format is no longer supported
- **Action Required:** Update all downstream consumers to expect envelope format
- **Testing:** Test EventBridge rules, Lambda functions, and other consumers with envelope format before upgrading

### Removed

- Legacy event format support
- `VALID_EVENT_FORMATS` no longer includes 'legacy'
- `render_event_format_field()` admin UI method
- Event format setting from admin settings page
- Conditional logic in `prepare_event_payload()` for format selection
- Conditional logic in `handle_test_connection()` for format selection

### Changed

- Plugin version bumped to 2.0.0
- `prepare_event_payload()` now always returns envelope format
- `handle_test_connection()` now always sends envelope-wrapped test events
- `sanitize_settings()` now enforces envelope format for all configurations
- Test connection feature now exclusively uses envelope format

### Added

- Refactored test event envelope creation to use `create_event_envelope()` helper method
- Enhanced test coverage for rejecting legacy format in settings sanitization

---

## [1.0] - Initial Release

### Added

- Initial release of EventBridge Post Events plugin
- Support for both legacy and envelope event formats
- Admin settings page for configuration
- Event sending to AWS EventBridge
- Debug logging system
- Integration with WordPress post status transitions
