<?php
class EventBridgePostEvents
{
    private $region;
    private $client;
    private $client_bus = null;
    private $send_enabled = false;
    private $access_key;
    private $secret_key;
    private $session_token;
    private $credential_source;

    // In-memory counters for tracking metrics
    private $successful_events = 0;
    private $failed_events = 0;
    private $transient_failures = 0;
    private $permanent_failures = 0;

    // Region source tracking for admin notices
    private $region_source = null;

    // WordPress options keys for persistent storage (non-autoload for performance)
    const OPTION_METRICS = 'eventbridge_metrics';
    const OPTION_FAILURE_DETAILS = 'eventbridge_failure_details';
    const OPTION_SETTINGS = 'eventbridge_settings';
    const TRANSIENT_NOTICE_DISMISSED = 'eventbridge_notice_dismissed';
    const FAILURE_THRESHOLD = 5; // Number of failures before showing admin notice

    // IMDS cache transient keys
    const TRANSIENT_IMDS_TOKEN = 'eventbridge_imds_token';
    const TRANSIENT_IMDS_IDENTITY = 'eventbridge_imds_identity';
    const TRANSIENT_IMDS_CREDENTIALS = 'eventbridge_imds_credentials';
    const TRANSIENT_IMDS_FAILED = 'eventbridge_imds_failed';
    const TRANSIENT_IMDS_IDENTITY_FAILED = 'eventbridge_imds_identity_failed';
    const TRANSIENT_IMDS_CREDENTIALS_FAILED = 'eventbridge_imds_credentials_failed';
    const TRANSIENT_CONTAINER_CREDENTIALS = 'eventbridge_container_credentials';
    const TRANSIENT_CONTAINER_CREDENTIALS_FAILED = 'eventbridge_container_credentials_failed';
    const TRANSIENT_CACHED_REGION = 'eventbridge_cached_region';

    // IMDS configuration
    const IMDS_BASE_URL = 'http://169.254.169.254';

    // Valid setting values
    const VALID_SEND_MODES = array('sync', 'async');
    const VALID_LOG_LEVELS = array('error', 'info', 'debug');

    // Logging constants
    const LOG_DIR_NAME = 'eventbridge-logs';

    // Settings defaults
    private $settings;


    public function __construct()
    {
        // Load settings first
        $this->load_settings();

        // Settings page - always register regardless of credentials
        add_action('admin_menu', array($this, 'add_settings_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_styles'));

        $credentials = eventbridge_resolve_credentials();
        if ($credentials === null) {
            add_action('admin_notices', function() {
                ?>
                <div class="notice notice-error">
                    <p><?php esc_html_e('EventBridge Post Events: AWS credentials are not configured. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, the AWS_EVENTBRIDGE_ACCESS_KEY_ID and AWS_EVENTBRIDGE_SECRET_ACCESS_KEY constants, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, or an EC2 instance role. The eventbridge_credentials filter can supply keys instead.', 'eventbridge-post-events'); ?></p>
                </div>
                <?php
            });
            return;
        }

        $this->credential_source = $credentials['source'];
        $region_override = '';
        if (isset($this->settings['aws_region_override']) && is_string($this->settings['aws_region_override'])) {
            $region_override = $this->settings['aws_region_override'];
        }
        $region_info = eventbridge_resolve_region($region_override);
        $this->region = $region_info['region'];
        $this->region_source = $region_info['source'];
        $this->send_enabled = $region_info['send'];
        $this->access_key = $credentials['access_key_id'];
        $this->secret_key = $credentials['secret_access_key'];
        $this->session_token = $credentials['session_token'];
        $this->client = null;

        // Log plugin initialization
        $this->log_info('EventBridge plugin initialized', array(
            'credential_source' => $this->credential_source,
            'region' => $this->region,
            'region_source' => $this->region_source
        ));

        // Load metrics from WordPress options
        $this->load_metrics();

        // 投稿を新規公開、更新した際のアクション
        add_action('transition_post_status', array($this, 'send_post_event'), 10, 3);

        // 投稿を削除した際のアクション
        add_action('before_delete_post', array($this, 'send_delete_post_event'), 10, 1);

        // 非同期EventBridge送信のアクションフック
        add_action('eventbridge_async_send_event', array($this, 'async_send_event'), 10, 6);

        // Admin notice for failures
        add_action('admin_notices', array($this, 'display_failure_notice'));

        // Admin notice for credential source and region fallback
        add_action('admin_notices', array($this, 'display_config_notice'));

        // Handle notice dismissal
        add_action('admin_init', array($this, 'handle_notice_dismissal'));
    }

    /**
     * @param string      $event_bus_name
     * @param string|null $region A region saved with a cron job. Null uses the current setting.
     * @return EventBridgePutEvents|null
     */
    private function get_client($event_bus_name, $region = null)
    {
        $explicit = is_string($region) && $region !== '';
        $region_to_use = $explicit ? $region : $this->region;
        if (!eventbridge_is_valid_region($region_to_use)) {
            return null;
        }
        if (!$explicit && !$this->send_enabled) {
            return null;
        }

        if ($region_to_use === $this->region && $this->send_enabled) {
            if ($this->client === null || $this->client_bus !== $event_bus_name) {
                $this->client = $this->make_client($event_bus_name, $region_to_use);
                $this->client_bus = $event_bus_name;
            }
            return $this->client;
        }

        return $this->make_client($event_bus_name, $region_to_use);
    }

    /**
     * @param string $event_bus_name
     * @param string $region
     * @return EventBridgePutEvents
     */
    private function make_client($event_bus_name, $region)
    {
        return new EventBridgePutEvents(
            $this->access_key,
            $this->secret_key,
            $region,
            $this->session_token,
            $event_bus_name,
            $this
        );
    }

    /**
     * Get default settings
     *
     * @return array Default settings
     */
    private function get_default_settings()
    {
        return eventbridge_default_settings();
    }

    /**
     * Load settings from WordPress options
     */
    private function load_settings()
    {
        $this->settings = wp_parse_args(
            get_option(self::OPTION_SETTINGS, array()),
            $this->get_default_settings()
        );

        // Ensure enabled_post_types is always a valid array
        if (!isset($this->settings['enabled_post_types']) || !is_array($this->settings['enabled_post_types'])) {
            $this->settings['enabled_post_types'] = array('post');
        }
    }

    /**
     * Get a specific setting value with priority resolution
     * Priority order: non-empty constants first → WordPress options → default values
     *
     * @param string $key Setting key
     * @return mixed Setting value
     */
    public function get_setting($key)
    {
        // Map of setting keys to their corresponding constant names
        $constant_map = array(
            'event_bus_name' => 'EVENT_BUS_NAME',
            'event_source_name' => 'EVENT_SOURCE_NAME',
        );

        // Check for constant overrides first (highest priority)
        // Only use constant if it's defined AND non-empty
        if (isset($constant_map[$key]) && defined($constant_map[$key])) {
            $constant_value = constant($constant_map[$key]);
            if (is_string($constant_value) && trim($constant_value) !== '') {
                return $constant_value;
            }
        }

        // Then check WordPress options (medium priority)
        if (isset($this->settings[$key])) {
            return $this->settings[$key];
        }

        // Finally fall back to defaults (lowest priority)
        $defaults = $this->get_default_settings();
        return isset($defaults[$key]) ? $defaults[$key] : null;
    }

    /**
     * Sanitize and validate a setting with regex pattern
     * Reduces duplication for event_bus_name, event_source_name, and aws_region_override
     *
     * @param array $input Raw input array
     * @param string $key Setting key
     * @param string $regex Validation regex pattern
     * @param string $error_code Error code for add_settings_error
     * @param string $error_message Error message
     * @param mixed $default Default value to use on failure
     * @return mixed Sanitized and validated value
     */
    private function sanitize_and_validate_setting($input, $key, $regex, $error_code, $error_message, $default)
    {
        $previous = (isset($this->settings[$key]) && $this->settings[$key] !== '')
            ? $this->settings[$key]
            : $default;

        if (isset($input[$key]) && $input[$key] !== '') {
            $value = sanitize_text_field($input[$key]);
            if (preg_match($regex, $value)) {
                return $value;
            }
            add_settings_error(
                self::OPTION_SETTINGS,
                $error_code,
                $error_message
            );
            return $previous;
        }
        return $default;
    }

    /**
     * Non-empty constant that replaces the saved setting.
     *
     * @param string $name
     * @return string|null
     */
    private function locked_constant_value($name)
    {
        if (!defined($name)) {
            return null;
        }
        $value = constant($name);
        if (!is_string($value) || trim($value) === '') {
            return null;
        }
        return $value;
    }

    /**
     * Add settings menu to WordPress admin
     */
    public function add_settings_menu()
    {
        add_options_page(
            __('EventBridge Settings', 'eventbridge-post-events'),
            __('EventBridge', 'eventbridge-post-events'),
            'manage_options',
            'eventbridge-settings',
            array($this, 'render_settings_page')
        );
    }

    /**
     * Enqueue admin styles for settings page
     *
     * @param string $hook The current admin page hook
     */
    public function enqueue_admin_styles($hook)
    {
        // Only load on our settings page
        if ($hook !== 'settings_page_eventbridge-settings') {
            return;
        }

        wp_enqueue_style(
            'eventbridge-admin-settings',
            plugin_dir_url(EVENTBRIDGE_POST_EVENTS_FILE) . 'assets/css/admin-settings.css',
            array(),
            '1.0.0'
        );
    }

    /**
     * Register settings with WordPress Settings API
     */
    public function register_settings()
    {
        register_setting(
            'eventbridge_settings_group',
            self::OPTION_SETTINGS,
            array(
                'type' => 'array',
                'sanitize_callback' => array($this, 'sanitize_settings'),
                'default' => $this->get_default_settings(),
                'show_in_rest' => false,
            )
        );

        // AWS Configuration Section
        add_settings_section(
            'eventbridge_aws_section',
            __('AWS Configuration', 'eventbridge-post-events'),
            array($this, 'render_aws_section_description'),
            'eventbridge-settings'
        );

        add_settings_field(
            'event_bus_name',
            __('Event Bus Name', 'eventbridge-post-events'),
            array($this, 'render_event_bus_name_field'),
            'eventbridge-settings',
            'eventbridge_aws_section'
        );

        add_settings_field(
            'event_source_name',
            __('Event Source Name', 'eventbridge-post-events'),
            array($this, 'render_event_source_name_field'),
            'eventbridge-settings',
            'eventbridge_aws_section'
        );

        add_settings_field(
            'aws_region_override',
            __('AWS Region Override', 'eventbridge-post-events'),
            array($this, 'render_aws_region_field'),
            'eventbridge-settings',
            'eventbridge_aws_section'
        );

        // Event Configuration Section
        add_settings_section(
            'eventbridge_main_section',
            __('Event Configuration', 'eventbridge-post-events'),
            array($this, 'render_section_description'),
            'eventbridge-settings'
        );

        add_settings_field(
            'send_mode',
            __('Send mode', 'eventbridge-post-events'),
            array($this, 'render_send_mode_field'),
            'eventbridge-settings',
            'eventbridge_main_section'
        );

        add_settings_field(
            'enabled_post_types',
            __('Post types', 'eventbridge-post-events'),
            array($this, 'render_post_types_field'),
            'eventbridge-settings',
            'eventbridge_main_section'
        );

        // Debug Logging Section
        add_settings_section(
            'eventbridge_debug_section',
            __('Debug Logging', 'eventbridge-post-events'),
            null,
            'eventbridge-settings'
        );

        add_settings_field(
            'enable_debug_logging',
            __('Enable Debug Logging', 'eventbridge-post-events'),
            array($this, 'render_debug_logging_field'),
            'eventbridge-settings',
            'eventbridge_debug_section'
        );

        add_settings_field(
            'debug_log_level',
            __('Log Level', 'eventbridge-post-events'),
            array($this, 'render_log_level_field'),
            'eventbridge-settings',
            'eventbridge_debug_section'
        );

        // Handle test connection
        add_action('admin_post_eventbridge_test_connection', array($this, 'handle_test_connection'));

        // Handle metrics reset
        add_action('admin_post_eventbridge_reset_metrics', array($this, 'handle_reset_metrics'));

        // Handle clear logs
        add_action('admin_post_eventbridge_clear_logs', array($this, 'handle_clear_logs'));
    }

    /**
     * Sanitize settings before saving
     *
     * @param array $input Raw input
     * @return array Sanitized settings
     */
    public function sanitize_settings($input)
    {
        $sanitized = array();
        $defaults = $this->get_default_settings();

        // Sanitize send_mode
        $sanitized['send_mode'] = isset($input['send_mode']) && in_array($input['send_mode'], self::VALID_SEND_MODES, true)
            ? $input['send_mode']
            : $defaults['send_mode'];

        $bus_regex = '/^([a-zA-Z0-9._\-]{1,256}|arn:(aws|aws-us-gov|aws-cn):events:[a-z]{2,3}(-[a-z]+)+-\d+:\d{12}:event-bus\/[a-zA-Z0-9._\-\/]{1,256})$/';
        if ($this->locked_constant_value('EVENT_BUS_NAME') !== null && !isset($input['event_bus_name'])) {
            $sanitized['event_bus_name'] = isset($this->settings['event_bus_name']) ? $this->settings['event_bus_name'] : $defaults['event_bus_name'];
        } else {
            $sanitized['event_bus_name'] = $this->sanitize_and_validate_setting(
                $input,
                'event_bus_name',
                $bus_regex,
                'invalid_event_bus_name',
                __('Event Bus Name must be a valid name (alphanumeric, hyphens, underscores, dots; max 256 chars) or a valid ARN in the aws, aws-us-gov, or aws-cn partition.', 'eventbridge-post-events'),
                $defaults['event_bus_name']
            );
        }

        if ($this->locked_constant_value('EVENT_SOURCE_NAME') !== null && !isset($input['event_source_name'])) {
            $sanitized['event_source_name'] = isset($this->settings['event_source_name']) ? $this->settings['event_source_name'] : $defaults['event_source_name'];
        } else {
            $sanitized['event_source_name'] = $this->sanitize_and_validate_setting(
                $input,
                'event_source_name',
                '/^[a-zA-Z0-9._\-\/]{1,256}$/',
                'invalid_event_source_name',
                __('Event Source Name must contain only alphanumeric characters, hyphens, underscores, dots, and forward slashes (max 256 characters).', 'eventbridge-post-events'),
                $defaults['event_source_name']
            );
        }

        $region_constant = $this->locked_constant_value('EVENT_BRIDGE_REGION');
        $region_locked = $region_constant !== null && eventbridge_is_valid_region($region_constant);
        if ($region_locked && !isset($input['aws_region_override'])) {
            $sanitized['aws_region_override'] = isset($this->settings['aws_region_override']) ? $this->settings['aws_region_override'] : $defaults['aws_region_override'];
        } else {
            $sanitized['aws_region_override'] = $this->sanitize_and_validate_setting(
                $input,
                'aws_region_override',
                EventBridgePutEvents::REGION_FORMAT_REGEX,
                'invalid_aws_region',
                __('AWS Region Override must be in valid format (e.g., us-east-1, ap-northeast-1, us-gov-west-1).', 'eventbridge-post-events'),
                $defaults['aws_region_override']
            );
        }

        // Sanitize enabled_post_types
        $sanitized['enabled_post_types'] = array();
        if (isset($input['enabled_post_types']) && is_array($input['enabled_post_types'])) {
            $valid_post_types = $this->get_available_post_types();
            foreach ($input['enabled_post_types'] as $post_type) {
                $post_type = sanitize_key($post_type);
                if (array_key_exists($post_type, $valid_post_types)) {
                    $sanitized['enabled_post_types'][] = $post_type;
                }
            }
        }

        // If no post types selected, default to 'post'
        if (empty($sanitized['enabled_post_types'])) {
            $sanitized['enabled_post_types'] = $defaults['enabled_post_types'];
        }

        // Sanitize enable_debug_logging
        $sanitized['enable_debug_logging'] = isset($input['enable_debug_logging']) && $input['enable_debug_logging'] === '1';

        // Sanitize debug_log_level
        $sanitized['debug_log_level'] = isset($input['debug_log_level']) && in_array($input['debug_log_level'], self::VALID_LOG_LEVELS, true)
            ? $input['debug_log_level']
            : $defaults['debug_log_level'];

        // Log settings save
        $this->log_info('Plugin settings saved', array(
            'send_mode' => $sanitized['send_mode'],
            'debug_logging' => $sanitized['enable_debug_logging'] ? 'enabled' : 'disabled',
            'log_level' => $sanitized['debug_log_level']
        ));

        return $sanitized;
    }

    /**
     * Get available post types for EventBridge publishing
     *
     * @return array Associative array of post_type => label
     */
    private function get_available_post_types()
    {
        $post_types = get_post_types(array('public' => true), 'objects');
        $available = array();

        /**
         * Filter the list of post types to exclude from EventBridge settings
         *
         * @param array $excluded_post_types Array of post type slugs to exclude
         */
        $excluded_post_types = apply_filters('eventbridge_excluded_post_types', array('attachment'));

        foreach ($post_types as $post_type => $post_type_obj) {
            if (in_array($post_type, $excluded_post_types, true)) {
                continue;
            }
            $available[$post_type] = $post_type_obj->labels->name;
        }

        return $available;
    }

    /**
     * Render AWS configuration section description
     */
    public function render_aws_section_description()
    {
        ?>
        <p><?php esc_html_e('Configure AWS EventBridge connection settings.', 'eventbridge-post-events'); ?></p>
        <p class="description">
            <strong><?php esc_html_e('Note:', 'eventbridge-post-events'); ?></strong>
            <?php esc_html_e('These settings can be overridden by defining constants in wp-config.php (EVENT_BUS_NAME, EVENT_SOURCE_NAME, EVENT_BRIDGE_REGION). Constants take precedence over admin settings.', 'eventbridge-post-events'); ?>
        </p>
        <?php
    }

    /**
     * Render event bus name field
     */
    public function render_event_bus_name_field()
    {
        $value = $this->settings['event_bus_name'];
        $current_value = $this->get_setting('event_bus_name');
        $is_constant_override = $this->locked_constant_value('EVENT_BUS_NAME') !== null;
        ?>
        <input type="text"
               name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[event_bus_name]"
               value="<?php echo esc_attr($value); ?>"
               class="regular-text"
               <?php echo $is_constant_override ? 'disabled' : ''; ?>>
        <?php if ($is_constant_override): ?>
            <p class="description" style="color: #d63638;">
                <strong><?php esc_html_e('Overridden by EVENT_BUS_NAME constant:', 'eventbridge-post-events'); ?></strong>
                <code><?php echo esc_html($current_value); ?></code>
            </p>
        <?php else: ?>
            <p class="description">
                <?php esc_html_e('The name of the EventBridge event bus (e.g., default, custom-bus) or ARN (e.g., arn:aws:events:us-east-1:123456789012:event-bus/my-bus). Max 256 characters.', 'eventbridge-post-events'); ?>
            </p>
        <?php endif; ?>
        <?php
    }

    /**
     * Render event source name field
     */
    public function render_event_source_name_field()
    {
        $value = $this->settings['event_source_name'];
        $current_value = $this->get_setting('event_source_name');
        $is_constant_override = $this->locked_constant_value('EVENT_SOURCE_NAME') !== null;
        ?>
        <input type="text"
               name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[event_source_name]"
               value="<?php echo esc_attr($value); ?>"
               class="regular-text"
               <?php echo $is_constant_override ? 'disabled' : ''; ?>>
        <?php if ($is_constant_override): ?>
            <p class="description" style="color: #d63638;">
                <strong><?php esc_html_e('Overridden by EVENT_SOURCE_NAME constant:', 'eventbridge-post-events'); ?></strong>
                <code><?php echo esc_html($current_value); ?></code>
            </p>
        <?php else: ?>
            <p class="description">
                <?php esc_html_e('The source identifier for events (e.g., wordpress, com.example.app, aws.partner/source). Max 256 characters.', 'eventbridge-post-events'); ?>
            </p>
        <?php endif; ?>
        <?php
    }

    /**
     * Render AWS region override field
     */
    public function render_aws_region_field()
    {
        $value = $this->settings['aws_region_override'];
        $region_constant = $this->locked_constant_value('EVENT_BRIDGE_REGION');
        $is_constant_override = $region_constant !== null && eventbridge_is_valid_region($region_constant);
        $current_value = $is_constant_override ? $region_constant : $value;
        $detected_region = ($this->send_enabled && $this->region_source !== 'fallback') ? $this->region : '';
        ?>
        <input type="text"
               name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[aws_region_override]"
               value="<?php echo esc_attr($value); ?>"
               class="regular-text"
               placeholder="<?php echo esc_attr($detected_region); ?>"
               <?php echo $is_constant_override ? 'disabled' : ''; ?>>
        <?php if ($is_constant_override): ?>
            <p class="description" style="color: #d63638;">
                <strong><?php esc_html_e('Overridden by EVENT_BRIDGE_REGION constant:', 'eventbridge-post-events'); ?></strong>
                <code><?php echo esc_html($current_value); ?></code>
            </p>
        <?php else: ?>
            <p class="description">
                <?php
                if ($detected_region === '') {
                    esc_html_e('No region was detected. Events are not sent until a region is set or instance metadata provides one. Format: us-east-1, ap-northeast-1, etc.', 'eventbridge-post-events');
                } else {
                    printf(
                        esc_html__('Override the detected AWS region (%s). Leave blank to use instance metadata. If detection fails, events are not sent. Format: us-east-1, ap-northeast-1, etc.', 'eventbridge-post-events'),
                        '<code>' . esc_html($detected_region) . '</code>'
                    );
                }
                ?>
            </p>
        <?php endif; ?>
        <?php
    }

    /**
     * Render section description
     */
    public function render_section_description()
    {
        echo '<p>' . esc_html__('Choose how events are sent to EventBridge.', 'eventbridge-post-events') . '</p>';
        echo '<p>' . esc_html__('Detail types are post.published, post.updated, post.scheduled, post.unpublished, post.deleted, and connection.test.', 'eventbridge-post-events') . '</p>';
        echo '<p>' . esc_html__('Publishing events send id, title, excerpt, status, previous_status, updated_at, permalink, api_url, and post_type in data. Delete events send id and post_type. The post content is not included.', 'eventbridge-post-events') . '</p>';
    }

    /**
     * Render send mode field
     */
    public function render_send_mode_field()
    {
        $current = $this->get_setting('send_mode');
        ?>
        <fieldset>
            <label>
                <input type="radio" name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[send_mode]" value="sync" <?php checked($current, 'sync'); ?>>
                <?php esc_html_e('Synchronous', 'eventbridge-post-events'); ?>
            </label>
            <p class="description"><?php esc_html_e('Send to EventBridge while the post is saved. The screen waits until the request finishes.', 'eventbridge-post-events'); ?></p>
            <br>

            <label>
                <input type="radio" name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[send_mode]" value="async" <?php checked($current, 'async'); ?>>
                <?php esc_html_e('Asynchronous (recommended)', 'eventbridge-post-events'); ?>
            </label>
            <p class="description"><?php esc_html_e('Send in the background with wp-cron. The editor is not blocked. Events wait until wp-cron runs. When DISABLE_WP_CRON is set, call wp-cron.php from a server cron job.', 'eventbridge-post-events'); ?></p>
        </fieldset>
        <?php
    }

    /**
     * Render post types field
     */
    public function render_post_types_field()
    {
        $enabled_post_types = $this->get_setting('enabled_post_types');
        $available_post_types = $this->get_available_post_types();

        if (empty($available_post_types)) {
            echo '<p>' . esc_html__('No post types are available.', 'eventbridge-post-events') . '</p>';
            return;
        }
        ?>
        <fieldset>
            <p class="description eventbridge-post-types-description">
                <?php esc_html_e('Choose which post types send events to EventBridge.', 'eventbridge-post-events'); ?>
            </p>
            <?php foreach ($available_post_types as $post_type => $label) : ?>
                <label class="eventbridge-post-type-label">
                    <input type="checkbox"
                           name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[enabled_post_types][]"
                           value="<?php echo esc_attr($post_type); ?>"
                           <?php checked(in_array($post_type, $enabled_post_types, true)); ?>>
                    <?php echo esc_html($label); ?>
                    <code class="eventbridge-post-type-slug"><?php echo esc_html($post_type); ?></code>
                </label>
            <?php endforeach; ?>
            <p class="description eventbridge-post-types-note">
                <?php esc_html_e('Select at least one post type. If none are selected, Posts is used.', 'eventbridge-post-events'); ?>
            </p>
        </fieldset>
        <?php
    }

    /**
     * Render debug logging field
     */
    public function render_debug_logging_field()
    {
        $enabled = $this->get_setting('enable_debug_logging');
        ?>
        <label>
            <input type="checkbox"
                   name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[enable_debug_logging]"
                   value="1"
                   <?php checked($enabled, true); ?>>
            <?php esc_html_e('Enable debug logging', 'eventbridge-post-events'); ?>
        </label>
        <p class="description">
            <?php esc_html_e('Logs plugin operations to a dedicated log file for debugging purposes. Logs are stored in wp-content/eventbridge-logs/eventbridge.log', 'eventbridge-post-events'); ?>
        </p>
        <?php
    }

    /**
     * Render log level field
     */
    public function render_log_level_field()
    {
        $current_level = $this->get_setting('debug_log_level');
        $enabled = $this->get_setting('enable_debug_logging');
        $disabled = !$enabled ? 'disabled' : '';
        ?>
        <select name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[debug_log_level]" <?php echo esc_attr($disabled); ?>>
            <option value="error" <?php selected($current_level, 'error'); ?>>
                <?php esc_html_e('Error - Only log errors', 'eventbridge-post-events'); ?>
            </option>
            <option value="info" <?php selected($current_level, 'info'); ?>>
                <?php esc_html_e('Info - Log errors and informational messages', 'eventbridge-post-events'); ?>
            </option>
            <option value="debug" <?php selected($current_level, 'debug'); ?>>
                <?php esc_html_e('Debug - Log everything including debug messages', 'eventbridge-post-events'); ?>
            </option>
        </select>
        <p class="description">
            <?php
            if (!$enabled) {
                esc_html_e('Enable debug logging to configure the log level.', 'eventbridge-post-events');
            } else {
                esc_html_e('Select the minimum level of messages to log. Debug includes all messages, Info excludes debug messages, Error only logs errors.', 'eventbridge-post-events');
            }
            ?>
        </p>
        <?php
    }

    /**
     * Get the path to the log file
     *
     * @return string Full path to the log file
     */
    private function get_log_file_path()
    {
        $upload_dir = wp_upload_dir();
        $log_dir = dirname($upload_dir['basedir']) . '/' . self::LOG_DIR_NAME;
        return $log_dir . '/eventbridge.log';
    }

    /**
     * Ensure the log directory exists and is protected
     *
     * @return bool True if directory exists or was created successfully
     */
    private function ensure_log_directory()
    {
        $upload_dir = wp_upload_dir();
        $log_dir = dirname($upload_dir['basedir']) . '/' . self::LOG_DIR_NAME;

        // Create directory if it doesn't exist
        if (!file_exists($log_dir)) {
            if (!wp_mkdir_p($log_dir)) {
                return false;
            }
        }

        // Create .htaccess file with modern Apache directives and legacy fallback
        $htaccess_file = $log_dir . '/.htaccess';
        if (!file_exists($htaccess_file)) {
            $htaccess_content = "# Deny all access to this directory\n";
            $htaccess_content .= "<IfModule mod_authz_core.c>\n";
            $htaccess_content .= "    Require all denied\n";
            $htaccess_content .= "</IfModule>\n";
            $htaccess_content .= "<IfModule !mod_authz_core.c>\n";
            $htaccess_content .= "    Deny from all\n";
            $htaccess_content .= "</IfModule>\n";

            // Write atomically using temp file + rename
            $temp_file = $htaccess_file . '.tmp';
            if (file_put_contents($temp_file, $htaccess_content) !== false) {
                rename($temp_file, $htaccess_file);
            }
        }

        // Create web.config for IIS with deny-all rule
        $webconfig_file = $log_dir . '/web.config';
        if (!file_exists($webconfig_file)) {
            $webconfig_content = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
            $webconfig_content .= "<configuration>\n";
            $webconfig_content .= "  <system.webServer>\n";
            $webconfig_content .= "    <security>\n";
            $webconfig_content .= "      <authorization>\n";
            $webconfig_content .= "        <remove users=\"*\" roles=\"\" verbs=\"\" />\n";
            $webconfig_content .= "        <add accessType=\"Deny\" users=\"*\" />\n";
            $webconfig_content .= "      </authorization>\n";
            $webconfig_content .= "    </security>\n";
            $webconfig_content .= "  </system.webServer>\n";
            $webconfig_content .= "</configuration>\n";

            // Write atomically using temp file + rename
            $temp_file = $webconfig_file . '.tmp';
            if (file_put_contents($temp_file, $webconfig_content) !== false) {
                rename($temp_file, $webconfig_file);
            }
        }

        // Create index.php to prevent directory listing
        $index_file = $log_dir . '/index.php';
        if (!file_exists($index_file)) {
            $index_content = "<?php\n// Silence is golden.\n";

            // Write atomically using temp file + rename
            $temp_file = $index_file . '.tmp';
            if (file_put_contents($temp_file, $index_content) !== false) {
                rename($temp_file, $index_file);
            }
        }

        return true;
    }

    /**
     * Read the last N lines from a file efficiently without loading entire file into memory
     *
     * @param string $file_path Path to the file
     * @param int $num_lines Number of lines to read from the end
     * @return array|false Array of lines or false on failure
     */
    private function read_last_lines($file_path, $num_lines = 20)
    {
        if (!is_readable($file_path)) {
            return false;
        }

        $file = @fopen($file_path, 'r');
        if (!$file) {
            return false;
        }

        // Get file size
        fseek($file, 0, SEEK_END);
        $file_size = ftell($file);

        // If file is empty
        if ($file_size === 0) {
            fclose($file);
            return array();
        }

        // Read file in chunks from the end
        $lines = array();
        $chunk_size = 4096;
        $position = $file_size;
        $buffer = '';

        while (count($lines) < $num_lines && $position > 0) {
            // Calculate chunk to read
            $read_size = min($chunk_size, $position);
            $position -= $read_size;

            // Read chunk
            fseek($file, $position, SEEK_SET);
            $chunk = fread($file, $read_size);

            // Prepend to buffer
            $buffer = $chunk . $buffer;

            // Extract complete lines
            $buffer_lines = explode("\n", $buffer);

            // Keep the incomplete first line in buffer
            if ($position > 0) {
                $buffer = array_shift($buffer_lines);
            } else {
                $buffer = '';
            }

            // Add lines to result (in reverse since we're reading backwards)
            while (count($buffer_lines) > 0 && count($lines) < $num_lines) {
                $line = array_pop($buffer_lines);
                if ($line !== '') {
                    array_unshift($lines, $line);
                }
            }
        }

        fclose($file);
        return $lines;
    }

    /**
     * Check if a message at the given level should be logged
     *
     * @param string $message_level The level of the message (error, info, debug)
     * @return bool True if the message should be logged
     */
    private function should_log($message_level)
    {
        if (!$this->get_setting('enable_debug_logging')) {
            return false;
        }

        $configured_level = $this->get_setting('debug_log_level');

        // Define level hierarchy (lower number = higher priority)
        $level_priority = array(
            'error' => 1,
            'info' => 2,
            'debug' => 3,
        );

        $message_priority = isset($level_priority[$message_level]) ? $level_priority[$message_level] : 999;
        $configured_priority = isset($level_priority[$configured_level]) ? $level_priority[$configured_level] : 1;

        // Log if configured level priority >= message level priority
        return $configured_priority >= $message_priority;
    }

    /**
     * Write a log entry to the log file
     *
     * @param string $level Log level (error, info, debug)
     * @param string $message Log message
     * @param array $context Optional context data
     */
    private function write_log($level, $message, $context = array())
    {
        if (!$this->should_log($level)) {
            return;
        }

        if (!$this->ensure_log_directory()) {
            return;
        }

        $log_file = $this->get_log_file_path();
        $timestamp = current_time('Y-m-d H:i:s');
        $level_upper = strtoupper($level);

        // Format context data (redact credentials and tokens)
        $context_str = '';
        if (!empty($context)) {
            $context_parts = array();
            foreach ($context as $key => $value) {
                $context_parts[] = $key . '=' . $this->format_log_context_value($key, $value);
            }
            $context_str = ' [' . implode(', ', $context_parts) . ']';
        }

        $log_entry = sprintf(
            "[%s] %s: %s%s\n",
            $timestamp,
            $level_upper,
            $message,
            $context_str
        );

        // Append to log file
        if (false === file_put_contents($log_file, $log_entry, FILE_APPEND)) {
            error_log('EventBridge: Failed to write to log file: ' . $log_file);
        }
    }

    /**
     * Log an error message
     *
     * @param string $message Log message
     * @param array $context Optional context data
     */
    public function log_error($message, $context = array())
    {
        $this->write_log('error', $message, $context);
    }

    /**
     * Log an info message
     *
     * @param string $message Log message
     * @param array $context Optional context data
     */
    public function log_info($message, $context = array())
    {
        $this->write_log('info', $message, $context);
    }

    /**
     * Log a debug message
     *
     * @param string $message Log message
     * @param array $context Optional context data
     */
    public function log_debug($message, $context = array())
    {
        $this->write_log('debug', $message, $context);
    }

    /**
     * Format one log context value, redacting secrets and session tokens.
     *
     * @param mixed $key Context key
     * @param mixed $value Context value
     * @return string
     */
    private function format_log_context_value($key, $value)
    {
        if ($this->is_sensitive_log_context_key($key)) {
            return '[REDACTED]';
        }

        if (is_array($value) || is_object($value)) {
            $encoded = wp_json_encode($value);
            return $encoded !== false ? $encoded : '[unserializable]';
        }

        return (string) $value;
    }

    /**
     * @param mixed $key Log context array key
     * @return bool
     */
    private function is_sensitive_log_context_key($key)
    {
        if (!is_string($key)) {
            return true;
        }

        $normalized = strtolower($key);
        $needles = array('secret', 'password', 'token', 'authorization', 'credential');
        foreach ($needles as $needle) {
            if (strpos($normalized, $needle) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Capability, HTTP method, and nonce checks for admin-post handlers.
     *
     * @param string $nonce_action Nonce action name
     * @param string $nonce_field POST field containing the nonce
     * @return void
     */
    private function verify_admin_post_request($nonce_action, $nonce_field)
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You do not have permission to perform this action.', 'eventbridge-post-events'));
        }

        if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'POST') {
            wp_die(
                esc_html__('Invalid request method.', 'eventbridge-post-events'),
                esc_html__('EventBridge Post Events', 'eventbridge-post-events'),
                array('response' => 405)
            );
        }

        if (!isset($_POST[$nonce_field]) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST[$nonce_field])), $nonce_action)) {
            wp_die(esc_html__('Security check failed.', 'eventbridge-post-events'));
        }
    }

    /**
     * Display and delete transient messages
     * Reduces duplication for displaying settings errors stored in transients
     *
     * @param string $transient_name The transient name to check and display
     */
    private function display_transient_messages($transient_name)
    {
        $messages = get_transient($transient_name);
        if ($messages) {
            foreach ($messages as $message) {
                printf(
                    '<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
                    esc_attr($message['type']),
                    esc_html($message['message'])
                );
            }
            delete_transient($transient_name);
        }
    }

    /**
     * Render settings page
     */
    public function render_settings_page()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        ?>
        <div class="wrap">
            <h1><?php echo esc_html(get_admin_page_title()); ?></h1>

            <?php
            // Display settings errors/success messages
            settings_errors('eventbridge_test');
            settings_errors('eventbridge_metrics');

            // Display transient messages
            $this->display_transient_messages('eventbridge_test_result');
            $this->display_transient_messages('eventbridge_metrics_result');

            // Display current metrics
            $metrics = get_option(self::OPTION_METRICS, array(
                'successful_events' => 0,
                'failed_events' => 0,
                'transient_failures' => 0,
                'permanent_failures' => 0
            ));
            $failure_details = get_option(self::OPTION_FAILURE_DETAILS, array('last_failure_time' => null, 'messages' => array()));

            // Use effective region (respects aws_region_override setting)
            $effective_region = ($this->send_enabled && $this->region_source !== 'fallback') ? $this->region : '';
            ?>

            <!-- Diagnostics & Status Section -->
            <div class="card" style="max-width:800px;margin-bottom:20px;">
                <h2><?php esc_html_e('Diagnostics & Status', 'eventbridge-post-events'); ?></h2>
                <table class="form-table">
                    <tr>
                        <th><?php esc_html_e('Detected Region', 'eventbridge-post-events'); ?></th>
                        <td><code><?php echo esc_html($effective_region ?: __('Not detected', 'eventbridge-post-events')); ?></code></td>
                    </tr>
                    <tr>
                        <th><?php esc_html_e('Credential Source', 'eventbridge-post-events'); ?></th>
                        <td><code><?php echo esc_html($this->credential_source ?: __('Unknown', 'eventbridge-post-events')); ?></code></td>
                    </tr>
                    <tr>
                        <th><?php esc_html_e('Event Bus Name', 'eventbridge-post-events'); ?></th>
                        <td>
                            <code><?php echo esc_html($this->get_setting('event_bus_name')); ?></code>
                            <?php if ($this->locked_constant_value('EVENT_BUS_NAME') !== null): ?>
                                <span style="color:#d63638;"> (<?php esc_html_e('constant override', 'eventbridge-post-events'); ?>)</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th><?php esc_html_e('Event Source Name', 'eventbridge-post-events'); ?></th>
                        <td>
                            <code><?php echo esc_html($this->get_setting('event_source_name')); ?></code>
                            <?php if ($this->locked_constant_value('EVENT_SOURCE_NAME') !== null): ?>
                                <span style="color:#d63638;"> (<?php esc_html_e('constant override', 'eventbridge-post-events'); ?>)</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                </table>

                <h3><?php esc_html_e('Metrics', 'eventbridge-post-events'); ?></h3>
                <table class="form-table">
                    <tr>
                        <th><?php esc_html_e('Successful Events', 'eventbridge-post-events'); ?></th>
                        <td><strong style="color:green;"><?php echo esc_html($metrics['successful_events']); ?></strong></td>
                    </tr>
                    <tr>
                        <th><?php esc_html_e('Failed Events', 'eventbridge-post-events'); ?></th>
                        <td><strong style="color:<?php echo $metrics['failed_events'] > 0 ? 'red' : 'inherit'; ?>;"><?php echo esc_html($metrics['failed_events']); ?></strong></td>
                    </tr>
                    <tr>
                        <th style="padding-left:20px;"><?php esc_html_e('Transient failures', 'eventbridge-post-events'); ?></th>
                        <td><strong style="color:orange;"><?php echo esc_html(isset($metrics['transient_failures']) ? $metrics['transient_failures'] : 0); ?></strong> <span class="description"><?php esc_html_e('(can retry)', 'eventbridge-post-events'); ?></span></td>
                    </tr>
                    <tr>
                        <th style="padding-left:20px;"><?php esc_html_e('Permanent failures', 'eventbridge-post-events'); ?></th>
                        <td><strong style="color:red;"><?php echo esc_html(isset($metrics['permanent_failures']) ? $metrics['permanent_failures'] : 0); ?></strong> <span class="description"><?php esc_html_e('(check configuration)', 'eventbridge-post-events'); ?></span></td>
                    </tr>
                    <?php if (!empty($failure_details['last_failure_time'])): ?>
                    <tr>
                        <th><?php esc_html_e('Last Failure', 'eventbridge-post-events'); ?></th>
                        <td>
                            <?php echo esc_html($failure_details['last_failure_time']); ?>
                            <?php if (!empty($failure_details['messages'])):
                                $last_index = count($failure_details['messages']) - 1;
                                $last_message = isset($failure_details['messages'][$last_index]['message']) ? $failure_details['messages'][$last_index]['message'] : '';
                            ?>
                                <br><span class="description" style="color:#d63638;"><?php echo esc_html($last_message); ?></span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endif; ?>
                </table>

                <div>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display:inline;">
                        <?php wp_nonce_field('eventbridge_test_connection', 'eventbridge_test_nonce'); ?>
                        <input type="hidden" name="action" value="eventbridge_test_connection">
                        <?php submit_button(__('Test Connection', 'eventbridge-post-events'), 'secondary', 'test_connection', false); ?>
                    </form>

                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display:inline;margin-left:10px;">
                        <?php wp_nonce_field('eventbridge_reset_metrics', 'eventbridge_reset_nonce'); ?>
                        <input type="hidden" name="action" value="eventbridge_reset_metrics">
                        <?php submit_button(__('Reset Metrics', 'eventbridge-post-events'), 'secondary', 'reset_metrics', false); ?>
                    </form>
                </div>
            </div>

            <?php if ($this->get_setting('enable_debug_logging')): ?>
            <!-- Debug Logging Section -->
            <div class="card" style="max-width:800px;margin-bottom:20px;">
                <h2><?php esc_html_e('Debug Logs', 'eventbridge-post-events'); ?></h2>
                <p>
                    <strong><?php esc_html_e('Log File Path:', 'eventbridge-post-events'); ?></strong>
                    <code><?php echo esc_html($this->get_log_file_path()); ?></code>
                </p>

                <h3><?php esc_html_e('Recent Log Entries (Last 20 lines)', 'eventbridge-post-events'); ?></h3>
                <?php
                $log_file = $this->get_log_file_path();
                if (file_exists($log_file) && is_readable($log_file)) {
                    $recent_lines = $this->read_last_lines($log_file, 20);
                    if ($recent_lines !== false && count($recent_lines) > 0) {
                        echo '<pre style="background:#f5f5f5;padding:10px;overflow-x:auto;max-height:400px;overflow-y:auto;font-size:12px;border:1px solid #ddd;">';
                        foreach ($recent_lines as $line) {
                            echo esc_html($line) . "\n";
                        }
                        echo '</pre>';
                    } else {
                        echo '<p>' . esc_html__('Log file is empty.', 'eventbridge-post-events') . '</p>';
                    }
                } else {
                    echo '<p>' . esc_html__('Log file does not exist or is not readable.', 'eventbridge-post-events') . '</p>';
                }
                ?>

                <div style="margin-top:15px;">
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display:inline;">
                        <?php wp_nonce_field('eventbridge_clear_logs', 'eventbridge_clear_logs_nonce'); ?>
                        <input type="hidden" name="action" value="eventbridge_clear_logs">
                        <?php submit_button(__('Clear Logs', 'eventbridge-post-events'), 'secondary', 'clear_logs', false); ?>
                    </form>
                </div>
            </div>
            <?php endif; ?>

            <form action="options.php" method="post">
                <?php
                settings_fields('eventbridge_settings_group');
                do_settings_sections('eventbridge-settings');
                submit_button(__('Save Settings', 'eventbridge-post-events'));
                ?>
            </form>
        </div>
        <?php
    }

    /**
     * Load metrics from WordPress options table
     */
    private function load_metrics()
    {
        $metrics = get_option(self::OPTION_METRICS, array(
            'successful_events' => 0,
            'failed_events' => 0,
            'transient_failures' => 0,
            'permanent_failures' => 0
        ));

        $this->successful_events = (int) $metrics['successful_events'];
        $this->failed_events = (int) $metrics['failed_events'];
        $this->transient_failures = (int) (isset($metrics['transient_failures']) ? $metrics['transient_failures'] : 0);
        $this->permanent_failures = (int) (isset($metrics['permanent_failures']) ? $metrics['permanent_failures'] : 0);
    }

    /**
     * Save metrics to WordPress options table
     * Uses single serialized option with autoload=false for performance
     */
    private function save_metrics()
    {
        $metrics = array(
            'successful_events' => $this->successful_events,
            'failed_events' => $this->failed_events,
            'transient_failures' => $this->transient_failures,
            'permanent_failures' => $this->permanent_failures
        );
        update_option(self::OPTION_METRICS, $metrics, false);
    }

    /**
     * Record a successful event
     */
    private function record_success()
    {
        $this->successful_events++;
        $this->save_metrics();
    }

    /**
     * Record a failed event
     * Consolidates DB writes to reduce I/O and race conditions
     *
     * @param string $error_message The error message
     * @param bool $is_transient Whether the failure is transient (retryable) or permanent
     */
    private function record_failure($error_message, $is_transient = false)
    {
        // Increment in-memory counters
        $this->failed_events++;
        if ($is_transient) {
            $this->transient_failures++;
        } else {
            $this->permanent_failures++;
        }

        // Read, mutate, and write failure details in one operation
        $failure_details = get_option(self::OPTION_FAILURE_DETAILS, array(
            'last_failure_time' => null,
            'messages' => array()
        ));

        $failure_details['last_failure_time'] = current_time('mysql');
        $failure_details['messages'][] = array(
            'time' => current_time('mysql'),
            'message' => $error_message,
            'type' => $is_transient ? 'transient' : 'permanent'
        );

        // Keep only the last 10 failure messages
        if (count($failure_details['messages']) > 10) {
            $failure_details['messages'] = array_slice($failure_details['messages'], -10);
        }

        // Two DB writes total: one for metrics, one for failure details
        update_option(self::OPTION_FAILURE_DETAILS, $failure_details, false);
        $this->save_metrics();
    }

    /**
     * Track event result and update metrics
     * Consolidates duplicated logic from send_post_event and send_delete_post_event
     *
     * @param array $result The result array from sendEvent()
     */
    private function track_event_result($result)
    {
        if ($result['success']) {
            $this->record_success();
        } else {
            $error_message = isset($result['error']) ? $result['error'] : 'Unknown error';
            $is_transient = isset($result['is_transient']) ? $result['is_transient'] : false;
            $this->record_failure($error_message, $is_transient);
        }
    }


    /**
     * イベントエンベロープを作成する
     *
     * @param array $data イベントデータ
     * @param string $correlation_id コリレーションID
     * @return array イベントエンベロープ
     */
    private function create_event_envelope($data, $correlation_id)
    {
        return array(
            'event_id' => wp_generate_uuid4(),
            'event_timestamp' => current_time('c'), // ISO 8601 format
            'event_version' => '1.0',
            'source_system' => get_bloginfo('url'),
            'correlation_id' => $correlation_id,
            'data' => $data
        );
    }

    /**
     * コリレーションIDを取得または生成する
     *
     * @param int $post_id 投稿ID
     * @return string コリレーションID
     */
    private function get_or_create_correlation_id($post_id)
    {
        $correlation_id = get_post_meta($post_id, '_event_correlation_id', true);

        if (empty($correlation_id)) {
            $correlation_id = wp_generate_uuid4();

            $added = add_post_meta($post_id, '_event_correlation_id', $correlation_id, true);

            if ($added === false) {
                $correlation_id = get_post_meta($post_id, '_event_correlation_id', true);

                if (empty($correlation_id)) {
                    $correlation_id = wp_generate_uuid4();
                    update_post_meta($post_id, '_event_correlation_id', $correlation_id);
                    error_log(sprintf(
                        '[EventBridge] Corrected empty correlation ID for post ID %d: %s',
                        $post_id,
                        $correlation_id
                    ));
                }
            }
        }

        return $correlation_id;
    }


    /**
     * Prepare event payload based on format setting
     *
     * @param array $event_data イベントデータ
     * @param int $post_id 投稿ID
     * @param bool $is_delete_event Whether this is a delete event (avoids unnecessary meta writes)
     * @return array イベントペイロード
     */
    private function prepare_event_payload($event_data, $post_id, $is_delete_event = false)
    {
        // Always use envelope format
        $correlation_id = $is_delete_event
            ? $this->get_existing_correlation_id($post_id)
            : $this->get_or_create_correlation_id($post_id);
        return $this->create_event_envelope($event_data, $correlation_id);
    }

    /**
     * Get existing correlation ID without creating a new one
     * Used for delete events to avoid unnecessary DB writes
     *
     * @param int $post_id 投稿ID
     * @return string コリレーションID (existing or newly generated without saving)
     */
    private function get_existing_correlation_id($post_id)
    {
        $correlation_id = get_post_meta($post_id, '_event_correlation_id', true);

        // If no existing correlation ID, generate one but don't save it
        // (the post is being deleted anyway)
        if (empty($correlation_id)) {
            $correlation_id = wp_generate_uuid4();
        }

        return $correlation_id;
    }

    /**
     * 投稿のイベントをEventBridgeに送信する
     *
     * @param string $new_status 新しい投稿ステータス
     * @param string $old_status 前の投稿ステータス
     * @param WP_Post $post 投稿オブジェクト
     */
    public function send_post_event($new_status, $old_status, $post)
    {
        // Validate post object
        if (!($post instanceof WP_Post) || empty($post->ID)) {
            error_log('[EventBridge] Invalid post object provided to send_post_event');
            return;
        }

        // Check if this post type is enabled for EventBridge
        if (!$this->is_post_type_enabled($post->post_type)) {
            return;
        }

        // A published post leaving the public site (private, draft, pending, trash, ...).
        // Moving to the trash is reversible, so it is sent as post.unpublished;
        // post.deleted is sent only on permanent deletion (send_delete_post_event).
        $is_unpublish = $old_status === 'publish'
            && $new_status !== 'publish'
            && $new_status !== 'future';

        // Otherwise only handle publish and future status transitions
        if (!$is_unpublish && $new_status !== 'publish' && $new_status !== 'future') {
            return;
        }

        // Determine event type based on status transition
        if ($is_unpublish) {
            $event_name = 'post.unpublished';
        } elseif ($new_status === 'future') {
            // Scheduled post
            $event_name = 'post.scheduled';
        } elseif ($old_status === 'publish') {
            // Update to already published post (publish -> publish)
            $event_name = 'post.updated';
        } else {
            // New publish (from draft, future, etc.)
            $event_name = 'post.published';
        }

        // Safely get post properties with null checks
        $permalink = get_permalink($post->ID);
        $post_type = !empty($post->post_type) ? $post->post_type : 'post';
        $post_title = !empty($post->post_title) ? $post->post_title : '';
        $post_excerpt = !empty($post->post_excerpt) ? $post->post_excerpt : '';

        $api_url = $this->rest_api_url_for_post($post, $post_type);

        $event_data = array(
            'id' => (string)$post->ID,
            'title' => $post_title,
            'excerpt' => $post_excerpt,
            'status' => $new_status,
            'previous_status' => $old_status,
            'updated_at' => time(),
            'permalink' => $permalink,
            'api_url' => $api_url,
            'post_type' => $post_type
        );

        $event_payload = $this->prepare_event_payload($event_data, $post->ID);

        // Log event dispatch
        $this->log_info('Post event prepared for dispatch', array(
            'post_id' => $post->ID,
            'event_type' => $event_name,
            'post_type' => $post_type,
            'status_transition' => $old_status . ' -> ' . $new_status
        ));

        $this->dispatch_event($this->get_setting('event_source_name'), $event_name, $event_payload, array(
            'post_id' => $post->ID,
            'new_status' => $new_status,
            'old_status' => $old_status,
        ));
    }

    /**
     * 投稿削除のイベントをEventBridgeに送信する
     *
     * @param int $post_id 投稿ID
     */
    public function send_delete_post_event($post_id)
    {
        // Get post to check its type
        $post = get_post($post_id);
        if (!$post) {
            return;
        }

        // Check if this post type is enabled for EventBridge
        if (!$this->is_post_type_enabled($post->post_type)) {
            return;
        }

        $event_name = 'post.deleted';

        $event_data = array(
            'id' => (string)$post_id,
            'post_type' => $post->post_type
        );

        $event_payload = $this->prepare_event_payload($event_data, $post_id, true);

        // Log delete event
        $this->log_info('Delete event prepared for dispatch', array(
            'post_id' => $post_id,
            'event_type' => $event_name,
            'post_type' => $post->post_type
        ));

        $this->dispatch_event($this->get_setting('event_source_name'), $event_name, $event_payload, array(
            'post_id' => $post_id,
        ));
    }

    /**
     * Check if a post type is enabled for EventBridge events
     *
     * @param string $post_type Post type to check
     * @return bool True if enabled, false otherwise
     */
    private function is_post_type_enabled($post_type)
    {
        $enabled_post_types = $this->get_setting('enabled_post_types');
        if (!is_array($enabled_post_types)) {
            $enabled_post_types = array('post');
        }
        $enabled_post_types = apply_filters('eventbridge_enabled_post_types', $enabled_post_types, $post_type);
        if (!is_array($enabled_post_types)) {
            return false;
        }
        return in_array($post_type, $enabled_post_types, true);
    }

    /**
     * REST API URL for a post, using the post type's rest_namespace and rest_base.
     * Empty when the post type is not in the REST API.
     *
     * @param WP_Post $post
     * @param string  $post_type
     * @return string
     */
    private function rest_api_url_for_post($post, $post_type)
    {
        $post_type_obj = get_post_type_object($post_type);
        if (empty($post_type_obj) || empty($post_type_obj->show_in_rest)) {
            return '';
        }
        $rest_base = !empty($post_type_obj->rest_base) ? $post_type_obj->rest_base : $post_type;
        $namespace = !empty($post_type_obj->rest_namespace) ? $post_type_obj->rest_namespace : 'wp/v2';
        return get_rest_url(null, $namespace . '/' . $rest_base . '/' . $post->ID);
    }

    /**
     * Dispatch event based on send mode setting
     *
     * @param string $source イベントソース
     * @param string $event_name イベント名
     * @param array $event_payload イベントペイロード
     */
    private function dispatch_event($source, $event_name, $event_payload, $context = array())
    {
        if (!$this->send_enabled) {
            $this->log_info('Skipped event because no AWS region is configured', array(
                'event_name' => $event_name,
                'region_source' => $this->region_source,
            ));
            return null;
        }

        $event = $this->filter_event($source, $event_name, $event_payload, $context);
        if ($event === null) {
            return null;
        }

        $send_mode = $this->get_setting('send_mode');
        $this->log_debug('Dispatching event', array(
            'event_name' => $event['detail_type'],
            'send_mode' => $send_mode,
        ));

        if ($send_mode === 'sync') {
            return $this->do_send_event($event['source'], $event['detail_type'], $event['detail'], $event['event_bus_name']);
        }

        $scheduled_post_id = isset($context['post_id']) ? (string) $context['post_id'] : '';
        $scheduled = wp_schedule_single_event(time(), 'eventbridge_async_send_event', array(
            $event['source'],
            $event['detail_type'],
            $event['detail'],
            $event['event_bus_name'],
            $this->region,
            $scheduled_post_id,
        ));
        if ($scheduled === false || is_wp_error($scheduled)) {
            $this->log_error('Failed to schedule async EventBridge event', array(
                'event_name' => $event['detail_type'],
                'post_id' => $scheduled_post_id,
            ));
            return null;
        }
        if (function_exists('spawn_cron') && eventbridge_should_spawn_cron()) {
            spawn_cron();
        }
        return null;
    }

    /**
     * @param string $source
     * @param string $detail_type
     * @param array  $detail
     * @param array  $context
     * @return array|null
     */
    private function filter_event($source, $detail_type, $detail, $context)
    {
        $event = array(
            'detail_type' => $detail_type,
            'detail' => $detail,
            'source' => $source,
            'event_bus_name' => $this->get_setting('event_bus_name'),
            'post_id' => isset($context['post_id']) ? $context['post_id'] : null,
            'new_status' => isset($context['new_status']) ? $context['new_status'] : null,
            'old_status' => isset($context['old_status']) ? $context['old_status'] : null,
        );

        $filtered = apply_filters('eventbridge_event', $event);
        if ($filtered === null) {
            return null;
        }
        if (!is_array($filtered)
            || !isset($filtered['detail_type'], $filtered['detail'], $filtered['source'], $filtered['event_bus_name'])
            || !is_string($filtered['detail_type']) || $filtered['detail_type'] === ''
            || !$this->is_json_object($filtered['detail'])
            || !is_string($filtered['source']) || $filtered['source'] === ''
            || !is_string($filtered['event_bus_name']) || $filtered['event_bus_name'] === '') {
            $this->log_error('eventbridge_event filter returned an invalid event', array(
                'detail_type' => $detail_type,
            ));
            return null;
        }

        return $filtered;
    }

    /**
     * EventBridge Detail must encode as a JSON object.
     *
     * @param mixed $value
     * @return bool
     */
    private function is_json_object($value)
    {
        return is_array($value) && $value !== array() && !array_is_list($value);
    }

    /**
     * Execute the actual event sending and handle result tracking
     *
     * @param string $source イベントソース
     * @param string $detailType イベント詳細タイプ
     * @param array $detail イベント詳細データ
     * @return array 送信結果（success, error, response）
     */
    private function do_send_event($source, $detailType, $detail, $event_bus_name = null, $region = null)
    {
        if ($event_bus_name === null || $event_bus_name === '') {
            $event_bus_name = $this->get_setting('event_bus_name');
        }

        $this->log_debug('Sending event to EventBridge API', array(
            'source' => $source,
            'detail_type' => $detailType,
        ));

        $client = $this->get_client($event_bus_name, $region);
        if ($client === null) {
            $result = array(
                'success' => false,
                'error' => 'EventBridge region is not configured',
                'response' => null,
                'is_transient' => false,
            );
        } else {
            $result = $client->sendEvent($source, $detailType, $detail);
        }
        $this->track_event_result($result);

        if ($result['success']) {
            $this->log_info('Event sent successfully to EventBridge', array(
                'detail_type' => $detailType,
            ));
            do_action('eventbridge_send_succeeded', $source, $detailType, $detail, $result);
        } else {
            $error_message = isset($result['error']) ? $result['error'] : 'Unknown error';
            $is_transient = isset($result['is_transient']) ? $result['is_transient'] : false;
            $http_code = isset($result['response']['http_code']) ? $result['response']['http_code'] : 'N/A';

            $this->log_error('EventBridge API call failed', array(
                'detail_type' => $detailType,
                'error' => $error_message,
                'http_code' => $http_code,
                'is_transient' => $is_transient ? 'yes' : 'no',
            ));

            do_action('eventbridge_send_failed', $source, $detailType, $detail, $result);
        }

        return $result;
    }

    /**
     * 非同期でEventBridgeにイベントを送信する（バックグラウンド処理）
     *
     * @param string $source イベントソース
     * @param string $detailType イベント詳細タイプ
     * @param array $detail イベント詳細データ
     * @return array 送信結果（success, error, response）
     */
    public function async_send_event($source, $detailType, $detail, $event_bus_name = null, $scheduled_region = null, $scheduled_post_id = null)
    {
        if (is_string($scheduled_region) && $scheduled_region !== '') {
            if (!eventbridge_is_valid_region($scheduled_region)) {
                $result = array(
                    'success' => false,
                    'error' => 'Scheduled region is invalid',
                    'response' => null,
                    'is_transient' => false,
                );
                $this->track_event_result($result);
                $this->log_error('Skipped scheduled event because its region is invalid', array(
                    'scheduled_region' => $scheduled_region,
                    'post_id' => $scheduled_post_id,
                ));
                do_action('eventbridge_send_failed', $source, $detailType, $detail, $result);
                return $result;
            }
            return $this->do_send_event($source, $detailType, $detail, $event_bus_name, $scheduled_region);
        }
        return $this->do_send_event($source, $detailType, $detail, $event_bus_name);
    }

    /**
     * Display admin notice for credential source and region fallback
     */
    public function display_config_notice()
    {
        // Only show to administrators
        if (!current_user_can('manage_options')) {
            return;
        }

        // Only show on admin pages
        if (!is_admin()) {
            return;
        }

        $messages = array();

        if ($this->credential_source === 'environment') {
            $messages[] = sprintf(
                '<strong>%s</strong> %s',
                esc_html__('Credential source:', 'eventbridge-post-events'),
                esc_html__('environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)', 'eventbridge-post-events')
            );
        }

        $stored_warnings = get_option('eventbridge_activation_warnings', array());
        if ($this->region_source !== 'fallback') {
            if (!empty($stored_warnings)) {
                delete_option('eventbridge_activation_warnings');
            }
        } elseif (is_array($stored_warnings) && $stored_warnings !== array()) {
            foreach ($stored_warnings as $warning) {
                if (is_string($warning) && $warning !== '') {
                    $messages[] = esc_html($warning);
                }
            }
        } else {
            $messages[] = esc_html__('No AWS region is configured. Events are not sent until EVENT_BRIDGE_REGION, the region override, or instance metadata provides one.', 'eventbridge-post-events');
        }

        if (!empty($messages)) {
            ?>
            <div class="notice notice-info">
                <p><strong><?php esc_html_e('EventBridge Post Events', 'eventbridge-post-events'); ?></strong></p>
                <ul style="list-style: disc; margin-left: 20px;">
                    <?php foreach ($messages as $message): ?>
                        <li><?php echo wp_kses_post($message); ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
            <?php
        }
    }

    /**
     * Display admin notice when failure count exceeds threshold
     */
    public function display_failure_notice()
    {
        // Only show to administrators
        if (!current_user_can('manage_options')) {
            return;
        }

        $dismissed = get_transient(self::TRANSIENT_NOTICE_DISMISSED);
        if ($dismissed !== false) {
            if (!is_numeric($dismissed) || (int) $this->failed_events <= (int) $dismissed) {
                return;
            }
        }

        // Check if failure count exceeds threshold
        $failure_count = $this->failed_events;
        if ($failure_count < self::FAILURE_THRESHOLD) {
            return;
        }

        // Get failure details from consolidated option
        $failure_details = get_option(self::OPTION_FAILURE_DETAILS, array(
            'last_failure_time' => 'Unknown',
            'messages' => array()
        ));

        $last_failure_time = $failure_details['last_failure_time'] ?: 'Unknown';
        $failure_messages = $failure_details['messages'];
        $success_count = $this->successful_events;

        // Get most recent error message using array indexing (safer than end())
        $recent_error = 'Unknown error';
        if (!empty($failure_messages)) {
            $last_index = count($failure_messages) - 1;
            $recent_error = isset($failure_messages[$last_index]['message'])
                ? $failure_messages[$last_index]['message']
                : 'Unknown error';
        }

        // Create dismiss URL
        $dismiss_url = add_query_arg(array(
            'eventbridge_dismiss_notice' => '1',
            'eventbridge_nonce' => wp_create_nonce('eventbridge_dismiss_notice')
        ));

        // Display the notice
        ?>
        <div class="notice notice-error is-dismissible">
            <h3><?php esc_html_e('EventBridge Publishing Failures Detected', 'eventbridge-post-events'); ?></h3>
            <p><strong><?php esc_html_e('Action Required:', 'eventbridge-post-events'); ?></strong> <?php esc_html_e('EventBridge event publishing is experiencing failures.', 'eventbridge-post-events'); ?></p>
            <ul>
                <li><strong><?php esc_html_e('Failed Events:', 'eventbridge-post-events'); ?></strong> <?php echo esc_html($failure_count); ?></li>
                <li><strong><?php esc_html_e('Successful Events:', 'eventbridge-post-events'); ?></strong> <?php echo esc_html($success_count); ?></li>
                <li><strong><?php esc_html_e('Last Failure:', 'eventbridge-post-events'); ?></strong> <?php echo esc_html($last_failure_time); ?></li>
                <li><strong><?php esc_html_e('Recent Error:', 'eventbridge-post-events'); ?></strong> <?php echo esc_html($recent_error); ?></li>
            </ul>
            <p>
                <strong><?php esc_html_e('Recommended Actions:', 'eventbridge-post-events'); ?></strong>
            </p>
            <ol>
                <li><?php esc_html_e('Check your AWS EventBridge credentials (AWS_EVENTBRIDGE_ACCESS_KEY_ID and AWS_EVENTBRIDGE_SECRET_ACCESS_KEY)', 'eventbridge-post-events'); ?></li>
                <li><?php printf(esc_html__('Verify EventBridge event bus "%s" exists in region "%s"', 'eventbridge-post-events'), esc_html($this->get_setting('event_bus_name')), esc_html($this->region)); ?></li>
                <li>
                    <?php
                    // Check for known error log plugins before displaying link
                    if (defined('WP_DEBUG_LOG') && WP_DEBUG_LOG) {
                        $log_path = defined('WP_DEBUG_LOG') && is_string(WP_DEBUG_LOG) ? WP_DEBUG_LOG : WP_CONTENT_DIR . '/debug.log';
                        printf(
                            esc_html__('Check error logs at %s or enable WP_DEBUG_LOG in wp-config.php', 'eventbridge-post-events'),
                            '<code>' . esc_html($log_path) . '</code>'
                        );
                    } else {
                        esc_html_e('Enable WP_DEBUG_LOG in wp-config.php and check wp-content/debug.log for error details', 'eventbridge-post-events');
                    }
                    ?>
                </li>
                <li><?php esc_html_e('Ensure IAM permissions include "events:PutEvents" for the event bus', 'eventbridge-post-events'); ?></li>
            </ol>
            <p>
                <a href="<?php echo esc_url($dismiss_url); ?>" class="button button-primary"><?php esc_html_e('Dismiss for 24 hours', 'eventbridge-post-events'); ?></a>
            </p>
        </div>
        <?php
    }

    /**
     * Handle admin notice dismissal
     */
    public function handle_notice_dismissal()
    {
        // Check if dismiss action was triggered
        if (!isset($_GET['eventbridge_dismiss_notice'])) {
            return;
        }

        // Sanitize and unslash nonce before verification
        if (!isset($_GET['eventbridge_nonce'])) {
            return;
        }

        $nonce = sanitize_text_field(wp_unslash($_GET['eventbridge_nonce']));
        if (!wp_verify_nonce($nonce, 'eventbridge_dismiss_notice')) {
            return;
        }

        // Only allow administrators
        if (!current_user_can('manage_options')) {
            return;
        }

        set_transient(self::TRANSIENT_NOTICE_DISMISSED, (int) $this->failed_events, 24 * HOUR_IN_SECONDS);

        // Safely redirect to remove query parameters
        wp_safe_redirect(remove_query_arg(array('eventbridge_dismiss_notice', 'eventbridge_nonce')));
        exit;
    }

    /**
     * Handle test connection request
     */
    public function handle_test_connection()
    {
        $this->verify_admin_post_request('eventbridge_test_connection', 'eventbridge_test_nonce');

        if (empty($this->access_key) || empty($this->secret_key) || !$this->send_enabled) {
            add_settings_error(
                'eventbridge_test',
                'test_error_no_credentials',
                __('Cannot test connection: AWS credentials or region are not configured.', 'eventbridge-post-events'),
                'error'
            );
            set_transient('eventbridge_test_result', get_settings_errors('eventbridge_test'), 30);
            wp_safe_redirect(admin_url('options-general.php?page=eventbridge-settings'));
            exit;
        }

        $test_event_data = array(
            'test' => true,
            'timestamp' => current_time('c'),
            'message' => 'EventBridge connection test',
        );

        $test_event_payload = $this->create_event_envelope($test_event_data, wp_generate_uuid4());
        $event = $this->filter_event($this->get_setting('event_source_name'), 'connection.test', $test_event_payload, array());
        if ($event === null) {
            $result = array(
                'success' => false,
                'error' => 'eventbridge_event filter skipped the test event',
                'response' => null,
                'is_transient' => false,
            );
        } else {
            $result = $this->do_send_event($event['source'], $event['detail_type'], $event['detail'], $event['event_bus_name']);
        }

        $redirect_args = array();
        if ($result['success']) {
            $event_id = '';
            if (isset($result['response']['Entries'][0]['EventId'])) {
                $event_id = (string) $result['response']['Entries'][0]['EventId'];
            }
            $redirect_args['eventbridge_test'] = 'success';
            add_settings_error(
                'eventbridge_test',
                'test_success',
                sprintf(
                    /* translators: 1: event bus, 2: region, 3: source, 4: EventId */
                    __('Test event sent. Bus: %1$s. Region: %2$s. Source: %3$s. EventId: %4$s.', 'eventbridge-post-events'),
                    $event['event_bus_name'],
                    $this->region,
                    $event['source'],
                    $event_id !== '' ? $event_id : '-'
                ),
                'success'
            );
        } else {
            $redirect_args['eventbridge_test'] = 'error';
            $error_message = isset($result['error']) ? $result['error'] : 'Unknown error';
            add_settings_error(
                'eventbridge_test',
                'test_error',
                sprintf(__('Test event failed: %s', 'eventbridge-post-events'), $error_message),
                'error'
            );
        }

        set_transient('eventbridge_test_result', get_settings_errors('eventbridge_test'), 30);
        wp_safe_redirect(add_query_arg($redirect_args, admin_url('options-general.php?page=eventbridge-settings')));
        exit;
    }

    /**
     * Handle metrics reset request
     */
    public function handle_reset_metrics()
    {
        $this->verify_admin_post_request('eventbridge_reset_metrics', 'eventbridge_reset_nonce');

        // Reset metrics
        $this->successful_events = 0;
        $this->failed_events = 0;
        $this->transient_failures = 0;
        $this->permanent_failures = 0;
        $this->save_metrics();
        delete_transient(self::TRANSIENT_NOTICE_DISMISSED);

        // Clear failure details
        delete_option(self::OPTION_FAILURE_DETAILS);

        // Redirect with success message
        add_settings_error(
            'eventbridge_metrics',
            'metrics_reset',
            __('Metrics have been reset successfully.', 'eventbridge-post-events'),
            'success'
        );

        set_transient('eventbridge_metrics_result', get_settings_errors('eventbridge_metrics'), 30);
        wp_safe_redirect(add_query_arg('eventbridge_metrics_reset', '1', admin_url('options-general.php?page=eventbridge-settings')));
        exit;
    }

    /**
     * Handle clear logs request
     */
    public function handle_clear_logs()
    {
        $this->verify_admin_post_request('eventbridge_clear_logs', 'eventbridge_clear_logs_nonce');

        // Clear log file by truncating it
        $log_file = $this->get_log_file_path();
        $clear_success = true;
        if (file_exists($log_file)) {
            if (false === file_put_contents($log_file, '')) {
                $clear_success = false;
            }
        }

        // Redirect with appropriate message
        if ($clear_success) {
            add_settings_error(
                'eventbridge_test',
                'logs_cleared',
                __('Debug logs have been cleared successfully.', 'eventbridge-post-events'),
                'success'
            );
        } else {
            add_settings_error(
                'eventbridge_test',
                'logs_clear_failed',
                __('Failed to clear debug logs. Please check file permissions and disk space.', 'eventbridge-post-events'),
                'error'
            );
        }

        set_transient('eventbridge_test_result', get_settings_errors('eventbridge_test'), 30);
        wp_safe_redirect(admin_url('options-general.php?page=eventbridge-settings'));
        exit;
    }
}
