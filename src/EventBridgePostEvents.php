<?php

require_once __DIR__ . '/imds.php';
require_once __DIR__ . '/EventBridgePutEvents.php';

class EventBridgePostEvents
{
    private $region;
    private $client;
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
    const TRANSIENT_IMDS_TOKEN = EVENTBRIDGE_TRANSIENT_IMDS_TOKEN;
    const TRANSIENT_IMDS_IDENTITY = EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY;
    const TRANSIENT_IMDS_CREDENTIALS = EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS;
    const TRANSIENT_IMDS_FAILED = EVENTBRIDGE_TRANSIENT_IMDS_IDENTITY_FAILED;
    const TRANSIENT_IMDS_CREDENTIALS_FAILED = EVENTBRIDGE_TRANSIENT_IMDS_CREDENTIALS_FAILED;
    const TRANSIENT_CACHED_REGION = EVENTBRIDGE_TRANSIENT_CACHED_REGION;

    // IMDS configuration
    const IMDS_BASE_URL = EVENTBRIDGE_IMDS_BASE_URL;
    const IMDS_TIMEOUT = EVENTBRIDGE_IMDS_TIMEOUT;

    // IMDS cache durations
    const REGION_CACHE_DURATION = 86400;       // 24 hours for cached region from IMDS

    // Valid setting values
    const VALID_SEND_MODES = array('sync', 'async');
    const VALID_LOG_LEVELS = array('error', 'info', 'debug');

    // Logging constants
    const LOG_DIR_NAME = 'eventbridge-logs';

    // Settings defaults
    private $settings;

    /**
     * Get AWS credentials from environment variables, WordPress constants, or EC2 instance role
     * Resolution order: environment variables → WordPress constants → EC2 instance role → null
     *
     * @return array|null Array with 'access_key_id', 'secret_access_key', 'session_token' (optional), and 'source', or null if not available
     */
    private function get_aws_credentials()
    {
        $credentials = eventbridge_resolve_credentials();
        if ($credentials === null) {
            $this->log_error('AWS credentials could not be resolved from any source');
            return null;
        }

        if ($credentials['source'] === 'environment') {
            $this->log_debug('AWS credentials resolved from environment variables');
        } elseif ($credentials['source'] === 'constants') {
            $this->log_debug('AWS credentials resolved from WordPress constants');
        } else {
            $this->log_debug('AWS credentials resolved from EC2 instance role');
        }

        return $credentials;
    }

    /**
     * Region chosen before IMDS: a valid constant, else a valid saved override.
     *
     * @return array|null Array with 'region' and 'source', or null when neither applies.
     */
    private function configured_region()
    {
        if (defined('EVENT_BRIDGE_REGION')) {
            $region = constant('EVENT_BRIDGE_REGION');
            if (is_string($region) && $this->validate_region_format($region)) {
                return array(
                    'region' => $region,
                    'source' => 'constant',
                );
            }
            if (is_string($region) && trim($region) !== '') {
                error_log(sprintf(
                    '[EventBridge] EVENT_BRIDGE_REGION constant has invalid format: %s',
                    $region
                ));
            }
        }

        $stored = '';
        if (is_array($this->settings) && isset($this->settings['aws_region_override']) && is_string($this->settings['aws_region_override'])) {
            $stored = $this->settings['aws_region_override'];
        }
        if ($stored !== '' && $this->validate_region_format($stored)) {
            return array(
                'region' => $stored,
                'source' => 'setting',
            );
        }

        return null;
    }

    private function get_aws_region()
    {
        $configured = $this->configured_region();
        if ($configured !== null) {
            return $configured;
        }

        $cached_region_data = get_transient(self::TRANSIENT_CACHED_REGION);
        if (is_array($cached_region_data) && isset($cached_region_data['region']) && $this->validate_region_format($cached_region_data['region'])) {
            $source = isset($cached_region_data['source']) ? $cached_region_data['source'] : 'metadata';
            return array(
                'region' => $cached_region_data['region'],
                'source' => $source . '_cached',
            );
        }
        if ($cached_region_data !== false) {
            delete_transient(self::TRANSIENT_CACHED_REGION);
        }

        $should_try_imds = $this->should_try_imds();
        if ($should_try_imds) {
            $identity = eventbridge_get_instance_identity_imdsv2(true);
            if (!empty($identity['region']) && $this->validate_region_format($identity['region'])) {
                $region_data = array(
                    'region' => $identity['region'],
                    'source' => 'metadata',
                );
                set_transient(self::TRANSIENT_CACHED_REGION, $region_data, self::REGION_CACHE_DURATION);
                return $region_data;
            }
        }

        if (!$should_try_imds) {
            error_log('[EventBridge] IMDS disabled by eventbridge_should_try_imds filter: Using fallback region us-east-1 (no cached region available)');
        } else {
            error_log('[EventBridge] IMDS detection failed: Using fallback region us-east-1');
        }
        return array(
            'region' => 'us-east-1',
            'source' => 'fallback',
        );
    }

    /**
     * Validate AWS region format using regex pattern
     *
     * @param string $region Region string to validate
     * @return bool True if valid, false otherwise
     */
    private function validate_region_format($region)
    {
        // AWS region format: 2-3 letter prefix, dash, geographic area, dash, number
        // Examples: us-east-1, eu-west-2, ap-southeast-1, us-gov-west-1
        return preg_match(EventBridgePutEvents::REGION_FORMAT_REGEX, $region) === 1;
    }

    public function __construct()
    {
        // Load settings first
        $this->load_settings();

        // Settings page - always register regardless of credentials
        add_action('admin_menu', array($this, 'add_settings_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_styles'));

        // Get AWS credentials using resolution order: env vars → constants → instance role
        $credentials = $this->get_aws_credentials();
        if ($credentials === null) {
            add_action('admin_notices', function() {
                ?>
                <div class="notice notice-error">
                    <p><?php esc_html_e('EventBridge Post Events: AWS credentials are not configured. Please set environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY), wp-config.php constants (AWS_EVENTBRIDGE_ACCESS_KEY_ID, AWS_EVENTBRIDGE_SECRET_ACCESS_KEY), or EC2 instance role.', 'eventbridge-post-events'); ?></p>
                </div>
                <?php
            });
            return;
        }

        // Store credential source
        $this->credential_source = $credentials['source'];

        // Get region using resolution order: constant → metadata → fallback
        $region_info = $this->get_aws_region();
        $this->region = $region_info['region'];
        $this->region_source = $region_info['source'];

        // Store credentials for lazy client initialization
        $this->access_key = $credentials['access_key_id'];
        $this->secret_key = $credentials['secret_access_key'];
        $this->session_token = isset($credentials['session_token']) ? $credentials['session_token'] : null;
        // Note: Client will be initialized after settings are loaded to get event_bus_name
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
        add_action('eventbridge_async_send_event', array($this, 'async_send_event'), 10, 3);

        // EventBridge送信失敗時のハンドラー
        add_action('eventbridge_send_failed', array($this, 'handle_send_failure'), 10, 4);

        // Admin notice for failures
        add_action('admin_notices', array($this, 'display_failure_notice'));

        // Admin notice for credential source and region fallback
        add_action('admin_notices', array($this, 'display_config_notice'));

        // Handle notice dismissal
        add_action('admin_init', array($this, 'handle_notice_dismissal'));
    }

    /**
     * Get the effective AWS region considering aws_region_override setting
     *
     * @return string The effective region to use
     */
    private function get_effective_region()
    {
        $configured = $this->configured_region();
        if ($configured !== null) {
            return $configured['region'];
        }
        return is_string($this->region) ? $this->region : '';
    }

    /**
     * Get EventBridge client (lazy initialization)
     *
     * @return EventBridgePutEvents
     */
    private function get_client()
    {
        if ($this->client === null) {
            $event_bus_name = $this->get_setting('event_bus_name');
            $effective_region = $this->get_effective_region();
            $this->client = new EventBridgePutEvents(
                $this->access_key,
                $this->secret_key,
                $effective_region,
                $this->session_token,
                $event_bus_name,
                $this
            );
        }
        return $this->client;
    }

    /**
     * Get default settings
     *
     * @return array Default settings
     */
    private function get_default_settings()
    {
        return array(
            'event_format' => 'envelope',
            'send_mode' => 'async',       // 'sync' or 'async'
            'event_bus_name' => 'default',
            'event_source_name' => 'wordpress',
            'aws_region_override' => '',
            'enabled_post_types' => array('post'), // Post types to send events for
            'enable_debug_logging' => false,
            'debug_log_level' => 'error',
        );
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
            'aws_region_override' => 'EVENT_BRIDGE_REGION',
        );

        // Check for constant overrides first (highest priority)
        // Only use constant if it's defined AND non-empty
        if (isset($constant_map[$key]) && defined($constant_map[$key])) {
            $constant_value = constant($constant_map[$key]);
            if (is_string($constant_value) && trim($constant_value) !== '') {
                if ($key !== 'aws_region_override' || $this->validate_region_format($constant_value)) {
                    return $constant_value;
                }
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
        if (isset($input[$key]) && !empty($input[$key])) {
            $value = sanitize_text_field($input[$key]);
            if (preg_match($regex, $value)) {
                return $value;
            } else {
                add_settings_error(
                    self::OPTION_SETTINGS,
                    $error_code,
                    $error_message
                );
                return $default;
            }
        }
        return $default;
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
            __('送信モード', 'eventbridge-post-events'),
            array($this, 'render_send_mode_field'),
            'eventbridge-settings',
            'eventbridge_main_section'
        );

        add_settings_field(
            'enabled_post_types',
            __('送信対象の投稿タイプ', 'eventbridge-post-events'),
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

        // Always use envelope format
        $sanitized['event_format'] = 'envelope';

        // Sanitize send_mode
        $sanitized['send_mode'] = isset($input['send_mode']) && in_array($input['send_mode'], self::VALID_SEND_MODES, true)
            ? $input['send_mode']
            : $defaults['send_mode'];

        $overridable = array(
            'event_bus_name' => array(
                'constant' => 'EVENT_BUS_NAME',
                'regex' => '/^([a-zA-Z0-9._\-]{1,256}|arn:aws:events:[a-z]{2,3}(-[a-z]+)+-\d+:\d{12}:event-bus\/[a-zA-Z0-9._\-\/]{1,256})$/',
                'error_code' => 'invalid_event_bus_name',
                'error_message' => __('Event Bus Name must be a valid name (alphanumeric, hyphens, underscores, dots; max 256 chars) or a valid ARN (e.g., arn:aws:events:us-east-1:123456789012:event-bus/my-bus, arn:aws:events:us-gov-west-1:123456789012:event-bus/my-bus).', 'eventbridge-post-events'),
            ),
            'event_source_name' => array(
                'constant' => 'EVENT_SOURCE_NAME',
                'regex' => '/^[a-zA-Z0-9._\-\/]{1,256}$/',
                'error_code' => 'invalid_event_source_name',
                'error_message' => __('Event Source Name must contain only alphanumeric characters, hyphens, underscores, dots, and forward slashes (max 256 characters).', 'eventbridge-post-events'),
            ),
            'aws_region_override' => array(
                'constant' => 'EVENT_BRIDGE_REGION',
                'regex' => EventBridgePutEvents::REGION_FORMAT_REGEX,
                'error_code' => 'invalid_aws_region',
                'error_message' => __('AWS Region Override must be in valid format (e.g., us-east-1, ap-northeast-1, us-gov-west-1).', 'eventbridge-post-events'),
            ),
        );
        foreach ($overridable as $key => $field) {
            if (defined($field['constant']) && !isset($input[$key])) {
                $sanitized[$key] = isset($this->settings[$key]) ? $this->settings[$key] : $defaults[$key];
            } else {
                $sanitized[$key] = $this->sanitize_and_validate_setting(
                    $input,
                    $key,
                    $field['regex'],
                    $field['error_code'],
                    $field['error_message'],
                    $defaults[$key]
                );
            }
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
            'event_format' => $sanitized['event_format'],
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
        $this->render_constant_text_field(
            'event_bus_name',
            'EVENT_BUS_NAME',
            esc_html__('The name of the EventBridge event bus (e.g., default, custom-bus) or ARN (e.g., arn:aws:events:us-east-1:123456789012:event-bus/my-bus). Max 256 characters.', 'eventbridge-post-events')
        );
    }

    public function render_event_source_name_field()
    {
        $this->render_constant_text_field(
            'event_source_name',
            'EVENT_SOURCE_NAME',
            esc_html__('The source identifier for events (e.g., wordpress, com.example.app, aws.partner/source). Max 256 characters.', 'eventbridge-post-events')
        );
    }

    public function render_aws_region_field()
    {
        $detected = is_string($this->region) ? $this->region : '';
        $this->render_constant_text_field(
            'aws_region_override',
            'EVENT_BRIDGE_REGION',
            sprintf(
                esc_html__('Override the detected AWS region (%s). Leave blank to use instance metadata. Format: us-east-1, ap-northeast-1, etc.', 'eventbridge-post-events'),
                '<code>' . esc_html($detected) . '</code>'
            ),
            $detected
        );
    }

    private function render_constant_text_field($option_key, $constant_name, $description_html, $placeholder = '')
    {
        $value = isset($this->settings[$option_key]) ? $this->settings[$option_key] : '';
        $is_constant_override = defined($constant_name);
        if ($is_constant_override && $constant_name === 'EVENT_BRIDGE_REGION') {
            $region_constant = constant($constant_name);
            $is_constant_override = is_string($region_constant) && $this->validate_region_format($region_constant);
        }
        $shown = $is_constant_override ? constant($constant_name) : $this->get_setting($option_key);
        ?>
        <input type="text"
               name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[<?php echo esc_attr($option_key); ?>]"
               value="<?php echo esc_attr($value); ?>"
               class="regular-text"
               placeholder="<?php echo esc_attr($placeholder); ?>"
               <?php echo $is_constant_override ? 'disabled' : ''; ?>>
        <?php if ($is_constant_override): ?>
            <p class="description" style="color: #d63638;">
                <strong><?php echo esc_html(sprintf(__('Overridden by %s constant:', 'eventbridge-post-events'), $constant_name)); ?></strong>
                <code><?php echo esc_html((string) $shown); ?></code>
            </p>
        <?php else: ?>
            <p class="description"><?php echo wp_kses_post($description_html); ?></p>
        <?php endif; ?>
        <?php
    }

    /**
     * Render section description
     */
    public function render_section_description()
    {
        echo '<p>' . esc_html__('EventBridgeへのイベント送信方法を設定します。', 'eventbridge-post-events') . '</p>';
        echo '<p>' . esc_html__('detail-type は post.published、post.updated、post.scheduled、post.unpublished、post.deleted、connection.test です。', 'eventbridge-post-events') . '</p>';
        echo '<p>' . esc_html__('公開系の data は id、title、excerpt、status、previous_status、updated_at、permalink、api_url、post_type です。削除は id と post_type です。本文は含みません。', 'eventbridge-post-events') . '</p>';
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
                <?php esc_html_e('同期送信', 'eventbridge-post-events'); ?>
            </label>
            <p class="description"><?php esc_html_e('投稿の保存時に即座にEventBridgeへ送信します。送信完了まで画面がブロックされます。', 'eventbridge-post-events'); ?></p>
            <br>

            <label>
                <input type="radio" name="<?php echo esc_attr(self::OPTION_SETTINGS); ?>[send_mode]" value="async" <?php checked($current, 'async'); ?>>
                <?php esc_html_e('非同期送信（推奨）', 'eventbridge-post-events'); ?>
            </label>
            <p class="description"><?php esc_html_e('wp-cronを使用してバックグラウンドで送信します。UIをブロックしません。wp-cron が動くまで送信されません。DISABLE_WP_CRON のときはサーバーの cron から wp-cron.php を呼んでください。', 'eventbridge-post-events'); ?></p>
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
            echo '<p>' . esc_html__('利用可能な投稿タイプがありません。', 'eventbridge-post-events') . '</p>';
            return;
        }
        ?>
        <fieldset>
            <p class="description eventbridge-post-types-description">
                <?php esc_html_e('EventBridgeにイベントを送信する投稿タイプを選択してください。', 'eventbridge-post-events'); ?>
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
                <?php esc_html_e('※ 少なくとも1つの投稿タイプを選択してください。未選択の場合は「投稿」がデフォルトで選択されます。', 'eventbridge-post-events'); ?>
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
            $effective_region = $this->get_effective_region();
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
                            <?php if (defined('EVENT_BUS_NAME')): ?>
                                <span style="color:#d63638;"> (<?php esc_html_e('constant override', 'eventbridge-post-events'); ?>)</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th><?php esc_html_e('Event Source Name', 'eventbridge-post-events'); ?></th>
                        <td>
                            <code><?php echo esc_html($this->get_setting('event_source_name')); ?></code>
                            <?php if (defined('EVENT_SOURCE_NAME')): ?>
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
                        <th style="padding-left:20px;"><?php esc_html_e('└ 一時的な失敗', 'eventbridge-post-events'); ?></th>
                        <td><strong style="color:orange;"><?php echo esc_html(isset($metrics['transient_failures']) ? $metrics['transient_failures'] : 0); ?></strong> <span class="description">(リトライ可能)</span></td>
                    </tr>
                    <tr>
                        <th style="padding-left:20px;"><?php esc_html_e('└ 恒久的な失敗', 'eventbridge-post-events'); ?></th>
                        <td><strong style="color:red;"><?php echo esc_html(isset($metrics['permanent_failures']) ? $metrics['permanent_failures'] : 0); ?></strong> <span class="description">(設定要確認)</span></td>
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

    private function should_try_imds()
    {
        return eventbridge_should_try_imds();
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
        $api_url = $this->rest_api_url_for_post($post);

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
        if (!$this->dispatch_prepared_event($post, $event_name, $event_payload, $post_type)) {
            return;
        }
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
        $this->dispatch_prepared_event($post, $event_name, $event_payload, $post->post_type);
    }

    /**
     * Apply the public filters and dispatch when the event should be sent.
     *
     * @param object $post          Post the event is about.
     * @param string  $event_name    Detail type.
     * @param array   $event_payload Envelope.
     * @param string  $post_type     Post type stored on the event.
     * @return bool Whether the event was dispatched.
     */
    private function dispatch_prepared_event($post, $event_name, $event_payload, $post_type)
    {
        if (!apply_filters('eventbridge_should_send', true, $event_name, $post)) {
            return false;
        }

        $filtered = apply_filters('eventbridge_event_payload', $event_payload, $event_name, $post);
        if (!is_array($filtered)) {
            $filtered = $event_payload;
        }

        $this->log_info('Post event prepared for dispatch', array(
            'post_id' => $post->ID,
            'event_type' => $event_name,
            'post_type' => $post_type,
        ));

        $this->dispatch_event($this->get_setting('event_source_name'), $event_name, $filtered);
        return true;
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

    private function rest_api_url_for_post($post)
    {
        $post_type_obj = get_post_type_object($post->post_type);
        if (empty($post_type_obj) || empty($post_type_obj->show_in_rest)) {
            return '';
        }
        $rest_base = !empty($post_type_obj->rest_base) ? $post_type_obj->rest_base : $post->post_type;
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
    private function dispatch_event($source, $event_name, $event_payload)
    {
        $send_mode = $this->get_setting('send_mode');

        // Log dispatch mode
        $this->log_debug('Dispatching event', array(
            'event_name' => $event_name,
            'send_mode' => $send_mode
        ));

        if ($send_mode === 'sync') {
            $this->do_send_event($source, $event_name, $event_payload);
            return;
        }

        $scheduled = wp_schedule_single_event(time(), 'eventbridge_async_send_event', array($source, $event_name, $event_payload));
        if ($scheduled === false || is_wp_error($scheduled)) {
            $this->log_error('Failed to schedule async EventBridge event', array(
                'event_name' => $event_name,
            ));
        }
    }

    /**
     * Execute the actual event sending and handle result tracking
     *
     * @param string $source イベントソース
     * @param string $detailType イベント詳細タイプ
     * @param array $detail イベント詳細データ
     * @return array 送信結果（success, error, response）
     */
    private function do_send_event($source, $detailType, $detail)
    {
        // Log before API call
        $this->log_debug('Sending event to EventBridge API', array(
            'source' => $source,
            'detail_type' => $detailType
        ));

        $result = $this->get_client()->sendEvent($source, $detailType, $detail);
        $this->track_event_result($result);

        if ($result['success']) {
            // Log successful send
            $this->log_info('Event sent successfully to EventBridge', array(
                'detail_type' => $detailType
            ));
        } else {
            // Log failure with details
            $error_message = isset($result['error']) ? $result['error'] : 'Unknown error';
            $is_transient = isset($result['is_transient']) ? $result['is_transient'] : false;
            $http_code = isset($result['response']['http_code']) ? $result['response']['http_code'] : 'N/A';

            $this->log_error('EventBridge API call failed', array(
                'detail_type' => $detailType,
                'error' => $error_message,
                'http_code' => $http_code,
                'is_transient' => $is_transient ? 'yes' : 'no'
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
    public function async_send_event($source, $detailType, $detail)
    {
        return $this->do_send_event($source, $detailType, $detail);
    }

    /**
     * EventBridge送信失敗時のハンドラー
     *
     * @param string $source イベントソース
     * @param string $detailType イベント詳細タイプ
     * @param mixed $detail イベント詳細データ
     * @param mixed $result Send result. Listeners read error and is_transient from it.
     */
    public function handle_send_failure($source, $detailType, $detail, $result = null)
    {
        $postId = null;
        if (is_array($detail) && isset($detail['data']['id'])) {
            $postId = $detail['data']['id'];
        } elseif (is_array($detail) && isset($detail['id'])) {
            $postId = $detail['id'];
        }
        $error = '';
        if (is_array($result) && isset($result['error']) && is_string($result['error'])) {
            $error = $result['error'];
        }
        if ($postId) {
            error_log(sprintf(
                '[EventBridge] Failed to send event after all retries: DetailType=%s, PostID=%s, Source=%s, Error=%s',
                $detailType,
                $postId,
                $source,
                $error
            ));
        }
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

        $messages = array();

        // Notice for environment variable credentials
        if ($this->credential_source === 'environment') {
            $messages[] = sprintf(
                '<strong>%s</strong> %s',
                esc_html__('認証情報ソース:', 'eventbridge-post-events'),
                esc_html__('環境変数 (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)', 'eventbridge-post-events')
            );
        }

        // Notice for region fallback
        if ($this->region_source === 'fallback') {
            $messages[] = sprintf(
                '<strong>%s</strong> %s',
                esc_html__('リージョン検出警告:', 'eventbridge-post-events'),
                sprintf(
                    esc_html__('EVENT_BRIDGE_REGION定数とEC2メタデータからリージョンを検出できませんでした。デフォルトの「%s」を使用します。', 'eventbridge-post-events'),
                    esc_html($this->region)
                )
            );
        }

        if (!empty($messages)) {
            ?>
            <div class="notice notice-info">
                <p><strong><?php esc_html_e('EventBridge Post Events 設定情報', 'eventbridge-post-events'); ?></strong></p>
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

        // Check if notice was dismissed
        if (get_transient(self::TRANSIENT_NOTICE_DISMISSED)) {
            return;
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
                <li><?php printf(esc_html__('Verify EventBridge event bus "%1$s" exists in region "%2$s"', 'eventbridge-post-events'), esc_html($this->get_setting('event_bus_name')), esc_html($this->get_effective_region())); ?></li>
                <li>
                    <?php
                    printf(
                        esc_html__('Check the plugin log at %s', 'eventbridge-post-events'),
                        '<code>' . esc_html($this->get_log_file_path()) . '</code>'
                    );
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

        // Set transient to dismiss notice for 24 hours
        set_transient(self::TRANSIENT_NOTICE_DISMISSED, true, 24 * HOUR_IN_SECONDS);

        wp_safe_redirect(remove_query_arg(array('eventbridge_dismiss_notice', 'eventbridge_nonce')));
        exit;
    }

    /**
     * Handle test connection request
     */
    public function handle_test_connection()
    {
        $this->verify_admin_post_request('eventbridge_test_connection', 'eventbridge_test_nonce');

        // Check if credentials and region are available (constructor may have bailed early)
        if (empty($this->access_key) || empty($this->secret_key) || empty($this->region)) {
            add_settings_error(
                'eventbridge_test',
                'test_error_no_credentials',
                __('Cannot test connection: AWS credentials or region not configured. Please check your wp-config.php or EC2 instance role settings.', 'eventbridge-post-events'),
                'error'
            );
            set_transient('eventbridge_test_result', get_settings_errors('eventbridge_test'), 30);
            wp_safe_redirect(admin_url('options-general.php?page=eventbridge-settings'));
            exit;
        }

        // Send test event
        $test_event_data = array(
            'test' => true,
            'timestamp' => current_time('c'),
            'message' => 'EventBridge connection test'
        );

        // Always use envelope format for test event
        $test_event_payload = $this->create_event_envelope($test_event_data, wp_generate_uuid4());

        $result = $this->get_client()->sendEvent(
            $this->get_setting('event_source_name'),
            'connection.test',
            $test_event_payload
        );

        // Redirect with result
        $redirect_args = array();
        if ($result['success']) {
            $redirect_args['eventbridge_test'] = 'success';
            add_settings_error(
                'eventbridge_test',
                'test_success',
                __('Test event sent successfully! Check your EventBridge console to verify receipt.', 'eventbridge-post-events'),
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
