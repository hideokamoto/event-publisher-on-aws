<?php

namespace EventPublisherOnAWS\Tests\Unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;

class SessionResolutionTest extends TestCase
{
    private $transients = array();

    private $remote_gets = 0;

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        $this->transients = array();
        $this->remote_gets = 0;

        Functions\when('apply_filters')->alias(function ($filter, $value) {
            return $value;
        });
        Functions\when('sanitize_text_field')->returnArg();
        Functions\when('wp_unslash')->returnArg();
        Functions\when('get_transient')->alias(function ($key) {
            return array_key_exists($key, $this->transients) ? $this->transients[$key] : false;
        });
        Functions\when('set_transient')->alias(function ($key, $value) {
            $this->transients[$key] = $value;
            return true;
        });
        Functions\when('delete_transient')->alias(function ($key) {
            unset($this->transients[$key]);
            return true;
        });
        Functions\when('is_wp_error')->alias(function ($thing) {
            return $thing instanceof \WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($response) {
            return $response['response']['code'];
        });
        Functions\when('wp_remote_retrieve_body')->alias(function ($response) {
            return $response['body'];
        });
        Functions\when('wp_remote_get')->alias(function () {
            $this->remote_gets++;
            return new \WP_Error('http_request_failed', 'unexpected');
        });
        Functions\when('wp_remote_request')->justReturn(new \WP_Error('http_request_failed', 'unexpected'));

        require_once dirname(__DIR__) . '/support/load-src.php';
    }

    protected function tearDown(): void
    {
        putenv('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI');
        unset($_ENV['AWS_CONTAINER_CREDENTIALS_RELATIVE_URI'], $_SERVER['AWS_CONTAINER_CREDENTIALS_RELATIVE_URI']);
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_region_override_skips_imds_and_sends(): void
    {
        $region = eventbridge_resolve_region('ap-northeast-1');

        $this->assertSame('ap-northeast-1', $region['region']);
        $this->assertSame('override', $region['source']);
        $this->assertTrue($region['send']);
        $this->assertSame(0, $this->remote_gets);
    }

    public function test_missing_region_does_not_send(): void
    {
        Functions\when('apply_filters')->alias(function ($filter, $value) {
            if ($filter === 'eventbridge_should_try_imds') {
                return false;
            }
            return $value;
        });

        $region = eventbridge_resolve_region('');

        $this->assertSame('fallback', $region['source']);
        $this->assertFalse($region['send']);
        $this->assertSame(0, $this->remote_gets);
    }

    public function test_identity_failure_does_not_block_role_credentials(): void
    {
        $this->transients['eventbridge_imds_identity_failed'] = true;

        Functions\when('wp_remote_request')->justReturn(array(
            'response' => array('code' => 200),
            'body' => 'imds-token',
        ));
        Functions\when('wp_remote_get')->alias(function ($url) {
            $this->remote_gets++;
            $body = substr($url, -1) === '/'
                ? 'my-instance-role'
                : json_encode(array(
                    'AccessKeyId' => 'ASIAINSTANCEROLE',
                    'SecretAccessKey' => 'instance-role-secret',
                    'Token' => 'instance-role-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600),
                ));
            return array(
                'response' => array('code' => 200),
                'body' => $body,
            );
        });

        $credentials = eventbridge_get_instance_role_credentials();

        $this->assertIsArray($credentials);
        $this->assertSame('ASIAINSTANCEROLE', $credentials['AccessKeyId']);
        $this->assertGreaterThan(0, $this->remote_gets);
    }

    public function test_credentials_filter_short_circuits_the_chain(): void
    {
        Functions\when('apply_filters')->alias(function ($filter, $value) {
            if ($filter === 'eventbridge_credentials') {
                return array(
                    'access_key_id' => 'AKIAFILTER',
                    'secret_access_key' => 'filter-secret',
                    'session_token' => 'filter-token',
                );
            }
            return $value;
        });

        $credentials = eventbridge_resolve_credentials();

        $this->assertSame('filter', $credentials['source']);
        $this->assertSame('AKIAFILTER', $credentials['access_key_id']);
        $this->assertSame('filter-token', $credentials['session_token']);
        $this->assertSame(0, $this->remote_gets);
    }

    public function test_container_relative_uri_is_used_before_imds(): void
    {
        putenv('AWS_ACCESS_KEY_ID');
        putenv('AWS_SECRET_ACCESS_KEY');
        unset($_ENV['AWS_ACCESS_KEY_ID'], $_SERVER['AWS_ACCESS_KEY_ID'], $_ENV['AWS_SECRET_ACCESS_KEY'], $_SERVER['AWS_SECRET_ACCESS_KEY']);
        putenv('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/task');

        Functions\when('wp_remote_get')->alias(function ($url) {
            $this->remote_gets++;
            $this->assertSame('http://169.254.170.2/v2/credentials/task', $url);
            return array(
                'response' => array('code' => 200),
                'body' => json_encode(array(
                    'AccessKeyId' => 'ASIACONTAINER',
                    'SecretAccessKey' => 'container-secret',
                    'Token' => 'container-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600),
                )),
            );
        });

        if (defined('AWS_EVENTBRIDGE_ACCESS_KEY_ID')) {
            $this->markTestSkipped('Constant credentials are defined and win over the container URI');
        }

        $credentials = eventbridge_resolve_credentials();

        $this->assertSame('container', $credentials['source']);
        $this->assertSame('ASIACONTAINER', $credentials['access_key_id']);
        $this->assertSame('container-token', $credentials['session_token']);
    }

    public function test_container_cache_is_not_reused_for_a_different_uri(): void
    {
        if (defined('AWS_EVENTBRIDGE_ACCESS_KEY_ID')) {
            $this->markTestSkipped('Constant credentials are defined and win over the container URI');
        }
        $this->clear_static_credential_env();
        putenv('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/new');
        $this->transients['eventbridge_container_credentials'] = array(
            'access_key_id' => 'AKIAOLD',
            'secret_access_key' => 'old-secret',
            'session_token' => 'old-token',
            'source' => 'container',
            'relative_uri' => '/v2/credentials/old',
        );
        $this->transients['eventbridge_container_credentials_failed'] = '/v2/credentials/old';

        Functions\when('wp_remote_get')->alias(function ($url) {
            $this->remote_gets++;
            $this->assertSame('http://169.254.170.2/v2/credentials/new', $url);
            return array(
                'response' => array('code' => 200),
                'body' => json_encode(array(
                    'AccessKeyId' => 'ASIANEW',
                    'SecretAccessKey' => 'new-secret',
                    'Token' => 'new-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600),
                )),
            );
        });

        $credentials = eventbridge_resolve_credentials();

        $this->assertSame('ASIANEW', $credentials['access_key_id']);
        $this->assertSame('/v2/credentials/new', $this->transients['eventbridge_container_credentials']['relative_uri']);
    }

    public function test_container_credentials_near_expiry_are_not_cached(): void
    {
        putenv('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/task');
        Functions\when('wp_remote_get')->alias(function () {
            return array(
                'response' => array('code' => 200),
                'body' => json_encode(array(
                    'AccessKeyId' => 'ASIASOON',
                    'SecretAccessKey' => 'soon-secret',
                    'Token' => 'soon-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() + 120),
                )),
            );
        });

        $credentials = eventbridge_get_container_credentials();

        $this->assertSame('ASIASOON', $credentials['access_key_id']);
        $this->assertArrayNotHasKey('eventbridge_container_credentials', $this->transients);
    }

    public function test_expired_container_credentials_are_rejected(): void
    {
        putenv('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/task');
        Functions\when('wp_remote_get')->alias(function () {
            return array(
                'response' => array('code' => 200),
                'body' => json_encode(array(
                    'AccessKeyId' => 'ASIASTALE',
                    'SecretAccessKey' => 'stale-secret',
                    'Token' => 'stale-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() - 30),
                )),
            );
        });

        $this->assertNull(eventbridge_get_container_credentials());
        $this->assertArrayNotHasKey('eventbridge_container_credentials', $this->transients);
    }

    public function test_imds_401_refreshes_the_token_once(): void
    {
        $tokens = 0;
        Functions\when('wp_remote_request')->alias(function () use (&$tokens) {
            $tokens++;
            return array(
                'response' => array('code' => 200),
                'body' => 'token-' . $tokens,
            );
        });
        Functions\when('wp_remote_get')->alias(function ($url, $args) {
            $token = $args['headers']['X-aws-ec2-metadata-token'];
            if ($token === 'token-1') {
                return array('response' => array('code' => 401), 'body' => '');
            }
            if (substr($url, -1) === '/') {
                return array('response' => array('code' => 200), 'body' => 'my-instance-role');
            }
            return array(
                'response' => array('code' => 200),
                'body' => json_encode(array(
                    'AccessKeyId' => 'ASIAFRESH',
                    'SecretAccessKey' => 'fresh-secret',
                    'Token' => 'fresh-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600),
                )),
            );
        });

        $credentials = eventbridge_get_instance_role_credentials();

        $this->assertSame('ASIAFRESH', $credentials['AccessKeyId']);
        $this->assertSame(2, $tokens);
    }

    public function test_expired_instance_role_credentials_are_rejected(): void
    {
        Functions\when('wp_remote_request')->justReturn(array(
            'response' => array('code' => 200),
            'body' => 'imds-token',
        ));
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (substr($url, -1) === '/') {
                return array('response' => array('code' => 200), 'body' => 'my-instance-role');
            }
            return array(
                'response' => array('code' => 200),
                'body' => json_encode(array(
                    'AccessKeyId' => 'ASIASTALE',
                    'SecretAccessKey' => 'stale-secret',
                    'Token' => 'stale-token',
                    'Expiration' => gmdate('Y-m-d\TH:i:s\Z', time() - 30),
                )),
            );
        });

        $this->assertNull(eventbridge_get_instance_role_credentials());
        $this->assertArrayNotHasKey('eventbridge_imds_credentials', $this->transients);
    }

    public function test_spawn_cron_runs_when_wp_cron_is_left_on(): void
    {
        if ((defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) || (defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON)) {
            $this->markTestSkipped('This process already changed the cron constants');
        }
        $this->assertTrue(eventbridge_should_spawn_cron());
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function test_disable_wp_cron_does_not_spawn(): void
    {
        define('DISABLE_WP_CRON', true);
        $this->assertFalse(eventbridge_should_spawn_cron());
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function test_alternate_wp_cron_does_not_spawn(): void
    {
        define('ALTERNATE_WP_CRON', true);
        $this->assertFalse(eventbridge_should_spawn_cron());
    }

    private function clear_static_credential_env(): void
    {
        putenv('AWS_ACCESS_KEY_ID');
        putenv('AWS_SECRET_ACCESS_KEY');
        unset(
            $_ENV['AWS_ACCESS_KEY_ID'],
            $_SERVER['AWS_ACCESS_KEY_ID'],
            $_ENV['AWS_SECRET_ACCESS_KEY'],
            $_SERVER['AWS_SECRET_ACCESS_KEY']
        );
    }
}
