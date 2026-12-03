<?php

namespace EventPublisherOnAWS\Tests\Unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use EventBridgePostEvents;
use EventPublisherOnAWS\Tests\Support\ReflectionTestHelper;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

class CredentialResolutionTest extends TestCase
{
    use ReflectionTestHelper;

    private EventBridgePostEvents $plugin;

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when('wp_unslash')->returnArg();
        Functions\when('sanitize_text_field')->returnArg();

        require_once dirname(__DIR__) . '/support/load-src.php';

        $reflection = new ReflectionClass(EventBridgePostEvents::class);
        $this->plugin = $reflection->newInstanceWithoutConstructor();
    }

    protected function tearDown(): void
    {
        putenv('AWS_ACCESS_KEY_ID');
        putenv('AWS_SECRET_ACCESS_KEY');
        putenv('AWS_SESSION_TOKEN');
        unset($_ENV['AWS_ACCESS_KEY_ID'], $_SERVER['AWS_ACCESS_KEY_ID'], $_ENV['AWS_SECRET_ACCESS_KEY'], $_SERVER['AWS_SECRET_ACCESS_KEY'], $_ENV['AWS_SESSION_TOKEN'], $_SERVER['AWS_SESSION_TOKEN']);
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_get_env_var_reads_from_getenv(): void
    {
        putenv('AWS_ACCESS_KEY_ID=test-from-getenv');

        $value = eventbridge_get_env_var('AWS_ACCESS_KEY_ID');

        $this->assertSame('test-from-getenv', $value);
    }

    public function test_get_env_var_falls_back_to_server(): void
    {
        putenv('AWS_ACCESS_KEY_ID');
        $_SERVER['AWS_ACCESS_KEY_ID'] = 'test-from-server';

        $value = eventbridge_get_env_var('AWS_ACCESS_KEY_ID');

        $this->assertSame('test-from-server', $value);
    }

    public function test_phpunit_env_credentials_are_available(): void
    {
        $this->assertNotEmpty(getenv('AWS_EVENTBRIDGE_ACCESS_KEY_ID'));
        $this->assertNotEmpty(getenv('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY'));
    }

    public function test_environment_credentials_include_session_token(): void
    {
        putenv('AWS_ACCESS_KEY_ID=env-access');
        putenv('AWS_SECRET_ACCESS_KEY=env-secret');
        putenv('AWS_SESSION_TOKEN=env-session');

        $credentials = eventbridge_resolve_credentials();

        $this->assertSame('environment', $credentials['source']);
        $this->assertSame('env-access', $credentials['access_key_id']);
        $this->assertSame('env-session', $credentials['session_token']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function test_constant_credentials_include_session_token(): void
    {
        putenv('AWS_ACCESS_KEY_ID');
        putenv('AWS_SECRET_ACCESS_KEY');
        putenv('AWS_SESSION_TOKEN');
        unset($_ENV['AWS_ACCESS_KEY_ID'], $_ENV['AWS_SECRET_ACCESS_KEY'], $_SERVER['AWS_ACCESS_KEY_ID'], $_SERVER['AWS_SECRET_ACCESS_KEY']);

        define('AWS_EVENTBRIDGE_ACCESS_KEY_ID', 'const-access');
        define('AWS_EVENTBRIDGE_SECRET_ACCESS_KEY', 'const-secret');
        define('AWS_EVENTBRIDGE_SESSION_TOKEN', 'const-session');

        $credentials = eventbridge_resolve_credentials();

        $this->assertSame('constants', $credentials['source']);
        $this->assertSame('const-access', $credentials['access_key_id']);
        $this->assertSame('const-session', $credentials['session_token']);
    }
}
