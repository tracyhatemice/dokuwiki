<?php

namespace dokuwiki\plugin\authldap\test;

use dokuwiki\Auth\User;
use dokuwiki\Auth\UserDataCache;
use dokuwiki\Cache\CacheUserData;
use dokuwiki\Extension\AuthPlugin;

/**
 * Integration tests for authldap with core User and UserDataCache
 *
 * @group plugins
 */
class UserDataCacheIntegrationTest extends \DokuWikiTest
{
    /** @var mixed */
    private $oldAuth;

    /** @var int */
    private $oldTimeout;

    public function setUp(): void
    {
        global $auth;
        global $conf;

        parent::setUp();
        require_once DOKU_PLUGIN . 'authldap/auth.php';

        $this->oldAuth = $auth;
        $this->oldTimeout = $conf['auth_security_timeout'];
        $conf['auth_security_timeout'] = 900;

        $this->resetCacheState();
        foreach (glob($conf['cachedir'] . '/*/*.userdata') as $file) {
            unlink($file);
        }

        // Ensure newly written cache files are newer than main config files.
        foreach (getConfigFiles('main') as $file) {
            if (file_exists($file)) touch($file, time() - 86400);
        }
    }

    public function tearDown(): void
    {
        global $auth;
        global $conf;

        $auth = $this->oldAuth;
        $conf['auth_security_timeout'] = $this->oldTimeout;
        $this->resetCacheState();
        parent::tearDown();
    }

    public function testGetUserDataReturnsFalseWhenDnMissing(): void
    {
        global $auth;

        $ldap = $this->createFakeLdap([
            'empty' => [],
            'nodn' => ['name' => 'NoDN'],
            'false' => false,
        ]);
        $auth = $ldap;

        foreach (['empty', 'nodn', 'false'] as $name) {
            $this->assertFalse($ldap->getUserData($name));
            $this->assertNull(User::load($name));
        }

        $cache = new CacheUserData($ldap, 'empty');
        $this->assertFileExists($cache->cache);
        touch($cache->cache, time() - 70);
        $this->assertFalse($cache->useCache());
    }

    public function testGetUserDataAndUserLoadCacheValidUser(): void
    {
        global $auth;

        $alice = [
            'dn' => 'uid=alice,ou=users,dc=example,dc=com',
            'name' => 'Alice',
            'mail' => 'alice@example.com',
            'grps' => ['user'],
        ];
        $ldap = $this->createFakeLdap(['alice' => $alice]);
        $auth = $ldap;

        $this->assertSame($alice, $ldap->getUserData('alice'));
        $this->assertSame(1, $ldap->fetchCalls);

        $this->assertSame('Alice', User::load('alice')?->getFullName());
        $this->assertSame(2, $ldap->fetchCalls);

        $this->resetCacheState();
        $this->assertSame('Alice', User::load('alice')?->getFullName());
        $this->assertSame(2, $ldap->fetchCalls);
    }

    public function testRetrieveUsersUsesCoreUserDataCacheAcrossRequests(): void
    {
        global $auth;

        $fixtures = [
            'alice' => [
                'dn' => 'uid=alice,ou=users,dc=example,dc=com',
                'name' => 'Alice',
                'mail' => 'alice@example.com',
                'grps' => ['user'],
            ],
            'missing' => [],
            '1000' => [
                'dn' => 'uid=1000,ou=users,dc=example,dc=com',
                'name' => 'Numeric User',
                'mail' => '1000@example.com',
                'grps' => ['user'],
            ],
        ];

        $ldap = $this->createFakeLdap($fixtures);
        $ldap->seedUsers(['alice', 'missing', '1000']);
        $auth = $ldap;

        $users = $ldap->retrieveUsers();
        $this->assertSame(['alice', 1000], array_keys($users));
        $this->assertSame(3, $ldap->fetchCalls);

        $filtered = $ldap->retrieveUsers(0, 0, ['grps' => 'user']);
        $this->assertSame(['alice', 1000], array_keys($filtered));
        $this->assertSame(3, $ldap->fetchCalls);

        // Simulate a new request with a fresh UserDataCache and authldap instance.
        $this->resetCacheState();
        $ldapSecondRequest = $this->createFakeLdap($fixtures);
        $ldapSecondRequest->seedUsers(['alice', 'missing', '1000']);
        $auth = $ldapSecondRequest;

        $cachedUsers = $ldapSecondRequest->retrieveUsers(0, 0, ['grps' => 'user']);
        $this->assertSame(['alice', 1000], array_keys($cachedUsers));
        $this->assertSame(0, $ldapSecondRequest->fetchCalls);
    }

    public function testRetrieveUsersFallsBackWhenNotGlobalAuth(): void
    {
        global $auth;

        $alice = [
            'dn' => 'uid=alice,ou=users,dc=example,dc=com',
            'name' => 'Alice',
            'mail' => 'alice@example.com',
            'grps' => ['user'],
        ];
        $ldap = $this->createFakeLdap(['alice' => $alice]);
        $ldap->seedUsers(['alice']);
        $auth = new \auth_plugin_authplain();

        $users = $ldap->retrieveUsers();
        $this->assertSame(['alice' => $alice], $users);
        $this->assertSame(1, $ldap->fetchCalls);
    }

    /**
     * Reset the request-scoped UserDataCache singleton.
     */
    private function resetCacheState(): void
    {
        (new \ReflectionProperty(UserDataCache::class, 'instance'))->setValue(null, null);
    }

    /**
     * Create a fake authldap instance that avoids connecting to LDAP.
     *
     * @param array<string, mixed> $fixtures
     */
    private function createFakeLdap(array $fixtures): \auth_plugin_authldap
    {
        return new class ($fixtures) extends \auth_plugin_authldap {
            /** @var array<string, mixed> */
            private $fixtures;

            /** @var int */
            public $fetchCalls = 0;

            /**
             * @param array<string, mixed> $fixtures
             */
            public function __construct(array $fixtures)
            {
                AuthPlugin::__construct();
                $this->fixtures = $fixtures;
                $this->success = true;
            }

            /** @inheritdoc */
            public function getPluginName()
            {
                return 'authldap';
            }

            /**
             * Seed the internal user list normally populated by ldap_search().
             *
             * @param string[] $usernames
             */
            public function seedUsers(array $usernames): void
            {
                $this->users = array_fill_keys($usernames, false);
            }

            /** @inheritdoc */
            protected function openLDAP()
            {
                return true;
            }

            /** @inheritdoc */
            protected function fetchUserData($user, $inbind = false)
            {
                $this->fetchCalls++;
                return $this->fixtures[$user] ?? [];
            }
        };
    }
}
